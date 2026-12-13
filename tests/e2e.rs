use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use ratatui::backend::TestBackend;
use ratatui::Terminal;
use serde_json::{json, Value};
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;

use lazy_gdb::gdb::{ExecWaitOutcome, GdbDriver};
use lazy_gdb::mcp::spawn_mcp_server;
use lazy_gdb::pty::PtyHandle;
use lazy_gdb::state::{
    AppState, ControlBaton, ExecState, HypothesisStatus, Owner, Panel, RemoteTarget, SharedState,
};
use lazy_gdb::ui;

fn compile_crash_demo() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let src = manifest_dir.join("examples/crash_demo.c");
    let out = std::env::temp_dir().join(format!("lazy_gdb_crash_demo_{}", std::process::id()));
    let status = Command::new("gcc")
        .args(["-g", "-O0", "-o"])
        .arg(&out)
        .arg(&src)
        .status()
        .expect("failed to invoke gcc");
    assert!(status.success(), "gcc failed to compile examples/crash_demo.c");
    out
}

/// Helper to extract JSON payload from either `application/json` or `text/event-stream` MCP responses.
fn parse_mcp_http_body(body: &str) -> Value {
    let trimmed = body.trim();
    if trimmed.starts_with('{') {
        return serde_json::from_str(trimmed).expect("valid JSON response");
    }
    // Parse SSE `data: {...}` lines and return the last JSON-RPC message
    let mut last_json = None;
    for line in trimmed.lines() {
        if let Some(rest) = line.strip_prefix("data:") {
            let data = rest.trim();
            if !data.is_empty() {
                if let Ok(v) = serde_json::from_str::<Value>(data) {
                    last_json = Some(v);
                }
            }
        }
    }
    last_json.unwrap_or_else(|| panic!("no JSON found in MCP body:\n{body}"))
}

async fn mcp_post(
    client: &reqwest::Client,
    url: &str,
    session_id: Option<&str>,
    payload: Value,
) -> (reqwest::StatusCode, Option<String>, String) {
    let mut req = client
        .post(url)
        .header("Accept", "application/json, text/event-stream")
        .header("Content-Type", "application/json")
        .json(&payload);
    if let Some(sid) = session_id {
        req = req.header("Mcp-Session-Id", sid);
    }
    let resp = req.send().await.expect("HTTP request to MCP server failed");
    let status = resp.status();
    let new_sid = resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let text = resp.text().await.expect("read MCP body");
    (status, new_sid, text)
}

#[tokio::test]
async fn test_gdb_pty_stepping_diff_and_disasm_fallback() {
    let bin = compile_crash_demo();
    let bin_str = bin.to_string_lossy().to_string();

    let state: SharedState = Arc::new(RwLock::new(AppState::new(
        bin_str.clone(),
        vec![],
        "127.0.0.1:0".into(),
    )));

    let pty = PtyHandle::spawn(state.clone()).expect("spawn PTY");
    let gdb = GdbDriver::spawn("gdb", &bin_str, &[], Some(&pty.slave_path), state.clone())
        .await
        .expect("spawn GDB");

    // Break at `uint16_t len = hdr->size - 4;` (line 25 of examples/crash_demo.c) when hdr->size < 4
    let bp = gdb
        .add_breakpoint("crash_demo.c:25", Some("hdr->size < 4"), Owner::User)
        .await
        .expect("add conditional breakpoint");
    assert_eq!(bp.owner, Owner::User);

    // Run until conditional breakpoint hits on packet #49
    let outcome = gdb
        .exec_and_wait("-exec-run", Some(Duration::from_secs(10)), None)
        .await
        .expect("run target");
    assert!(matches!(outcome, ExecWaitOutcome::Stopped(_)));

    // Give PTY reader thread a moment to flush stdout
    tokio::time::sleep(Duration::from_millis(100)).await;
    {
        let st = state.read().await;
        let pty_joined = st.pty_lines.iter().cloned().collect::<Vec<_>>().join("\n");
        assert!(
            pty_joined.contains("[recv] pkt #1: size=16"),
            "expected pkt #1 in PTY output, got:\n{pty_joined}"
        );
        assert!(
            pty_joined.contains("[recv] pkt #49: size=2"),
            "expected pkt #49 in PTY output, got:\n{pty_joined}"
        );
        assert!(st.current_source_path.is_some());
    }

    // Step over `uint16_t len = hdr->size - 4;` and verify `len = 65534` with changed == true
    let step_out = gdb
        .exec_and_wait("-exec-next", Some(Duration::from_secs(10)), None)
        .await
        .expect("step next");
    assert!(matches!(step_out, ExecWaitOutcome::Stopped(_)));

    {
        let st = state.read().await;
        let len_var = st
            .locals
            .iter()
            .find(|v| v.name == "len")
            .expect("local variable `len` present");
        assert_eq!(len_var.value, "65534");
        assert!(len_var.changed, "expected `len` to be marked changed after step");
    }

    // Continue into memcpy() -> deterministic SIGSEGV on guard page
    let crash_out = gdb
        .exec_and_wait("-exec-continue", Some(Duration::from_secs(10)), None)
        .await
        .expect("continue to crash");
    match crash_out {
        ExecWaitOutcome::Stopped(info) => {
            assert_eq!(info.signal_name.as_deref(), Some("SIGSEGV"));
        }
        other => panic!("expected SIGSEGV stop, got {other:?}"),
    }

    // Verify disassembly fallback triggered if libc source is unavailable
    {
        let st = state.read().await;
        assert!(matches!(st.exec_state, ExecState::Stopped(_)));
        if st.current_source_path.is_none() {
            assert!(
                !st.disassembly.is_empty(),
                "expected disassembly fallback when source file is unavailable"
            );
        }
    }

    gdb.shutdown().await;
    let _ = std::fs::remove_file(&bin);
}

#[tokio::test]
async fn test_embedded_mcp_server_end_to_end_and_approval_gate() {
    let bin = compile_crash_demo();
    let bin_str = bin.to_string_lossy().to_string();

    let state: SharedState = Arc::new(RwLock::new(AppState::new(
        bin_str.clone(),
        vec![],
        "127.0.0.1:0".into(),
    )));

    let pty = PtyHandle::spawn(state.clone()).expect("spawn PTY");
    let gdb = GdbDriver::spawn("gdb", &bin_str, &[], Some(&pty.slave_path), state.clone())
        .await
        .expect("spawn GDB");

    let shutdown = CancellationToken::new();
    let addr = spawn_mcp_server("127.0.0.1:0", gdb.clone(), state.clone(), shutdown.clone())
        .await
        .expect("spawn MCP server");
    let url = format!("http://{addr}/mcp");
    let client = reqwest::Client::new();

    // 1. Initialize MCP session
    let (status, sid_opt, init_body) = mcp_post(
        &client,
        &url,
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "e2e-test", "version": "0.1.0" }
            }
        }),
    )
    .await;
    assert!(status.is_success(), "initialize failed ({status}): {init_body}");
    let sid = sid_opt.expect("expected Mcp-Session-Id header");
    let init_json = parse_mcp_http_body(&init_body);
    assert!(init_json["result"]["capabilities"]["tools"].is_object());

    // 2. Send initialized notification
    let (notif_status, _, _) = mcp_post(
        &client,
        &url,
        Some(&sid),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
    )
    .await;
    assert!(notif_status.is_success());

    // 3. List tools and verify all 19 tools are registered
    let (_, _, list_body) = mcp_post(
        &client,
        &url,
        Some(&sid),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }),
    )
    .await;
    let list_json = parse_mcp_http_body(&list_body);
    let tools = list_json["result"]["tools"].as_array().expect("tools array");
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    for expected in [
        "gdb_get_context",
        "gdb_run",
        "gdb_next",
        "gdb_step",
        "gdb_finish",
        "gdb_continue",
        "gdb_add_breakpoint",
        "gdb_remove_breakpoint",
        "gdb_backtrace",
        "gdb_locals",
        "gdb_eval",
        "gdb_add_watch",
        "gdb_read_memory",
        "gdb_registers",
        "gdb_annotate_line",
        "gdb_log_hypothesis",
        "gdb_write_memory",
        "gdb_call_function",
        "gdb_raw_mi",
    ] {
        assert!(names.contains(&expected), "missing MCP tool `{expected}`");
    }

    // 4. Add AI breakpoint at crash_demo.c:25 with condition hdr->size < 4
    let (_, _, bp_body) = mcp_post(
        &client,
        &url,
        Some(&sid),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "gdb_add_breakpoint",
                "arguments": {
                    "file": "crash_demo.c",
                    "line": 25,
                    "condition": "hdr->size < 4"
                }
            }
        }),
    )
    .await;
    let bp_json = parse_mcp_http_body(&bp_body);
    assert_ne!(bp_json["result"]["isError"], json!(true), "bp call error: {bp_json}");
    {
        let st = state.read().await;
        assert!(st.breakpoints.iter().any(|b| b.owner == Owner::Ai));
    }

    // 5. Call gdb_continue (auto-starts target), then gdb_next, then gdb_get_context
    let (_, _, cont_body) = mcp_post(
        &client,
        &url,
        Some(&sid),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "gdb_continue",
                "arguments": { "timeout_secs": 10 }
            }
        }),
    )
    .await;
    let cont_text = parse_mcp_http_body(&cont_body)["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .to_string();
    assert!(cont_text.contains("parse_frame"), "unexpected cont context:\n{cont_text}");

    let (_, _, next_body) = mcp_post(
        &client,
        &url,
        Some(&sid),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "gdb_next",
                "arguments": {}
            }
        }),
    )
    .await;
    let next_text = parse_mcp_http_body(&next_body)["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .to_string();
    assert!(next_text.contains("65534"), "expected underflowed len=65534 in context:\n{next_text}");

    // 6. Add AI watch, read memory, annotate line, log hypothesis
    let _ = mcp_post(
        &client,
        &url,
        Some(&sid),
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "gdb_add_watch",
                "arguments": { "expr": "hdr->flags" }
            }
        }),
    )
    .await;

    let _ = mcp_post(
        &client,
        &url,
        Some(&sid),
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "gdb_read_memory",
                "arguments": { "addr": "hdr", "len": 8 }
            }
        }),
    )
    .await;

    let _ = mcp_post(
        &client,
        &url,
        Some(&sid),
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "gdb_annotate_line",
                "arguments": {
                    "file": "crash_demo.c",
                    "line": 25,
                    "note": "underflows to 0xFFFE when size < 4"
                }
            }
        }),
    )
    .await;

    let _ = mcp_post(
        &client,
        &url,
        Some(&sid),
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "gdb_log_hypothesis",
                "arguments": {
                    "id": "H1",
                    "status": "CONFIRMED",
                    "summary": "uint16_t underflow in hdr->size - 4 causes memcpy overflow"
                }
            }
        }),
    )
    .await;

    {
        let st = state.read().await;
        assert!(st.watches.iter().any(|w| w.expr == "hdr->flags" && w.owner == Owner::Ai));
        assert!(st.memory_view.is_some());
        assert_eq!(st.annotations_for("crash_demo.c", 25).len(), 1);
        assert_eq!(st.hypotheses.len(), 1);
        assert_eq!(st.hypotheses[0].status, HypothesisStatus::Confirmed);
    }

    // 7. Human-Gated Tool: DENY `gdb_write_memory`
    let client_deny = client.clone();
    let url_deny = url.clone();
    let sid_deny = sid.clone();
    let deny_handle = tokio::spawn(async move {
        mcp_post(
            &client_deny,
            &url_deny,
            Some(&sid_deny),
            json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "gdb_write_memory",
                    "arguments": { "addr": "hdr", "hex_bytes": "0800" }
                }
            }),
        )
        .await
    });

    // Wait for modal approval request to arrive in AppState
    for _ in 0..50 {
        if !state.read().await.approval_queue.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(state.read().await.approval_queue.len(), 1);
    state.write().await.resolve_front_approval(false);

    let (_, _, deny_body) = deny_handle.await.unwrap();
    let deny_json = parse_mcp_http_body(&deny_body);
    assert_eq!(deny_json["result"]["isError"], json!(true));
    assert!(deny_json["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("Denied"));

    // 8. Human-Gated Tool: APPROVE `gdb_raw_mi`
    let client_ok = client.clone();
    let url_ok = url.clone();
    let sid_ok = sid.clone();
    let ok_handle = tokio::spawn(async move {
        mcp_post(
            &client_ok,
            &url_ok,
            Some(&sid_ok),
            json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "gdb_raw_mi",
                    "arguments": { "command": "-gdb-version" }
                }
            }),
        )
        .await
    });

    for _ in 0..50 {
        if !state.read().await.approval_queue.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(state.read().await.approval_queue.len(), 1);
    state.write().await.resolve_front_approval(true);

    let (_, _, ok_body) = ok_handle.await.unwrap();
    let ok_json = parse_mcp_http_body(&ok_body);
    assert_ne!(ok_json["result"]["isError"], json!(true), "raw_mi error: {ok_json}");

    // 9. Ratatui UI render smoke test across all 5 panels + modals
    {
        let mut st = state.write().await;
        let backend = TestBackend::new(120, 40);
        let mut terminal = Terminal::new(backend).unwrap();
        for panel in Panel::ALL {
            st.active_panel = panel;
            terminal.draw(|f| ui::render(f, &st)).unwrap();
        }
        st.focus_right_pane = true;
        st.baton = ControlBaton::Ai {
            tool: "gdb_annotate_line".into(),
            goal: "Annotating root cause".into(),
            since: std::time::Instant::now(),
        };
        terminal.draw(|f| ui::render(f, &st)).unwrap();
        let _rx = st.queue_approval(
            "gdb_write_memory".into(),
            vec![("Target:".into(), "0x7fffe1a4".into()), ("Value:".into(), "0x0008".into())],
        );
        terminal.draw(|f| ui::render(f, &st)).unwrap();
        st.deny_all_approvals();
    }

    shutdown.cancel();
    gdb.shutdown().await;
    let _ = std::fs::remove_file(&bin);
}

#[tokio::test]
async fn test_mcp_continue_timeout_and_interrupt() {
    let bin = compile_crash_demo();
    let bin_str = bin.to_string_lossy().to_string();

    let state: SharedState = Arc::new(RwLock::new(AppState::new(
        bin_str.clone(),
        vec!["--sleep".to_string()],
        "127.0.0.1:0".into(),
    )));

    let pty = PtyHandle::spawn(state.clone()).expect("spawn PTY");
    let gdb = GdbDriver::spawn(
        "gdb",
        &bin_str,
        &["--sleep".to_string()],
        Some(&pty.slave_path),
        state.clone(),
    )
    .await
    .expect("spawn GDB");

    let shutdown = CancellationToken::new();
    let addr = spawn_mcp_server("127.0.0.1:0", gdb.clone(), state.clone(), shutdown.clone())
        .await
        .expect("spawn MCP server");
    let url = format!("http://{addr}/mcp");
    let client = reqwest::Client::new();

    let (_, sid_opt, _) = mcp_post(
        &client,
        &url,
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "timeout-test", "version": "0.1.0" }
            }
        }),
    )
    .await;
    let sid = sid_opt.unwrap();
    let _ = mcp_post(
        &client,
        &url,
        Some(&sid),
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    )
    .await;

    // Run sleeping inferior with 1s timeout — must return cleanly without hanging
    let (_, _, body) = mcp_post(
        &client,
        &url,
        Some(&sid),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "gdb_continue",
                "arguments": { "timeout_secs": 1 }
            }
        }),
    )
    .await;
    let text = parse_mcp_http_body(&body)["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .to_string();
    assert!(
        text.contains("still running (timeout"),
        "expected timeout message, got: {text}"
    );

    // Interrupt running target via Esc equivalent (`gdb.interrupt()`)
    gdb.interrupt().await.expect("interrupt sleeping target");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        state.read().await.exec_state.is_stopped(),
        "expected target to stop after interrupt"
    );

    shutdown.cancel();
    gdb.shutdown().await;
    let _ = std::fs::remove_file(&bin);
}

fn rsp_packet(payload: &str) -> Vec<u8> {
    let csum: u8 = payload.bytes().fold(0u8, |acc, b| acc.wrapping_add(b));
    format!("${payload}#{csum:02x}").into_bytes()
}

/// Minimal TCP GDB Remote Serial Protocol (RSP) stub mimicking `qemu -s -S` on x86_64.
async fn spawn_mock_qemu_rsp_stub() -> (
    std::net::SocketAddr,
    Arc<std::sync::atomic::AtomicBool>,
    Arc<std::sync::atomic::AtomicBool>,
) {
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let saw_hw_bp = Arc::new(AtomicBool::new(false));
    let saw_detach = Arc::new(AtomicBool::new(false));

    let hw_flag = saw_hw_bp.clone();
    let detach_flag = saw_detach.clone();

    tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        let mut rip: u64 = 0x0040_1000;
        let mut no_ack = false;
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];

        while let Ok(n) = sock.read(&mut tmp).await {
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);

            while let Some(dollar) = buf.iter().position(|&b| b == b'$') {
                if dollar > 0 {
                    buf.drain(..dollar);
                }
                let Some(hash) = buf.iter().position(|&b| b == b'#') else {
                    break;
                };
                if buf.len() < hash + 3 {
                    break;
                }
                let payload = String::from_utf8_lossy(&buf[1..hash]).into_owned();
                buf.drain(..hash + 3);

                if !no_ack {
                    let _ = sock.write_all(b"+").await;
                }

                let reply: Option<String> = if payload.starts_with("qSupported") {
                    Some("PacketSize=4096;QStartNoAckMode+;hwbreak+;swbreak+".to_string())
                } else if payload == "QStartNoAckMode" {
                    no_ack = true;
                    Some("OK".to_string())
                } else if payload == "?" {
                    Some("S05".to_string())
                } else if payload == "qC" {
                    Some("QC1".to_string())
                } else if payload == "qfThreadInfo" {
                    Some("m1".to_string())
                } else if payload == "qsThreadInfo" {
                    Some("l".to_string())
                } else if payload.starts_with("qAttached") {
                    Some("1".to_string())
                } else if payload.starts_with("Hg") || payload.starts_with("Hc") {
                    Some("OK".to_string())
                } else if payload == "g" {
                    // Default GDB x86 target register packet without XML/ELF: 312 bytes (eip at offset 8*4)
                    let mut regs = vec![0u8; 312];
                    regs[8 * 4..9 * 4].copy_from_slice(&(rip as u32).to_le_bytes());
                    let hex: String = regs.iter().map(|b| format!("{b:02x}")).collect();
                    Some(hex)
                } else if let Some(rest) = payload.strip_prefix('m') {
                    let len = rest
                        .split_once(',')
                        .and_then(|(_, l)| usize::from_str_radix(l, 16).ok())
                        .unwrap_or(16)
                        .min(256);
                    // Return x86_64 NOP instructions (0x90)
                    Some("90".repeat(len))
                } else if payload.starts_with("Z1,") {
                    hw_flag.store(true, Ordering::SeqCst);
                    Some("OK".to_string())
                } else if payload.starts_with("Z0,")
                    || payload.starts_with("z0,")
                    || payload.starts_with("z1,")
                {
                    Some("OK".to_string())
                } else if payload == "vCont?" {
                    Some("vCont;c;s".to_string())
                } else if payload.starts_with("vCont;c") || payload == "c" {
                    rip = rip.wrapping_add(4);
                    Some("S05".to_string())
                } else if payload.starts_with("vCont;s") || payload == "s" {
                    rip = rip.wrapping_add(1);
                    Some("S05".to_string())
                } else if payload == "D" {
                    detach_flag.store(true, Ordering::SeqCst);
                    let _ = sock.write_all(&rsp_packet("OK")).await;
                    break;
                } else {
                    Some(String::new())
                };

                if let Some(resp) = reply {
                    let _ = sock.write_all(&rsp_packet(&resp)).await;
                }
            }
        }
    });

    (addr, saw_hw_bp, saw_detach)
}

#[tokio::test]
async fn test_remote_qemu_stub_autoconnect_hwbreak_continue_and_detach() {
    use std::sync::atomic::Ordering;

    let (stub_addr, saw_hw_bp, saw_detach) = spawn_mock_qemu_rsp_stub().await;
    let state: SharedState = Arc::new(RwLock::new(AppState::new(
        String::new(),
        vec![],
        "127.0.0.1:0".into(),
    )));

    let remote = RemoteTarget {
        addr: stub_addr.to_string(),
        extended: false,
    };

    let gdb = GdbDriver::spawn_with_remote("gdb", "", &[], None, Some(remote), state.clone())
        .await
        .expect("spawn GDB and auto-connect to remote stub");

    // 1. Auto-connected without local symbols -> registers & disassembly populated immediately
    {
        let st = state.read().await;
        assert!(st.is_remote());
        assert!(st.is_plain_remote());
        assert!(st.exec_state.is_stopped());
        assert!(
            st.registers
                .iter()
                .any(|r| (r.name == "rip" || r.name == "eip") && r.value == "0x401000"),
            "expected pc=0x401000 in registers: {:?}",
            st.registers.iter().take(20).collect::<Vec<_>>()
        );
        assert!(
            st.disassembly.iter().any(|d| d.inst.contains("nop")),
            "expected disassembly fallback with nop instructions: {:?}",
            st.disassembly
        );
    }

    // 2. Verify MCP server behavior in remote mode
    let shutdown = CancellationToken::new();
    let mcp_addr = spawn_mcp_server("127.0.0.1:0", gdb.clone(), state.clone(), shutdown.clone())
        .await
        .expect("spawn MCP server");
    let url = format!("http://{mcp_addr}/mcp");
    let client = reqwest::Client::new();

    let (_, sid_opt, _) = mcp_post(
        &client,
        &url,
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "remote-test", "version": "0.1.0" }
            }
        }),
    )
    .await;
    let sid = sid_opt.unwrap();
    let _ = mcp_post(
        &client,
        &url,
        Some(&sid),
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    )
    .await;

    // 3. gdb_run on plain remote must fail gracefully with helpful hint
    let (_, _, run_body) = mcp_post(
        &client,
        &url,
        Some(&sid),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "gdb_run", "arguments": {} }
        }),
    )
    .await;
    let run_json = parse_mcp_http_body(&run_body);
    assert_eq!(run_json["result"]["isError"], json!(true));
    assert!(run_json["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("gdb_continue"));

    // 4. Insert hardware breakpoint at raw address (*0x401004, line=0, hardware=true)
    let (_, _, bp_body) = mcp_post(
        &client,
        &url,
        Some(&sid),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "gdb_add_breakpoint",
                "arguments": {
                    "file": "*0x401004",
                    "line": 0,
                    "hardware": true
                }
            }
        }),
    )
    .await;
    let bp_json = parse_mcp_http_body(&bp_body);
    assert_ne!(bp_json["result"]["isError"], json!(true), "hw break failed: {bp_json}");

    // 5. Continue -> mock stub receives Z1 hw break & advances RIP to 0x401004
    let (_, _, cont_body) = mcp_post(
        &client,
        &url,
        Some(&sid),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "gdb_continue", "arguments": { "timeout_secs": 5 } }
        }),
    )
    .await;
    let cont_text = parse_mcp_http_body(&cont_body)["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .to_string();
    assert!(cont_text.contains("Remote: remote"), "missing remote line in context:\n{cont_text}");
    assert!(saw_hw_bp.load(Ordering::SeqCst), "expected Z1 hardware breakpoint packet on wire");
    {
        let st = state.read().await;
        assert!(
            st.registers
                .iter()
                .any(|r| (r.name == "rip" || r.name == "eip") && r.value == "0x401004"),
            "expected pc to advance to 0x401004 after continue"
        );
    }

    // 6. Shutdown must detach cleanly (sending RSP 'D') without killing remote stub
    shutdown.cancel();
    gdb.shutdown().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(saw_detach.load(Ordering::SeqCst), "expected -target-detach (RSP 'D') on shutdown");
}
