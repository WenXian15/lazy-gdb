use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use axum::Router;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock as Content, ServerCapabilities, ServerConfig};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{tool, tool_handler, tool_router, ErrorData as McpError, ServerHandler};
use schemars::JsonSchema;
use serde::Deserialize;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::gdb::{ExecWaitOutcome, GdbDriver};
use crate::state::{ControlBaton, ExecState, Owner, SharedState};

const DEFAULT_EXEC_TIMEOUT_SECS: u64 = 10;

// ---------------------------------------------------------------------------
// Tool Parameter Schemas
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ContinueParams {
    /// Maximum seconds to wait for target to stop (defaults to 10).
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AddBreakpointParams {
    /// Source filename or path (e.g., "parser.c"), or raw address/symbol when `line` is 0 (e.g., "*0x40000000").
    pub file: String,
    /// 1-based line number in the source file (set to 0 to treat `file` as a raw address or symbol name).
    pub line: usize,
    /// Optional C/GDB condition expression (e.g., "hdr->size < 4").
    pub condition: Option<String>,
    /// Optional hardware breakpoint flag (`-break-insert -h`), useful for QEMU/ROM/flash/kernel debugging.
    #[serde(default)]
    pub hardware: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RemoveBreakpointParams {
    /// Breakpoint numeric ID to remove.
    pub id: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct BacktraceParams {
    /// Maximum number of stack frames to return (defaults to 32).
    pub max_frames: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct LocalsParams {
    /// Optional stack frame level to select before reading locals.
    pub frame: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ExprParams {
    /// Expression to evaluate in GDB.
    pub expr: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReadMemoryParams {
    /// Address or expression (e.g., "0x7fffffffe1a0" or "pkt->buf").
    pub addr: String,
    /// Number of bytes to read (clamped to 1..=4096).
    pub len: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AnnotateLineParams {
    /// Source filename or path.
    pub file: String,
    /// 1-based line number to attach the inline ghost-text annotation below.
    pub line: usize,
    /// Short annotation note displayed as `↳ // [agy] <note>`.
    pub note: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct LogHypothesisParams {
    /// Unique identifier for the hypothesis (e.g., "H1").
    pub id: String,
    /// Status: "TESTING", "RULED OUT", or "CONFIRMED".
    pub status: String,
    /// Concise summary of the root-cause theory or findings.
    pub summary: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct WriteMemoryParams {
    /// Target memory address or expression.
    pub addr: String,
    /// Hex-encoded bytes to write (e.g., "0800" or "0x0800").
    pub hex_bytes: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RawMiParams {
    /// Raw GDB/MI3 command to execute (e.g., "-data-list-changed-registers").
    pub command: String,
}

// ---------------------------------------------------------------------------
// MCP Server Implementation
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct GdbMcpServer {
    gdb: GdbDriver,
    state: SharedState,
    tool_router: ToolRouter<Self>,
}

impl GdbMcpServer {
    pub fn new(gdb: GdbDriver, state: SharedState) -> Self {
        Self {
            gdb,
            state,
            tool_router: Self::tool_router(),
        }
    }

    async fn acquire_ai_baton(&self, tool: &str, goal: &str) -> CancellationToken {
        let cancel = CancellationToken::new();
        let mut st = self.state.write().await;
        st.baton = ControlBaton::Ai {
            tool: tool.to_string(),
            goal: goal.to_string(),
            since: Instant::now(),
        };
        st.last_ai_goal = if goal.is_empty() {
            tool.to_string()
        } else {
            goal.to_string()
        };
        st.ai_cancel = Some(cancel.clone());
        st.push_protocol_log(format!("MCP> {tool} ({goal})"));
        st.notify_ui();
        cancel
    }

    async fn release_ai_baton(&self, tool: &str, args: &str, result: &str, is_error: bool) {
        let mut st = self.state.write().await;
        st.baton = ControlBaton::User;
        st.ai_cancel = None;
        st.push_feed_entry(tool, args, result, is_error);
        st.push_protocol_log(format!(
            "MCP< {tool}: {}",
            result.lines().next().unwrap_or("")
        ));
        st.notify_ui();
    }

    async fn request_human_approval(
        &self,
        tool: &str,
        details: Vec<(String, String)>,
        cancel: &CancellationToken,
    ) -> Result<bool, String> {
        let rx = {
            let mut st = self.state.write().await;
            st.queue_approval(tool.to_string(), details)
        };

        tokio::select! {
            res = rx => match res {
                Ok(approved) => Ok(approved),
                Err(_) => Ok(false),
            },
            _ = cancel.cancelled() => {
                let mut st = self.state.write().await;
                st.deny_all_approvals();
                Err("Interrupted by user (Esc)".to_string())
            }
        }
    }

    async fn build_context_report(&self) -> String {
        let st = self.state.read().await;
        let mut out = String::new();

        out.push_str(&format!(
            "Target: {} (PID: {})\nState: {}\n",
            if st.binary_path.is_empty() {
                "(no local symbols)"
            } else {
                &st.binary_path
            },
            st.pid
                .map(|p| p.to_string())
                .unwrap_or_else(|| "none".to_string()),
            st.exec_state.short_label()
        ));
        if let Some(ref r) = st.remote {
            out.push_str(&format!("Remote: {} {}\n", r.mode_str(), r.addr));
        }

        if let ExecState::Stopped(info) = &st.exec_state {
            out.push_str(&format!("Stop Reason: {}", info.reason));
            if let Some(sig) = &info.signal_name {
                out.push_str(&format!(" ({sig})"));
            }
            if let Some(meaning) = &info.signal_meaning {
                out.push_str(&format!(" — {meaning}"));
            }
            out.push('\n');
        }

        // Source snippet (±10 lines) or disassembly fallback
        if let Some(path) = &st.current_source_path {
            let pc_line = st.current_pc_line.unwrap_or(1);
            out.push_str(&format!("\nLocation: {path}:{pc_line}\n"));
            if let Some(src) = st.source_cache.get_cached(path) {
                let start = pc_line.saturating_sub(10).max(1);
                let end = (pc_line + 10).min(src.lines.len());
                out.push_str("Source Snippet:\n");
                for ln in start..=end {
                    let marker = if ln == pc_line { "->" } else { "  " };
                    if let Some(text) = src.lines.get(ln - 1) {
                        out.push_str(&format!("{marker} {ln:>4} | {text}\n"));
                    }
                    for ann in st.annotations_for(path, ln) {
                        out.push_str(&format!("          ↳ // [agy] {}\n", ann.note));
                    }
                }
            } else if Path::new(path).exists() {
                if let Ok(content) = std::fs::read_to_string(path) {
                    let lines: Vec<&str> = content.lines().collect();
                    let start = pc_line.saturating_sub(10).max(1);
                    let end = (pc_line + 10).min(lines.len());
                    out.push_str("Source Snippet:\n");
                    for ln in start..=end {
                        let marker = if ln == pc_line { "->" } else { "  " };
                        out.push_str(&format!("{marker} {ln:>4} | {}\n", lines[ln - 1]));
                    }
                }
            }
        } else if !st.disassembly.is_empty() {
            out.push_str("\nDisassembly around $pc:\n");
            for d in st.disassembly.iter().take(20) {
                let marker = if d.is_current { "->" } else { "  " };
                out.push_str(&format!("{marker} {} {}\n", d.addr, d.inst));
            }
        }

        // Stack frames
        out.push_str("\nStack Frames:\n");
        if st.frames.is_empty() {
            out.push_str("  (none)\n");
        } else {
            for f in st.frames.iter().take(16) {
                let loc = match (f.display_file(), f.line) {
                    (Some(file), Some(line)) => format!(" at {file}:{line}"),
                    (Some(file), None) => format!(" at {file}"),
                    _ => String::new(),
                };
                out.push_str(&format!("  #{} {} in {}{loc}\n", f.level, f.addr, f.func));
            }
        }

        // Locals
        out.push_str("\nLocals:\n");
        if st.locals.is_empty() {
            out.push_str("  (none)\n");
        } else {
            for v in &st.locals {
                let chg = if v.changed { "*" } else { " " };
                out.push_str(&format!("  {chg} {} = {}\n", v.name, v.value));
            }
        }

        // Breakpoints
        out.push_str("\nBreakpoints:\n");
        if st.breakpoints.is_empty() {
            out.push_str("  (none)\n");
        } else {
            for bp in &st.breakpoints {
                let owner = if bp.owner == Owner::Ai { "[AI] " } else { "" };
                let en = if bp.enabled { "enabled" } else { "disabled" };
                let cond = bp
                    .condition
                    .as_deref()
                    .map(|c| format!(" if {c}"))
                    .unwrap_or_default();
                out.push_str(&format!(
                    "  #{} {owner}{} ({en}{cond})\n",
                    bp.id,
                    bp.short_location()
                ));
            }
        }

        // Recent PTY lines (last 10)
        if !st.pty_lines.is_empty() {
            out.push_str("\nRecent Target PTY Output:\n");
            let skip = st.pty_lines.len().saturating_sub(10);
            for l in st.pty_lines.iter().skip(skip) {
                out.push_str(&format!("  {l}\n"));
            }
        }

        out
    }

    async fn run_exec_tool(
        &self,
        tool_name: &str,
        mi_cmd: &str,
        timeout_secs: u64,
        args_desc: &str,
    ) -> Result<CallToolResult, McpError> {
        let _guard = self.gdb.exec_lock.lock().await;
        let cancel = self.acquire_ai_baton(tool_name, mi_cmd).await;

        let res = self
            .gdb
            .exec_and_wait(
                mi_cmd,
                Some(Duration::from_secs(timeout_secs.max(1))),
                Some(cancel),
            )
            .await;

        let (text, is_err) = match res {
            Ok(ExecWaitOutcome::Stopped(_)) => (self.build_context_report().await, false),
            Ok(ExecWaitOutcome::Exited(code)) => (
                format!(
                    "Target exited (code: {}).",
                    code.map(|c| c.to_string()).unwrap_or_else(|| "unknown".into())
                ),
                false,
            ),
            Ok(ExecWaitOutcome::Timeout) => (
                format!("Status: still running (timeout after {timeout_secs}s)"),
                false,
            ),
            Ok(ExecWaitOutcome::Interrupted) => (
                "Execution interrupted by user (Esc — BATON: USER reclaimed).".to_string(),
                true,
            ),
            Err(e) => (format!("Error: {e}"), true),
        };

        self.release_ai_baton(tool_name, args_desc, &text, is_err)
            .await;

        if is_err {
            Ok(CallToolResult::error(vec![Content::text(text)]))
        } else {
            Ok(CallToolResult::success(vec![Content::text(text)]))
        }
    }
}

#[tool_router]
impl GdbMcpServer {
    // -----------------------------------------------------------------------
    // Auto-Approved Tools
    // -----------------------------------------------------------------------

    #[tool(description = "Returns stop reason, file:line, source snippet (±10 lines), stack frames, locals, breakpoints, and recent PTY output in one round-trip.")]
    async fn gdb_get_context(&self) -> Result<CallToolResult, McpError> {
        let _cancel = self.acquire_ai_baton("gdb_get_context", "Inspecting context").await;
        let is_stopped = self.state.read().await.exec_state.is_stopped();
        if is_stopped {
            self.gdb.refresh_all_on_stop().await;
        }
        let report = self.build_context_report().await;
        self.release_ai_baton("gdb_get_context", "", &report, false)
            .await;
        Ok(CallToolResult::success(vec![Content::text(report)]))
    }

    #[tool(description = "Starts or restarts target execution (-exec-run) and waits for *stopped (with configurable timeout, default 10s). Not supported on plain remote stubs (use gdb_continue).")]
    async fn gdb_run(
        &self,
        Parameters(params): Parameters<ContinueParams>,
    ) -> Result<CallToolResult, McpError> {
        if self.state.read().await.is_plain_remote() {
            let msg = "Remote target (`target remote`) does not support `-exec-run`. Use `gdb_continue` to resume execution (or `gdb_raw_mi` with `-interpreter-exec console \"monitor system_reset\"` for QEMU).".to_string();
            return Ok(CallToolResult::error(vec![Content::text(msg)]));
        }
        let timeout = params.timeout_secs.unwrap_or(DEFAULT_EXEC_TIMEOUT_SECS);
        self.run_exec_tool("gdb_run", "-exec-run", timeout, &format!("timeout={timeout}s"))
            .await
    }

    #[tool(description = "Executes -exec-next (step over) and waits for *stopped (with timeout).")]
    async fn gdb_next(&self) -> Result<CallToolResult, McpError> {
        self.run_exec_tool("gdb_next", "-exec-next", DEFAULT_EXEC_TIMEOUT_SECS, "")
            .await
    }

    #[tool(description = "Executes -exec-step (step into) and waits for *stopped (with timeout).")]
    async fn gdb_step(&self) -> Result<CallToolResult, McpError> {
        self.run_exec_tool("gdb_step", "-exec-step", DEFAULT_EXEC_TIMEOUT_SECS, "")
            .await
    }

    #[tool(description = "Executes -exec-finish (step out of current function) and waits for *stopped (with timeout).")]
    async fn gdb_finish(&self) -> Result<CallToolResult, McpError> {
        self.run_exec_tool("gdb_finish", "-exec-finish", DEFAULT_EXEC_TIMEOUT_SECS, "")
            .await
    }

    #[tool(description = "Executes -exec-continue (or -exec-run for local/extended-remote targets not yet started) and waits up to timeout_secs (default 10).")]
    async fn gdb_continue(
        &self,
        Parameters(params): Parameters<ContinueParams>,
    ) -> Result<CallToolResult, McpError> {
        let timeout = params.timeout_secs.unwrap_or(DEFAULT_EXEC_TIMEOUT_SECS);
        let mi_cmd = {
            let st = self.state.read().await;
            if st.is_plain_remote() {
                "-exec-continue"
            } else {
                match st.exec_state {
                    ExecState::NotStarted | ExecState::Exited(_) => "-exec-run",
                    _ => "-exec-continue",
                }
            }
        };
        self.run_exec_tool(
            "gdb_continue",
            mi_cmd,
            timeout,
            &format!("timeout={timeout}s"),
        )
        .await
    }

    #[tool(description = "Inserts a breakpoint (-break-insert) at file:line (or raw symbol/address when line=0) with optional condition and hardware flag, marked ◆ [AI] in the TUI.")]
    async fn gdb_add_breakpoint(
        &self,
        Parameters(params): Parameters<AddBreakpointParams>,
    ) -> Result<CallToolResult, McpError> {
        let loc = if params.line == 0 {
            params.file.clone()
        } else {
            format!("{}:{}", params.file, params.line)
        };
        let hardware = params.hardware.unwrap_or(false);
        let _cancel = self
            .acquire_ai_baton("gdb_add_breakpoint", &format!("Breakpoint at {loc}"))
            .await;

        let res = self
            .gdb
            .add_breakpoint_with_opts(&loc, params.condition.as_deref(), hardware, Owner::Ai)
            .await;
        let (msg, is_err) = match res {
            Ok(bp) => (
                format!(
                    "Inserted AI breakpoint #{} at {}{}",
                    bp.id,
                    bp.short_location(),
                    bp.condition
                        .as_deref()
                        .map(|c| format!(" if {c}"))
                        .unwrap_or_default()
                ),
                false,
            ),
            Err(e) => (format!("Error inserting breakpoint: {e}"), true),
        };

        self.release_ai_baton("gdb_add_breakpoint", &loc, &msg, is_err)
            .await;
        if is_err {
            Ok(CallToolResult::error(vec![Content::text(msg)]))
        } else {
            Ok(CallToolResult::success(vec![Content::text(msg)]))
        }
    }

    #[tool(description = "Removes a breakpoint by numeric ID (-break-delete).")]
    async fn gdb_remove_breakpoint(
        &self,
        Parameters(params): Parameters<RemoveBreakpointParams>,
    ) -> Result<CallToolResult, McpError> {
        let arg = format!("id={}", params.id);
        let _cancel = self
            .acquire_ai_baton("gdb_remove_breakpoint", &arg)
            .await;
        let (msg, is_err) = match self.gdb.remove_breakpoint(params.id).await {
            Ok(()) => (format!("Removed breakpoint #{}", params.id), false),
            Err(e) => (format!("Error removing breakpoint #{}: {e}", params.id), true),
        };
        self.release_ai_baton("gdb_remove_breakpoint", &arg, &msg, is_err)
            .await;
        if is_err {
            Ok(CallToolResult::error(vec![Content::text(msg)]))
        } else {
            Ok(CallToolResult::success(vec![Content::text(msg)]))
        }
    }

    #[tool(description = "Returns formatted stack frames (-stack-list-frames).")]
    async fn gdb_backtrace(
        &self,
        Parameters(params): Parameters<BacktraceParams>,
    ) -> Result<CallToolResult, McpError> {
        let max_frames = params.max_frames.unwrap_or(32);
        let _cancel = self
            .acquire_ai_baton("gdb_backtrace", &format!("max_frames={max_frames}"))
            .await;
        let (msg, is_err) = match self.gdb.list_frames(Some(max_frames)).await {
            Ok(frames) => {
                if frames.is_empty() {
                    ("No stack frames available.".to_string(), false)
                } else {
                    let mut out = String::new();
                    for f in &frames {
                        let loc = match (f.display_file(), f.line) {
                            (Some(file), Some(line)) => format!(" at {file}:{line}"),
                            (Some(file), None) => format!(" at {file}"),
                            _ => String::new(),
                        };
                        out.push_str(&format!("#{} {} in {}{loc}\n", f.level, f.addr, f.func));
                    }
                    (out, false)
                }
            }
            Err(e) => (format!("Error reading backtrace: {e}"), true),
        };
        self.release_ai_baton("gdb_backtrace", &format!("max={max_frames}"), &msg, is_err)
            .await;
        if is_err {
            Ok(CallToolResult::error(vec![Content::text(msg)]))
        } else {
            Ok(CallToolResult::success(vec![Content::text(msg)]))
        }
    }

    #[tool(description = "Selects the specified stack frame (if provided) and returns local variables (-stack-list-variables).")]
    async fn gdb_locals(
        &self,
        Parameters(params): Parameters<LocalsParams>,
    ) -> Result<CallToolResult, McpError> {
        let arg = params
            .frame
            .map(|f| format!("frame={f}"))
            .unwrap_or_else(|| "current".to_string());
        let _cancel = self.acquire_ai_baton("gdb_locals", &arg).await;

        if let Some(level) = params.frame {
            if let Err(e) = self.gdb.select_frame(level, true).await {
                let msg = format!("Error selecting frame #{level}: {e}");
                self.release_ai_baton("gdb_locals", &arg, &msg, true).await;
                return Ok(CallToolResult::error(vec![Content::text(msg)]));
            }
        }

        let (msg, is_err) = match self.gdb.query_locals().await {
            Ok(vars) => {
                if vars.is_empty() {
                    ("No local variables in frame.".to_string(), false)
                } else {
                    let lines: Vec<String> = vars
                        .iter()
                        .map(|v| format!("{} = {}", v.name, v.value))
                        .collect();
                    (lines.join("\n"), false)
                }
            }
            Err(e) => (format!("Error reading locals: {e}"), true),
        };

        self.release_ai_baton("gdb_locals", &arg, &msg, is_err)
            .await;
        if is_err {
            Ok(CallToolResult::error(vec![Content::text(msg)]))
        } else {
            Ok(CallToolResult::success(vec![Content::text(msg)]))
        }
    }

    #[tool(description = "Evaluates an expression (-data-evaluate-expression) and logs the result to [5] Agent Feed.")]
    async fn gdb_eval(
        &self,
        Parameters(params): Parameters<ExprParams>,
    ) -> Result<CallToolResult, McpError> {
        let _cancel = self.acquire_ai_baton("gdb_eval", &params.expr).await;
        let (msg, is_err) = match self.gdb.eval_expr(&params.expr).await {
            Ok(val) => (format!("{} = {val}", params.expr), false),
            Err(e) => (format!("Error evaluating `{}`: {e}", params.expr), true),
        };
        self.release_ai_baton("gdb_eval", &params.expr, &msg, is_err)
            .await;
        if is_err {
            Ok(CallToolResult::error(vec![Content::text(msg)]))
        } else {
            Ok(CallToolResult::success(vec![Content::text(msg)]))
        }
    }

    #[tool(description = "Pins an expression in [3] Watches tagged with [AI] and evaluates it immediately.")]
    async fn gdb_add_watch(
        &self,
        Parameters(params): Parameters<ExprParams>,
    ) -> Result<CallToolResult, McpError> {
        let _cancel = self
            .acquire_ai_baton("gdb_add_watch", &params.expr)
            .await;
        let idx = {
            let mut st = self.state.write().await;
            st.add_watch(params.expr.clone(), Owner::Ai)
        };
        let val = match self.gdb.eval_expr(&params.expr).await {
            Ok(v) => v,
            Err(e) => format!("<unavailable: {e}>"),
        };
        {
            let mut st = self.state.write().await;
            st.update_watch_value(idx, val.clone());
        }
        let msg = format!("Added [AI] watch `{}` = {val}", params.expr);
        self.release_ai_baton("gdb_add_watch", &params.expr, &msg, false)
            .await;
        Ok(CallToolResult::success(vec![Content::text(msg)]))
    }

    #[tool(description = "Reads raw memory bytes (-data-read-memory-bytes) and formats them as hex + ASCII.")]
    async fn gdb_read_memory(
        &self,
        Parameters(params): Parameters<ReadMemoryParams>,
    ) -> Result<CallToolResult, McpError> {
        let arg = format!("{} ({} bytes)", params.addr, params.len);
        let _cancel = self.acquire_ai_baton("gdb_read_memory", &arg).await;
        let (msg, is_err) = match self.gdb.read_memory(&params.addr, params.len).await {
            Ok(dump) => {
                let formatted = dump.formatted.clone();
                let mut st = self.state.write().await;
                st.memory_view = Some(dump);
                (formatted, false)
            }
            Err(e) => (format!("Error reading memory at {}: {e}", params.addr), true),
        };
        self.release_ai_baton("gdb_read_memory", &arg, &msg, is_err)
            .await;
        if is_err {
            Ok(CallToolResult::error(vec![Content::text(msg)]))
        } else {
            Ok(CallToolResult::success(vec![Content::text(msg)]))
        }
    }

    #[tool(description = "Reads general-purpose CPU registers (-data-list-register-values x).")]
    async fn gdb_registers(&self) -> Result<CallToolResult, McpError> {
        let _cancel = self
            .acquire_ai_baton("gdb_registers", "Reading registers")
            .await;
        let (msg, is_err) = match self.gdb.list_registers().await {
            Ok(regs) => {
                let text = regs
                    .iter()
                    .map(|r| format!("{:<8} = {}", r.name, r.value))
                    .collect::<Vec<_>>()
                    .join("\n");
                let mut st = self.state.write().await;
                st.update_registers(regs);
                (text, false)
            }
            Err(e) => (format!("Error reading registers: {e}"), true),
        };
        self.release_ai_baton("gdb_registers", "", &msg, is_err)
            .await;
        if is_err {
            Ok(CallToolResult::error(vec![Content::text(msg)]))
        } else {
            Ok(CallToolResult::success(vec![Content::text(msg)]))
        }
    }

    #[tool(description = "Renders inline virtual ghost-text `↳ // [agy] <note>` directly beneath file:line in the TUI source pane.")]
    async fn gdb_annotate_line(
        &self,
        Parameters(params): Parameters<AnnotateLineParams>,
    ) -> Result<CallToolResult, McpError> {
        let arg = format!("{}:{}", params.file, params.line);
        let _cancel = self
            .acquire_ai_baton("gdb_annotate_line", &arg)
            .await;
        {
            let mut st = self.state.write().await;
            st.add_annotation(params.file.clone(), params.line, params.note.clone());
        }
        let msg = format!("Annotated {}:{} — {}", params.file, params.line, params.note);
        self.release_ai_baton("gdb_annotate_line", &arg, &msg, false)
            .await;
        Ok(CallToolResult::success(vec![Content::text(msg)]))
    }

    #[tool(description = "Adds or updates a ranked root-cause hypothesis in [5] Hypotheses (status: TESTING, RULED OUT, or CONFIRMED).")]
    async fn gdb_log_hypothesis(
        &self,
        Parameters(params): Parameters<LogHypothesisParams>,
    ) -> Result<CallToolResult, McpError> {
        let arg = format!("{} [{}]", params.id, params.status);
        let _cancel = self
            .acquire_ai_baton("gdb_log_hypothesis", &arg)
            .await;
        {
            let mut st = self.state.write().await;
            st.upsert_hypothesis(params.id.clone(), &params.status, params.summary.clone());
        }
        let msg = format!(
            "Logged hypothesis {} [{}]: {}",
            params.id, params.status, params.summary
        );
        self.release_ai_baton("gdb_log_hypothesis", &arg, &msg, false)
            .await;
        Ok(CallToolResult::success(vec![Content::text(msg)]))
    }

    // -----------------------------------------------------------------------
    // Human-Gated Tools (Require [y] Approve / [n] Deny Modal in TUI)
    // -----------------------------------------------------------------------

    #[tool(description = "[HUMAN-GATED] Prompts the user in the TUI modal before writing raw hex bytes to target memory (-data-write-memory-bytes).")]
    async fn gdb_write_memory(
        &self,
        Parameters(params): Parameters<WriteMemoryParams>,
    ) -> Result<CallToolResult, McpError> {
        let _guard = self.gdb.exec_lock.lock().await;
        let arg = format!("{} = {}", params.addr, params.hex_bytes);
        let cancel = self
            .acquire_ai_baton("gdb_write_memory", &format!("Awaiting approval: {arg}"))
            .await;

        let details = vec![
            ("Target:".to_string(), params.addr.clone()),
            ("Value:".to_string(), params.hex_bytes.clone()),
        ];

        let (msg, is_err) = match self
            .request_human_approval("gdb_write_memory", details, &cancel)
            .await
        {
            Ok(true) => match self
                .gdb
                .write_memory(&params.addr, &params.hex_bytes)
                .await
            {
                Ok(()) => {
                    self.gdb.refresh_all_on_stop().await;
                    (
                        format!(
                            "Approved & wrote {} to {}",
                            params.hex_bytes, params.addr
                        ),
                        false,
                    )
                }
                Err(e) => (format!("Write failed: {e}"), true),
            },
            Ok(false) => ("Denied by user in TUI approval modal.".to_string(), true),
            Err(e) => (e, true),
        };

        self.release_ai_baton("gdb_write_memory", &arg, &msg, is_err)
            .await;
        if is_err {
            Ok(CallToolResult::error(vec![Content::text(msg)]))
        } else {
            Ok(CallToolResult::success(vec![Content::text(msg)]))
        }
    }

    #[tool(description = "[HUMAN-GATED] Prompts the user in the TUI modal before calling a function in the inferior process.")]
    async fn gdb_call_function(
        &self,
        Parameters(params): Parameters<ExprParams>,
    ) -> Result<CallToolResult, McpError> {
        let _guard = self.gdb.exec_lock.lock().await;
        let cancel = self
            .acquire_ai_baton("gdb_call_function", &format!("Awaiting approval: {}", params.expr))
            .await;

        let details = vec![("Call:".to_string(), params.expr.clone())];

        let (msg, is_err) = match self
            .request_human_approval("gdb_call_function", details, &cancel)
            .await
        {
            Ok(true) => match self.gdb.eval_expr(&params.expr).await {
                Ok(val) => {
                    self.gdb.refresh_all_on_stop().await;
                    (format!("Approved & called `{}` => {val}", params.expr), false)
                }
                Err(e) => (format!("Inferior call failed: {e}"), true),
            },
            Ok(false) => ("Denied by user in TUI approval modal.".to_string(), true),
            Err(e) => (e, true),
        };

        self.release_ai_baton("gdb_call_function", &params.expr, &msg, is_err)
            .await;
        if is_err {
            Ok(CallToolResult::error(vec![Content::text(msg)]))
        } else {
            Ok(CallToolResult::success(vec![Content::text(msg)]))
        }
    }

    #[tool(description = "[HUMAN-GATED] Prompts the user in the TUI modal before sending an arbitrary GDB/MI3 command.")]
    async fn gdb_raw_mi(
        &self,
        Parameters(params): Parameters<RawMiParams>,
    ) -> Result<CallToolResult, McpError> {
        let _guard = self.gdb.exec_lock.lock().await;
        let cancel = self
            .acquire_ai_baton("gdb_raw_mi", &format!("Awaiting approval: {}", params.command))
            .await;

        let details = vec![("MI Cmd:".to_string(), params.command.clone())];

        let (msg, is_err) = match self
            .request_human_approval("gdb_raw_mi", details, &cancel)
            .await
        {
            Ok(true) => match self.gdb.send_raw_unchecked(&params.command).await {
                Ok(res) => {
                    if self.state.read().await.exec_state.is_stopped() {
                        self.gdb.refresh_all_on_stop().await;
                    }
                    (format!("MI class={}: {:?}", res.class, res.results), res.class == "error")
                }
                Err(e) => (format!("Raw MI failed: {e}"), true),
            },
            Ok(false) => ("Denied by user in TUI approval modal.".to_string(), true),
            Err(e) => (e, true),
        };

        self.release_ai_baton("gdb_raw_mi", &params.command, &msg, is_err)
            .await;
        if is_err {
            Ok(CallToolResult::error(vec![Content::text(msg)]))
        } else {
            Ok(CallToolResult::success(vec![Content::text(msg)]))
        }
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for GdbMcpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_instructions(
                "lazy-gdb embedded MCP server for live human-AI co-debugging over a shared GDB/MI3 session. \
                 Start with `gdb_get_context`, inspect stack/locals/memory, annotate findings via `gdb_annotate_line`, \
                 and track theories via `gdb_log_hypothesis`.",
            )
    }
}

/// Bind and spawn the embedded Streamable HTTP MCP server at `http://<addr>/mcp`.
/// Returns the actual bound `SocketAddr` (useful when binding to port 0 in tests).
pub async fn spawn_mcp_server(
    bind_addr: &str,
    gdb: GdbDriver,
    state: SharedState,
    shutdown: CancellationToken,
) -> Result<SocketAddr> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;

    let config = StreamableHttpServerConfig::default().with_cancellation_token(shutdown.clone());
    let service = StreamableHttpService::new(
        move || Ok(GdbMcpServer::new(gdb.clone(), state.clone())),
        Arc::new(LocalSessionManager::default()),
        config,
    );

    let router = Router::new().nest_service("/mcp", service);

    tokio::spawn(async move {
        let server = axum::serve(listener, router).with_graceful_shutdown(async move {
            shutdown.cancelled().await;
        });
        let _ = server.await;
    });

    Ok(local_addr)
}
