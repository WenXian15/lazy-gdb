use std::io::{self, stdout};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use clap::Parser;
use crossterm::event::{Event, EventStream, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use futures::StreamExt;
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;

use lazy_gdb::gdb::GdbDriver;
use lazy_gdb::mcp::spawn_mcp_server;
use lazy_gdb::modal::ModalState;
use lazy_gdb::pty::PtyHandle;
use lazy_gdb::state::{
    AiTab, AppState, BottomTab, BreakpointsTab, ControlBaton, ExecState, LocalsTab, Owner, Panel,
    RemoteTarget, SharedState, ThreadsFramesTab,
};
use lazy_gdb::ui;

#[derive(Parser, Debug)]
#[command(
    name = "lazy-gdb",
    version,
    about = "A keyboard-driven, lazygit-style TUI for GDB with an embedded MCP server for live human-AI co-debugging"
)]
struct Cli {
    /// Path to the target ELF / executable (optional when --remote is specified)
    target: Option<String>,

    /// Connect to a remote GDB stub on startup (e.g. QEMU -s -S at 127.0.0.1:1234)
    #[arg(long, value_name = "HOST:PORT")]
    remote: Option<String>,

    /// Use extended-remote protocol (e.g. for `gdbserver --multi`) instead of standard remote
    #[arg(long, requires = "remote")]
    extended_remote: bool,

    /// Address to bind the embedded Streamable HTTP MCP server
    #[arg(long, default_value = "127.0.0.1:8080")]
    mcp_addr: String,

    /// Path to the gdb binary (e.g. `gdb-multiarch` for ARM/RISC-V QEMU targets)
    #[arg(long, default_value = "gdb")]
    gdb_path: String,

    /// Forwarded arguments for the inferior process (pass after `--`)
    #[arg(last = true)]
    inferior_args: Vec<String>,
}

fn restore_terminal() {
    let _ = disable_raw_mode();
    let _ = execute!(stdout(), LeaveAlternateScreen);
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    if cli.target.is_none() && cli.remote.is_none() {
        anyhow::bail!("missing <TARGET> executable (only optional when --remote <HOST:PORT> is set)");
    }

    let target_path = cli.target.clone().unwrap_or_default();
    let remote_target = cli.remote.as_ref().map(|addr| RemoteTarget {
        addr: addr.clone(),
        extended: cli.extended_remote,
    });

    // Ensure panics always restore the terminal cleanly
    let orig_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore_terminal();
        orig_hook(info);
    }));

    let state: SharedState = Arc::new(RwLock::new(AppState::new(
        target_path.clone(),
        cli.inferior_args.clone(),
        cli.mcp_addr.clone(),
    )));

    // 1. Allocate isolated PTY only for local child debugging (remote QEMU/gdbserver keeps its own console)
    let pty = if remote_target.is_none() {
        Some(PtyHandle::spawn(state.clone())?)
    } else {
        state.write().await.bottom_tab = BottomTab::GdbConsole;
        None
    };

    // 2. Spawn GDB/MI3 driver (auto-connecting to --remote stub when configured)
    let gdb = GdbDriver::spawn_with_remote(
        &cli.gdb_path,
        &target_path,
        &cli.inferior_args,
        pty.as_ref().map(|p| p.slave_path.as_str()),
        remote_target.clone(),
        state.clone(),
    )
    .await?;

    // 3. Spawn embedded Streamable HTTP MCP server
    let shutdown = CancellationToken::new();
    let bound_addr = spawn_mcp_server(&cli.mcp_addr, gdb.clone(), state.clone(), shutdown.clone())
        .await?;
    {
        let mut st = state.write().await;
        st.mcp_addr = bound_addr.to_string();
        if let Some(ref r) = remote_target {
            st.set_status(format!(
                "Connected ({} {}) — MCP at http://{bound_addr}/mcp",
                r.mode_str(),
                r.addr
            ));
        } else if let Some(ref p) = pty {
            st.set_status(format!(
                "Ready — MCP at http://{bound_addr}/mcp | PTY at {}",
                p.slave_path
            ));
        }
    }

    // 4. Auto-refresh UI state on user-driven *stopped transitions
    {
        let gdb_watch = gdb.clone();
        let state_watch = state.clone();
        let mut stop_rx = gdb.stop_watcher();
        let shutdown_watch = shutdown.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_watch.cancelled() => break,
                    changed = stop_rx.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        let (is_ai, is_stopped) = {
                            let st = state_watch.read().await;
                            (st.baton.is_ai(), st.exec_state.is_stopped())
                        };
                        if !is_ai && is_stopped {
                            gdb_watch.refresh_all_on_stop().await;
                        }
                    }
                }
            }
        });
    }

    // 5. Initialize Ratatui terminal
    enable_raw_mode()?;
    let mut out = io::stdout();
    execute!(out, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(out);
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    // 6. Main async UI event loop
    let run_res = run_event_loop(&mut terminal, gdb.clone(), state.clone()).await;

    // 7. Clean shutdown
    shutdown.cancel();
    {
        let mut st = state.write().await;
        st.deny_all_approvals();
    }
    gdb.shutdown().await;
    drop(pty);
    restore_terminal();

    run_res
}

async fn run_event_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    gdb: GdbDriver,
    state: SharedState,
) -> Result<()> {
    let mut events = EventStream::new();
    let ui_notify = state.read().await.ui_notify.clone();
    let mut tick = tokio::time::interval(Duration::from_millis(250));

    loop {
        {
            let st = state.read().await;
            terminal.draw(|f| ui::render(f, &st))?;
        }

        tokio::select! {
            maybe_ev = events.next() => {
                match maybe_ev {
                    Some(Ok(Event::Key(key))) if key.kind == KeyEventKind::Press => {
                        if handle_key(key, &gdb, &state).await? {
                            break;
                        }
                    }
                    Some(Ok(Event::Resize(_, _))) => {}
                    Some(Err(_)) | None => break,
                    _ => {}
                }
            }
            _ = ui_notify.notified() => {}
            _ = tick.tick() => {}
        }
    }

    Ok(())
}

/// Returns `Ok(true)` when the user requested to quit.
async fn handle_key(key: KeyEvent, gdb: &GdbDriver, state: &SharedState) -> Result<bool> {
    // Ctrl+C always exits cleanly
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        return Ok(true);
    }

    // 1. Highest priority: pending human-gated MCP tool approval modal
    let has_approval = !state.read().await.approval_queue.is_empty();
    if has_approval {
        match key.code {
            KeyCode::Char('y') | KeyCode::Char('Y') => {
                let mut st = state.write().await;
                if let Some(tool) = st.resolve_front_approval(true) {
                    st.set_status(format!("Approved MCP tool `{tool}`"));
                }
                return Ok(false);
            }
            KeyCode::Char('n') | KeyCode::Char('N') => {
                let mut st = state.write().await;
                if let Some(tool) = st.resolve_front_approval(false) {
                    st.set_status(format!("Denied MCP tool `{tool}`"));
                }
                return Ok(false);
            }
            KeyCode::Esc => {
                reclaim_user_baton(gdb, state).await;
                return Ok(false);
            }
            _ => return Ok(false),
        }
    }

    // 2. Active interactive modal (Watch, Breakpoint, Raw GDB, Filter, Help)
    let active_modal = state.read().await.modal.clone();
    if let Some(modal) = active_modal {
        handle_modal_key(key, modal, gdb, state).await;
        return Ok(false);
    }

    // 3. Normal mode keybindings
    match key.code {
        KeyCode::Char('q') => return Ok(true),
        KeyCode::Esc => {
            let (is_ai, is_running, focus_right) = {
                let st = state.read().await;
                (
                    st.baton.is_ai(),
                    st.exec_state.is_running(),
                    st.focus_right_pane,
                )
            };
            if is_ai || is_running {
                reclaim_user_baton(gdb, state).await;
            } else if focus_right {
                let mut st = state.write().await;
                st.focus_right_pane = false;
                st.set_status("Exited Line-Cursor Mode");
            }
        }
        KeyCode::Char(c @ '1'..='5') => {
            if let Some(panel) = Panel::from_digit(c) {
                let mut st = state.write().await;
                st.active_panel = panel;
                st.focus_right_pane = false;
            }
        }
        KeyCode::Tab => {
            let mut st = state.write().await;
            st.active_panel = st.active_panel.next();
            st.focus_right_pane = false;
        }
        KeyCode::BackTab => {
            let mut st = state.write().await;
            st.active_panel = st.active_panel.prev();
            st.focus_right_pane = false;
        }
        KeyCode::Char('[') => {
            state.write().await.prev_tab();
        }
        KeyCode::Char(']') => {
            state.write().await.next_tab();
        }
        KeyCode::Enter => {
            let mut st = state.write().await;
            st.focus_right_pane = !st.focus_right_pane;
            if st.focus_right_pane {
                if let Some(pc_line) = st.current_pc_line {
                    if st.cursor_line == 1 {
                        st.cursor_line = pc_line;
                    }
                }
            }
        }
        KeyCode::Char('+') | KeyCode::Char('=') => {
            let mut st = state.write().await;
            st.expansion = st.expansion.expand();
        }
        KeyCode::Char('_') | KeyCode::Char('-') => {
            let mut st = state.write().await;
            st.expansion = st.expansion.shrink();
        }
        KeyCode::Char('F') => {
            let mut st = state.write().await;
            st.follow_ai = !st.follow_ai;
            let label = if st.follow_ai { "ON" } else { "OFF" };
            st.set_status(format!("Follow-AI: {label}"));
        }
        KeyCode::Char('o') => {
            let mut st = state.write().await;
            st.bottom_tab = match st.bottom_tab {
                BottomTab::TargetPty => BottomTab::GdbConsole,
                BottomTab::GdbConsole => BottomTab::TargetPty,
            };
        }
        KeyCode::Char('j') | KeyCode::Down => {
            move_selection(1, gdb, state).await;
        }
        KeyCode::Char('k') | KeyCode::Up => {
            move_selection(-1, gdb, state).await;
        }
        KeyCode::Char('r') => {
            if ensure_user_baton(state).await {
                if state.read().await.is_plain_remote() {
                    state.write().await.set_status(
                        "Remote stub does not support 'run' — press 'c' to continue or ':' -> 'monitor system_reset'",
                    );
                } else {
                    let res = gdb.run_target().await;
                    report_cmd_result("Started target (-exec-run)", res, state).await;
                }
            }
        }
        KeyCode::Char('n') => {
            if ensure_user_baton(state).await {
                let res = gdb.step_next().await;
                report_cmd_result("Step over (-exec-next)", res, state).await;
            }
        }
        KeyCode::Char('s') => {
            if ensure_user_baton(state).await {
                let res = gdb.step_into().await;
                report_cmd_result("Step into (-exec-step)", res, state).await;
            }
        }
        KeyCode::Char('f') => {
            if ensure_user_baton(state).await {
                let res = gdb.step_finish().await;
                report_cmd_result("Step out (-exec-finish)", res, state).await;
            }
        }
        KeyCode::Char('c') => {
            if ensure_user_baton(state).await {
                let (plain_remote, not_started) = {
                    let st = state.read().await;
                    (
                        st.is_plain_remote(),
                        matches!(st.exec_state, ExecState::NotStarted | ExecState::Exited(_)),
                    )
                };
                let res = if !plain_remote && not_started {
                    gdb.run_target().await
                } else {
                    gdb.exec_continue().await
                };
                report_cmd_result("Continue (-exec-continue)", res, state).await;
            }
        }
        KeyCode::Char('b') => {
            let (in_bp_panel, focus_right, src_path, line) = {
                let st = state.read().await;
                let target_line = if st.focus_right_pane {
                    Some(st.cursor_line)
                } else {
                    st.current_pc_line
                };
                (
                    st.active_panel == Panel::Breakpoints && !st.focus_right_pane,
                    st.focus_right_pane,
                    st.current_source_path.clone(),
                    target_line,
                )
            };

            if !in_bp_panel && (focus_right || src_path.is_some()) {
                if let (Some(file), Some(ln)) = (src_path, line) {
                    match gdb.toggle_breakpoint_at(&file, ln).await {
                        Ok(msg) => state.write().await.set_status(msg),
                        Err(e) => state.write().await.set_status(format!("Breakpoint error: {e}")),
                    }
                    return Ok(false);
                }
            }
            state.write().await.modal = Some(ModalState::BreakpointInput {
                input: String::new(),
            });
        }
        KeyCode::Char('w') => {
            state.write().await.modal = Some(ModalState::WatchInput {
                input: String::new(),
            });
        }
        KeyCode::Char(':') => {
            state.write().await.modal = Some(ModalState::RawGdbCommand {
                input: String::new(),
            });
        }
        KeyCode::Char('/') => {
            let mut st = state.write().await;
            let panel = st.active_panel;
            let existing = st.panel_filters.get(&panel).cloned().unwrap_or_default();
            st.modal = Some(ModalState::FilterInput {
                panel,
                input: existing,
            });
        }
        KeyCode::Char('?') => {
            state.write().await.modal = Some(ModalState::Help { scroll: 0 });
        }
        KeyCode::Char(' ') => {
            handle_space_action(gdb, state).await;
        }
        KeyCode::Char('d') => {
            handle_delete_action(gdb, state).await;
        }
        _ => {}
    }

    Ok(false)
}

async fn ensure_user_baton(state: &SharedState) -> bool {
    let mut st = state.write().await;
    if st.baton.is_ai() {
        st.set_status("AI holds baton — press Esc to interrupt and reclaim BATON: USER");
        false
    } else {
        true
    }
}

async fn reclaim_user_baton(gdb: &GdbDriver, state: &SharedState) {
    let cancel_opt = {
        let mut st = state.write().await;
        st.deny_all_approvals();
        st.baton = ControlBaton::User;
        st.ai_cancel.take()
    };

    if let Some(cancel) = cancel_opt {
        cancel.cancel();
    }

    let _ = gdb.interrupt().await;
    let mut st = state.write().await;
    st.set_status("Interrupted GDB — reclaimed BATON: USER");
}

async fn report_cmd_result<T, E: std::fmt::Display>(
    ok_msg: &str,
    res: Result<T, E>,
    state: &SharedState,
) {
    let mut st = state.write().await;
    match res {
        Ok(_) => st.set_status(ok_msg),
        Err(e) => st.set_status(format!("GDB error: {e}")),
    }
}

async fn handle_modal_key(
    key: KeyEvent,
    modal: ModalState,
    gdb: &GdbDriver,
    state: &SharedState,
) {
    match modal {
        ModalState::Help { mut scroll } => match key.code {
            KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q') => {
                state.write().await.modal = None;
            }
            KeyCode::Char('j') | KeyCode::Down => {
                scroll = scroll.saturating_add(1);
                state.write().await.modal = Some(ModalState::Help { scroll });
            }
            KeyCode::Char('k') | KeyCode::Up => {
                scroll = scroll.saturating_sub(1);
                state.write().await.modal = Some(ModalState::Help { scroll });
            }
            _ => {}
        },
        ModalState::WatchInput { mut input } => match key.code {
            KeyCode::Esc => state.write().await.modal = None,
            KeyCode::Backspace => {
                input.pop();
                state.write().await.modal = Some(ModalState::WatchInput { input });
            }
            KeyCode::Char(c) => {
                input.push(c);
                state.write().await.modal = Some(ModalState::WatchInput { input });
            }
            KeyCode::Enter => {
                state.write().await.modal = None;
                let expr = input.trim().to_string();
                if !expr.is_empty() {
                    let idx = state.write().await.add_watch(expr.clone(), Owner::User);
                    let val = gdb
                        .eval_expr(&expr)
                        .await
                        .unwrap_or_else(|e| format!("<{e}>"));
                    let mut st = state.write().await;
                    st.update_watch_value(idx, val);
                    st.set_status(format!("Added watch `{expr}`"));
                }
            }
            _ => {}
        },
        ModalState::BreakpointInput { mut input } => match key.code {
            KeyCode::Esc => state.write().await.modal = None,
            KeyCode::Backspace => {
                input.pop();
                state.write().await.modal = Some(ModalState::BreakpointInput { input });
            }
            KeyCode::Char(c) => {
                input.push(c);
                state.write().await.modal = Some(ModalState::BreakpointInput { input });
            }
            KeyCode::Enter => {
                state.write().await.modal = None;
                let trimmed = input.trim().to_string();
                if !trimmed.is_empty() {
                    let (loc, cond) = if let Some((l, c)) = trimmed.split_once(" if ") {
                        (l.trim(), Some(c.trim()))
                    } else {
                        (trimmed.as_str(), None)
                    };
                    match gdb.add_breakpoint(loc, cond, Owner::User).await {
                        Ok(bp) => state
                            .write()
                            .await
                            .set_status(format!("Added breakpoint #{} at {}", bp.id, bp.short_location())),
                        Err(e) => state
                            .write()
                            .await
                            .set_status(format!("Breakpoint error: {e}")),
                    }
                }
            }
            _ => {}
        },
        ModalState::RawGdbCommand { mut input } => match key.code {
            KeyCode::Esc => state.write().await.modal = None,
            KeyCode::Backspace => {
                input.pop();
                state.write().await.modal = Some(ModalState::RawGdbCommand { input });
            }
            KeyCode::Char(c) => {
                input.push(c);
                state.write().await.modal = Some(ModalState::RawGdbCommand { input });
            }
            KeyCode::Enter => {
                state.write().await.modal = None;
                let cmd = input.trim().to_string();
                if !cmd.is_empty() {
                    {
                        let mut st = state.write().await;
                        st.push_console_line(format!("(gdb) {cmd}"));
                        st.bottom_tab = BottomTab::GdbConsole;
                    }
                    match gdb.console_command(&cmd).await {
                        Ok(_) => {
                            if state.read().await.exec_state.is_stopped() {
                                gdb.refresh_all_on_stop().await;
                            }
                            state.write().await.set_status(format!("Ran `{cmd}`"));
                        }
                        Err(e) => state.write().await.set_status(format!("GDB error: {e}")),
                    }
                }
            }
            _ => {}
        },
        ModalState::FilterInput { panel, mut input } => match key.code {
            KeyCode::Esc => state.write().await.modal = None,
            KeyCode::Backspace => {
                input.pop();
                state.write().await.modal = Some(ModalState::FilterInput { panel, input });
            }
            KeyCode::Char(c) => {
                input.push(c);
                state.write().await.modal = Some(ModalState::FilterInput { panel, input });
            }
            KeyCode::Enter => {
                let mut st = state.write().await;
                st.modal = None;
                let trimmed = input.trim().to_string();
                if trimmed.is_empty() {
                    st.panel_filters.remove(&panel);
                    st.set_status("Cleared filter");
                } else {
                    st.panel_filters.insert(panel, trimmed.clone());
                    st.set_status(format!("Filter: /{trimmed}"));
                }
            }
            _ => {}
        },
    }
}

async fn move_selection(delta: isize, gdb: &GdbDriver, state: &SharedState) {
    let mut frame_to_select: Option<usize> = None;
    let mut inspect_expr: Option<String> = None;

    {
        let mut st = state.write().await;
        if st.focus_right_pane {
            let max_lines = st
                .current_source_path
                .as_deref()
                .and_then(|p| st.source_cache.get_cached(p))
                .map(|s| s.lines.len())
                .unwrap_or(1)
                .max(1);
            let next = (st.cursor_line as isize + delta).clamp(1, max_lines as isize) as usize;
            st.cursor_line = next;
            return;
        }

        match st.active_panel {
            Panel::Session => {}
            Panel::ThreadsFrames => match st.threads_frames_tab {
                ThreadsFramesTab::Frames => {
                    if !st.frames.is_empty() {
                        st.selected_frame_idx = step_idx(st.selected_frame_idx, delta, st.frames.len());
                        frame_to_select = st.frames.get(st.selected_frame_idx).map(|f| f.level);
                    }
                }
                ThreadsFramesTab::Threads => {
                    if !st.threads.is_empty() {
                        st.selected_thread_idx =
                            step_idx(st.selected_thread_idx, delta, st.threads.len());
                    }
                }
            },
            Panel::LocalsWatchesRegs => match st.locals_tab {
                LocalsTab::Locals => {
                    if !st.locals.is_empty() {
                        st.selected_local_idx = step_idx(st.selected_local_idx, delta, st.locals.len());
                        inspect_expr = st.locals.get(st.selected_local_idx).map(|v| v.name.clone());
                    }
                }
                LocalsTab::Watches => {
                    if !st.watches.is_empty() {
                        st.selected_watch_idx =
                            step_idx(st.selected_watch_idx, delta, st.watches.len());
                        inspect_expr = st.watches.get(st.selected_watch_idx).map(|w| w.expr.clone());
                    }
                }
                LocalsTab::Registers => {
                    if !st.registers.is_empty() {
                        st.selected_reg_idx =
                            step_idx(st.selected_reg_idx, delta, st.registers.len());
                    }
                }
            },
            Panel::Breakpoints => match st.breakpoints_tab {
                BreakpointsTab::Breakpoints => {
                    let len = st.filtered_breakpoints(false).len();
                    if len > 0 {
                        st.selected_bp_idx = step_idx(st.selected_bp_idx, delta, len);
                    }
                }
                BreakpointsTab::Watchpoints => {
                    let len = st.filtered_breakpoints(true).len();
                    if len > 0 {
                        st.selected_wp_idx = step_idx(st.selected_wp_idx, delta, len);
                    }
                }
            },
            Panel::AiCoPilot => match st.ai_tab {
                AiTab::AgentFeed => {
                    if !st.agent_feed.is_empty() {
                        st.selected_feed_idx =
                            step_idx(st.selected_feed_idx, delta, st.agent_feed.len());
                    }
                }
                AiTab::Hypotheses => {
                    if !st.hypotheses.is_empty() {
                        st.selected_hypothesis_idx =
                            step_idx(st.selected_hypothesis_idx, delta, st.hypotheses.len());
                    }
                }
                AiTab::ProtocolLog => {
                    if !st.protocol_log.is_empty() {
                        st.selected_log_idx =
                            step_idx(st.selected_log_idx, delta, st.protocol_log.len());
                    }
                }
            },
        }
    }

    if let Some(level) = frame_to_select {
        let _ = gdb.select_frame(level, false).await;
    }

    if let Some(expr) = inspect_expr {
        if let Ok(val) = gdb.eval_expr(&expr).await {
            let mut st = state.write().await;
            st.inspector_detail = Some(format!("{expr} = {val}"));
        }
    }
}

async fn handle_space_action(gdb: &GdbDriver, state: &SharedState) {
    let bp_toggle = {
        let mut st = state.write().await;
        match st.active_panel {
            Panel::LocalsWatchesRegs if st.locals_tab == LocalsTab::Watches => {
                let idx = st.selected_watch_idx;
                if let Some(w) = st.watches.get_mut(idx) {
                    w.pinned = !w.pinned;
                    let expr = w.expr.clone();
                    let label = if w.pinned { "Pinned" } else { "Unpinned" };
                    st.set_status(format!("{label} watch `{expr}`"));
                }
                None
            }
            Panel::Breakpoints => {
                let is_wp = st.breakpoints_tab == BreakpointsTab::Watchpoints;
                let idx = if is_wp {
                    st.selected_wp_idx
                } else {
                    st.selected_bp_idx
                };
                st.filtered_breakpoints(is_wp)
                    .get(idx)
                    .map(|bp| (bp.id, !bp.enabled))
            }
            _ => None,
        }
    };

    if let Some((id, new_enabled)) = bp_toggle {
        match gdb.set_breakpoint_enabled(id, new_enabled).await {
            Ok(()) => {
                let label = if new_enabled { "Enabled" } else { "Disabled" };
                state.write().await.set_status(format!("{label} breakpoint #{id}"));
            }
            Err(e) => state.write().await.set_status(format!("Error: {e}")),
        }
    }
}

async fn handle_delete_action(gdb: &GdbDriver, state: &SharedState) {
    let bp_delete = {
        let mut st = state.write().await;
        match st.active_panel {
            Panel::LocalsWatchesRegs if st.locals_tab == LocalsTab::Watches => {
                let idx = st.selected_watch_idx;
                if !st.watches.is_empty() && idx < st.watches.len() {
                    let removed = st.watches.remove(idx);
                    if st.selected_watch_idx >= st.watches.len() {
                        st.selected_watch_idx = st.watches.len().saturating_sub(1);
                    }
                    st.set_status(format!("Deleted watch `{}`", removed.expr));
                }
                None
            }
            Panel::Breakpoints => {
                let is_wp = st.breakpoints_tab == BreakpointsTab::Watchpoints;
                let idx = if is_wp {
                    st.selected_wp_idx
                } else {
                    st.selected_bp_idx
                };
                st.filtered_breakpoints(is_wp).get(idx).map(|bp| bp.id)
            }
            _ => None,
        }
    };

    if let Some(id) = bp_delete {
        match gdb.remove_breakpoint(id).await {
            Ok(()) => state.write().await.set_status(format!("Deleted breakpoint #{id}")),
            Err(e) => state.write().await.set_status(format!("Error: {e}")),
        }
    }
}

fn step_idx(cur: usize, delta: isize, len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    (cur as isize + delta).clamp(0, (len - 1) as isize) as usize
}
