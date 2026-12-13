use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use chrono::Local;
use syntect::easy::HighlightLines;
use syntect::highlighting::{Style as SyntectStyle, Theme, ThemeSet};
use syntect::parsing::SyntaxSet;
use tokio::sync::{oneshot, Notify, RwLock};
use tokio_util::sync::CancellationToken;

use crate::modal::ModalState;

pub const MAX_LOG_LINES: usize = 3000;
pub const MAX_FEED_ENTRIES: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteTarget {
    pub addr: String,
    pub extended: bool,
}

impl RemoteTarget {
    pub fn mode_str(&self) -> &'static str {
        if self.extended {
            "extended-remote"
        } else {
            "remote"
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    User,
    Ai,
}

#[derive(Debug, Clone)]
pub enum ControlBaton {
    User,
    Ai {
        tool: String,
        goal: String,
        since: Instant,
    },
}

impl ControlBaton {
    pub fn is_ai(&self) -> bool {
        matches!(self, ControlBaton::Ai { .. })
    }

    pub fn badge_text(&self) -> &'static str {
        match self {
            ControlBaton::User => "BATON: USER",
            ControlBaton::Ai { .. } => "BATON: AI (agy)",
        }
    }

    pub fn summary(&self) -> String {
        match self {
            ControlBaton::User => "Human operator in control".to_string(),
            ControlBaton::Ai { tool, goal, .. } => {
                if goal.is_empty() {
                    format!("agy running `{tool}`")
                } else {
                    format!("agy: {goal} (`{tool}`)")
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecState {
    NotStarted,
    Running,
    Stopped(Box<StopInfo>),
    Exited(Option<i32>),
}

impl ExecState {
    pub fn short_label(&self) -> String {
        match self {
            ExecState::NotStarted => "IDLE".to_string(),
            ExecState::Running => "RUNNING".to_string(),
            ExecState::Stopped(info) => {
                if let Some(sig) = &info.signal_name {
                    sig.clone()
                } else if !info.reason.is_empty() {
                    info.reason.clone()
                } else {
                    "STOPPED".to_string()
                }
            }
            ExecState::Exited(Some(code)) => format!("EXITED({code})"),
            ExecState::Exited(None) => "EXITED".to_string(),
        }
    }

    pub fn is_running(&self) -> bool {
        matches!(self, ExecState::Running)
    }

    pub fn is_stopped(&self) -> bool {
        matches!(self, ExecState::Stopped(_))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StopInfo {
    pub reason: String,
    pub signal_name: Option<String>,
    pub signal_meaning: Option<String>,
    pub thread_id: Option<String>,
    pub frame: Option<StackFrame>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Panel {
    Session,
    ThreadsFrames,
    LocalsWatchesRegs,
    Breakpoints,
    AiCoPilot,
}

impl Panel {
    pub const ALL: [Panel; 5] = [
        Panel::Session,
        Panel::ThreadsFrames,
        Panel::LocalsWatchesRegs,
        Panel::Breakpoints,
        Panel::AiCoPilot,
    ];

    pub fn number(self) -> usize {
        match self {
            Panel::Session => 1,
            Panel::ThreadsFrames => 2,
            Panel::LocalsWatchesRegs => 3,
            Panel::Breakpoints => 4,
            Panel::AiCoPilot => 5,
        }
    }

    pub fn from_digit(c: char) -> Option<Self> {
        match c {
            '1' => Some(Panel::Session),
            '2' => Some(Panel::ThreadsFrames),
            '3' => Some(Panel::LocalsWatchesRegs),
            '4' => Some(Panel::Breakpoints),
            '5' => Some(Panel::AiCoPilot),
            _ => None,
        }
    }

    pub fn next(self) -> Self {
        match self {
            Panel::Session => Panel::ThreadsFrames,
            Panel::ThreadsFrames => Panel::LocalsWatchesRegs,
            Panel::LocalsWatchesRegs => Panel::Breakpoints,
            Panel::Breakpoints => Panel::AiCoPilot,
            Panel::AiCoPilot => Panel::Session,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            Panel::Session => Panel::AiCoPilot,
            Panel::ThreadsFrames => Panel::Session,
            Panel::LocalsWatchesRegs => Panel::ThreadsFrames,
            Panel::Breakpoints => Panel::LocalsWatchesRegs,
            Panel::AiCoPilot => Panel::Breakpoints,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadsFramesTab {
    Frames,
    Threads,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalsTab {
    Locals,
    Watches,
    Registers,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakpointsTab {
    Breakpoints,
    Watchpoints,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiTab {
    AgentFeed,
    Hypotheses,
    ProtocolLog,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BottomTab {
    TargetPty,
    GdbConsole,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaneExpansion {
    Normal,
    Half,
    Full,
}

impl PaneExpansion {
    pub fn expand(self) -> Self {
        match self {
            PaneExpansion::Normal => PaneExpansion::Half,
            PaneExpansion::Half => PaneExpansion::Full,
            PaneExpansion::Full => PaneExpansion::Normal,
        }
    }

    pub fn shrink(self) -> Self {
        match self {
            PaneExpansion::Normal => PaneExpansion::Full,
            PaneExpansion::Half => PaneExpansion::Normal,
            PaneExpansion::Full => PaneExpansion::Half,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadInfo {
    pub id: String,
    pub target_id: String,
    pub name: Option<String>,
    pub state: String,
    pub func: Option<String>,
    pub file: Option<String>,
    pub line: Option<usize>,
    pub is_current: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackFrame {
    pub level: usize,
    pub addr: String,
    pub func: String,
    pub file: Option<String>,
    pub fullname: Option<String>,
    pub line: Option<usize>,
    pub ai_inspected: bool,
}

impl StackFrame {
    pub fn display_file(&self) -> Option<&str> {
        self.file.as_deref().or(self.fullname.as_deref())
    }

    pub fn source_path(&self) -> Option<&str> {
        self.fullname.as_deref().or(self.file.as_deref())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Variable {
    pub name: String,
    pub value: String,
    pub var_type: Option<String>,
    pub changed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchExpr {
    pub expr: String,
    pub value: String,
    pub changed: bool,
    pub owner: Owner,
    pub pinned: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Register {
    pub number: usize,
    pub name: String,
    pub value: String,
    pub changed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Breakpoint {
    pub id: usize,
    pub bp_type: String,
    pub file: Option<String>,
    pub fullname: Option<String>,
    pub line: Option<usize>,
    pub func: Option<String>,
    pub addr: Option<String>,
    pub enabled: bool,
    pub condition: Option<String>,
    pub times: usize,
    pub what: Option<String>,
    pub is_watchpoint: bool,
    pub owner: Owner,
}

impl Breakpoint {
    pub fn short_location(&self) -> String {
        if self.is_watchpoint {
            return self
                .what
                .clone()
                .unwrap_or_else(|| format!("#{}", self.id));
        }
        if let (Some(file), Some(line)) = (self.file.as_deref().or(self.fullname.as_deref()), self.line) {
            let short_file = Path::new(file)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(file);
            format!("{short_file}:{line}")
        } else if let Some(func) = &self.func {
            func.clone()
        } else if let Some(addr) = &self.addr {
            addr.clone()
        } else {
            format!("#{}", self.id)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisasmLine {
    pub addr: String,
    pub func_name: Option<String>,
    pub offset: Option<String>,
    pub inst: String,
    pub is_current: bool,
}

#[derive(Debug, Clone)]
pub struct MemoryDump {
    pub addr_expr: String,
    pub start_addr: u64,
    pub bytes: Vec<u8>,
    pub formatted: String,
}

#[derive(Debug, Clone)]
pub struct AiAnnotation {
    pub file: String,
    pub line: usize,
    pub note: String,
    pub timestamp: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HypothesisStatus {
    Testing,
    RuledOut,
    Confirmed,
}

impl HypothesisStatus {
    pub fn parse(s: &str) -> Self {
        let lower = s.trim().to_ascii_lowercase();
        if lower.contains("confirm") || lower == "verified" || lower == "true" {
            HypothesisStatus::Confirmed
        } else if lower.contains("rule") || lower.contains("reject") || lower.contains("false") || lower.contains("disprov") {
            HypothesisStatus::RuledOut
        } else {
            HypothesisStatus::Testing
        }
    }

    pub fn tag(self) -> &'static str {
        match self {
            HypothesisStatus::Testing => "[TESTING]",
            HypothesisStatus::RuledOut => "[RULED OUT]",
            HypothesisStatus::Confirmed => "[CONFIRMED]",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Hypothesis {
    pub id: String,
    pub status: HypothesisStatus,
    pub summary: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct FeedEntry {
    pub timestamp: String,
    pub tool: String,
    pub args: String,
    pub result: String,
    pub is_error: bool,
}

#[derive(Debug)]
pub struct PendingApproval {
    pub id: u64,
    pub tool: String,
    pub details: Vec<(String, String)>,
    pub responder: Option<oneshot::Sender<bool>>,
}

impl PendingApproval {
    pub fn resolve(&mut self, approved: bool) {
        if let Some(tx) = self.responder.take() {
            let _ = tx.send(approved);
        }
    }
}

#[derive(Debug, Clone)]
pub struct CachedSource {
    pub path: String,
    pub lines: Vec<String>,
    pub highlighted: Vec<Vec<(SyntectStyle, String)>>,
}

pub struct SourceCache {
    syntax_set: SyntaxSet,
    theme: Theme,
    files: HashMap<String, CachedSource>,
}

impl SourceCache {
    pub fn new() -> Self {
        let syntax_set = SyntaxSet::load_defaults_newlines();
        let theme_set = ThemeSet::load_defaults();
        let theme = theme_set
            .themes
            .get("base16-ocean.dark")
            .or_else(|| theme_set.themes.values().next())
            .cloned()
            .unwrap_or_default();
        Self {
            syntax_set,
            theme,
            files: HashMap::new(),
        }
    }

    pub fn get_or_load(&mut self, path: &str) -> Option<&CachedSource> {
        if !self.files.contains_key(path) {
            let content = std::fs::read_to_string(path).ok()?;
            let syntax = self
                .syntax_set
                .find_syntax_for_file(path)
                .ok()
                .flatten()
                .unwrap_or_else(|| self.syntax_set.find_syntax_plain_text());
            let mut highlighter = HighlightLines::new(syntax, &self.theme);
            let mut raw_lines = Vec::new();
            let mut highlighted = Vec::new();
            for line in content.lines() {
                let with_nl = format!("{line}\n");
                let spans = highlighter
                    .highlight_line(&with_nl, &self.syntax_set)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(style, text)| {
                        (style, text.trim_end_matches(['\r', '\n']).to_string())
                    })
                    .collect();
                raw_lines.push(line.to_string());
                highlighted.push(spans);
            }
            self.files.insert(
                path.to_string(),
                CachedSource {
                    path: path.to_string(),
                    lines: raw_lines,
                    highlighted,
                },
            );
        }
        self.files.get(path)
    }

    pub fn get_cached(&self, path: &str) -> Option<&CachedSource> {
        self.files.get(path)
    }
}

impl Default for SourceCache {
    fn default() -> Self {
        Self::new()
    }
}

pub fn normalize_file_key(path: &str) -> String {
    Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(path)
        .to_string()
}

pub fn files_match(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    let pa = Path::new(a);
    let pb = Path::new(b);
    if pa.ends_with(pb) || pb.ends_with(pa) {
        return true;
    }
    normalize_file_key(a) == normalize_file_key(b)
}

pub struct AppState {
    // Session metadata
    pub binary_path: String,
    pub inferior_args: Vec<String>,
    pub remote: Option<RemoteTarget>,
    pub mcp_addr: String,
    pub pid: Option<u32>,
    pub exec_state: ExecState,
    pub baton: ControlBaton,
    pub last_ai_goal: String,
    pub follow_ai: bool,
    pub status_message: Option<(String, Instant)>,

    // Navigation & layout
    pub active_panel: Panel,
    pub threads_frames_tab: ThreadsFramesTab,
    pub locals_tab: LocalsTab,
    pub breakpoints_tab: BreakpointsTab,
    pub ai_tab: AiTab,
    pub bottom_tab: BottomTab,
    pub focus_right_pane: bool,
    pub expansion: PaneExpansion,

    // List selections & filters
    pub selected_frame_idx: usize,
    pub selected_thread_idx: usize,
    pub selected_local_idx: usize,
    pub selected_watch_idx: usize,
    pub selected_reg_idx: usize,
    pub selected_bp_idx: usize,
    pub selected_wp_idx: usize,
    pub selected_feed_idx: usize,
    pub selected_hypothesis_idx: usize,
    pub selected_log_idx: usize,
    pub panel_filters: HashMap<Panel, String>,

    // Source / Disassembly / Inspector state
    pub current_source_path: Option<String>,
    pub current_pc_line: Option<usize>,
    pub current_pc_addr: Option<String>,
    pub cursor_line: usize,
    pub source_cache: SourceCache,
    pub disassembly: Vec<DisasmLine>,
    pub inspector_detail: Option<String>,
    pub memory_view: Option<MemoryDump>,

    // Debug state
    pub threads: Vec<ThreadInfo>,
    pub frames: Vec<StackFrame>,
    pub locals: Vec<Variable>,
    pub prev_locals: HashMap<String, String>,
    pub watches: Vec<WatchExpr>,
    pub registers: Vec<Register>,
    pub prev_registers: HashMap<String, String>,
    pub breakpoints: Vec<Breakpoint>,
    pub ai_breakpoint_ids: HashSet<usize>,
    pub ai_inspected_frames: HashSet<usize>,

    // AI Co-Pilot & Logs
    pub ai_annotations: Vec<AiAnnotation>,
    pub hypotheses: Vec<Hypothesis>,
    pub agent_feed: VecDeque<FeedEntry>,
    pub protocol_log: VecDeque<String>,
    pub pty_lines: VecDeque<String>,
    pub gdb_console_lines: VecDeque<String>,

    // Modals & MCP Approval Bridge
    pub modal: Option<ModalState>,
    pub approval_queue: VecDeque<PendingApproval>,
    pub next_approval_id: u64,
    pub ai_cancel: Option<CancellationToken>,
    pub ui_notify: Arc<Notify>,
}

pub type SharedState = Arc<RwLock<AppState>>;

impl AppState {
    pub fn new(binary_path: String, inferior_args: Vec<String>, mcp_addr: String) -> Self {
        Self {
            binary_path,
            inferior_args,
            remote: None,
            mcp_addr,
            pid: None,
            exec_state: ExecState::NotStarted,
            baton: ControlBaton::User,
            last_ai_goal: String::new(),
            follow_ai: true,
            status_message: None,
            active_panel: Panel::LocalsWatchesRegs,
            threads_frames_tab: ThreadsFramesTab::Frames,
            locals_tab: LocalsTab::Locals,
            breakpoints_tab: BreakpointsTab::Breakpoints,
            ai_tab: AiTab::AgentFeed,
            bottom_tab: BottomTab::TargetPty,
            focus_right_pane: false,
            expansion: PaneExpansion::Normal,
            selected_frame_idx: 0,
            selected_thread_idx: 0,
            selected_local_idx: 0,
            selected_watch_idx: 0,
            selected_reg_idx: 0,
            selected_bp_idx: 0,
            selected_wp_idx: 0,
            selected_feed_idx: 0,
            selected_hypothesis_idx: 0,
            selected_log_idx: 0,
            panel_filters: HashMap::new(),
            current_source_path: None,
            current_pc_line: None,
            current_pc_addr: None,
            cursor_line: 1,
            source_cache: SourceCache::new(),
            disassembly: Vec::new(),
            inspector_detail: None,
            memory_view: None,
            threads: Vec::new(),
            frames: Vec::new(),
            locals: Vec::new(),
            prev_locals: HashMap::new(),
            watches: Vec::new(),
            registers: Vec::new(),
            prev_registers: HashMap::new(),
            breakpoints: Vec::new(),
            ai_breakpoint_ids: HashSet::new(),
            ai_inspected_frames: HashSet::new(),
            ai_annotations: Vec::new(),
            hypotheses: Vec::new(),
            agent_feed: VecDeque::new(),
            protocol_log: VecDeque::new(),
            pty_lines: VecDeque::new(),
            gdb_console_lines: VecDeque::new(),
            modal: None,
            approval_queue: VecDeque::new(),
            next_approval_id: 1,
            ai_cancel: None,
            ui_notify: Arc::new(Notify::new()),
        }
    }

    pub fn notify_ui(&self) {
        self.ui_notify.notify_one();
    }

    pub fn set_status(&mut self, msg: impl Into<String>) {
        self.status_message = Some((msg.into(), Instant::now()));
        self.notify_ui();
    }

    pub fn active_status(&self) -> Option<&str> {
        if let Some((msg, at)) = &self.status_message {
            if at.elapsed().as_secs() < 5 {
                return Some(msg.as_str());
            }
        }
        None
    }

    pub fn is_remote(&self) -> bool {
        self.remote.is_some()
    }

    pub fn is_plain_remote(&self) -> bool {
        self.remote.as_ref().is_some_and(|r| !r.extended)
    }

    pub fn binary_name(&self) -> &str {
        if self.binary_path.is_empty() {
            return "(no symbols)";
        }
        Path::new(&self.binary_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&self.binary_path)
    }

    pub fn push_pty_line(&mut self, line: String) {
        if self.pty_lines.len() >= MAX_LOG_LINES {
            self.pty_lines.pop_front();
        }
        self.pty_lines.push_back(line);
    }

    pub fn push_console_line(&mut self, line: String) {
        if self.gdb_console_lines.len() >= MAX_LOG_LINES {
            self.gdb_console_lines.pop_front();
        }
        self.gdb_console_lines.push_back(line);
    }

    pub fn push_protocol_log(&mut self, line: String) {
        if self.protocol_log.len() >= MAX_LOG_LINES {
            self.protocol_log.pop_front();
        }
        let ts = Local::now().format("%H:%M:%S");
        self.protocol_log.push_back(format!("[{ts}] {line}"));
    }

    pub fn push_feed_entry(
        &mut self,
        tool: impl Into<String>,
        args: impl Into<String>,
        result: impl Into<String>,
        is_error: bool,
    ) {
        if self.agent_feed.len() >= MAX_FEED_ENTRIES {
            self.agent_feed.pop_front();
        }
        let ts = Local::now().format("%H:%M:%S").to_string();
        self.agent_feed.push_back(FeedEntry {
            timestamp: ts,
            tool: tool.into(),
            args: args.into(),
            result: result.into(),
            is_error,
        });
        if !self.agent_feed.is_empty() {
            self.selected_feed_idx = self.agent_feed.len().saturating_sub(1);
        }
    }

    /// Update local variables and compute step-diff (`changed: bool`) compared to previous values.
    pub fn update_locals(&mut self, mut new_locals: Vec<Variable>) {
        let had_prev = !self.prev_locals.is_empty();
        for var in &mut new_locals {
            if had_prev {
                if let Some(prev_val) = self.prev_locals.get(&var.name) {
                    var.changed = prev_val != &var.value;
                } else {
                    var.changed = true;
                }
            } else {
                var.changed = false;
            }
        }
        self.prev_locals = new_locals
            .iter()
            .map(|v| (v.name.clone(), v.value.clone()))
            .collect();
        self.locals = new_locals;
        if self.selected_local_idx >= self.locals.len() {
            self.selected_local_idx = self.locals.len().saturating_sub(1);
        }
    }

    /// Update registers and compute step-diff (`changed: bool`).
    pub fn update_registers(&mut self, mut new_regs: Vec<Register>) {
        let had_prev = !self.prev_registers.is_empty();
        for reg in &mut new_regs {
            if had_prev {
                if let Some(prev_val) = self.prev_registers.get(&reg.name) {
                    reg.changed = prev_val != &reg.value;
                } else {
                    reg.changed = false;
                }
            } else {
                reg.changed = false;
            }
        }
        self.prev_registers = new_regs
            .iter()
            .map(|r| (r.name.clone(), r.value.clone()))
            .collect();
        self.registers = new_regs;
        if self.selected_reg_idx >= self.registers.len() {
            self.selected_reg_idx = self.registers.len().saturating_sub(1);
        }
    }

    pub fn update_watch_value(&mut self, idx: usize, new_value: String) {
        if let Some(w) = self.watches.get_mut(idx) {
            w.changed = !w.value.is_empty() && w.value != new_value;
            w.value = new_value;
        }
    }

    pub fn add_watch(&mut self, expr: String, owner: Owner) -> usize {
        if let Some(idx) = self.watches.iter().position(|w| w.expr == expr) {
            if owner == Owner::Ai {
                self.watches[idx].owner = Owner::Ai;
            }
            return idx;
        }
        self.watches.push(WatchExpr {
            expr,
            value: "<pending>".to_string(),
            changed: false,
            owner,
            pinned: owner == Owner::User,
        });
        self.watches.len() - 1
    }

    pub fn add_annotation(&mut self, file: String, line: usize, note: String) {
        let ts = Local::now().format("%H:%M:%S").to_string();
        if let Some(existing) = self
            .ai_annotations
            .iter_mut()
            .find(|a| files_match(&a.file, &file) && a.line == line && a.note == note)
        {
            existing.timestamp = ts;
        } else {
            self.ai_annotations.push(AiAnnotation {
                file: file.clone(),
                line,
                note,
                timestamp: ts,
            });
        }
        if self.follow_ai {
            self.focus_location(Some(file), Some(line));
        }
    }

    pub fn annotations_for(&self, file: &str, line: usize) -> Vec<&AiAnnotation> {
        self.ai_annotations
            .iter()
            .filter(|a| a.line == line && files_match(&a.file, file))
            .collect()
    }

    pub fn upsert_hypothesis(&mut self, id: String, status_str: &str, summary: String) {
        let status = HypothesisStatus::parse(status_str);
        let ts = Local::now().format("%H:%M:%S").to_string();
        if let Some(existing) = self.hypotheses.iter_mut().find(|h| h.id == id) {
            existing.status = status;
            existing.summary = summary;
            existing.updated_at = ts;
        } else {
            self.hypotheses.push(Hypothesis {
                id,
                status,
                summary,
                updated_at: ts,
            });
        }
        if self.selected_hypothesis_idx >= self.hypotheses.len() {
            self.selected_hypothesis_idx = self.hypotheses.len().saturating_sub(1);
        }
    }

    pub fn focus_location(&mut self, file: Option<String>, line: Option<usize>) {
        if let Some(path) = file {
            // Try loading into cache if it exists on disk
            if Path::new(&path).exists() {
                self.source_cache.get_or_load(&path);
                self.current_source_path = Some(path);
            } else if let Some(current) = &self.current_source_path {
                if files_match(current, &path) {
                    // keep current resolved path
                } else {
                    self.current_source_path = Some(path);
                }
            } else {
                self.current_source_path = Some(path);
            }
        }
        if let Some(l) = line {
            self.cursor_line = l.max(1);
        }
    }

    pub fn queue_approval(
        &mut self,
        tool: String,
        details: Vec<(String, String)>,
    ) -> oneshot::Receiver<bool> {
        let (tx, rx) = oneshot::channel();
        let id = self.next_approval_id;
        self.next_approval_id += 1;
        self.approval_queue.push_back(PendingApproval {
            id,
            tool,
            details,
            responder: Some(tx),
        });
        self.notify_ui();
        rx
    }

    pub fn resolve_front_approval(&mut self, approved: bool) -> Option<String> {
        if let Some(mut pending) = self.approval_queue.pop_front() {
            let tool = pending.tool.clone();
            pending.resolve(approved);
            self.notify_ui();
            Some(tool)
        } else {
            None
        }
    }

    pub fn deny_all_approvals(&mut self) {
        while let Some(mut pending) = self.approval_queue.pop_front() {
            pending.resolve(false);
        }
    }

    pub fn active_filter(&self) -> &str {
        self.panel_filters
            .get(&self.active_panel)
            .map(|s| s.as_str())
            .unwrap_or("")
    }

    pub fn next_tab(&mut self) {
        match self.active_panel {
            Panel::Session => {}
            Panel::ThreadsFrames => {
                self.threads_frames_tab = match self.threads_frames_tab {
                    ThreadsFramesTab::Frames => ThreadsFramesTab::Threads,
                    ThreadsFramesTab::Threads => ThreadsFramesTab::Frames,
                };
            }
            Panel::LocalsWatchesRegs => {
                self.locals_tab = match self.locals_tab {
                    LocalsTab::Locals => LocalsTab::Watches,
                    LocalsTab::Watches => LocalsTab::Registers,
                    LocalsTab::Registers => LocalsTab::Locals,
                };
            }
            Panel::Breakpoints => {
                self.breakpoints_tab = match self.breakpoints_tab {
                    BreakpointsTab::Breakpoints => BreakpointsTab::Watchpoints,
                    BreakpointsTab::Watchpoints => BreakpointsTab::Breakpoints,
                };
            }
            Panel::AiCoPilot => {
                self.ai_tab = match self.ai_tab {
                    AiTab::AgentFeed => AiTab::Hypotheses,
                    AiTab::Hypotheses => AiTab::ProtocolLog,
                    AiTab::ProtocolLog => AiTab::AgentFeed,
                };
            }
        }
    }

    pub fn prev_tab(&mut self) {
        match self.active_panel {
            Panel::Session => {}
            Panel::ThreadsFrames => self.next_tab(),
            Panel::LocalsWatchesRegs => {
                self.locals_tab = match self.locals_tab {
                    LocalsTab::Locals => LocalsTab::Registers,
                    LocalsTab::Watches => LocalsTab::Locals,
                    LocalsTab::Registers => LocalsTab::Watches,
                };
            }
            Panel::Breakpoints => self.next_tab(),
            Panel::AiCoPilot => {
                self.ai_tab = match self.ai_tab {
                    AiTab::AgentFeed => AiTab::ProtocolLog,
                    AiTab::Hypotheses => AiTab::AgentFeed,
                    AiTab::ProtocolLog => AiTab::Hypotheses,
                };
            }
        }
    }

    pub fn filtered_breakpoints(&self, watchpoints: bool) -> Vec<&Breakpoint> {
        let filter = self
            .panel_filters
            .get(&Panel::Breakpoints)
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        self.breakpoints
            .iter()
            .filter(|bp| bp.is_watchpoint == watchpoints)
            .filter(|bp| {
                filter.is_empty()
                    || bp.short_location().to_ascii_lowercase().contains(&filter)
                    || bp
                        .condition
                        .as_deref()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .contains(&filter)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_local_step_diff_detection() {
        let mut state = AppState::new("./app".into(), vec![], "127.0.0.1:8080".into());

        // First stop: nothing marked changed yet
        state.update_locals(vec![
            Variable {
                name: "len".into(),
                value: "0".into(),
                var_type: None,
                changed: false,
            },
            Variable {
                name: "size".into(),
                value: "2".into(),
                var_type: None,
                changed: false,
            },
        ]);
        assert!(!state.locals[0].changed);
        assert!(!state.locals[1].changed);

        // Second stop: len changed, size stayed the same
        state.update_locals(vec![
            Variable {
                name: "len".into(),
                value: "65534".into(),
                var_type: None,
                changed: false,
            },
            Variable {
                name: "size".into(),
                value: "2".into(),
                var_type: None,
                changed: false,
            },
        ]);
        assert!(state.locals[0].changed);
        assert!(!state.locals[1].changed);
    }

    #[test]
    fn test_annotations_and_hypotheses() {
        let mut state = AppState::new("./app".into(), vec![], "127.0.0.1:8080".into());
        state.add_annotation("parser.c".into(), 114, "underflows to 0xFFFF".into());
        assert_eq!(state.annotations_for("/src/parser.c", 114).len(), 1);
        assert_eq!(state.annotations_for("/src/other.c", 114).len(), 0);

        state.upsert_hypothesis("H1".into(), "testing", "Checking size underflow".into());
        assert_eq!(state.hypotheses.len(), 1);
        assert_eq!(state.hypotheses[0].status, HypothesisStatus::Testing);

        state.upsert_hypothesis("H1".into(), "confirmed", "Confirmed underflow".into());
        assert_eq!(state.hypotheses.len(), 1);
        assert_eq!(state.hypotheses[0].status, HypothesisStatus::Confirmed);
    }
}
