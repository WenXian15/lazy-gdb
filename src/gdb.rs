use std::collections::HashMap;
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot, watch, Mutex, RwLock};
use tokio_util::sync::CancellationToken;

use crate::state::{
    Breakpoint, DisasmLine, ExecState, MemoryDump, Owner, Register, RemoteTarget, SharedState,
    StackFrame, StopInfo, ThreadInfo, Variable,
};

#[derive(Debug, Error)]
pub enum GdbError {
    #[error("failed to spawn gdb: {0}")]
    Spawn(#[from] std::io::Error),
    #[error("gdb channel closed")]
    ChannelClosed,
    #[error("gdb error: {0}")]
    MiError(String),
    #[error("invalid response: {0}")]
    ParseError(String),
}

// ---------------------------------------------------------------------------
// GDB/MI3 Data Structures & Recursive-Descent Parser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MiValue {
    Const(String),
    Tuple(Vec<(String, MiValue)>),
    List(Vec<MiListItem>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MiListItem {
    Value(MiValue),
    Result(String, MiValue),
}

impl MiValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            MiValue::Const(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_tuple(&self) -> Option<&[(String, MiValue)]> {
        match self {
            MiValue::Tuple(fields) => Some(fields.as_slice()),
            _ => None,
        }
    }

    pub fn as_list(&self) -> Option<&[MiListItem]> {
        match self {
            MiValue::List(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&MiValue> {
        self.as_tuple()
            .and_then(|fields| fields.iter().find(|(k, _)| k == key).map(|(_, v)| v))
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(|v| v.as_str())
    }
}

pub fn find_field<'a>(fields: &'a [(String, MiValue)], key: &str) -> Option<&'a MiValue> {
    fields.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

pub fn find_str<'a>(fields: &'a [(String, MiValue)], key: &str) -> Option<&'a str> {
    find_field(fields, key).and_then(|v| v.as_str())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MiResult {
    pub class: String,
    pub results: Vec<(String, MiValue)>,
}

impl MiResult {
    pub fn get(&self, key: &str) -> Option<&MiValue> {
        find_field(&self.results, key)
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        find_str(&self.results, key)
    }

    pub fn error_message(&self) -> Option<String> {
        if self.class == "error" {
            Some(
                self.get_str("msg")
                    .unwrap_or("unknown gdb error")
                    .to_string(),
            )
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MiRecord {
    Result {
        token: Option<u64>,
        class: String,
        results: Vec<(String, MiValue)>,
    },
    ExecAsync {
        token: Option<u64>,
        class: String,
        results: Vec<(String, MiValue)>,
    },
    StatusAsync {
        token: Option<u64>,
        class: String,
        results: Vec<(String, MiValue)>,
    },
    NotifyAsync {
        token: Option<u64>,
        class: String,
        results: Vec<(String, MiValue)>,
    },
    ConsoleStream(String),
    TargetStream(String),
    LogStream(String),
    Prompt,
    Raw(String),
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn parse_token(&mut self) -> Option<u64> {
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        if self.pos > start {
            std::str::from_utf8(&self.bytes[start..self.pos])
                .ok()
                .and_then(|s| s.parse::<u64>().ok())
        } else {
            None
        }
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(format!("expected identifier at byte {}", self.pos));
        }
        Ok(String::from_utf8_lossy(&self.bytes[start..self.pos]).into_owned())
    }

    fn parse_c_string(&mut self) -> Result<String, String> {
        if self.bump() != Some(b'"') {
            return Err(format!("expected '\"' at byte {}", self.pos));
        }
        let mut out = Vec::new();
        while let Some(b) = self.bump() {
            match b {
                b'"' => return Ok(String::from_utf8_lossy(&out).into_owned()),
                b'\\' => {
                    let esc = self.bump().ok_or_else(|| "unterminated escape".to_string())?;
                    match esc {
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'a' => out.push(0x07),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'v' => out.push(0x0b),
                        b'0'..=b'7' => {
                            let mut val = (esc - b'0') as u32;
                            for _ in 0..2 {
                                if let Some(d @ b'0'..=b'7') = self.peek() {
                                    self.pos += 1;
                                    val = val * 8 + (d - b'0') as u32;
                                } else {
                                    break;
                                }
                            }
                            out.push((val & 0xFF) as u8);
                        }
                        other => out.push(other),
                    }
                }
                other => out.push(other),
            }
        }
        Err("unterminated c-string".to_string())
    }

    fn parse_value(&mut self) -> Result<MiValue, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'"') => Ok(MiValue::Const(self.parse_c_string()?)),
            Some(b'{') => self.parse_tuple(),
            Some(b'[') => self.parse_list(),
            other => Err(format!(
                "unexpected byte {:?} at pos {}",
                other.map(|b| b as char),
                self.pos
            )),
        }
    }

    fn parse_tuple(&mut self) -> Result<MiValue, String> {
        if self.bump() != Some(b'{') {
            return Err("expected '{'".to_string());
        }
        let mut fields = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(MiValue::Tuple(fields));
        }
        loop {
            self.skip_ws();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                break;
            }
            let (k, v) = self.parse_result_pair()?;
            fields.push((k, v));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(format!("expected ',' or '}}' at pos {}", self.pos)),
            }
        }
        Ok(MiValue::Tuple(fields))
    }

    fn parse_list(&mut self) -> Result<MiValue, String> {
        if self.bump() != Some(b'[') {
            return Err("expected '['".to_string());
        }
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(MiValue::List(items));
        }
        loop {
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                break;
            }
            match self.peek() {
                Some(b'"' | b'{' | b'[') => {
                    items.push(MiListItem::Value(self.parse_value()?));
                }
                Some(_) => {
                    let (k, v) = self.parse_result_pair()?;
                    items.push(MiListItem::Result(k, v));
                }
                None => return Err("unterminated list".to_string()),
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(format!("expected ',' or ']' at pos {}", self.pos)),
            }
        }
        Ok(MiValue::List(items))
    }

    fn parse_result_pair(&mut self) -> Result<(String, MiValue), String> {
        self.skip_ws();
        let name = self.parse_ident()?;
        self.skip_ws();
        if self.bump() != Some(b'=') {
            return Err(format!("expected '=' after '{name}' at pos {}", self.pos));
        }
        let val = self.parse_value()?;
        Ok((name, val))
    }

    fn parse_comma_results(&mut self) -> Result<Vec<(String, MiValue)>, String> {
        let mut results = Vec::new();
        while self.peek() == Some(b',') {
            self.pos += 1;
            self.skip_ws();
            if self.peek().is_none() {
                break;
            }
            results.push(self.parse_result_pair()?);
        }
        Ok(results)
    }
}

pub fn parse_mi_line(raw: &str) -> MiRecord {
    let line = raw.trim_end_matches(['\r', '\n']);
    if line.trim() == "(gdb)" {
        return MiRecord::Prompt;
    }
    if line.is_empty() {
        return MiRecord::Raw(String::new());
    }

    let mut p = Parser::new(line);
    match p.peek() {
        Some(b'~') => {
            p.pos += 1;
            return match p.parse_c_string() {
                Ok(s) => MiRecord::ConsoleStream(s),
                Err(_) => MiRecord::Raw(line.to_string()),
            };
        }
        Some(b'@') => {
            p.pos += 1;
            return match p.parse_c_string() {
                Ok(s) => MiRecord::TargetStream(s),
                Err(_) => MiRecord::Raw(line.to_string()),
            };
        }
        Some(b'&') => {
            p.pos += 1;
            return match p.parse_c_string() {
                Ok(s) => MiRecord::LogStream(s),
                Err(_) => MiRecord::Raw(line.to_string()),
            };
        }
        _ => {}
    }

    let token = p.parse_token();
    let kind = match p.bump() {
        Some(b @ (b'^' | b'*' | b'+' | b'=')) => b,
        _ => return MiRecord::Raw(line.to_string()),
    };

    let class = match p.parse_ident() {
        Ok(c) => c,
        Err(_) => return MiRecord::Raw(line.to_string()),
    };
    let results = p.parse_comma_results().unwrap_or_default();

    match kind {
        b'^' => MiRecord::Result {
            token,
            class,
            results,
        },
        b'*' => MiRecord::ExecAsync {
            token,
            class,
            results,
        },
        b'+' => MiRecord::StatusAsync {
            token,
            class,
            results,
        },
        b'=' => MiRecord::NotifyAsync {
            token,
            class,
            results,
        },
        _ => MiRecord::Raw(line.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Helpers for escaping MI strings and parsing GDB structs
// ---------------------------------------------------------------------------

pub fn escape_mi_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn parse_frame_tuple(v: &MiValue, ai_inspected: bool) -> StackFrame {
    StackFrame {
        level: v
            .get_str("level")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0),
        addr: v.get_str("addr").unwrap_or("0x0").to_string(),
        func: v.get_str("func").unwrap_or("??").to_string(),
        file: v.get_str("file").map(|s| s.to_string()),
        fullname: v.get_str("fullname").map(|s| s.to_string()),
        line: v.get_str("line").and_then(|s| s.parse().ok()),
        ai_inspected,
    }
}

fn parse_breakpoint_tuple(v: &MiValue, owner: Owner) -> Option<Breakpoint> {
    let id = v.get_str("number")?.split('.').next()?.parse::<usize>().ok()?;
    let bp_type = v.get_str("type").unwrap_or("breakpoint").to_string();
    let is_watchpoint = bp_type.contains("watchpoint");
    let enabled = v.get_str("enabled").unwrap_or("y") == "y";
    let file = v.get_str("file").map(|s| s.to_string());
    let fullname = v.get_str("fullname").map(|s| s.to_string());
    let line = v.get_str("line").and_then(|s| s.parse().ok());
    let func = v.get_str("func").map(|s| s.to_string());
    let addr = v.get_str("addr").map(|s| s.to_string());
    let condition = v.get_str("cond").map(|s| s.to_string());
    let times = v
        .get_str("times")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let what = v
        .get_str("what")
        .or_else(|| v.get_str("original-location"))
        .map(|s| s.to_string());
    Some(Breakpoint {
        id,
        bp_type,
        file,
        fullname,
        line,
        func,
        addr,
        enabled,
        condition,
        times,
        what,
        is_watchpoint,
        owner,
    })
}

pub fn format_hex_dump(start_addr: u64, bytes: &[u8]) -> String {
    let mut out = String::new();
    for (row_idx, chunk) in bytes.chunks(16).enumerate() {
        let addr = start_addr.wrapping_add((row_idx * 16) as u64);
        out.push_str(&format!("{addr:016x}  "));
        for i in 0..16 {
            if i == 8 {
                out.push(' ');
            }
            if let Some(b) = chunk.get(i) {
                out.push_str(&format!("{b:02x} "));
            } else {
                out.push_str("   ");
            }
        }
        out.push_str(" |");
        for b in chunk {
            if b.is_ascii_graphic() || *b == b' ' {
                out.push(*b as char);
            } else {
                out.push('.');
            }
        }
        out.push('|');
        if (row_idx + 1) * 16 < bytes.len() {
            out.push('\n');
        }
    }
    out
}

fn decode_hex_bytes(hex: &str) -> Vec<u8> {
    let clean: String = hex.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if let Ok(b) = u8::from_str_radix(&clean[i..i + 2], 16) {
            out.push(b);
        }
        i += 2;
    }
    out
}

// ---------------------------------------------------------------------------
// Async GDB/MI3 Driver
// ---------------------------------------------------------------------------

struct GdbRequest {
    command: String,
    resp_tx: oneshot::Sender<Result<MiResult, GdbError>>,
}

#[derive(Debug, Clone)]
pub enum ExecWaitOutcome {
    Stopped(Box<StopInfo>),
    Exited(Option<i32>),
    Timeout,
    Interrupted,
}

#[derive(Clone)]
pub struct GdbDriver {
    cmd_tx: mpsc::UnboundedSender<GdbRequest>,
    stop_rx: watch::Receiver<u64>,
    state: SharedState,
    child_pid: Arc<AtomicU32>,
    reg_names: Arc<RwLock<Vec<String>>>,
    remote: Option<RemoteTarget>,
    pub exec_lock: Arc<Mutex<()>>,
}

impl GdbDriver {
    pub async fn spawn(
        gdb_path: &str,
        binary_path: &str,
        inferior_args: &[String],
        pty_slave_path: Option<&str>,
        state: SharedState,
    ) -> Result<Self, GdbError> {
        Self::spawn_with_remote(gdb_path, binary_path, inferior_args, pty_slave_path, None, state)
            .await
    }

    pub async fn spawn_with_remote(
        gdb_path: &str,
        binary_path: &str,
        inferior_args: &[String],
        pty_slave_path: Option<&str>,
        remote: Option<RemoteTarget>,
        state: SharedState,
    ) -> Result<Self, GdbError> {
        let mut cmd = Command::new(gdb_path);
        cmd.arg("--interpreter=mi3")
            .arg("--quiet")
            .arg("--nx")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        if !binary_path.is_empty() {
            cmd.arg(binary_path);
        }

        let mut child = cmd.spawn()?;
        let pid = child.id().unwrap_or(0);
        let child_pid = Arc::new(AtomicU32::new(pid));

        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| GdbError::ParseError("missing gdb stdin".into()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| GdbError::ParseError("missing gdb stdout".into()))?;
        let stderr = child.stderr.take();

        // Drain stderr so the pipe never fills up
        if let Some(stderr) = stderr {
            let st_err = state.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let mut st = st_err.write().await;
                    st.push_console_line(format!("[gdb stderr] {line}"));
                    st.notify_ui();
                }
            });
        }

        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<GdbRequest>();
        let (stop_tx, stop_rx) = watch::channel::<u64>(0);

        let st_bg = state.clone();
        let pid_bg = child_pid.clone();

        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            let mut pending: HashMap<u64, oneshot::Sender<Result<MiResult, GdbError>>> =
                HashMap::new();
            let mut next_token: u64 = 1;
            let mut stop_seq: u64 = 0;

            loop {
                tokio::select! {
                    maybe_req = cmd_rx.recv() => {
                        match maybe_req {
                            Some(req) => {
                                let token = next_token;
                                next_token += 1;
                                let wire = format!("{token}{}\n", req.command.trim());
                                {
                                    let mut st = st_bg.write().await;
                                    st.push_protocol_log(format!("MI> {token}{}", req.command.trim()));
                                }
                                pending.insert(token, req.resp_tx);
                                if let Err(e) = stdin.write_all(wire.as_bytes()).await {
                                    if let Some(tx) = pending.remove(&token) {
                                        let _ = tx.send(Err(GdbError::Spawn(e)));
                                    }
                                    break;
                                }
                                let _ = stdin.flush().await;
                            }
                            None => {
                                let _ = stdin.write_all(b"-gdb-exit\n").await;
                                let _ = stdin.flush().await;
                                break;
                            }
                        }
                    }
                    line_res = lines.next_line() => {
                        match line_res {
                            Ok(Some(line)) => {
                                if line.trim().is_empty() {
                                    continue;
                                }
                                let rec = parse_mi_line(&line);
                                match rec {
                                    MiRecord::Result { token, class, results } => {
                                        {
                                            let mut st = st_bg.write().await;
                                            st.push_protocol_log(format!("MI< {line}"));
                                        }
                                        let res = MiResult { class: class.clone(), results };
                                        if let Some(tok) = token {
                                            if let Some(tx) = pending.remove(&tok) {
                                                let _ = tx.send(Ok(res));
                                            }
                                        }
                                        if class == "exit" {
                                            break;
                                        }
                                    }
                                    MiRecord::ExecAsync { class, results, .. } => {
                                        let mut st = st_bg.write().await;
                                        st.push_protocol_log(format!("MI< {line}"));
                                        if class == "running" {
                                            st.exec_state = ExecState::Running;
                                            st.notify_ui();
                                        } else if class == "stopped" {
                                            let reason = find_str(&results, "reason")
                                                .unwrap_or("stopped")
                                                .to_string();
                                            if reason.starts_with("exited") {
                                                let code = find_str(&results, "exit-code")
                                                    .and_then(|s| u32::from_str_radix(s.trim_start_matches("0"), 8).ok().or_else(|| s.parse().ok()))
                                                    .map(|v| v as i32);
                                                st.exec_state = ExecState::Exited(code);
                                                st.pid = None;
                                            } else {
                                                let signal_name = find_str(&results, "signal-name").map(|s| s.to_string());
                                                let signal_meaning = find_str(&results, "signal-meaning").map(|s| s.to_string());
                                                let thread_id = find_str(&results, "thread-id").map(|s| s.to_string());
                                                let frame = find_field(&results, "frame")
                                                    .map(|fv| parse_frame_tuple(fv, false));
                                                if let Some(ref f) = frame {
                                                    st.current_pc_addr = Some(f.addr.clone());
                                                    st.current_pc_line = f.line;
                                                    if let Some(path) = f.source_path() {
                                                        st.focus_location(Some(path.to_string()), f.line);
                                                    }
                                                }
                                                st.exec_state = ExecState::Stopped(Box::new(StopInfo {
                                                    reason,
                                                    signal_name,
                                                    signal_meaning,
                                                    thread_id,
                                                    frame,
                                                }));
                                            }
                                            st.notify_ui();
                                            drop(st);
                                            stop_seq += 1;
                                            let _ = stop_tx.send(stop_seq);
                                        }
                                    }
                                    MiRecord::NotifyAsync { class, results, .. } => {
                                        let mut st = st_bg.write().await;
                                        st.push_protocol_log(format!("MI< {line}"));
                                        if class == "thread-group-started" {
                                            if let Some(pid_str) = find_str(&results, "pid") {
                                                st.pid = pid_str.parse::<u32>().ok();
                                                st.notify_ui();
                                            }
                                        } else if class == "thread-group-exited" {
                                            let code = find_str(&results, "exit-code")
                                                .and_then(|s| s.parse::<i32>().ok());
                                            st.pid = None;
                                            if !matches!(st.exec_state, ExecState::Exited(_)) {
                                                st.exec_state = ExecState::Exited(code);
                                            }
                                            st.notify_ui();
                                            drop(st);
                                            stop_seq += 1;
                                            let _ = stop_tx.send(stop_seq);
                                        }
                                    }
                                    MiRecord::ConsoleStream(text) | MiRecord::TargetStream(text) => {
                                        let mut st = st_bg.write().await;
                                        for l in text.split('\n') {
                                            let trimmed = l.trim_end_matches('\r');
                                            if !trimmed.is_empty() {
                                                st.push_console_line(trimmed.to_string());
                                            }
                                        }
                                        st.notify_ui();
                                    }
                                    MiRecord::LogStream(text) => {
                                        let mut st = st_bg.write().await;
                                        let cleaned = text.trim();
                                        if !cleaned.is_empty() {
                                            st.push_protocol_log(format!("LOG: {cleaned}"));
                                        }
                                    }
                                    MiRecord::Prompt | MiRecord::StatusAsync { .. } => {}
                                    MiRecord::Raw(raw) => {
                                        let mut st = st_bg.write().await;
                                        st.push_console_line(raw);
                                        st.notify_ui();
                                    }
                                }
                            }
                            Ok(None) | Err(_) => break,
                        }
                    }
                }
            }

            // Fail any outstanding waiters
            for (_, tx) in pending.drain() {
                let _ = tx.send(Err(GdbError::ChannelClosed));
            }
            pid_bg.store(0, Ordering::Relaxed);
            let _ = child.kill().await;
        });

        let driver = Self {
            cmd_tx,
            stop_rx,
            state,
            child_pid,
            reg_names: Arc::new(RwLock::new(Vec::new())),
            remote: remote.clone(),
            exec_lock: Arc::new(Mutex::new(())),
        };

        // Configure GDB session cleanly
        let _ = driver.send_raw("-gdb-set mi-async on").await;
        let _ = driver.send_raw("-gdb-set pagination off").await;
        let _ = driver.send_raw("-gdb-set confirm off").await;
        let _ = driver.send_raw("-gdb-set print pretty on").await;

        if let Some(ref r) = remote {
            {
                let mut st = driver.state.write().await;
                st.remote = Some(r.clone());
            }
            if r.extended && !inferior_args.is_empty() {
                let escaped: Vec<String> =
                    inferior_args.iter().map(|a| escape_mi_string(a)).collect();
                let _ = driver
                    .send_raw(&format!("-exec-arguments {}", escaped.join(" ")))
                    .await;
            }
            // Auto-connect to remote GDB stub (e.g. QEMU -s -S or gdbserver).
            // Note: `-target-select` takes an unquoted target address (`host:port` or `/dev/tty...`).
            driver
                .send_raw(&format!(
                    "-target-select {} {}",
                    r.mode_str(),
                    r.addr.trim()
                ))
                .await?;
            {
                let mut st = driver.state.write().await;
                if !st.exec_state.is_stopped() {
                    st.exec_state = ExecState::Stopped(Box::new(StopInfo {
                        reason: format!("{}-connected", r.mode_str()),
                        ..Default::default()
                    }));
                }
            }
        } else {
            if let Some(tty) = pty_slave_path {
                let _ = driver
                    .send_raw(&format!("-inferior-tty-set {}", escape_mi_string(tty)))
                    .await;
            }

            if !inferior_args.is_empty() {
                let escaped: Vec<String> =
                    inferior_args.iter().map(|a| escape_mi_string(a)).collect();
                let _ = driver
                    .send_raw(&format!("-exec-arguments {}", escaped.join(" ")))
                    .await;
            }
        }

        // Cache register names (queried *after* -target-select so remote XML arch registers are known)
        if let Ok(res) = driver.send_raw("-data-list-register-names").await {
            if let Some(list) = res.get("register-names").and_then(|v| v.as_list()) {
                let names: Vec<String> = list
                    .iter()
                    .map(|item| match item {
                        MiListItem::Value(MiValue::Const(s)) => s.clone(),
                        _ => String::new(),
                    })
                    .collect();
                *driver.reg_names.write().await = names;
            }
        }

        // Immediately populate frames, registers, and disassembly for remote stubs halted on connect
        if remote.is_some() {
            driver.refresh_all_on_stop().await;
        }

        Ok(driver)
    }

    pub async fn send_raw(&self, command: &str) -> Result<MiResult, GdbError> {
        let (resp_tx, resp_rx) = oneshot::channel();
        self.cmd_tx
            .send(GdbRequest {
                command: command.to_string(),
                resp_tx,
            })
            .map_err(|_| GdbError::ChannelClosed)?;
        let res = resp_rx.await.map_err(|_| GdbError::ChannelClosed)??;
        if let Some(msg) = res.error_message() {
            return Err(GdbError::MiError(msg));
        }
        Ok(res)
    }

    pub async fn send_raw_unchecked(&self, command: &str) -> Result<MiResult, GdbError> {
        let (resp_tx, resp_rx) = oneshot::channel();
        self.cmd_tx
            .send(GdbRequest {
                command: command.to_string(),
                resp_tx,
            })
            .map_err(|_| GdbError::ChannelClosed)?;
        resp_rx.await.map_err(|_| GdbError::ChannelClosed)?
    }

    pub fn stop_watcher(&self) -> watch::Receiver<u64> {
        self.stop_rx.clone()
    }

    /// Execute an MI execution command (`-exec-run`, `-exec-next`, `-exec-step`, `-exec-finish`, `-exec-continue`)
    /// and wait for the next `*stopped` (or exit), enforcing an optional timeout and cancellation token.
    pub async fn exec_and_wait(
        &self,
        mi_cmd: &str,
        timeout: Option<Duration>,
        cancel: Option<CancellationToken>,
    ) -> Result<ExecWaitOutcome, GdbError> {
        let mut rx = self.stop_rx.clone();
        let before_seq = *rx.borrow_and_update();

        self.send_raw(mi_cmd).await?;

        let wait_fut = async {
            loop {
                if *rx.borrow() > before_seq {
                    return Ok(());
                }
                if rx.changed().await.is_err() {
                    return Err(GdbError::ChannelClosed);
                }
            }
        };

        let outcome = match (timeout, cancel) {
            (Some(dur), Some(tok)) => {
                tokio::select! {
                    r = wait_fut => { r?; None }
                    _ = tokio::time::sleep(dur) => Some(ExecWaitOutcome::Timeout),
                    _ = tok.cancelled() => {
                        let _ = self.interrupt().await;
                        Some(ExecWaitOutcome::Interrupted)
                    }
                }
            }
            (Some(dur), None) => {
                tokio::select! {
                    r = wait_fut => { r?; None }
                    _ = tokio::time::sleep(dur) => Some(ExecWaitOutcome::Timeout),
                }
            }
            (None, Some(tok)) => {
                tokio::select! {
                    r = wait_fut => { r?; None }
                    _ = tok.cancelled() => {
                        let _ = self.interrupt().await;
                        Some(ExecWaitOutcome::Interrupted)
                    }
                }
            }
            (None, None) => {
                wait_fut.await?;
                None
            }
        };

        if let Some(early) = outcome {
            return Ok(early);
        }

        let exec_state = self.state.read().await.exec_state.clone();
        match exec_state {
            ExecState::Stopped(info) => {
                self.refresh_all_on_stop().await;
                Ok(ExecWaitOutcome::Stopped(info))
            }
            ExecState::Exited(code) => {
                self.refresh_breakpoints().await;
                Ok(ExecWaitOutcome::Exited(code))
            }
            _ => {
                self.refresh_all_on_stop().await;
                Ok(ExecWaitOutcome::Stopped(Box::default()))
            }
        }
    }

    pub async fn interrupt(&self) -> Result<(), GdbError> {
        let mut rx = self.stop_rx.clone();
        let before_seq = *rx.borrow_and_update();

        let mi_res = self.send_raw("-exec-interrupt").await;

        // Wait briefly for MI async interrupt to take effect
        let stopped = tokio::time::timeout(Duration::from_millis(300), async {
            loop {
                if *rx.borrow() > before_seq {
                    return true;
                }
                if rx.changed().await.is_err() {
                    return false;
                }
            }
        })
        .await
        .unwrap_or(false);

        if !stopped {
            let pid = self.child_pid.load(Ordering::Relaxed);
            if pid > 0 {
                unsafe {
                    libc::kill(pid as libc::pid_t, libc::SIGINT);
                }
            }
        }

        if mi_res.is_ok() || stopped {
            Ok(())
        } else {
            mi_res.map(|_| ())
        }
    }

    pub async fn run_target(&self) -> Result<(), GdbError> {
        self.send_raw("-exec-run").await.map(|_| ())
    }

    pub async fn step_next(&self) -> Result<(), GdbError> {
        self.send_raw("-exec-next").await.map(|_| ())
    }

    pub async fn step_into(&self) -> Result<(), GdbError> {
        self.send_raw("-exec-step").await.map(|_| ())
    }

    pub async fn step_finish(&self) -> Result<(), GdbError> {
        self.send_raw("-exec-finish").await.map(|_| ())
    }

    pub async fn exec_continue(&self) -> Result<(), GdbError> {
        self.send_raw("-exec-continue").await.map(|_| ())
    }

    pub async fn add_breakpoint(
        &self,
        location: &str,
        condition: Option<&str>,
        owner: Owner,
    ) -> Result<Breakpoint, GdbError> {
        self.add_breakpoint_with_opts(location, condition, false, owner)
            .await
    }

    pub async fn add_breakpoint_with_opts(
        &self,
        location: &str,
        condition: Option<&str>,
        hardware: bool,
        owner: Owner,
    ) -> Result<Breakpoint, GdbError> {
        let mut cmd = String::from("-break-insert");
        if hardware {
            cmd.push_str(" -h");
        }
        if let Some(cond) = condition.filter(|c| !c.trim().is_empty()) {
            cmd.push_str(&format!(" -c {}", escape_mi_string(cond)));
        }
        cmd.push_str(&format!(" {}", escape_mi_string(location)));

        let res = self.send_raw(&cmd).await?;
        let bkpt_val = res
            .get("bkpt")
            .ok_or_else(|| GdbError::ParseError("missing bkpt in -break-insert response".into()))?;
        let bp = parse_breakpoint_tuple(bkpt_val, owner)
            .ok_or_else(|| GdbError::ParseError("failed to parse bkpt tuple".into()))?;

        {
            let mut st = self.state.write().await;
            if owner == Owner::Ai {
                st.ai_breakpoint_ids.insert(bp.id);
            }
        }
        self.refresh_breakpoints().await;
        Ok(bp)
    }

    pub async fn remove_breakpoint(&self, id: usize) -> Result<(), GdbError> {
        self.send_raw(&format!("-break-delete {id}")).await?;
        {
            let mut st = self.state.write().await;
            st.ai_breakpoint_ids.remove(&id);
        }
        self.refresh_breakpoints().await;
        Ok(())
    }

    pub async fn set_breakpoint_enabled(&self, id: usize, enabled: bool) -> Result<(), GdbError> {
        let cmd = if enabled {
            format!("-break-enable {id}")
        } else {
            format!("-break-disable {id}")
        };
        self.send_raw(&cmd).await?;
        self.refresh_breakpoints().await;
        Ok(())
    }

    pub async fn toggle_breakpoint_at(&self, file: &str, line: usize) -> Result<String, GdbError> {
        let existing_id = {
            let st = self.state.read().await;
            st.breakpoints
                .iter()
                .find(|bp| {
                    !bp.is_watchpoint
                        && bp.line == Some(line)
                        && bp
                            .file
                            .as_deref()
                            .or(bp.fullname.as_deref())
                            .is_some_and(|f| crate::state::files_match(f, file))
                })
                .map(|bp| bp.id)
        };

        if let Some(id) = existing_id {
            self.remove_breakpoint(id).await?;
            Ok(format!("Removed breakpoint #{id}"))
        } else {
            let loc = format!("{file}:{line}");
            let bp = self.add_breakpoint(&loc, None, Owner::User).await?;
            Ok(format!("Added breakpoint #{} at {}", bp.id, bp.short_location()))
        }
    }

    pub async fn list_frames(&self, max_frames: Option<usize>) -> Result<Vec<StackFrame>, GdbError> {
        let cmd = match max_frames {
            Some(n) if n > 0 => format!("-stack-list-frames 0 {}", n.saturating_sub(1)),
            _ => "-stack-list-frames".to_string(),
        };
        let res = self.send_raw(&cmd).await?;
        let ai_frames = self.state.read().await.ai_inspected_frames.clone();
        let mut frames = Vec::new();
        if let Some(list) = res.get("stack").and_then(|v| v.as_list()) {
            for item in list {
                let fv = match item {
                    MiListItem::Result(_, v) | MiListItem::Value(v) => v,
                };
                let level = fv
                    .get_str("level")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(frames.len());
                frames.push(parse_frame_tuple(fv, ai_frames.contains(&level)));
            }
        }
        Ok(frames)
    }

    pub async fn select_frame(&self, level: usize, by_ai: bool) -> Result<(), GdbError> {
        self.send_raw(&format!("-stack-select-frame {level}")).await?;
        let locals = self.query_locals().await.unwrap_or_default();
        let mut st = self.state.write().await;
        if by_ai {
            st.ai_inspected_frames.insert(level);
            for f in &mut st.frames {
                if f.level == level {
                    f.ai_inspected = true;
                }
            }
        }
        if !by_ai || st.follow_ai {
            if let Some(idx) = st.frames.iter().position(|f| f.level == level) {
                st.selected_frame_idx = idx;
                let frame_clone = st.frames[idx].clone();
                st.current_pc_addr = Some(frame_clone.addr.clone());
                st.current_pc_line = frame_clone.line;
                if let Some(path) = frame_clone.source_path() {
                    st.focus_location(Some(path.to_string()), frame_clone.line);
                }
            }
        }
        st.update_locals(locals);
        st.notify_ui();
        Ok(())
    }

    pub async fn query_locals(&self) -> Result<Vec<Variable>, GdbError> {
        let res = self
            .send_raw("-stack-list-variables --simple-values")
            .await?;
        let mut vars = Vec::new();
        if let Some(list) = res.get("variables").and_then(|v| v.as_list()) {
            for item in list {
                let v = match item {
                    MiListItem::Value(v) | MiListItem::Result(_, v) => v,
                };
                let name = v.get_str("name").unwrap_or("?").to_string();
                let value = v.get_str("value").unwrap_or("<unavailable>").to_string();
                let var_type = v.get_str("type").map(|s| s.to_string());
                vars.push(Variable {
                    name,
                    value,
                    var_type,
                    changed: false,
                });
            }
        }
        Ok(vars)
    }

    pub async fn eval_expr(&self, expr: &str) -> Result<String, GdbError> {
        let res = self
            .send_raw(&format!(
                "-data-evaluate-expression {}",
                escape_mi_string(expr)
            ))
            .await?;
        Ok(res.get_str("value").unwrap_or("").to_string())
    }

    pub async fn read_memory(&self, addr: &str, len: usize) -> Result<MemoryDump, GdbError> {
        let clamped_len = len.clamp(1, 4096);
        let res = self
            .send_raw(&format!(
                "-data-read-memory-bytes {} {clamped_len}",
                escape_mi_string(addr)
            ))
            .await?;
        let mem_list = res
            .get("memory")
            .and_then(|v| v.as_list())
            .ok_or_else(|| GdbError::ParseError("missing memory array".into()))?;
        let first = mem_list
            .first()
            .ok_or_else(|| GdbError::ParseError("empty memory array".into()))?;
        let tuple = match first {
            MiListItem::Value(v) | MiListItem::Result(_, v) => v,
        };
        let begin_str = tuple.get_str("begin").unwrap_or("0x0");
        let start_addr =
            u64::from_str_radix(begin_str.trim_start_matches("0x"), 16).unwrap_or(0);
        let hex_contents = tuple.get_str("contents").unwrap_or("");
        let bytes = decode_hex_bytes(hex_contents);
        let formatted = format_hex_dump(start_addr, &bytes);
        Ok(MemoryDump {
            addr_expr: addr.to_string(),
            start_addr,
            bytes,
            formatted,
        })
    }

    pub async fn write_memory(&self, addr: &str, hex_bytes: &str) -> Result<(), GdbError> {
        let clean: String = hex_bytes
            .trim()
            .trim_start_matches("0x")
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .collect();
        if clean.is_empty() || !clean.len().is_multiple_of(2) {
            return Err(GdbError::MiError(
                "hex_bytes must contain an even number of hex digits".into(),
            ));
        }
        self.send_raw(&format!(
            "-data-write-memory-bytes {} {}",
            escape_mi_string(addr),
            escape_mi_string(&clean)
        ))
        .await?;
        Ok(())
    }

    pub async fn list_registers(&self) -> Result<Vec<Register>, GdbError> {
        let names = self.reg_names.read().await.clone();
        let res = self.send_raw("-data-list-register-values x").await?;
        let mut regs = Vec::new();
        if let Some(list) = res.get("register-values").and_then(|v| v.as_list()) {
            for item in list {
                let v = match item {
                    MiListItem::Value(v) | MiListItem::Result(_, v) => v,
                };
                let number = v
                    .get_str("number")
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(0);
                let name = names
                    .get(number)
                    .cloned()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("r{number}"));
                let value = v.get_str("value").unwrap_or("").to_string();
                // Keep general-purpose & common architectural registers crisp (skip huge empty/xmm unless small)
                if !name.is_empty() && !value.starts_with('{') {
                    regs.push(Register {
                        number,
                        name,
                        value,
                        changed: false,
                    });
                }
            }
        }
        Ok(regs)
    }

    pub async fn disassemble_around_pc(&self, pc_addr: Option<&str>) -> Result<Vec<DisasmLine>, GdbError> {
        // Try $pc-32 .. $pc+64 first; fallback to $pc .. $pc+64
        let res = match self
            .send_raw("-data-disassemble -s \"$pc - 32\" -e \"$pc + 64\" -- 0")
            .await
        {
            Ok(r) => r,
            Err(_) => {
                self.send_raw("-data-disassemble -s \"$pc\" -e \"$pc + 64\" -- 0")
                    .await?
            }
        };
        let norm_pc = pc_addr.map(|p| {
            u64::from_str_radix(p.trim_start_matches("0x"), 16).ok()
        });
        let mut lines = Vec::new();
        if let Some(list) = res.get("asm_insns").and_then(|v| v.as_list()) {
            for item in list {
                let v = match item {
                    MiListItem::Value(v) | MiListItem::Result(_, v) => v,
                };
                let addr = v.get_str("address").unwrap_or("0x0").to_string();
                let func_name = v.get_str("func-name").map(|s| s.to_string());
                let offset = v.get_str("offset").map(|s| s.to_string());
                let inst = v.get_str("inst").unwrap_or("").to_string();
                let addr_num = u64::from_str_radix(addr.trim_start_matches("0x"), 16).ok();
                let is_current = matches!((norm_pc, addr_num), (Some(Some(a)), Some(b)) if a == b);
                lines.push(DisasmLine {
                    addr,
                    func_name,
                    offset,
                    inst,
                    is_current,
                });
            }
        }
        Ok(lines)
    }

    pub async fn console_command(&self, cmd: &str) -> Result<MiResult, GdbError> {
        let trimmed = cmd.trim();
        if trimmed.starts_with('-') {
            self.send_raw(trimmed).await
        } else {
            self.send_raw(&format!(
                "-interpreter-exec console {}",
                escape_mi_string(trimmed)
            ))
            .await
        }
    }

    pub async fn refresh_breakpoints(&self) {
        if let Ok(res) = self.send_raw("-break-list").await {
            let ai_ids = self.state.read().await.ai_breakpoint_ids.clone();
            let mut bps = Vec::new();
            if let Some(body) = res
                .get("BreakpointTable")
                .and_then(|t| t.get("body"))
                .and_then(|b| b.as_list())
            {
                for item in body {
                    let v = match item {
                        MiListItem::Result(_, v) | MiListItem::Value(v) => v,
                    };
                    let id_hint = v
                        .get_str("number")
                        .and_then(|s| s.split('.').next())
                        .and_then(|s| s.parse::<usize>().ok());
                    let owner = match id_hint {
                        Some(id) if ai_ids.contains(&id) => Owner::Ai,
                        _ => Owner::User,
                    };
                    if let Some(bp) = parse_breakpoint_tuple(v, owner) {
                        bps.push(bp);
                    }
                }
            }
            let mut st = self.state.write().await;
            st.breakpoints = bps;
            if st.selected_bp_idx >= st.filtered_breakpoints(false).len() {
                st.selected_bp_idx = st.filtered_breakpoints(false).len().saturating_sub(1);
            }
            st.notify_ui();
        }
    }

    pub async fn refresh_watches(&self) {
        let exprs: Vec<String> = {
            let st = self.state.read().await;
            st.watches.iter().map(|w| w.expr.clone()).collect()
        };
        for (idx, expr) in exprs.iter().enumerate() {
            let val = match self.eval_expr(expr).await {
                Ok(v) => v,
                Err(e) => format!("<err: {e}>"),
            };
            let mut st = self.state.write().await;
            st.update_watch_value(idx, val);
        }
        self.state.read().await.notify_ui();
    }

    pub async fn refresh_all_on_stop(&self) {
        // 1. Frames
        let frames = self.list_frames(Some(64)).await.unwrap_or_default();

        // 2. Threads
        let mut threads = Vec::new();
        if let Ok(res) = self.send_raw("-thread-info").await {
            let current_tid = res.get_str("current-thread-id").map(|s| s.to_string());
            if let Some(list) = res.get("threads").and_then(|v| v.as_list()) {
                for item in list {
                    let v = match item {
                        MiListItem::Value(v) | MiListItem::Result(_, v) => v,
                    };
                    let id = v.get_str("id").unwrap_or("?").to_string();
                    let target_id = v.get_str("target-id").unwrap_or("").to_string();
                    let name = v.get_str("name").map(|s| s.to_string());
                    let state = v.get_str("state").unwrap_or("").to_string();
                    let frame = v.get("frame");
                    let func = frame.and_then(|f| f.get_str("func")).map(|s| s.to_string());
                    let file = frame.and_then(|f| f.get_str("file")).map(|s| s.to_string());
                    let line = frame
                        .and_then(|f| f.get_str("line"))
                        .and_then(|s| s.parse().ok());
                    let is_current = current_tid.as_deref() == Some(id.as_str());
                    threads.push(ThreadInfo {
                        id,
                        target_id,
                        name,
                        state,
                        func,
                        file,
                        line,
                        is_current,
                    });
                }
            }
        }

        // 3. Locals
        let locals = self.query_locals().await.unwrap_or_default();

        // 4. Registers
        let regs = self.list_registers().await.unwrap_or_default();

        // 5. Update core state & check whether source file exists
        let (need_disasm, pc_addr) = {
            let mut st = self.state.write().await;
            st.frames = frames;
            st.threads = threads;
            st.selected_frame_idx = 0;
            st.update_locals(locals);
            st.update_registers(regs);

            let top_frame = st.frames.first().cloned();
            if let Some(f) = top_frame {
                st.current_pc_addr = Some(f.addr.clone());
                st.current_pc_line = f.line;
                let has_source = f
                    .source_path()
                    .is_some_and(|p| Path::new(p).exists());
                if has_source {
                    if let Some(p) = f.source_path() {
                        st.focus_location(Some(p.to_string()), f.line);
                    }
                    st.disassembly.clear();
                    (false, Some(f.addr))
                } else {
                    st.current_source_path = None;
                    (true, Some(f.addr))
                }
            } else {
                (true, st.current_pc_addr.clone())
            }
        };

        // 6. Disassembly fallback when source unavailable
        if need_disasm {
            if let Ok(disasm) = self.disassemble_around_pc(pc_addr.as_deref()).await {
                let mut st = self.state.write().await;
                st.disassembly = disasm;
            }
        }

        // 7. Breakpoints & Watches
        self.refresh_breakpoints().await;
        self.refresh_watches().await;
        self.state.read().await.notify_ui();
    }

    pub async fn shutdown(&self) {
        if self.remote.is_some() {
            // Detach cleanly so quitting lazy-gdb leaves QEMU / remote stub running
            let _ = tokio::time::timeout(Duration::from_millis(500), self.send_raw("-target-detach"))
                .await;
        }
        let _ = tokio::time::timeout(Duration::from_millis(500), self.send_raw("-gdb-exit")).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_result_with_nested_tuples_and_lists() {
        let line = r#"42^done,stack=[frame={level="0",addr="0x00005555555551a4",func="parse_frame",file="parser.c",fullname="/home/u/parser.c",line="114"},frame={level="1",addr="0x0000555555555210",func="main",file="parser.c",line="48"}]"#;
        let rec = parse_mi_line(line);
        match rec {
            MiRecord::Result {
                token,
                class,
                results,
            } => {
                assert_eq!(token, Some(42));
                assert_eq!(class, "done");
                let stack = find_field(&results, "stack").unwrap().as_list().unwrap();
                assert_eq!(stack.len(), 2);
                match &stack[0] {
                    MiListItem::Result(k, v) => {
                        assert_eq!(k, "frame");
                        assert_eq!(v.get_str("func"), Some("parse_frame"));
                        assert_eq!(v.get_str("line"), Some("114"));
                    }
                    _ => panic!("expected frame result"),
                }
            }
            _ => panic!("expected Result record"),
        }
    }

    #[test]
    fn test_parse_c_string_escapes_and_console_stream() {
        let line = r#"~"[recv] pkt #49: \"size=2\"\n""#;
        let rec = parse_mi_line(line);
        assert_eq!(
            rec,
            MiRecord::ConsoleStream("[recv] pkt #49: \"size=2\"\n".to_string())
        );
    }

    #[test]
    fn test_parse_stopped_async_event() {
        let line = r#"*stopped,reason="signal-received",signal-name="SIGSEGV",signal-meaning="Segmentation fault",frame={addr="0x7ffff7a1",func="__memmove_avx_unaligned",args=[]},thread-id="1",stopped-threads="all""#;
        let rec = parse_mi_line(line);
        match rec {
            MiRecord::ExecAsync { class, results, .. } => {
                assert_eq!(class, "stopped");
                assert_eq!(find_str(&results, "signal-name"), Some("SIGSEGV"));
                let frame = find_field(&results, "frame").unwrap();
                assert_eq!(frame.get_str("func"), Some("__memmove_avx_unaligned"));
            }
            _ => panic!("expected ExecAsync"),
        }
    }

    #[test]
    fn test_parse_error_record() {
        let line = r#"7^error,msg="No symbol \"foo\" in current context.""#;
        let rec = parse_mi_line(line);
        match rec {
            MiRecord::Result {
                token,
                class,
                results,
            } => {
                assert_eq!(token, Some(7));
                assert_eq!(class, "error");
                assert_eq!(
                    find_str(&results, "msg"),
                    Some("No symbol \"foo\" in current context.")
                );
            }
            _ => panic!("expected error Result"),
        }
    }

    #[test]
    fn test_format_hex_dump() {
        let dump = format_hex_dump(0x1000, b"Hello, GDB!\x00\x01\x02\x03\x04");
        assert!(dump.contains("0000000000001000"));
        assert!(dump.contains("48 65 6c 6c 6f"));
        assert!(dump.contains("|Hello, GDB!.....|"));
    }
}
