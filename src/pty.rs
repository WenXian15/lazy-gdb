use std::io::Read;

use anyhow::{anyhow, Result};
use portable_pty::{native_pty_system, MasterPty, PtySize, SlavePty};
use tokio::sync::mpsc;

use crate::state::SharedState;

#[derive(Debug)]
enum PtyEvent {
    Append(String),
    NewLine,
}

/// Owns the master & slave PTY handles so the slave `/dev/pts/X` stays valid across
/// multiple `-exec-run` invocations in GDB.
pub struct PtyHandle {
    pub slave_path: String,
    _master: Box<dyn MasterPty + Send>,
    _slave: Box<dyn SlavePty + Send>,
}

/// Strip ANSI CSI / OSC escape sequences and non-printable control characters
/// so inferior output can never corrupt the Ratatui screen.
pub fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    // CSI sequence: ESC [ ... final_byte (0x40..=0x7E)
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    // OSC sequence: ESC ] ... BEL or ESC \
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
        } else if ch == '\t' {
            out.push_str("    ");
        } else if ch == '\r' {
            // ignore CR in CRLF
        } else if ch.is_control() {
            // drop other raw control characters
        } else {
            out.push(ch);
        }
    }
    out
}

impl PtyHandle {
    pub fn spawn(state: SharedState) -> Result<Self> {
        let pty_system = native_pty_system();
        let pair = pty_system.openpty(PtySize {
            rows: 24,
            cols: 120,
            pixel_width: 0,
            pixel_height: 0,
        })?;

        let slave_path = pair
            .master
            .tty_name()
            .ok_or_else(|| anyhow!("failed to determine PTY slave tty_name"))?
            .to_string_lossy()
            .into_owned();

        let mut reader = pair.master.try_clone_reader()?;
        let (tx, mut rx) = mpsc::unbounded_channel::<PtyEvent>();

        // Blocking reader thread draining master PTY bytes into the async channel
        std::thread::Builder::new()
            .name("lazy-gdb-pty-reader".to_string())
            .spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let chunk = String::from_utf8_lossy(&buf[..n]);
                            let mut parts = chunk.split('\n').peekable();
                            while let Some(part) = parts.next() {
                                let cleaned = sanitize_terminal_text(part);
                                if !cleaned.is_empty()
                                    && tx.send(PtyEvent::Append(cleaned)).is_err()
                                {
                                    return;
                                }
                                if parts.peek().is_some()
                                    && tx.send(PtyEvent::NewLine).is_err()
                                {
                                    return;
                                }
                            }
                        }
                        Err(e) => {
                            if e.kind() == std::io::ErrorKind::Interrupted {
                                continue;
                            }
                            // On Linux, EIO can occur temporarily if no slave is open;
                            // since we keep `_slave` open, any other error indicates shutdown.
                            break;
                        }
                    }
                }
            })?;

        // Async task feeding parsed PTY lines into AppState::pty_lines
        tokio::spawn(async move {
            let mut open_line = false;
            while let Some(ev) = rx.recv().await {
                let mut st = state.write().await;
                match ev {
                    PtyEvent::Append(text) => {
                        if open_line {
                            if let Some(last) = st.pty_lines.back_mut() {
                                last.push_str(&text);
                            } else {
                                st.push_pty_line(text);
                            }
                        } else {
                            st.push_pty_line(text);
                            open_line = true;
                        }
                        st.notify_ui();
                    }
                    PtyEvent::NewLine => {
                        if !open_line {
                            st.push_pty_line(String::new());
                        }
                        open_line = false;
                        st.notify_ui();
                    }
                }
            }
        });

        Ok(Self {
            slave_path,
            _master: pair.master,
            _slave: pair.slave,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sanitize_terminal_text_strips_ansi() {
        let raw = "\x1b[31m[recv]\x1b[0m pkt #49:\tsize=2\r";
        assert_eq!(sanitize_terminal_text(raw), "[recv] pkt #49:    size=2");
    }
}
