use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use ratatui::Frame;

use crate::state::{AppState, Panel, PendingApproval};

#[derive(Debug, Clone)]
pub enum ModalState {
    WatchInput { input: String },
    BreakpointInput { input: String },
    RawGdbCommand { input: String },
    FilterInput { panel: Panel, input: String },
    Help { scroll: u16 },
}

pub fn centered_rect_fixed(width: u16, height: u16, area: Rect) -> Rect {
    let w = width.min(area.width.saturating_sub(2)).max(10);
    let h = height.min(area.height.saturating_sub(2)).max(5);
    let x = area.x + area.width.saturating_sub(w) / 2;
    let y = area.y + area.height.saturating_sub(h) / 2;
    Rect::new(x, y, w, h)
}

pub fn centered_rect_percent(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(area);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vertical[1])[1]
}

pub fn render_active_modal(frame: &mut Frame, state: &AppState) {
    // Human-gated MCP approval modal always takes highest priority
    if let Some(approval) = state.approval_queue.front() {
        render_approval_modal(frame, approval, state.approval_queue.len());
        return;
    }

    if let Some(modal) = &state.modal {
        match modal {
            ModalState::WatchInput { input } => {
                render_input_modal(
                    frame,
                    "Add Watch Expression",
                    "Expression (e.g. hdr->size, *pkt): ",
                    input,
                    "Enter to add  |  Esc to cancel",
                    Color::Yellow,
                );
            }
            ModalState::BreakpointInput { input } => {
                render_input_modal(
                    frame,
                    "Add Breakpoint",
                    "Location (file:line or func, optional ' if <cond>'): ",
                    input,
                    "Enter to insert  |  Esc to cancel",
                    Color::Red,
                );
            }
            ModalState::RawGdbCommand { input } => {
                render_input_modal(
                    frame,
                    "Raw GDB Command (:) ",
                    "(gdb) ",
                    input,
                    "Prefix with '-' for raw MI3  |  Enter to run  |  Esc to cancel",
                    Color::Cyan,
                );
            }
            ModalState::FilterInput { panel, input } => {
                render_input_modal(
                    frame,
                    &format!("Filter Panel [{}]", panel.number()),
                    "/ ",
                    input,
                    "Enter to apply  |  Empty + Enter to clear  |  Esc to cancel",
                    Color::Green,
                );
            }
            ModalState::Help { scroll } => {
                render_help_modal(frame, *scroll);
            }
        }
    }
}

fn render_approval_modal(frame: &mut Frame, approval: &PendingApproval, queue_len: usize) {
    let detail_lines = approval.details.len() as u16;
    let height = (detail_lines + 7).clamp(8, 18);
    let width = 62u16;
    let popup = centered_rect_fixed(width, height, frame.area());

    frame.render_widget(Clear, popup);

    let title = if queue_len > 1 {
        format!(" Confirm MCP Tool Call from agy (1/{queue_len}) ")
    } else {
        " Confirm MCP Tool Call from agy ".to_string()
    };

    let mut lines = Vec::new();
    lines.push(Line::from(vec![
        Span::styled(
            "Tool:   ",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            approval.tool.clone(),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
    ]));

    for (k, v) in &approval.details {
        lines.push(Line::from(vec![
            Span::styled(format!("{k:<8}"), Style::default().fg(Color::Gray)),
            Span::styled(v.clone(), Style::default().fg(Color::White)),
        ]));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled(
            "[y] Approve",
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("     "),
        Span::styled(
            "[n] Deny",
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        ),
    ]));

    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        );

    let paragraph = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: false });
    frame.render_widget(paragraph, popup);
}

fn render_input_modal(
    frame: &mut Frame,
    title: &str,
    prompt: &str,
    input: &str,
    hint: &str,
    accent: Color,
) {
    let popup = centered_rect_fixed(68, 6, frame.area());
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .title(format!(" {title} "))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(accent).add_modifier(Modifier::BOLD));

    let lines = vec![
        Line::from(vec![
            Span::styled(prompt, Style::default().fg(accent)),
            Span::styled(
                format!("{input}_"),
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(hint, Style::default().fg(Color::DarkGray))),
    ];

    let p = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: false });
    frame.render_widget(p, popup);
}

fn render_help_modal(frame: &mut Frame, scroll: u16) {
    let popup = centered_rect_percent(72, 78, frame.area());
    frame.render_widget(Clear, popup);

    let rows = [
        ("1-5 / Tab", "Focus & expand sidebar panel [1]-[5] / cycle panels"),
        ("[ / ]", "Switch sub-tabs inside active sidebar panel"),
        ("Enter", "Toggle focus into Right Main Pane [0] line-cursor mode"),
        ("+ / _", "Cycle pane expansion (normal / half / fullscreen)"),
        ("j / k / ↑ / ↓", "Move selection in active list or source line cursor"),
        ("r", "Start or restart target (-exec-run)"),
        ("n / s / f / c", "Step over (next) / step into / finish / continue"),
        ("Esc", "Interrupt GDB (-exec-interrupt) & reclaim BATON: USER"),
        ("F", "Toggle Follow-AI auto-tracking in source pane"),
        ("b", "Toggle breakpoint on $pc / cursor line (or open prompt)"),
        ("w", "Open modal to add a watch expression"),
        ("Space / d", "Toggle enable/pin or delete Watch / Breakpoint"),
        ("o", "Toggle bottom sub-pane (Target PTY / GDB Console)"),
        (":", "Open modal prompt for raw GDB / MI3 command"),
        ("/", "Filter items in active sidebar panel"),
        ("?", "Toggle this keybinding cheatsheet"),
        ("q", "Quit lazy-gdb cleanly"),
    ];

    let mut lines = Vec::new();
    lines.push(Line::from(Span::styled(
        "lazy-gdb Keybindings  (j/k to scroll, ? or Esc to close)",
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(""));

    for (key, desc) in rows {
        lines.push(Line::from(vec![
            Span::styled(
                format!("  {key:<16}"),
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(desc, Style::default().fg(Color::White)),
        ]));
    }

    let block = Block::default()
        .title(" Keybinding Cheatsheet (?) ")
        .title_alignment(Alignment::Center)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan));

    let p = Paragraph::new(lines)
        .block(block)
        .scroll((scroll, 0))
        .wrap(Wrap { trim: false });
    frame.render_widget(p, popup);
}
