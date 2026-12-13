use std::path::Path;

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph, Wrap};
use ratatui::Frame;

use crate::modal::render_active_modal;
use crate::state::{
    files_match, AiTab, AppState, BottomTab, BreakpointsTab, HypothesisStatus, LocalsTab, Owner,
    PaneExpansion, Panel, ThreadsFramesTab,
};

fn active_accent(state: &AppState) -> Color {
    if state.baton.is_ai() {
        Color::Cyan
    } else {
        Color::Green
    }
}

fn panel_block<'a>(title: String, focused: bool, state: &AppState) -> Block<'a> {
    if focused {
        Block::default()
            .title(title)
            .borders(Borders::ALL)
            .border_type(BorderType::Double)
            .border_style(
                Style::default()
                    .fg(active_accent(state))
                    .add_modifier(Modifier::BOLD),
            )
    } else {
        Block::default()
            .title(title)
            .borders(Borders::ALL)
            .border_type(BorderType::Plain)
            .border_style(Style::default().fg(Color::DarkGray))
    }
}

fn format_tabs(tabs: &[(&str, bool)]) -> String {
    tabs.iter()
        .map(|(name, active)| {
            if *active {
                format!("[{name}]")
            } else {
                (*name).to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("─")
}

pub fn render(frame: &mut Frame, state: &AppState) {
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(10), Constraint::Length(1)])
        .split(frame.area());

    let main_area = root[0];
    let footer_area = root[1];

    // Asymmetric 2-column split (normal 35/65, half 50/50, full 0/100 or 100/0)
    match state.expansion {
        PaneExpansion::Normal => {
            let cols = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(35), Constraint::Percentage(65)])
                .split(main_area);
            render_left_sidebar(frame, state, cols[0]);
            render_right_pane(frame, state, cols[1]);
        }
        PaneExpansion::Half => {
            let cols = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
                .split(main_area);
            render_left_sidebar(frame, state, cols[0]);
            render_right_pane(frame, state, cols[1]);
        }
        PaneExpansion::Full => {
            if state.focus_right_pane {
                render_right_pane(frame, state, main_area);
            } else {
                render_left_sidebar(frame, state, main_area);
            }
        }
    }

    render_footer(frame, state, footer_area);
    render_active_modal(frame, state);
}

fn render_left_sidebar(frame: &mut Frame, state: &AppState, area: Rect) {
    let constraints: Vec<Constraint> = Panel::ALL
        .iter()
        .map(|p| {
            if *p == state.active_panel {
                Constraint::Min(8)
            } else {
                Constraint::Length(3)
            }
        })
        .collect();

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(area);

    render_panel_session(frame, state, rows[0]);
    render_panel_threads_frames(frame, state, rows[1]);
    render_panel_locals(frame, state, rows[2]);
    render_panel_breakpoints(frame, state, rows[3]);
    render_panel_ai(frame, state, rows[4]);
}

fn render_panel_session(frame: &mut Frame, state: &AppState, area: Rect) {
    let expanded = state.active_panel == Panel::Session;
    let focused = expanded && !state.focus_right_pane;
    let block = panel_block(" [1] Session & Baton ".to_string(), focused, state);

    let pid_part = state
        .pid
        .map(|p| format!(" ({p})"))
        .or_else(|| {
            state
                .remote
                .as_ref()
                .map(|r| format!(" ({})", r.addr))
        })
        .unwrap_or_default();
    let status = state.exec_state.short_label();
    let status_color = match &state.exec_state {
        crate::state::ExecState::Running => Color::Green,
        crate::state::ExecState::Stopped(info) if info.signal_name.is_some() => Color::Red,
        crate::state::ExecState::Stopped(_) => Color::Yellow,
        crate::state::ExecState::Exited(_) => Color::DarkGray,
        crate::state::ExecState::NotStarted => Color::Gray,
    };

    let lines = if !expanded {
        vec![Line::from(vec![
            Span::styled(
                format!("{}{}", state.binary_name(), pid_part),
                Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
            ),
            Span::raw(" • "),
            Span::styled(status, Style::default().fg(status_color).add_modifier(Modifier::BOLD)),
        ])]
    } else {
        let mut l = vec![
            Line::from(vec![
                Span::styled("Target: ", Style::default().fg(Color::Gray)),
                Span::styled(
                    format!("{}{}", state.binary_name(), pid_part),
                    Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled("State:  ", Style::default().fg(Color::Gray)),
                Span::styled(status, Style::default().fg(status_color).add_modifier(Modifier::BOLD)),
            ]),
        ];
        if let Some(ref r) = state.remote {
            l.push(Line::from(vec![
                Span::styled("Remote: ", Style::default().fg(Color::Gray)),
                Span::styled(
                    format!("{} {}", r.mode_str(), r.addr),
                    Style::default().fg(Color::Magenta).add_modifier(Modifier::BOLD),
                ),
            ]));
        }
        l.extend([
            Line::from(vec![
                Span::styled("Baton:  ", Style::default().fg(Color::Gray)),
                Span::styled(
                    state.baton.badge_text(),
                    Style::default()
                        .fg(active_accent(state))
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled("MCP:    ", Style::default().fg(Color::Gray)),
                Span::styled(
                    format!("http://{}/mcp", state.mcp_addr),
                    Style::default().fg(Color::Cyan),
                ),
            ]),
            Line::from(vec![
                Span::styled("Follow: ", Style::default().fg(Color::Gray)),
                Span::styled(
                    if state.follow_ai { "ON" } else { "OFF" },
                    Style::default().fg(if state.follow_ai { Color::Green } else { Color::DarkGray }),
                ),
            ]),
        ]);
        let goal = if state.baton.is_ai() {
            state.baton.summary()
        } else if !state.last_ai_goal.is_empty() {
            format!("Last agy: {}", state.last_ai_goal)
        } else {
            "agy idle — awaiting MCP calls".to_string()
        };
        l.push(Line::from(vec![
            Span::styled("AI:     ", Style::default().fg(Color::Cyan)),
            Span::styled(goal, Style::default().fg(Color::White)),
        ]));
        l
    };

    frame.render_widget(Paragraph::new(lines).block(block), area);
}

fn render_panel_threads_frames(frame: &mut Frame, state: &AppState, area: Rect) {
    let expanded = state.active_panel == Panel::ThreadsFrames;
    let focused = expanded && !state.focus_right_pane;

    let title = if expanded {
        let tabs = format_tabs(&[
            ("Frames", state.threads_frames_tab == ThreadsFramesTab::Frames),
            ("Threads", state.threads_frames_tab == ThreadsFramesTab::Threads),
        ]);
        let filter = state
            .panel_filters
            .get(&Panel::ThreadsFrames)
            .filter(|f| !f.is_empty())
            .map(|f| format!(" /{f}"))
            .unwrap_or_default();
        format!(" [2] {tabs}{filter} ")
    } else {
        " [2] Threads & Frames ".to_string()
    };
    let block = panel_block(title, focused, state);

    if !expanded {
        let summary = if let Some(f) = state.frames.get(state.selected_frame_idx).or_else(|| state.frames.first()) {
            let line_part = f.line.map(|l| format!(" :{l}")).unwrap_or_default();
            let ai_part = if f.ai_inspected { " [AI]" } else { "" };
            Line::from(vec![
                Span::styled("> ", Style::default().fg(Color::Green)),
                Span::styled(format!("#{} {}{}", f.level, f.func, line_part), Style::default().fg(Color::White)),
                Span::styled(ai_part, Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
            ])
        } else {
            Line::from(Span::styled("No active frames", Style::default().fg(Color::DarkGray)))
        };
        frame.render_widget(Paragraph::new(vec![summary]).block(block), area);
        return;
    }

    let filter = state
        .panel_filters
        .get(&Panel::ThreadsFrames)
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let inner_height = area.height.saturating_sub(2) as usize;

    let lines: Vec<Line> = match state.threads_frames_tab {
        ThreadsFramesTab::Frames => {
            let filtered: Vec<(usize, &crate::state::StackFrame)> = state
                .frames
                .iter()
                .enumerate()
                .filter(|(_, f)| {
                    filter.is_empty()
                        || f.func.to_ascii_lowercase().contains(&filter)
                        || f.display_file()
                            .unwrap_or("")
                            .to_ascii_lowercase()
                            .contains(&filter)
                })
                .collect();
            if filtered.is_empty() {
                vec![Line::from(Span::styled(
                    "No stack frames",
                    Style::default().fg(Color::DarkGray),
                ))]
            } else {
                let start = scroll_start(state.selected_frame_idx, filtered.len(), inner_height);
                filtered
                    .into_iter()
                    .skip(start)
                    .take(inner_height.max(1))
                    .map(|(orig_idx, f)| {
                        let is_sel = orig_idx == state.selected_frame_idx;
                        let prefix = if is_sel { "> " } else { "  " };
                        let line_part = f.line.map(|l| format!(":{l}")).unwrap_or_default();
                        let row_style = if is_sel {
                            Style::default().fg(Color::Black).bg(active_accent(state))
                        } else {
                            Style::default().fg(Color::White)
                        };
                        let mut spans = vec![Span::styled(
                            format!("{prefix}#{} {}{}", f.level, f.func, line_part),
                            row_style,
                        )];
                        if f.ai_inspected {
                            spans.push(Span::styled(
                                " [AI]",
                                if is_sel {
                                    row_style.add_modifier(Modifier::BOLD)
                                } else {
                                    Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)
                                },
                            ));
                        }
                        Line::from(spans)
                    })
                    .collect()
            }
        }
        ThreadsFramesTab::Threads => {
            if state.threads.is_empty() {
                vec![Line::from(Span::styled(
                    "No threads",
                    Style::default().fg(Color::DarkGray),
                ))]
            } else {
                let start = scroll_start(state.selected_thread_idx, state.threads.len(), inner_height);
                state
                    .threads
                    .iter()
                    .enumerate()
                    .skip(start)
                    .take(inner_height.max(1))
                    .map(|(idx, t)| {
                        let is_sel = idx == state.selected_thread_idx;
                        let cur = if t.is_current { "*" } else { " " };
                        let func = t.func.as_deref().unwrap_or("??");
                        let style = if is_sel {
                            Style::default().fg(Color::Black).bg(active_accent(state))
                        } else {
                            Style::default().fg(Color::White)
                        };
                        Line::from(Span::styled(
                            format!("{cur} T{} {} ({})", t.id, func, t.state),
                            style,
                        ))
                    })
                    .collect()
            }
        }
    };

    frame.render_widget(Paragraph::new(lines).block(block), area);
}

fn render_panel_locals(frame: &mut Frame, state: &AppState, area: Rect) {
    let expanded = state.active_panel == Panel::LocalsWatchesRegs;
    let focused = expanded && !state.focus_right_pane;

    let title = if expanded {
        let tabs = format_tabs(&[
            ("Locals", state.locals_tab == LocalsTab::Locals),
            ("Watches", state.locals_tab == LocalsTab::Watches),
            ("Regs", state.locals_tab == LocalsTab::Registers),
        ]);
        let filter = state
            .panel_filters
            .get(&Panel::LocalsWatchesRegs)
            .filter(|f| !f.is_empty())
            .map(|f| format!(" /{f}"))
            .unwrap_or_default();
        format!(" [3] {tabs}{filter} ")
    } else {
        " [3] Locals─Watches─Regs ".to_string()
    };
    let block = panel_block(title, focused, state);

    if !expanded {
        let changed_count = state.locals.iter().filter(|v| v.changed).count();
        let text = if changed_count > 0 {
            format!(
                "{} locals ({} changed) • {} watches",
                state.locals.len(),
                changed_count,
                state.watches.len()
            )
        } else {
            format!("{} locals • {} watches • {} regs", state.locals.len(), state.watches.len(), state.registers.len())
        };
        let color = if changed_count > 0 { Color::Yellow } else { Color::Gray };
        frame.render_widget(
            Paragraph::new(vec![Line::from(Span::styled(text, Style::default().fg(color)))])
                .block(block),
            area,
        );
        return;
    }

    let filter = state
        .panel_filters
        .get(&Panel::LocalsWatchesRegs)
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let inner_height = area.height.saturating_sub(2) as usize;

    let lines: Vec<Line> = match state.locals_tab {
        LocalsTab::Locals => {
            let mut rows: Vec<Line> = Vec::new();
            let filtered: Vec<(usize, &crate::state::Variable)> = state
                .locals
                .iter()
                .enumerate()
                .filter(|(_, v)| {
                    filter.is_empty()
                        || v.name.to_ascii_lowercase().contains(&filter)
                        || v.value.to_ascii_lowercase().contains(&filter)
                })
                .collect();

            if filtered.is_empty() && state.watches.is_empty() {
                rows.push(Line::from(Span::styled(
                    "No locals in current frame",
                    Style::default().fg(Color::DarkGray),
                )));
            } else {
                let start = scroll_start(state.selected_local_idx, filtered.len(), inner_height);
                for (orig_idx, v) in filtered.into_iter().skip(start).take(inner_height.max(1)) {
                    let is_sel = orig_idx == state.selected_local_idx;
                    let mark = if v.changed { "*" } else if is_sel { ">" } else { " " };
                    let style = if is_sel {
                        Style::default().fg(Color::Black).bg(active_accent(state))
                    } else if v.changed {
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(Color::White)
                    };
                    rows.push(Line::from(Span::styled(
                        format!("{mark} {:<10} = {}", v.name, v.value),
                        style,
                    )));
                }
                // Also display inline [AI] watches at bottom of Locals view if room remains
                for w in state.watches.iter().filter(|w| w.owner == Owner::Ai) {
                    if rows.len() >= inner_height {
                        break;
                    }
                    let val_style = if w.changed {
                        Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(Color::White)
                    };
                    rows.push(Line::from(vec![
                        Span::styled("[AI] ", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
                        Span::styled(format!("{} = {}", w.expr, w.value), val_style),
                    ]));
                }
            }
            rows
        }
        LocalsTab::Watches => {
            let filtered: Vec<(usize, &crate::state::WatchExpr)> = state
                .watches
                .iter()
                .enumerate()
                .filter(|(_, w)| {
                    filter.is_empty() || w.expr.to_ascii_lowercase().contains(&filter)
                })
                .collect();
            if filtered.is_empty() {
                vec![Line::from(Span::styled(
                    "Press 'w' to add a watch expression",
                    Style::default().fg(Color::DarkGray),
                ))]
            } else {
                let start = scroll_start(state.selected_watch_idx, filtered.len(), inner_height);
                filtered
                    .into_iter()
                    .skip(start)
                    .take(inner_height.max(1))
                    .map(|(orig_idx, w)| {
                        let is_sel = orig_idx == state.selected_watch_idx;
                        let mark = if w.changed { "*" } else if is_sel { ">" } else { " " };
                        let ai_tag = if w.owner == Owner::Ai {
                            if w.pinned { "[AI*] " } else { "[AI] " }
                        } else {
                            ""
                        };
                        let style = if is_sel {
                            Style::default().fg(Color::Black).bg(active_accent(state))
                        } else if w.changed {
                            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
                        } else {
                            Style::default().fg(Color::White)
                        };
                        Line::from(vec![
                            Span::styled(format!("{mark} "), style),
                            if !ai_tag.is_empty() && !is_sel {
                                Span::styled(
                                    ai_tag,
                                    Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
                                )
                            } else {
                                Span::styled(ai_tag, style)
                            },
                            Span::styled(format!("{} = {}", w.expr, w.value), style),
                        ])
                    })
                    .collect()
            }
        }
        LocalsTab::Registers => {
            let filtered: Vec<(usize, &crate::state::Register)> = state
                .registers
                .iter()
                .enumerate()
                .filter(|(_, r)| {
                    filter.is_empty() || r.name.to_ascii_lowercase().contains(&filter)
                })
                .collect();
            if filtered.is_empty() {
                vec![Line::from(Span::styled(
                    "No registers available (target not running)",
                    Style::default().fg(Color::DarkGray),
                ))]
            } else {
                let start = scroll_start(state.selected_reg_idx, filtered.len(), inner_height);
                filtered
                    .into_iter()
                    .skip(start)
                    .take(inner_height.max(1))
                    .map(|(orig_idx, r)| {
                        let is_sel = orig_idx == state.selected_reg_idx;
                        let mark = if r.changed { "*" } else if is_sel { ">" } else { " " };
                        let style = if is_sel {
                            Style::default().fg(Color::Black).bg(active_accent(state))
                        } else if r.changed {
                            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
                        } else {
                            Style::default().fg(Color::White)
                        };
                        Line::from(Span::styled(
                            format!("{mark} {:<6} = {}", r.name, r.value),
                            style,
                        ))
                    })
                    .collect()
            }
        }
    };

    frame.render_widget(Paragraph::new(lines).block(block), area);
}

fn render_panel_breakpoints(frame: &mut Frame, state: &AppState, area: Rect) {
    let expanded = state.active_panel == Panel::Breakpoints;
    let focused = expanded && !state.focus_right_pane;

    let title = if expanded {
        let tabs = format_tabs(&[
            ("Breakpoints", state.breakpoints_tab == BreakpointsTab::Breakpoints),
            ("Watchpoints", state.breakpoints_tab == BreakpointsTab::Watchpoints),
        ]);
        format!(" [4] {tabs} ")
    } else {
        " [4] Breakpoints ".to_string()
    };
    let block = panel_block(title, focused, state);

    if !expanded {
        if state.breakpoints.is_empty() {
            frame.render_widget(
                Paragraph::new(vec![Line::from(Span::styled(
                    "No breakpoints (press 'b')",
                    Style::default().fg(Color::DarkGray),
                ))])
                .block(block),
                area,
            );
            return;
        }
        let mut spans = Vec::new();
        for (i, bp) in state.breakpoints.iter().take(4).enumerate() {
            if i > 0 {
                spans.push(Span::raw("  "));
            }
            let (glyph, color) = bp_glyph(bp);
            spans.push(Span::styled(glyph, Style::default().fg(color)));
            spans.push(Span::styled(bp.short_location(), Style::default().fg(Color::White)));
        }
        frame.render_widget(Paragraph::new(vec![Line::from(spans)]).block(block), area);
        return;
    }

    let is_wp = state.breakpoints_tab == BreakpointsTab::Watchpoints;
    let list = state.filtered_breakpoints(is_wp);
    let sel_idx = if is_wp {
        state.selected_wp_idx
    } else {
        state.selected_bp_idx
    };
    let inner_height = area.height.saturating_sub(2) as usize;

    let lines: Vec<Line> = if list.is_empty() {
        vec![Line::from(Span::styled(
            if is_wp {
                "No watchpoints"
            } else {
                "No breakpoints (press 'b' to add)"
            },
            Style::default().fg(Color::DarkGray),
        ))]
    } else {
        let start = scroll_start(sel_idx, list.len(), inner_height);
        list.into_iter()
            .enumerate()
            .skip(start)
            .take(inner_height.max(1))
            .map(|(idx, bp)| {
                let is_sel = idx == sel_idx;
                let (glyph, color) = bp_glyph(bp);
                let cond = bp
                    .condition
                    .as_deref()
                    .map(|c| format!(" if {c}"))
                    .unwrap_or_default();
                let hits = if bp.times > 0 {
                    format!(" ({}x)", bp.times)
                } else {
                    String::new()
                };
                if is_sel {
                    Line::from(Span::styled(
                        format!("> {glyph}#{} {}{}{}", bp.id, bp.short_location(), cond, hits),
                        Style::default().fg(Color::Black).bg(active_accent(state)),
                    ))
                } else {
                    Line::from(vec![
                        Span::raw("  "),
                        Span::styled(glyph, Style::default().fg(color)),
                        Span::styled(
                            format!("#{} {}{}{}", bp.id, bp.short_location(), cond, hits),
                            if bp.enabled {
                                Style::default().fg(Color::White)
                            } else {
                                Style::default().fg(Color::DarkGray)
                            },
                        ),
                    ])
                }
            })
            .collect()
    };

    frame.render_widget(Paragraph::new(lines).block(block), area);
}

fn bp_glyph(bp: &crate::state::Breakpoint) -> (&'static str, Color) {
    match (bp.owner, bp.enabled) {
        (Owner::Ai, true) => ("◆[AI] ", Color::Cyan),
        (Owner::Ai, false) => ("◇[AI] ", Color::DarkGray),
        (Owner::User, true) => ("● ", Color::Red),
        (Owner::User, false) => ("○ ", Color::DarkGray),
    }
}

fn render_panel_ai(frame: &mut Frame, state: &AppState, area: Rect) {
    let expanded = state.active_panel == Panel::AiCoPilot;
    let focused = expanded && !state.focus_right_pane;

    let title = if expanded {
        let tabs = format_tabs(&[
            ("Agent Feed", state.ai_tab == AiTab::AgentFeed),
            ("Hypotheses", state.ai_tab == AiTab::Hypotheses),
            ("GDB/MCP Log", state.ai_tab == AiTab::ProtocolLog),
        ]);
        format!(" [5] {tabs} ")
    } else {
        " [5] AI Co-Pilot & Feed ".to_string()
    };
    let block = panel_block(title, focused, state);

    if !expanded {
        let text = format!(
            "{} hypotheses • {} MCP calls",
            state.hypotheses.len(),
            state.agent_feed.len()
        );
        frame.render_widget(
            Paragraph::new(vec![Line::from(Span::styled(text, Style::default().fg(Color::Cyan)))])
                .block(block),
            area,
        );
        return;
    }

    let inner_height = area.height.saturating_sub(2) as usize;
    let lines: Vec<Line> = match state.ai_tab {
        AiTab::AgentFeed => {
            if state.agent_feed.is_empty() {
                vec![Line::from(Span::styled(
                    "Waiting for MCP tool calls from agy...",
                    Style::default().fg(Color::DarkGray),
                ))]
            } else {
                let start = scroll_start(state.selected_feed_idx, state.agent_feed.len(), inner_height);
                state
                    .agent_feed
                    .iter()
                    .enumerate()
                    .skip(start)
                    .take(inner_height.max(1))
                    .map(|(idx, e)| {
                        let is_sel = idx == state.selected_feed_idx;
                        let style = if is_sel {
                            Style::default().fg(Color::Black).bg(active_accent(state))
                        } else if e.is_error {
                            Style::default().fg(Color::Red)
                        } else {
                            Style::default().fg(Color::White)
                        };
                        Line::from(Span::styled(
                            format!("{} {} -> {}", e.timestamp, e.tool, truncate(&e.result, 36)),
                            style,
                        ))
                    })
                    .collect()
            }
        }
        AiTab::Hypotheses => {
            if state.hypotheses.is_empty() {
                vec![Line::from(Span::styled(
                    "No hypotheses logged yet",
                    Style::default().fg(Color::DarkGray),
                ))]
            } else {
                let start = scroll_start(
                    state.selected_hypothesis_idx,
                    state.hypotheses.len(),
                    inner_height,
                );
                state
                    .hypotheses
                    .iter()
                    .enumerate()
                    .skip(start)
                    .take(inner_height.max(1))
                    .map(|(idx, h)| {
                        let is_sel = idx == state.selected_hypothesis_idx;
                        let tag_color = match h.status {
                            HypothesisStatus::Testing => Color::Yellow,
                            HypothesisStatus::RuledOut => Color::DarkGray,
                            HypothesisStatus::Confirmed => Color::Green,
                        };
                        if is_sel {
                            Line::from(Span::styled(
                                format!("> {} {}: {}", h.status.tag(), h.id, h.summary),
                                Style::default().fg(Color::Black).bg(active_accent(state)),
                            ))
                        } else {
                            Line::from(vec![
                                Span::styled(
                                    format!("{} ", h.status.tag()),
                                    Style::default().fg(tag_color).add_modifier(Modifier::BOLD),
                                ),
                                Span::styled(
                                    format!("{}: {}", h.id, h.summary),
                                    Style::default().fg(Color::White),
                                ),
                            ])
                        }
                    })
                    .collect()
            }
        }
        AiTab::ProtocolLog => {
            if state.protocol_log.is_empty() {
                vec![Line::from(Span::styled(
                    "No MI3/MCP log entries yet",
                    Style::default().fg(Color::DarkGray),
                ))]
            } else {
                let total = state.protocol_log.len();
                let start = total.saturating_sub(inner_height.max(1));
                state
                    .protocol_log
                    .iter()
                    .skip(start)
                    .map(|l| Line::from(Span::styled(l.clone(), Style::default().fg(Color::Gray))))
                    .collect()
            }
        }
    };

    frame.render_widget(Paragraph::new(lines).block(block), area);
}

fn render_right_pane(frame: &mut Frame, state: &AppState, area: Rect) {
    let splits = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(70), Constraint::Percentage(30)])
        .split(area);

    let top = splits[0];
    let bottom = splits[1];

    if state.focus_right_pane {
        render_source_or_disasm(frame, state, top);
    } else {
        match state.active_panel {
            Panel::Session | Panel::ThreadsFrames | Panel::Breakpoints => {
                render_source_or_disasm(frame, state, top);
            }
            Panel::LocalsWatchesRegs => render_inspector_view(frame, state, top),
            Panel::AiCoPilot => render_ai_analysis_view(frame, state, top),
        }
    }

    render_bottom_subpane(frame, state, bottom);
}

fn render_source_or_disasm(frame: &mut Frame, state: &AppState, area: Rect) {
    let follow_tag = if state.follow_ai {
        "[Follow-AI: ON]"
    } else {
        "[Follow-AI: OFF]"
    };
    let cursor_tag = if state.focus_right_pane {
        " [LINE-CURSOR]"
    } else {
        ""
    };

    let cached_src = state
        .current_source_path
        .as_deref()
        .and_then(|p| state.source_cache.get_cached(p));

    if let Some(src) = cached_src {
        let short_name = Path::new(&src.path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&src.path);
        let display_line = if state.focus_right_pane {
            state.cursor_line
        } else {
            state.current_pc_line.unwrap_or(state.cursor_line)
        };
        let title = format!(" [0] Source: {short_name}:{display_line}{cursor_tag}  {follow_tag} ");
        let block = panel_block(title, state.focus_right_pane, state);

        let inner_height = area.height.saturating_sub(2) as usize;
        let total_lines = src.lines.len();
        let center_line = display_line.clamp(1, total_lines.max(1));
        let half = inner_height / 2;
        let start_line = center_line.saturating_sub(half).max(1);

        let mut rendered: Vec<Line> = Vec::new();
        let mut line_no = start_line;
        while line_no <= total_lines && rendered.len() < inner_height {
            let is_pc = state.current_pc_line == Some(line_no);
            let is_cursor = state.focus_right_pane && state.cursor_line == line_no;

            let bp_marker = state
                .breakpoints
                .iter()
                .find(|bp| {
                    !bp.is_watchpoint
                        && bp.line == Some(line_no)
                        && bp
                            .file
                            .as_deref()
                            .or(bp.fullname.as_deref())
                            .is_some_and(|f| files_match(f, &src.path))
                })
                .map(|bp| match (bp.owner, bp.enabled) {
                    (Owner::Ai, true) => ("◆", Color::Cyan),
                    (Owner::Ai, false) => ("◇", Color::DarkGray),
                    (Owner::User, true) => ("●", Color::Red),
                    (Owner::User, false) => ("○", Color::DarkGray),
                });

            let pc_prefix = if is_pc { "->" } else { "  " };
            let (bp_ch, bp_col) = bp_marker.unwrap_or((" ", Color::Reset));

            let bg_style = if is_cursor {
                Style::default().bg(Color::Rgb(45, 65, 95))
            } else if is_pc {
                Style::default().bg(Color::Rgb(35, 52, 42))
            } else {
                Style::default()
            };

            let mut spans = vec![
                Span::styled(
                    pc_prefix,
                    bg_style
                        .fg(if is_pc { Color::Green } else { Color::DarkGray })
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(format!("{line_no:>4} "), bg_style.fg(Color::DarkGray)),
                Span::styled(format!("{bp_ch} "), bg_style.fg(bp_col)),
            ];

            if let Some(hl_line) = src.highlighted.get(line_no - 1) {
                for (syn_style, text) in hl_line {
                    let fg = Color::Rgb(
                        syn_style.foreground.r,
                        syn_style.foreground.g,
                        syn_style.foreground.b,
                    );
                    spans.push(Span::styled(text.clone(), bg_style.fg(fg)));
                }
            } else if let Some(raw) = src.lines.get(line_no - 1) {
                spans.push(Span::styled(raw.clone(), bg_style.fg(Color::White)));
            }

            rendered.push(Line::from(spans));

            // Render inline virtual ghost-text annotations from agy
            for ann in state.annotations_for(&src.path, line_no) {
                if rendered.len() >= inner_height {
                    break;
                }
                rendered.push(Line::from(vec![
                    Span::raw("         "),
                    Span::styled(
                        format!("↳ // [agy] {}", ann.note),
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::ITALIC),
                    ),
                ]));
            }

            line_no += 1;
        }

        frame.render_widget(Paragraph::new(rendered).block(block), area);
        return;
    }

    // Disassembly fallback when source file is unavailable
    let func_title = state
        .frames
        .get(state.selected_frame_idx)
        .map(|f| f.func.as_str())
        .unwrap_or("No source");
    let title = format!(" [0] Disassembly: {func_title}  {follow_tag} ");
    let block = panel_block(title, state.focus_right_pane, state);

    let inner_height = area.height.saturating_sub(2) as usize;
    let lines: Vec<Line> = if state.disassembly.is_empty() {
        vec![
            Line::from(""),
            Line::from(Span::styled(
                "  No source or disassembly loaded yet.",
                Style::default().fg(Color::Gray),
            )),
            Line::from(Span::styled(
                "  Press 'r' to run the target, 'b' to insert a breakpoint, or '?' for help.",
                Style::default().fg(Color::DarkGray),
            )),
            Line::from(Span::styled(
                format!("  Embedded MCP server listening at http://{}/mcp", state.mcp_addr),
                Style::default().fg(Color::Cyan),
            )),
        ]
    } else {
        let cur_idx = state
            .disassembly
            .iter()
            .position(|d| d.is_current)
            .unwrap_or(0);
        let start = cur_idx.saturating_sub(inner_height / 2);
        state
            .disassembly
            .iter()
            .skip(start)
            .take(inner_height.max(1))
            .map(|d| {
                let prefix = if d.is_current { "-> " } else { "   " };
                let sym = match (&d.func_name, &d.offset) {
                    (Some(f), Some(off)) => format!("<{f}+{off}> "),
                    (Some(f), None) => format!("<{f}> "),
                    _ => String::new(),
                };
                let style = if d.is_current {
                    Style::default()
                        .fg(Color::Green)
                        .bg(Color::Rgb(35, 52, 42))
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(Color::White)
                };
                Line::from(vec![
                    Span::styled(prefix, style),
                    Span::styled(format!("{} ", d.addr), Style::default().fg(Color::DarkGray)),
                    Span::styled(sym, Style::default().fg(Color::Yellow)),
                    Span::styled(d.inst.clone(), style),
                ])
            })
            .collect()
    };

    frame.render_widget(Paragraph::new(lines).block(block), area);
}

fn render_inspector_view(frame: &mut Frame, state: &AppState, area: Rect) {
    let block = panel_block(" [0] Inspector & Memory View ".to_string(), false, state);
    let mut lines: Vec<Line> = Vec::new();

    match state.locals_tab {
        LocalsTab::Locals => {
            if let Some(v) = state.locals.get(state.selected_local_idx) {
                lines.push(Line::from(vec![
                    Span::styled("Variable: ", Style::default().fg(Color::Gray)),
                    Span::styled(
                        v.name.clone(),
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD),
                    ),
                ]));
                if let Some(t) = &v.var_type {
                    lines.push(Line::from(vec![
                        Span::styled("Type:     ", Style::default().fg(Color::Gray)),
                        Span::styled(t.clone(), Style::default().fg(Color::Cyan)),
                    ]));
                }
                lines.push(Line::from(vec![
                    Span::styled("Value:    ", Style::default().fg(Color::Gray)),
                    Span::styled(v.value.clone(), Style::default().fg(Color::White)),
                ]));
            }
        }
        LocalsTab::Watches => {
            if let Some(w) = state.watches.get(state.selected_watch_idx) {
                lines.push(Line::from(vec![
                    Span::styled("Watch:    ", Style::default().fg(Color::Gray)),
                    Span::styled(
                        w.expr.clone(),
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    ),
                ]));
                lines.push(Line::from(vec![
                    Span::styled("Value:    ", Style::default().fg(Color::Gray)),
                    Span::styled(w.value.clone(), Style::default().fg(Color::White)),
                ]));
            }
        }
        LocalsTab::Registers => {
            if let Some(r) = state.registers.get(state.selected_reg_idx) {
                lines.push(Line::from(vec![
                    Span::styled("Register: ", Style::default().fg(Color::Gray)),
                    Span::styled(
                        r.name.clone(),
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD),
                    ),
                ]));
                lines.push(Line::from(vec![
                    Span::styled("Hex:      ", Style::default().fg(Color::Gray)),
                    Span::styled(r.value.clone(), Style::default().fg(Color::White)),
                ]));
            }
        }
    }

    if let Some(detail) = &state.inspector_detail {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "Expanded Evaluation:",
            Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
        )));
        for l in detail.lines() {
            lines.push(Line::from(Span::styled(l.to_string(), Style::default().fg(Color::White))));
        }
    }

    if let Some(mem) = &state.memory_view {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("Memory Dump ({} — {} bytes):", mem.addr_expr, mem.bytes.len()),
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )));
        for l in mem.formatted.lines() {
            lines.push(Line::from(Span::styled(l.to_string(), Style::default().fg(Color::White))));
        }
    }

    if lines.is_empty() {
        lines.push(Line::from(Span::styled(
            "Select a local, watch, or register to inspect. Press Enter to switch to source.",
            Style::default().fg(Color::DarkGray),
        )));
    }

    frame.render_widget(
        Paragraph::new(lines)
            .block(block)
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn render_ai_analysis_view(frame: &mut Frame, state: &AppState, area: Rect) {
    let block = panel_block(" [0] AI Co-Pilot Analysis & Hypotheses ".to_string(), false, state);
    let mut lines: Vec<Line> = Vec::new();

    if !state.hypotheses.is_empty() {
        lines.push(Line::from(Span::styled(
            "Root-Cause Hypotheses:",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )));
        for h in &state.hypotheses {
            let color = match h.status {
                HypothesisStatus::Testing => Color::Yellow,
                HypothesisStatus::RuledOut => Color::DarkGray,
                HypothesisStatus::Confirmed => Color::Green,
            };
            lines.push(Line::from(vec![
                Span::styled(
                    format!("  {} ", h.status.tag()),
                    Style::default().fg(color).add_modifier(Modifier::BOLD),
                ),
                Span::styled(format!("{}: ", h.id), Style::default().fg(Color::White).add_modifier(Modifier::BOLD)),
                Span::styled(h.summary.clone(), Style::default().fg(Color::White)),
            ]));
        }
        lines.push(Line::from(""));
    }

    if !state.ai_annotations.is_empty() {
        lines.push(Line::from(Span::styled(
            "Inline Code Annotations:",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )));
        for a in &state.ai_annotations {
            lines.push(Line::from(vec![
                Span::styled(format!("  {}:{} ", a.file, a.line), Style::default().fg(Color::Yellow)),
                Span::styled(format!("↳ // [agy] {}", a.note), Style::default().fg(Color::Cyan)),
            ]));
        }
        lines.push(Line::from(""));
    }

    if let Some(entry) = state.agent_feed.get(state.selected_feed_idx) {
        lines.push(Line::from(Span::styled(
            format!("Selected Tool Call ({} — {}):", entry.timestamp, entry.tool),
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(Span::styled(
            format!("  Args: {}", entry.args),
            Style::default().fg(Color::Gray),
        )));
        for l in entry.result.lines().take(20) {
            lines.push(Line::from(Span::styled(
                format!("  {l}"),
                Style::default().fg(Color::White),
            )));
        }
    }

    if lines.is_empty() {
        lines.push(Line::from(Span::styled(
            format!(
                "Connect Antigravity CLI (agy) to http://{}/mcp to begin live co-debugging.",
                state.mcp_addr
            ),
            Style::default().fg(Color::Cyan),
        )));
    }

    frame.render_widget(
        Paragraph::new(lines)
            .block(block)
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn render_bottom_subpane(frame: &mut Frame, state: &AppState, area: Rect) {
    let tabs = format_tabs(&[
        ("Target PTY", state.bottom_tab == BottomTab::TargetPty),
        ("GDB Console", state.bottom_tab == BottomTab::GdbConsole),
    ]);
    let block = Block::default()
        .title(format!(" {tabs}  (press 'o' to switch) "))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray));

    let inner_height = area.height.saturating_sub(2) as usize;
    let source = match state.bottom_tab {
        BottomTab::TargetPty => &state.pty_lines,
        BottomTab::GdbConsole => &state.gdb_console_lines,
    };

    let lines: Vec<Line> = if source.is_empty() {
        vec![Line::from(Span::styled(
            match state.bottom_tab {
                BottomTab::TargetPty if state.is_remote() => {
                    "Remote mode: target console stays in QEMU/gdbserver terminal (press 'o' for GDB Console)"
                }
                BottomTab::TargetPty => "Target PTY output will appear here once running...",
                BottomTab::GdbConsole => "GDB console output will appear here...",
            },
            Style::default().fg(Color::DarkGray),
        ))]
    } else {
        let start = source.len().saturating_sub(inner_height.max(1));
        source
            .iter()
            .skip(start)
            .map(|l| Line::from(Span::styled(l.clone(), Style::default().fg(Color::White))))
            .collect()
    };

    frame.render_widget(Paragraph::new(lines).block(block), area);
}

fn render_footer(frame: &mut Frame, state: &AppState, area: Rect) {
    let badge = state.baton.badge_text();
    let badge_width = (badge.len() + 4) as u16;
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(10), Constraint::Length(badge_width)])
        .split(area);

    let left_text = if let Some(msg) = state.active_status() {
        Line::from(Span::styled(
            format!(" {msg}"),
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ))
    } else {
        Line::from(Span::styled(
            " [1-5]panel [n]ext [s]tep [c]ont [b]reak [w]atch [F]ollow [:]cmd [?]help",
            Style::default().fg(Color::Gray),
        ))
    };

    let right_text = Line::from(vec![
        Span::styled("│ ", Style::default().fg(Color::DarkGray)),
        Span::styled(
            badge,
            Style::default()
                .fg(active_accent(state))
                .add_modifier(Modifier::BOLD),
        ),
    ]);

    frame.render_widget(Paragraph::new(left_text), cols[0]);
    frame.render_widget(Paragraph::new(right_text), cols[1]);
}

fn scroll_start(selected: usize, total: usize, height: usize) -> usize {
    if height == 0 || total <= height {
        return 0;
    }
    let half = height / 2;
    let max_start = total.saturating_sub(height);
    selected.saturating_sub(half).min(max_start)
}

fn truncate(s: &str, max_chars: usize) -> String {
    let first_line = s.lines().next().unwrap_or("");
    if first_line.chars().count() <= max_chars {
        first_line.to_string()
    } else {
        let mut out: String = first_line.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}
