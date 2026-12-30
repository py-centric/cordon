//! `ratatui` 4-pane frame rendering for the interactive Cordon TUI.

use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap};

use crate::domain::Verdict;
use crate::ports::AuditSinkPort;
use crate::repl::ReplNetMode;
use crate::sandbox::prepare_live_execution_argv;

use super::{TELEMETRY_EVENT_WINDOW, TuiApp, TuiPane, focus_title, ts};

/// Draws the interactive Cordon TUI layout into a `ratatui` [`Frame`].
pub fn draw_interactive_tui(frame: &mut Frame<'_>, app: &TuiApp) {
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(6),
            Constraint::Length(3),
        ])
        .split(frame.area());

    let theme = &app.theme;
    let (net_badge, net_color) = match app.net_mode {
        ReplNetMode::Auto | ReplNetMode::Netns => {
            ("AUTO (Netns / Fail-Closed Airgap)", theme.allow)
        }
        ReplNetMode::Airgap => ("AIRGAP (--unshare-net)", theme.allow),
        ReplNetMode::Direct => ("DIRECT (--host-net: HOST NETWORK RISK)", theme.direct_risk),
    };

    let header = Paragraph::new(Line::from(vec![
        Span::styled(
            " CORDON ",
            Style::default()
                .fg(theme.foreground)
                .bg(theme.focus)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" Interactive 5-Gate Sandbox Launcher & Telemetry | Profile: "),
        Span::styled(
            ts(app.active_profile_name()),
            Style::default()
                .fg(theme.warning)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" | Net: "),
        Span::styled(
            net_badge,
            Style::default().fg(net_color).add_modifier(Modifier::BOLD),
        ),
        Span::raw(" | Theme: "),
        Span::styled(theme.name.clone(), Style::default().fg(theme.muted)),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title("Control Plane [1-4 / Tab to Switch Panes]"),
    );
    frame.render_widget(header, outer[0]);

    let body_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(28),
            Constraint::Percentage(34),
            Constraint::Percentage(38),
        ])
        .split(outer[1]);

    let left_rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
        .split(body_cols[0]);

    let profile_border = if app.active_pane == TuiPane::Profiles {
        Style::default()
            .fg(theme.focus)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(theme.border)
    };
    let profile_items: Vec<ListItem<'_>> = app
        .profiles
        .iter()
        .enumerate()
        .map(|(idx, p)| {
            let marker = if idx == app.selected_profile_idx {
                ">"
            } else {
                " "
            };
            let style = if idx == app.selected_profile_idx {
                Style::default()
                    .fg(theme.selection)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(theme.foreground)
            };
            ListItem::new(Line::styled(
                format!(
                    "{marker} {} [{:?}|{:?}]",
                    ts(&p.name),
                    p.filesystem_mode,
                    p.network_mode
                ),
                style,
            ))
        })
        .collect();
    let profiles_widget = List::new(profile_items).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(profile_border)
            .title(focus_title(
                app.active_pane == TuiPane::Profiles,
                "[1] Workload Profiles (6)",
            )),
    );
    let mut profile_state = ListState::default();
    profile_state.select(Some(app.selected_profile_idx));
    frame.render_stateful_widget(profiles_widget, left_rows[0], &mut profile_state);

    let config_border = if app.active_pane == TuiPane::Configs {
        Style::default()
            .fg(theme.focus)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(theme.border)
    };
    let config_items: Vec<ListItem<'_>> = app
        .config_entries
        .iter()
        .enumerate()
        .map(|(idx, entry)| {
            let marker = if idx == app.selected_config_idx {
                ">"
            } else {
                " "
            };
            let label = entry.as_ref().map_or_else(
                || "(Use Profile Default)".to_owned(),
                |p| ts(&p.display().to_string()),
            );
            let style = if idx == app.selected_config_idx {
                Style::default()
                    .fg(theme.selection)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(theme.foreground)
            };
            ListItem::new(Line::styled(format!("{marker} {label}"), style))
        })
        .collect();
    let configs_widget = List::new(config_items).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(config_border)
            .title(focus_title(
                app.active_pane == TuiPane::Configs,
                "[2] Configs (Enter/x to Run)",
            )),
    );
    let mut config_state = ListState::default();
    config_state.select(Some(app.selected_config_idx));
    frame.render_stateful_widget(configs_widget, left_rows[1], &mut config_state);

    let groups_border = if app.active_pane == TuiPane::Groups {
        Style::default()
            .fg(theme.focus)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(theme.border)
    };
    let group_items: Vec<ListItem<'_>> = app
        .group_entries
        .iter()
        .enumerate()
        .map(|(idx, (is_dir, slug, _summary))| {
            let enabled = if *is_dir {
                app.enabled_directory_groups.contains(slug)
            } else {
                app.enabled_command_groups.contains(slug)
            };
            let check = if enabled { "[x]" } else { "[ ]" };
            let kind_tag = if *is_dir { "dir" } else { "cmd" };
            let pointer = if idx == app.selected_group_idx {
                ">"
            } else {
                " "
            };
            let style = if idx == app.selected_group_idx {
                Style::default()
                    .fg(theme.selection)
                    .add_modifier(Modifier::BOLD)
            } else if enabled {
                Style::default().fg(theme.allow)
            } else {
                Style::default().fg(theme.foreground)
            };
            ListItem::new(Line::styled(
                format!("{pointer} {check} ({kind_tag}) {slug}"),
                style,
            ))
        })
        .collect();
    let groups_widget = List::new(group_items).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(groups_border)
            .title(focus_title(
                app.active_pane == TuiPane::Groups,
                "[3] Tool & Dir Groups (Space)",
            )),
    );
    let mut group_state = ListState::default();
    group_state.select(Some(app.selected_group_idx));
    frame.render_stateful_widget(groups_widget, body_cols[1], &mut group_state);

    let telemetry_border = if app.active_pane == TuiPane::Telemetry {
        Style::default()
            .fg(theme.focus)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(theme.border)
    };
    let events = app.plane.recent_events(TELEMETRY_EVENT_WINDOW);
    let event_items: Vec<ListItem<'_>> = events
        .iter()
        .skip(app.telemetry_scroll.min(events.len().saturating_sub(1)))
        .map(|ev| {
            let color = match ev.verdict {
                Verdict::Allow => theme.allow,
                Verdict::Block => theme.block,
                Verdict::Audit => theme.warning,
            };
            ListItem::new(Line::styled(
                format!(
                    "[{:?}] {:?}: {} ({})",
                    ev.plane,
                    ev.verdict,
                    ts(&ev.subject),
                    ts(&ev.profile)
                ),
                Style::default().fg(color),
            ))
        })
        .collect();
    let events_widget = List::new(event_items).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(telemetry_border)
            .title(focus_title(
                app.active_pane == TuiPane::Telemetry,
                "[4] Recent Audit Telemetry",
            )),
    );
    frame.render_widget(events_widget, body_cols[2]);

    let preview_text = match app.compile_active_plan(&[]) {
        Ok((_, plan)) => {
            let force_offline = app.net_mode == ReplNetMode::Airgap;
            let force_host_net = app.net_mode == ReplNetMode::Direct;
            let (live_argv, _) = prepare_live_execution_argv(&plan, force_offline, force_host_net);
            format!(
                "Workspace: {} | Masked Bins: {} | Active Cmd: {}\n{}",
                ts(&plan.canonical_workspace.to_string()),
                plan.masked_binaries.len(),
                ts(live_argv.first().map_or("bwrap", String::as_str)),
                ts(&live_argv.join(" "))
            )
        }
        Err(e) => format!("Launch plan error: {}", ts(&e.to_string())),
    };
    let preview_widget = Paragraph::new(preview_text)
        .wrap(Wrap { trim: true })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Live 5-Gate Launch Plan Preview (bwrap + AppArmor + netns)"),
        );
    frame.render_widget(preview_widget, outer[2]);

    if app.input_mode {
        let prompt = Paragraph::new(format!("Run in Sandbox > {}_", ts(&app.command_input)))
            .style(
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::Yellow))
                    .title("Execute Command in Sandbox (Enter to Launch, Esc to Cancel)"),
            );
        frame.render_widget(prompt, outer[3]);
    } else {
        let footer = Paragraph::new(format!(
            "{} | Developed by PyCentric | AGPL-3.0-only | Source: https://github.com/pycentric/cordon",
            ts(&app.status_message)
        ))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Actions: [s/Enter] Sandbox Shell | [r] Cordon REPL | [c] Run Cmd | [x] Run Config | [n] Net | [d] Doctor | [q] Quit"),
        );
        frame.render_widget(footer, outer[3]);
    }

    if app.paint_background {
        paint_unstyled_cells(frame, app.theme.background);
    }
}

/// Fills cells that widgets left at the terminal default, preserving explicit backgrounds.
fn paint_unstyled_cells(frame: &mut Frame<'_>, background: Color) {
    let area = frame.area();
    let buffer = frame.buffer_mut();
    for y in area.top()..area.bottom() {
        for x in area.left()..area.right() {
            if let Some(cell) = buffer.cell_mut((x, y))
                && cell.bg == Color::Reset
            {
                cell.bg = background;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    use super::draw_interactive_tui;
    use crate::tui::{TuiApp, TuiPane};

    #[test]
    fn draw_tui_renders_all_panes_and_input_mode_without_panic() {
        let mut app = TuiApp::new("ai-agent", Some(PathBuf::from(".")));
        let backend = TestBackend::new(140, 40);
        let mut terminal = Terminal::new(backend).unwrap_or_else(|e| panic!("terminal: {e}"));

        for pane in [
            TuiPane::Profiles,
            TuiPane::Configs,
            TuiPane::Groups,
            TuiPane::Telemetry,
        ] {
            app.active_pane = pane;
            app.input_mode = false;
            assert!(terminal.draw(|f| draw_interactive_tui(f, &app)).is_ok());
        }

        app.input_mode = true;
        app.command_input = "python3 -V".to_owned();
        assert!(terminal.draw(|f| draw_interactive_tui(f, &app)).is_ok());
    }

    #[test]
    fn painted_background_only_applies_when_enabled() {
        use ratatui::style::Color;

        let theme = crate::tui::TuiTheme::named("warm-paper");
        let expected = theme.background;
        assert_eq!(expected, Color::Rgb(0xF5, 0xEE, 0xE1));

        let mut app = TuiApp::new("ai-agent", Some(PathBuf::from("."))).with_theme(theme);
        let mut terminal =
            Terminal::new(TestBackend::new(80, 24)).unwrap_or_else(|e| panic!("terminal: {e}"));

        assert!(terminal.draw(|f| draw_interactive_tui(f, &app)).is_ok());
        let unpainted = terminal.backend().buffer().cell((0, 0)).map(|c| c.bg);
        assert_ne!(
            unpainted,
            Some(expected),
            "background must stay unpainted by default"
        );

        app.paint_background = true;
        assert!(terminal.draw(|f| draw_interactive_tui(f, &app)).is_ok());
        let painted = terminal.backend().buffer().cell((0, 0)).map(|c| c.bg);
        assert_eq!(painted, Some(expected));
    }
}
