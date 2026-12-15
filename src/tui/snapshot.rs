//! Headless `ratatui` frame snapshot rendering for non-TTY inspection and tests.

use crate::api::CordonControlPlane;
use crate::error::CordonError;
use crate::ports::{AuditSinkPort, ProfileCatalogPort};
use crate::profiles::BuiltinProfileCatalog;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph};

use super::ts;

/// Renders a headless `ratatui` frame snapshot into a string for non-TTY inspection and testing.
pub fn render_tui_snapshot(
    plane: &CordonControlPlane,
    width: u16,
    height: u16,
) -> Result<String, CordonError> {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend)?;
    let profiles = BuiltinProfileCatalog.list_profiles();
    let events = plane.recent_events(10);

    terminal.draw(|frame| {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(8),
                Constraint::Length(3),
            ])
            .split(frame.area());

        let header = Paragraph::new(Line::from(vec![
            Span::styled(
                " CORDON ",
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" 5-Gate Kernel Sandbox & L3-L7 Network Inspection Telemetry (Rust Edition)"),
        ]))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Control Plane"),
        );
        frame.render_widget(header, chunks[0]);

        let body_chunks = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
            .split(chunks[1]);

        let profile_items: Vec<ListItem<'_>> = profiles
            .iter()
            .map(|p| {
                ListItem::new(format!(
                    "{} [{:?} | {:?}]",
                    p.name, p.filesystem_mode, p.network_mode
                ))
            })
            .collect();
        let profiles_list = List::new(profile_items).block(
            Block::default()
                .borders(Borders::ALL)
                .title("Workload Profiles (6)"),
        );
        frame.render_widget(profiles_list, body_chunks[0]);

        let event_items: Vec<ListItem<'_>> = events
            .iter()
            .map(|ev| {
                ListItem::new(format!(
                    "[{:?}] {:?}: {} ({})",
                    ev.plane,
                    ev.verdict,
                    ts(&ev.subject),
                    ts(&ev.profile)
                ))
            })
            .collect();
        let events_list = List::new(event_items).block(
            Block::default()
                .borders(Borders::ALL)
                .title("Recent Audit Telemetry"),
        );
        frame.render_widget(events_list, body_chunks[1]);

        let footer = Paragraph::new(
            "Developed by PyCentric | Zero-Unsafe Type-Safe Rust | AGPL-3.0-only | Source: https://github.com/pycentric/cordon",
        )
        .block(Block::default().borders(Borders::ALL));
        frame.render_widget(footer, chunks[2]);
    })?;

    let buffer = terminal.backend().buffer();
    let mut lines = Vec::with_capacity(usize::from(height));
    for y in 0..height {
        let mut row = String::with_capacity(usize::from(width));
        for x in 0..width {
            if let Some(cell) = buffer.cell((x, y)) {
                row.push_str(cell.symbol());
            }
        }
        lines.push(row.trim_end().to_owned());
    }
    Ok(lines.join("\n"))
}
