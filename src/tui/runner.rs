//! Session launch execution, full-screen interactive event loop, and headless snapshot rendering.

use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crossterm::event::{self, Event};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::{CrosstermBackend, TestBackend};
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph};

use crate::api::CordonControlPlane;
use crate::domain::Verdict;
use crate::error::CordonError;
use crate::ports::{AuditSinkPort, ProfileCatalogPort};
use crate::profiles::BuiltinProfileCatalog;
use crate::repl::{ReplNetMode, ReplSession, run_interactive_repl};
use crate::repl_editor::reset_terminal_after_child;
use crate::sandbox::{prepare_live_execution_argv_enforced, sanitized_command};

use super::input::handle_tui_key_event;
use super::launch::{inject_shell_prompt, sandbox_shell_argv};
use super::view::draw_interactive_tui;
use super::{TuiApp, TuiLaunchAction, TuiTheme, ts};

/// Restores terminal modes even if the event loop panics.
struct TerminalRestoreGuard;

impl Drop for TerminalRestoreGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

struct PreparedLaunch {
    live_argv: Vec<String>,
    notice: Option<String>,
    label: String,
    profile: String,
    workspace: String,
}

fn prepare_action_launch(
    app: &TuiApp,
    action: &TuiLaunchAction,
) -> Result<PreparedLaunch, CordonError> {
    let (command, label) = match action {
        TuiLaunchAction::SandboxShell => (sandbox_shell_argv(), "sandbox shell".to_owned()),
        TuiLaunchAction::CustomCommand(argv) => (argv.clone(), argv.join(" ")),
        TuiLaunchAction::RunSelectedConfig => (
            Vec::new(),
            app.active_config_path().map_or_else(
                || app.active_profile_name().to_owned(),
                |path| path.display().to_string(),
            ),
        ),
        TuiLaunchAction::InteractiveRepl => {
            return Err(CordonError::InvalidInput(
                "interactive REPL is launched without a Bubblewrap action".to_owned(),
            ));
        }
    };
    let (_, mut plan) = app.compile_active_plan(&command)?;
    if matches!(action, TuiLaunchAction::SandboxShell) {
        let profile = plan.profile_name.clone();
        inject_shell_prompt(&mut plan, &profile);
    }
    let (live_argv, notice) = prepare_live_execution_argv_enforced(
        &plan,
        app.net_mode == ReplNetMode::Airgap,
        app.net_mode == ReplNetMode::Direct,
    )?;
    Ok(PreparedLaunch {
        live_argv,
        notice,
        label,
        profile: plan.profile_name,
        workspace: plan.canonical_workspace.to_string(),
    })
}

fn launch_outcome(
    action: &TuiLaunchAction,
    prepared: &PreparedLaunch,
    code: i32,
) -> (String, &'static str, String, bool) {
    match action {
        TuiLaunchAction::SandboxShell => (
            format!("shell ({}) -> exit {code}", prepared.profile),
            "TUI_SANDBOX_SHELL",
            format!("Sandbox shell exited with status {code}."),
            code != 0,
        ),
        TuiLaunchAction::CustomCommand(_) => (
            format!("cmd '{}' -> exit {code}", prepared.label),
            "TUI_CUSTOM_COMMAND",
            format!(
                "Command '{}' exited with status {code}.",
                ts(&prepared.label)
            ),
            true,
        ),
        _ => (
            format!("config '{}' -> exit {code}", prepared.label),
            "TUI_CONFIG_LAUNCH",
            format!(
                "Session '{}' exited with status {code}.",
                ts(&prepared.label)
            ),
            true,
        ),
    }
}

fn execute_pending_launch(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut TuiApp,
    action: &TuiLaunchAction,
) -> Result<(), CordonError> {
    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();

    let result = match action {
        TuiLaunchAction::InteractiveRepl => {
            let cfg_opt = app.active_config_path().map(Path::to_path_buf);
            match ReplSession::new(
                app.active_profile_name(),
                cfg_opt,
                Some(app.workspace.clone()),
                app.net_mode,
                false,
            ) {
                Ok(mut session) => {
                    for cg in &app.enabled_command_groups {
                        if !session.command_groups.contains(cg) {
                            session.command_groups.push(cg.clone());
                        }
                    }
                    for dg in &app.enabled_directory_groups {
                        if !session.directory_groups.contains(dg) {
                            session.directory_groups.push(dg.clone());
                        }
                    }
                    println!(
                        "\x1b[1;36m[cordon-tui]\x1b[0m Entering Cordon Interactive REPL. Type \x1b[1;32mexit\x1b[0m to return to Cordon TUI."
                    );
                    let code = run_interactive_repl(&mut session)
                        .map_err(|e| CordonError::InvalidInput(e.to_string()))?;
                    app.record_event(
                        Verdict::Allow,
                        &format!("repl ({}) -> exit {code}", session.profile),
                        "TUI_REPL_SESSION",
                    );
                    app.status_message = format!("Returned from Cordon REPL (exit {code}).");
                    Ok(())
                }
                Err(e) => Err(CordonError::InvalidInput(e.to_string())),
            }
        }
        TuiLaunchAction::SandboxShell
        | TuiLaunchAction::CustomCommand(_)
        | TuiLaunchAction::RunSelectedConfig => {
            let prepared = prepare_action_launch(app, action)?;
            match action {
                TuiLaunchAction::SandboxShell => println!(
                    "\x1b[1;36m[cordon-tui]\x1b[0m Launching sandboxed shell (profile: \x1b[1;33m{}\x1b[0m, workspace: \x1b[32m{}\x1b[0m). Type \x1b[1;32mexit\x1b[0m to return to Cordon TUI.",
                    ts(&prepared.profile),
                    ts(&prepared.workspace)
                ),
                TuiLaunchAction::CustomCommand(_) => println!(
                    "\x1b[1;36m[cordon-tui]\x1b[0m Running command in sandbox: \x1b[1;32m{}\x1b[0m",
                    ts(&prepared.label)
                ),
                _ => println!(
                    "\x1b[1;36m[cordon-tui]\x1b[0m Launching target '{}' inside Cordon sandbox...",
                    ts(&prepared.label)
                ),
            }
            if let Some(ref msg) = prepared.notice {
                println!("\x1b[33m[cordon-tui] Notice: {}\x1b[0m", ts(msg));
            }
            if let Some((prog, args)) = prepared.live_argv.split_first() {
                let status = sanitized_command(prog, args).status()?;
                reset_terminal_after_child(&mut io::stdout())?;
                let code = status.code().unwrap_or(1);
                let (subject, event, message, wait) = launch_outcome(action, &prepared, code);
                app.record_event(
                    if code == 0 {
                        Verdict::Allow
                    } else {
                        Verdict::Block
                    },
                    &subject,
                    event,
                );
                app.status_message = message;
                if wait {
                    wait_for_enter_to_resume();
                }
            }
            Ok(())
        }
    };

    if let Err(ref err) = result {
        app.status_message = format!("Session launch error: {}", ts(&err.to_string()));
        app.record_event(Verdict::Block, &err.to_string(), "TUI_LAUNCH_ERROR");
        println!(
            "\x1b[1;31m[cordon-tui] Error: {}\x1b[0m",
            ts(&err.to_string())
        );
        wait_for_enter_to_resume();
    }

    let _ = enable_raw_mode();
    let _ = execute!(terminal.backend_mut(), EnterAlternateScreen);
    let _ = terminal.clear();
    Ok(())
}

fn wait_for_enter_to_resume() {
    print!("\n\x1b[1;36m[cordon-tui]\x1b[0m Press Enter to return to Cordon TUI...");
    let _ = io::stdout().flush();
    let mut line = String::new();
    let _ = io::stdin().lock().read_line(&mut line);
}

/// Runs the full-screen interactive `ratatui` + `crossterm` Terminal UI (`cordon tui`).
pub fn run_interactive_tui(
    initial_profile: &str,
    workspace: Option<PathBuf>,
    theme: Option<&str>,
) -> Result<i32, CordonError> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    if let Err(e) = execute!(stdout, EnterAlternateScreen) {
        let _ = disable_raw_mode();
        return Err(CordonError::Io(e));
    }

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = match Terminal::new(backend) {
        Ok(t) => t,
        Err(e) => {
            let _ = disable_raw_mode();
            let _ = execute!(io::stdout(), LeaveAlternateScreen);
            return Err(CordonError::Io(e));
        }
    };

    let _restore = TerminalRestoreGuard;
    let mut app = TuiApp::new(initial_profile, workspace).with_theme(TuiTheme::resolve(theme));

    let loop_res = (|| -> Result<(), CordonError> {
        loop {
            terminal.draw(|frame| draw_interactive_tui(frame, &app))?;

            if let Some(action) = app.pending_launch.take() {
                execute_pending_launch(&mut terminal, &mut app, &action)?;
                continue;
            }

            if app.should_quit {
                break;
            }

            if event::poll(Duration::from_millis(100))? {
                match event::read()? {
                    Event::Key(key) => handle_tui_key_event(&mut app, key),
                    Event::Resize(..) => {
                        app.clamp_telemetry_scroll();
                        terminal.clear()?;
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    })();

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();

    loop_res.map(|()| 0)
}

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

#[cfg(test)]
mod tests;
