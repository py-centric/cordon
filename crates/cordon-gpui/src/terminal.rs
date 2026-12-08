#![forbid(unsafe_code)]
//! Interactive Terminal state, shell tokenizer, quick-run presets, and
//! background streaming command runner for `cordon-gpui`.

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

use serde::{Deserialize, Serialize};

use crate::model::SandboxProfile;

/// Maximum number of lines retained in the terminal scrollback buffer.
pub const MAX_TERMINAL_LINES: usize = 2000;

/// Maximum number of command history entries retained.
pub const MAX_HISTORY_ENTRIES: usize = 100;

/// Origin stream for a terminal output line.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum LineStream {
    System,
    Command,
    Stdout,
    Stderr,
}

impl LineStream {
    pub fn prefix(self) -> &'static str {
        match self {
            Self::System => "[SYS]",
            Self::Command => "$",
            Self::Stdout => "[OUT]",
            Self::Stderr => "[ERR]",
        }
    }
}

/// A single rendered line in the interactive terminal scrollback.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TerminalLine {
    pub stream: LineStream,
    pub text: String,
}

/// Quick-run preset command button definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalPreset {
    pub id: &'static str,
    pub label: &'static str,
    pub command: &'static str,
}

/// Built-in quick-run presets for Cordon CLI operations.
pub const TERMINAL_PRESETS: [TerminalPreset; 4] = [
    TerminalPreset {
        id: "preset-doctor",
        label: "cordon doctor",
        command: "cordon doctor",
    },
    TerminalPreset {
        id: "preset-ps",
        label: "cordon ps",
        command: "cordon ps",
    },
    TerminalPreset {
        id: "preset-audit",
        label: "cordon audit",
        command: "cordon audit",
    },
    TerminalPreset {
        id: "preset-run-strict",
        label: "cordon run strict",
        command: "cordon run --profile strict -- uname -a",
    },
];

/// Shared background execution buffer updated by worker threads.
#[derive(Debug, Default)]
pub struct CommandStreamBuffer {
    pub pending_lines: Vec<TerminalLine>,
    pub running: bool,
    pub last_exit_code: Option<i32>,
}

/// Resolved executable program and argument vector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedCommand {
    pub program: String,
    pub args: Vec<String>,
    pub display: String,
}

/// Tokenize a command string respecting single and double quotes.
pub fn split_shell_words(input: &str) -> Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut token_started = false;

    for ch in input.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            token_started = true;
            continue;
        }
        if ch == '\\' && !in_single {
            escaped = true;
            token_started = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            token_started = true;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            token_started = true;
            continue;
        }
        if ch.is_whitespace() && !in_single && !in_double {
            if token_started {
                words.push(std::mem::take(&mut current));
                token_started = false;
            }
            continue;
        }
        current.push(ch);
        token_started = true;
    }

    if escaped {
        return Err("unterminated escape sequence in command".to_string());
    }
    if in_single || in_double {
        return Err("unterminated quote in command".to_string());
    }
    if token_started {
        words.push(current);
    }
    Ok(words)
}

/// Resolve user terminal input into a concrete executable and argument list.
///
/// Commands starting with `cordon` execute the `cordon` CLI directly.
/// Other commands run either inside `cordon run --profile <slug> -- /bin/sh -c <cmd>`
/// when `confined_shell` is enabled, or via `/bin/sh -c <cmd>` directly.
pub fn resolve_terminal_command(
    input: &str,
    profile: SandboxProfile,
    confined_shell: bool,
) -> Result<ResolvedCommand, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("command input is empty".to_string());
    }
    let words = split_shell_words(trimmed)?;
    let Some(first) = words.first() else {
        return Err("command input is empty".to_string());
    };

    if first == "cordon" {
        let args = words.into_iter().skip(1).collect();
        return Ok(ResolvedCommand {
            program: "cordon".to_string(),
            args,
            display: trimmed.to_string(),
        });
    }

    if confined_shell {
        let args = vec![
            "run".to_string(),
            "--profile".to_string(),
            profile.slug().to_string(),
            "--".to_string(),
            "/bin/sh".to_string(),
            "-c".to_string(),
            trimmed.to_string(),
        ];
        Ok(ResolvedCommand {
            program: "cordon".to_string(),
            args,
            display: format!(
                "cordon run --profile {} -- /bin/sh -c {:?}",
                profile.slug(),
                trimmed
            ),
        })
    } else {
        Ok(ResolvedCommand {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), trimmed.to_string()],
            display: trimmed.to_string(),
        })
    }
}

/// Interactive terminal session state.
#[derive(Debug)]
pub struct TerminalState {
    pub input: String,
    pub lines: Vec<TerminalLine>,
    pub history: Vec<String>,
    pub history_cursor: Option<usize>,
    pub confined_shell: bool,
    pub running: bool,
    pub last_exit_code: Option<i32>,
    stream: Arc<Mutex<CommandStreamBuffer>>,
}

impl Default for TerminalState {
    fn default() -> Self {
        Self::new()
    }
}

impl TerminalState {
    pub fn new() -> Self {
        let mut state = Self {
            input: String::new(),
            lines: Vec::new(),
            history: Vec::new(),
            history_cursor: None,
            confined_shell: false,
            running: false,
            last_exit_code: None,
            stream: Arc::new(Mutex::new(CommandStreamBuffer::default())),
        };
        state.push_line(
            LineStream::System,
            "Cordon Interactive Terminal ready. Type a command and press Enter, or click a preset.",
        );
        state
    }

    pub fn push_line(&mut self, stream: LineStream, text: impl Into<String>) {
        self.lines.push(TerminalLine {
            stream,
            text: text.into(),
        });
        if self.lines.len() > MAX_TERMINAL_LINES {
            let drain_count = self.lines.len() - MAX_TERMINAL_LINES;
            self.lines.drain(0..drain_count);
        }
    }

    pub fn clear_output(&mut self) {
        self.lines.clear();
        self.push_line(LineStream::System, "Terminal output cleared.");
    }

    pub fn push_input_str(&mut self, s: &str) {
        self.input.push_str(s);
        self.history_cursor = None;
    }

    pub fn backspace_input(&mut self) {
        self.input.pop();
        self.history_cursor = None;
    }

    pub fn clear_input(&mut self) {
        self.input.clear();
        self.history_cursor = None;
    }

    pub fn record_history(&mut self, cmd: &str) {
        let trimmed = cmd.trim();
        if trimmed.is_empty() {
            return;
        }
        if self.history.last().map(String::as_str) != Some(trimmed) {
            self.history.push(trimmed.to_string());
            if self.history.len() > MAX_HISTORY_ENTRIES {
                let drop_count = self.history.len() - MAX_HISTORY_ENTRIES;
                self.history.drain(0..drop_count);
            }
        }
        self.history_cursor = None;
    }

    pub fn history_prev(&mut self) {
        if self.history.is_empty() {
            return;
        }
        let next_idx = match self.history_cursor {
            None => self.history.len() - 1,
            Some(0) => 0,
            Some(idx) => idx - 1,
        };
        self.history_cursor = Some(next_idx);
        if let Some(entry) = self.history.get(next_idx) {
            self.input = entry.clone();
        }
    }

    pub fn history_next(&mut self) {
        let Some(curr) = self.history_cursor else {
            return;
        };
        if curr + 1 >= self.history.len() {
            self.history_cursor = None;
            self.input.clear();
        } else {
            let next_idx = curr + 1;
            self.history_cursor = Some(next_idx);
            if let Some(entry) = self.history.get(next_idx) {
                self.input = entry.clone();
            }
        }
    }

    /// Spawn a resolved command in a background thread, streaming stdout and stderr
    /// line-by-line into the shared buffer.
    pub fn execute_command(
        &mut self,
        raw_input: &str,
        profile: SandboxProfile,
    ) -> Result<String, String> {
        if self.running {
            return Err("a command is already running; wait for completion".to_string());
        }
        let resolved = resolve_terminal_command(raw_input, profile, self.confined_shell)?;
        self.record_history(raw_input);
        self.push_line(LineStream::Command, resolved.display.clone());
        self.running = true;
        self.last_exit_code = None;

        if let Ok(mut guard) = self.stream.lock() {
            guard.running = true;
            guard.last_exit_code = None;
            guard.pending_lines.clear();
        }

        let shared = Arc::clone(&self.stream);
        let program = resolved.program.clone();
        let args = resolved.args.clone();
        let display = resolved.display.clone();

        thread::spawn(move || {
            run_streaming_process(&program, &args, shared);
        });

        Ok(display)
    }

    /// Drain pending lines and completion status from the background worker thread.
    /// Returns `true` if any state changed.
    pub fn poll_stream(&mut self) -> bool {
        let (drained, running, last_exit_code) = {
            let Ok(mut guard) = self.stream.lock() else {
                return false;
            };
            let drained = std::mem::take(&mut guard.pending_lines);
            (drained, guard.running, guard.last_exit_code)
        };
        let mut changed = false;
        if !drained.is_empty() {
            for line in drained {
                self.push_line(line.stream, line.text);
            }
            changed = true;
        }
        if self.running != running {
            self.running = running;
            changed = true;
        }
        if self.last_exit_code != last_exit_code {
            self.last_exit_code = last_exit_code;
            changed = true;
        }
        changed
    }
}

fn push_shared_line(shared: &Arc<Mutex<CommandStreamBuffer>>, stream: LineStream, text: String) {
    if let Ok(mut guard) = shared.lock() {
        guard.pending_lines.push(TerminalLine { stream, text });
    }
}

fn run_streaming_process(program: &str, args: &[String], shared: Arc<Mutex<CommandStreamBuffer>>) {
    let spawned = Command::new(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();

    let mut child = match spawned {
        Ok(c) => c,
        Err(err) => {
            push_shared_line(
                &shared,
                LineStream::Stderr,
                format!("failed to execute '{program}': {err}"),
            );
            if let Ok(mut guard) = shared.lock() {
                guard.running = false;
                guard.last_exit_code = Some(127);
            }
            return;
        }
    };

    let stdout_handle = child.stdout.take().map(|out| {
        let s = Arc::clone(&shared);
        thread::spawn(move || {
            let reader = BufReader::new(out);
            for line in reader.lines().map_while(Result::ok) {
                push_shared_line(&s, LineStream::Stdout, line);
            }
        })
    });

    let stderr_handle = child.stderr.take().map(|err_pipe| {
        let s = Arc::clone(&shared);
        thread::spawn(move || {
            let reader = BufReader::new(err_pipe);
            for line in reader.lines().map_while(Result::ok) {
                push_shared_line(&s, LineStream::Stderr, line);
            }
        })
    });

    let exit_code = match child.wait() {
        Ok(status) => status.code().unwrap_or(-1),
        Err(err) => {
            push_shared_line(
                &shared,
                LineStream::Stderr,
                format!("error waiting for process: {err}"),
            );
            -1
        }
    };

    if let Some(h) = stdout_handle {
        let _ = h.join();
    }
    if let Some(h) = stderr_handle {
        let _ = h.join();
    }

    push_shared_line(
        &shared,
        LineStream::System,
        format!("Process exited with code {exit_code}"),
    );

    if let Ok(mut guard) = shared.lock() {
        guard.running = false;
        guard.last_exit_code = Some(exit_code);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn splits_shell_words_with_quotes_and_escapes() {
        let words =
            split_shell_words("cordon run --profile strict -- /bin/sh -c 'echo \"hello world\"'");
        assert_eq!(
            words,
            Ok(vec![
                "cordon".to_string(),
                "run".to_string(),
                "--profile".to_string(),
                "strict".to_string(),
                "--".to_string(),
                "/bin/sh".to_string(),
                "-c".to_string(),
                "echo \"hello world\"".to_string(),
            ])
        );

        let escaped = split_shell_words(r"echo hello\ world");
        assert_eq!(
            escaped,
            Ok(vec!["echo".to_string(), "hello world".to_string()])
        );
    }

    #[test]
    fn rejects_unterminated_quotes_and_escapes() {
        assert!(split_shell_words("echo 'unterminated").is_err());
        assert!(split_shell_words("echo \"unterminated").is_err());
        assert!(split_shell_words("echo trailing\\").is_err());
    }

    #[test]
    fn resolves_cordon_and_shell_commands() {
        let direct = resolve_terminal_command("cordon doctor", SandboxProfile::Strict, true);
        assert_eq!(
            direct,
            Ok(ResolvedCommand {
                program: "cordon".to_string(),
                args: vec!["doctor".to_string()],
                display: "cordon doctor".to_string(),
            })
        );

        let confined = resolve_terminal_command("uname -a", SandboxProfile::AiAgent, true);
        assert!(confined.is_ok());
        if let Ok(cmd) = confined {
            assert_eq!(cmd.program, "cordon");
            assert_eq!(cmd.args[0], "run");
            assert_eq!(cmd.args[2], "ai-agent");
            assert_eq!(cmd.args[6], "uname -a");
        }

        let host_sh = resolve_terminal_command("echo ok", SandboxProfile::Dev, false);
        assert_eq!(
            host_sh,
            Ok(ResolvedCommand {
                program: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), "echo ok".to_string()],
                display: "echo ok".to_string(),
            })
        );

        assert!(resolve_terminal_command("   ", SandboxProfile::Dev, false).is_err());
    }

    #[test]
    fn terminal_input_and_history_navigation_work() {
        let mut term = TerminalState::default();
        assert_eq!(LineStream::System.prefix(), "[SYS]");
        assert_eq!(LineStream::Command.prefix(), "$");
        assert_eq!(LineStream::Stdout.prefix(), "[OUT]");
        assert_eq!(LineStream::Stderr.prefix(), "[ERR]");

        term.push_input_str("cordon ps");
        term.backspace_input();
        assert_eq!(term.input, "cordon p");
        term.clear_input();
        assert!(term.input.is_empty());

        term.record_history("cordon doctor");
        term.record_history("cordon doctor"); // deduplicated
        term.record_history("cordon ps");
        assert_eq!(term.history.len(), 2);

        term.history_prev();
        assert_eq!(term.input, "cordon ps");
        term.history_prev();
        assert_eq!(term.input, "cordon doctor");
        term.history_prev();
        assert_eq!(term.input, "cordon doctor");
        term.history_next();
        assert_eq!(term.input, "cordon ps");
        term.history_next();
        assert!(term.input.is_empty());
        term.history_next();
        assert!(term.input.is_empty());
    }

    #[test]
    fn executes_streaming_command_and_collects_stdout_and_stderr() {
        let mut term = TerminalState::new();
        let res = term.execute_command("echo hello_out && echo hello_err >&2", SandboxProfile::Dev);
        assert!(res.is_ok());
        assert!(term.running);

        // Second concurrent execution should be rejected while running.
        let busy = term.execute_command("echo busy", SandboxProfile::Dev);
        assert!(busy.is_err());

        for _ in 0..100 {
            term.poll_stream();
            if !term.running {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }

        assert!(!term.running);
        assert_eq!(term.last_exit_code, Some(0));
        assert!(
            term.lines
                .iter()
                .any(|l| l.stream == LineStream::Stdout && l.text.contains("hello_out"))
        );
        assert!(
            term.lines
                .iter()
                .any(|l| l.stream == LineStream::Stderr && l.text.contains("hello_err"))
        );

        term.clear_output();
        assert_eq!(term.lines.len(), 1);
    }

    #[test]
    fn ring_buffer_caps_lines_and_handles_missing_binary() {
        let mut term = TerminalState::new();
        for i in 0..(MAX_TERMINAL_LINES + 25) {
            term.push_line(LineStream::Stdout, format!("line-{i}"));
        }
        assert_eq!(term.lines.len(), MAX_TERMINAL_LINES);

        let shared = Arc::new(Mutex::new(CommandStreamBuffer {
            pending_lines: Vec::new(),
            running: true,
            last_exit_code: None,
        }));
        run_streaming_process(
            "nonexistent_binary_cordon_test_xyz",
            &[],
            Arc::clone(&shared),
        );
        if let Ok(guard) = shared.lock() {
            assert!(!guard.running);
            assert_eq!(guard.last_exit_code, Some(127));
            assert!(
                guard
                    .pending_lines
                    .iter()
                    .any(|l| l.stream == LineStream::Stderr)
            );
        }
    }
}
