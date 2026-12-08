#![forbid(unsafe_code)]
//! GPUI workspace UI for `cordon-gpui`.

use std::process::{Command, Stdio};
use std::time::Duration;

use gpui::{
    Context, FocusHandle, InteractiveElement, IntoElement, KeyDownEvent, ParentElement, Render,
    ScrollHandle, StatefulInteractiveElement, Styled, Window, div, rgb,
};

use crate::control_plane::{ControlPlaneSnapshot, probe_control_plane};
use crate::microvm::{MicroVmField, MicroVmState};
use crate::model::{
    EgressEvalResult, GatePolicy, SandboxProfile, compute_posture_score, default_five_gates,
    default_hardening_checks, evaluate_egress_url, export_audit_json, sample_egress_urls,
};
use crate::terminal::TerminalState;

pub(crate) const BG_BASE: u32 = 0x111019;
pub(crate) const BG_SURFACE: u32 = 0x1B1829;
pub(crate) const BG_CARD: u32 = 0x242038;
pub(crate) const ACCENT: u32 = 0x8B5CF6;
pub(crate) const TEXT_PRIMARY: u32 = 0xF5F3FF;
pub(crate) const TEXT_MUTED: u32 = 0xA8A3C2;
pub(crate) const GREEN: u32 = 0x22C55E;
pub(crate) const RED: u32 = 0xEF4444;
pub(crate) const AMBER: u32 = 0xF59E0B;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Gates,
    Profiles,
    Egress,
    ControlPlane,
    Terminal,
    MicroVm,
}

pub struct CordonWorkspace {
    pub focus_handle: FocusHandle,
    pub active_tab: ActiveTab,
    pub profile: SandboxProfile,
    pub gates: Vec<GatePolicy>,
    pub sample_urls: Vec<String>,
    pub control_plane: ControlPlaneSnapshot,
    pub terminal: TerminalState,
    pub microvm: MicroVmState,
    pub main_scroll: ScrollHandle,
    pub term_scroll: ScrollHandle,
    pub vm_scroll: ScrollHandle,
    pub status_message: String,
    pub dry_run_launch: bool,
}

impl CordonWorkspace {
    pub fn new(api_url: String, cx: &mut Context<Self>) -> Self {
        let control_plane = probe_control_plane(&api_url);
        Self {
            focus_handle: cx.focus_handle(),
            active_tab: ActiveTab::Gates,
            profile: SandboxProfile::AiAgent,
            gates: default_five_gates(),
            sample_urls: sample_egress_urls(),
            control_plane,
            terminal: TerminalState::new(),
            microvm: MicroVmState::new(),
            main_scroll: ScrollHandle::new(),
            term_scroll: ScrollHandle::new(),
            vm_scroll: ScrollHandle::new(),
            status_message: "Ready - 5-Gate Linux Confinement Policy Active".to_string(),
            dry_run_launch: true,
        }
    }

    pub(crate) fn gate4_enabled(&self) -> bool {
        self.gates.get(3).map(|g| g.enabled).unwrap_or(true)
    }

    fn current_evaluations(&self) -> Vec<EgressEvalResult> {
        let rules = self.profile.default_egress_rules();
        let gate4_on = self.gate4_enabled();
        self.sample_urls
            .iter()
            .map(|u| evaluate_egress_url(u, &rules, gate4_on))
            .collect()
    }

    pub(crate) fn run_terminal_input(&mut self, cmd: String, cx: &mut Context<Self>) {
        match self.terminal.execute_command(&cmd, self.profile) {
            Ok(display) => {
                self.status_message = format!("Running: {display}");
                self.spawn_terminal_poller(cx);
            }
            Err(err) => {
                self.status_message = format!("Terminal: {err}");
            }
        }
        cx.notify();
    }

    fn spawn_terminal_poller(&self, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(75))
                    .await;
                let keep_going = this
                    .update(cx, |ws, cx| {
                        let changed = ws.terminal.poll_stream();
                        if changed {
                            cx.notify();
                        }
                        ws.terminal.running
                    })
                    .unwrap_or(false);
                if !keep_going {
                    break;
                }
            }
        })
        .detach();
    }

    fn handle_key_down(
        &mut self,
        event: &KeyDownEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let key = event.keystroke.key.as_str();
        let mods = &event.keystroke.modifiers;
        let has_cmd_mod = mods.control || mods.alt || mods.platform;

        match self.active_tab {
            ActiveTab::Terminal => match key {
                "enter" => {
                    let cmd = self.terminal.input.clone();
                    if !cmd.trim().is_empty() {
                        self.terminal.clear_input();
                        self.run_terminal_input(cmd, cx);
                    }
                }
                "backspace" => {
                    self.terminal.backspace_input();
                    cx.notify();
                }
                "escape" => {
                    self.terminal.clear_input();
                    cx.notify();
                }
                "up" => {
                    self.terminal.history_prev();
                    cx.notify();
                }
                "down" => {
                    self.terminal.history_next();
                    cx.notify();
                }
                _ if !has_cmd_mod => {
                    if let Some(ch) = &event.keystroke.key_char
                        && !ch.chars().any(char::is_control)
                    {
                        self.terminal.push_input_str(ch);
                        cx.notify();
                    }
                }
                _ => {}
            },
            ActiveTab::MicroVm => match key {
                "enter" => match self.microvm.active_field {
                    MicroVmField::AllowlistInput => {
                        let raw = self.microvm.allowlist_input.clone();
                        match self.microvm.add_allowlist_entry(&raw) {
                            Ok(host) => {
                                let gate4 = self.gate4_enabled();
                                self.microvm.evaluate_test_url(gate4);
                                self.status_message = format!("Added L7 allowlist host: {host}");
                            }
                            Err(e) => self.status_message = format!("Allowlist: {e}"),
                        }
                        cx.notify();
                    }
                    MicroVmField::TestUrlInput => {
                        let gate4 = self.gate4_enabled();
                        let res = self.microvm.evaluate_test_url(gate4);
                        self.status_message = format!(
                            "MicroVM L7 eval {}: {}",
                            res.url,
                            if res.allowed { "ALLOW" } else { "DENY" }
                        );
                        cx.notify();
                    }
                    _ => {}
                },
                "backspace" => {
                    self.microvm.backspace_active_field();
                    cx.notify();
                }
                "escape" => {
                    self.microvm.active_field = MicroVmField::None;
                    cx.notify();
                }
                _ if !has_cmd_mod => {
                    if let Some(ch) = &event.keystroke.key_char
                        && !ch.chars().any(char::is_control)
                    {
                        self.microvm.push_char_to_active_field(ch);
                        cx.notify();
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }

    fn launch_profile(&mut self, profile: SandboxProfile) {
        self.profile = profile;
        let cmd_str = profile.default_command();
        if self.dry_run_launch {
            self.status_message = format!("DRY-RUN LAUNCH: {cmd_str}");
            return;
        }
        match Command::new("cordon")
            .args([
                "run",
                "--profile",
                profile.slug(),
                "--mem-mib",
                &profile.memory_mib().to_string(),
                "--pids-max",
                &profile.max_pids().to_string(),
                "--",
                "/bin/sh",
                "-c",
                "id && uname -a",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => {
                self.status_message = format!(
                    "Spawned cordon profile '{}' (PID {})",
                    profile.slug(),
                    child.id()
                );
            }
            Err(e) => {
                self.status_message =
                    format!("Could not spawn 'cordon' binary ({e}). Preview: {cmd_str}");
            }
        }
    }

    fn export_audit(&mut self) {
        let evals = self.current_evaluations();
        let path = std::env::temp_dir().join("cordon-audit-report.json");
        match export_audit_json(self.profile, &self.gates, &evals, &path) {
            Ok(rep) => {
                self.status_message = format!(
                    "Exported JSON audit ({}, score {}/100) to {}",
                    rep.profile,
                    rep.posture_score,
                    path.display()
                );
            }
            Err(e) => {
                self.status_message = format!("Audit export failed: {e}");
            }
        }
    }

    fn render_nav(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let tabs = [
            (ActiveTab::Gates, "1. 5-Gate Policy"),
            (ActiveTab::Profiles, "2. 6-Profile Launcher"),
            (ActiveTab::Egress, "3. L3-L7 Egress"),
            (ActiveTab::ControlPlane, "4. Control Plane"),
            (ActiveTab::Terminal, "5. Terminal"),
            (ActiveTab::MicroVm, "6. MicroVM Manager"),
        ];
        let mut bar = div()
            .flex()
            .flex_row()
            .flex_wrap()
            .gap_2()
            .px_4()
            .py_2()
            .bg(rgb(BG_SURFACE));
        for (tab, label) in tabs {
            let active = self.active_tab == tab;
            bar = bar.child(
                div()
                    .id(label)
                    .px_3()
                    .py_1()
                    .rounded_md()
                    .cursor_pointer()
                    .bg(rgb(if active { ACCENT } else { BG_CARD }))
                    .text_color(rgb(TEXT_PRIMARY))
                    .text_sm()
                    .on_click(cx.listener(move |this, _ev, window, cx| {
                        this.active_tab = tab;
                        window.focus(&this.focus_handle, cx);
                        cx.notify();
                    }))
                    .child(label),
            );
        }
        bar
    }

    fn render_gates_tab(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let score = compute_posture_score(&self.gates);
        let checks = default_hardening_checks(&self.gates);
        let mut gate_list = div().flex().flex_col().gap_2();
        for (idx, gate) in self.gates.iter().enumerate() {
            let badge_bg = if gate.enabled { GREEN } else { RED };
            let badge_txt = if gate.enabled { "ENFORCED" } else { "BYPASSED" };
            gate_list = gate_list.child(
                div()
                    .id(("gate-row", idx))
                    .flex()
                    .flex_row()
                    .justify_between()
                    .items_center()
                    .p_3()
                    .rounded_md()
                    .bg(rgb(BG_CARD))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _ev, _win, cx| {
                        if let Some(g) = this.gates.get_mut(idx) {
                            g.enabled = !g.enabled;
                            this.status_message = format!(
                                "Gate {} ({}) -> {}",
                                g.number,
                                g.name,
                                if g.enabled { "ENFORCED" } else { "BYPASSED" }
                            );
                        }
                        cx.notify();
                    }))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(div().text_sm().text_color(rgb(TEXT_PRIMARY)).child(format!(
                                "Gate {}: {} (weight {})",
                                gate.number, gate.name, gate.weight
                            )))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(TEXT_MUTED))
                                    .child(format!("{} | {}", gate.mechanism, gate.summary)),
                            ),
                    )
                    .child(
                        div()
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgb(badge_bg))
                            .text_xs()
                            .text_color(rgb(0x0B0A10))
                            .child(badge_txt),
                    ),
            );
        }

        let mut ch_list = div().flex().flex_row().flex_wrap().gap_2().pt_2();
        for ch in checks {
            ch_list = ch_list.child(
                div()
                    .px_2()
                    .py_1()
                    .rounded_sm()
                    .bg(rgb(BG_SURFACE))
                    .text_xs()
                    .text_color(rgb(if ch.enforced { GREEN } else { AMBER }))
                    .child(format!(
                        "[{}] {} - {}",
                        if ch.enforced { "PASS" } else { "WARN" },
                        ch.code,
                        ch.title
                    )),
            );
        }

        div()
            .id("gates-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .track_scroll(&self.main_scroll)
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .flex()
                    .flex_row()
                    .justify_between()
                    .items_center()
                    .child(
                        div()
                            .text_base()
                            .text_color(rgb(TEXT_PRIMARY))
                            .child(format!(
                                "Interactive 5-Gate Confinement Policy (Posture Score: {score}/100)"
                            )),
                    )
                    .child(div().text_xs().text_color(rgb(TEXT_MUTED)).child(
                        "Click any gate to toggle enforcement and inspect CH-01..CH-08 delta",
                    )),
            )
            .child(gate_list)
            .child(
                div()
                    .text_sm()
                    .text_color(rgb(TEXT_PRIMARY))
                    .child("CH-01..CH-08 Enterprise Hardening Matrix"),
            )
            .child(ch_list)
    }

    fn render_profiles_tab(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let mut grid = div().flex().flex_col().gap_2();
        for (idx, profile) in SandboxProfile::ALL.into_iter().enumerate() {
            let selected = self.profile == profile;
            grid = grid.child(
                div()
                    .id(profile.slug())
                    .flex()
                    .flex_row()
                    .justify_between()
                    .items_center()
                    .p_3()
                    .rounded_md()
                    .bg(rgb(if selected { 0x312652 } else { BG_CARD }))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(div().text_sm().text_color(rgb(TEXT_PRIMARY)).child(format!(
                                "{} [{}] - {} MiB RAM, {} PIDs max",
                                profile.title(),
                                profile.slug(),
                                profile.memory_mib(),
                                profile.max_pids()
                            )))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(TEXT_MUTED))
                                    .child(profile.description()),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(ACCENT))
                                    .child(profile.default_command()),
                            ),
                    )
                    .child(
                        div()
                            .id(("launch-btn", idx))
                            .px_3()
                            .py_1()
                            .rounded_md()
                            .cursor_pointer()
                            .bg(rgb(ACCENT))
                            .text_xs()
                            .text_color(rgb(TEXT_PRIMARY))
                            .on_click(cx.listener(move |this, _ev, _win, cx| {
                                this.launch_profile(profile);
                                cx.notify();
                            }))
                            .child(if self.dry_run_launch {
                                "Preview Launch"
                            } else {
                                "Launch"
                            }),
                    ),
            );
        }

        div()
            .id("profiles-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .track_scroll(&self.main_scroll)
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .flex()
                    .flex_row()
                    .justify_between()
                    .items_center()
                    .child(
                        div()
                            .text_base()
                            .text_color(rgb(TEXT_PRIMARY))
                            .child("6-Profile Universal Quick Launcher"),
                    )
                    .child(
                        div()
                            .id("toggle-dry-run")
                            .px_3()
                            .py_1()
                            .rounded_md()
                            .cursor_pointer()
                            .bg(rgb(BG_CARD))
                            .text_xs()
                            .text_color(rgb(if self.dry_run_launch { AMBER } else { GREEN }))
                            .on_click(cx.listener(|this, _ev, _win, cx| {
                                this.dry_run_launch = !this.dry_run_launch;
                                cx.notify();
                            }))
                            .child(if self.dry_run_launch {
                                "Mode: Safe Dry-Run (Click for Live Exec)"
                            } else {
                                "Mode: Live Exec (Click for Dry-Run)"
                            }),
                    ),
            )
            .child(grid)
    }

    fn render_egress_tab(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let evals = self.current_evaluations();
        let mut rows = div().flex().flex_col().gap_2();
        for ev in evals {
            let color = if ev.allowed { GREEN } else { RED };
            let verdict = if ev.allowed { "ALLOW" } else { "DENY" };
            rows = rows.child(
                div()
                    .flex()
                    .flex_row()
                    .justify_between()
                    .items_center()
                    .p_3()
                    .rounded_md()
                    .bg(rgb(BG_CARD))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(div().text_sm().text_color(rgb(TEXT_PRIMARY)).child(ev.url))
                            .child(div().text_xs().text_color(rgb(TEXT_MUTED)).child(format!(
                                "host={}:{} | rule={} | {}",
                                ev.host, ev.port, ev.matched_rule, ev.reason
                            ))),
                    )
                    .child(
                        div()
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgb(color))
                            .text_xs()
                            .text_color(rgb(0x0B0A10))
                            .child(verdict),
                    ),
            );
        }

        div()
            .id("egress-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .track_scroll(&self.main_scroll)
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .flex()
                    .flex_row()
                    .justify_between()
                    .items_center()
                    .child(
                        div()
                            .text_base()
                            .text_color(rgb(TEXT_PRIMARY))
                            .child(format!(
                                "L3-L7 Egress Allow/Deny Evaluator (Active Profile: {})",
                                self.profile.slug()
                            )),
                    )
                    .child(
                        div()
                            .id("export-audit-btn")
                            .px_3()
                            .py_1()
                            .rounded_md()
                            .cursor_pointer()
                            .bg(rgb(ACCENT))
                            .text_xs()
                            .text_color(rgb(TEXT_PRIMARY))
                            .on_click(cx.listener(|this, _ev, _win, cx| {
                                this.export_audit();
                                cx.notify();
                            }))
                            .child("Export JSON Audit Report"),
                    ),
            )
            .child(rows)
    }

    fn render_control_plane_tab(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let cp = &self.control_plane;
        let mut sbx_list = div().flex().flex_col().gap_2();
        if cp.sandboxes.is_empty() {
            sbx_list = sbx_list.child(
                div()
                    .p_3()
                    .rounded_md()
                    .bg(rgb(BG_CARD))
                    .text_sm()
                    .text_color(rgb(TEXT_MUTED))
                    .child("No active sandboxes reported by :8095 Control Plane."),
            );
        } else {
            for sbx in &cp.sandboxes {
                sbx_list = sbx_list.child(
                    div()
                        .p_3()
                        .rounded_md()
                        .bg(rgb(BG_CARD))
                        .flex()
                        .flex_row()
                        .justify_between()
                        .child(
                            div()
                                .text_sm()
                                .text_color(rgb(TEXT_PRIMARY))
                                .child(format!("{} (profile: {})", sbx.id, sbx.profile)),
                        )
                        .child(div().text_xs().text_color(rgb(GREEN)).child(format!(
                            "{} | PID {:?}",
                            sbx.status,
                            sbx.pid.unwrap_or(0)
                        ))),
                );
            }
        }

        div()
            .id("cp-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .track_scroll(&self.main_scroll)
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .flex()
                    .flex_row()
                    .justify_between()
                    .items_center()
                    .child(
                        div()
                            .text_base()
                            .text_color(rgb(TEXT_PRIMARY))
                            .child(format!("Control Plane Health ({})", cp.endpoint)),
                    )
                    .child(
                        div()
                            .id("refresh-cp-btn")
                            .px_3()
                            .py_1()
                            .rounded_md()
                            .cursor_pointer()
                            .bg(rgb(ACCENT))
                            .text_xs()
                            .text_color(rgb(TEXT_PRIMARY))
                            .on_click(cx.listener(|this, _ev, _win, cx| {
                                let ep = this.control_plane.endpoint.clone();
                                this.control_plane = probe_control_plane(&ep);
                                this.status_message =
                                    format!("Probed {} -> {}", ep, this.control_plane.status_line);
                                cx.notify();
                            }))
                            .child("Probe :8095 Now"),
                    ),
            )
            .child(
                div()
                    .p_3()
                    .rounded_md()
                    .bg(rgb(BG_CARD))
                    .text_sm()
                    .text_color(rgb(if cp.online { GREEN } else { AMBER }))
                    .child(cp.status_line.clone()),
            )
            .child(sbx_list)
    }
}

impl Render for CordonWorkspace {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let score = compute_posture_score(&self.gates);
        let body = match self.active_tab {
            ActiveTab::Gates => self.render_gates_tab(cx).into_any_element(),
            ActiveTab::Profiles => self.render_profiles_tab(cx).into_any_element(),
            ActiveTab::Egress => self.render_egress_tab(cx).into_any_element(),
            ActiveTab::ControlPlane => self.render_control_plane_tab(cx).into_any_element(),
            ActiveTab::Terminal => self.render_terminal_tab(cx).into_any_element(),
            ActiveTab::MicroVm => self.render_microvm_tab(cx).into_any_element(),
        };

        div()
            .id("cordon-root")
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(Self::handle_key_down))
            .flex()
            .flex_col()
            .size_full()
            .overflow_hidden()
            .bg(rgb(BG_BASE))
            .text_color(rgb(TEXT_PRIMARY))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .justify_between()
                    .items_center()
                    .px_4()
                    .py_3()
                    .bg(rgb(0x171326))
                    .child(
                        div()
                            .text_lg()
                            .text_color(rgb(TEXT_PRIMARY))
                            .child("PyCentric Cordon - Enterprise Sandbox Control Center"),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_3()
                            .text_xs()
                            .child(
                                div()
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgb(BG_CARD))
                                    .text_color(rgb(if score >= 80 { GREEN } else { AMBER }))
                                    .child(format!("Posture: {score}/100")),
                            )
                            .child(
                                div()
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgb(BG_CARD))
                                    .text_color(rgb(if self.control_plane.online {
                                        GREEN
                                    } else {
                                        AMBER
                                    }))
                                    .child(if self.control_plane.online {
                                        ":8095 ONLINE"
                                    } else {
                                        ":8095 OFFLINE"
                                    }),
                            ),
                    ),
            )
            .child(self.render_nav(cx))
            .child(div().flex_1().min_h_0().flex().flex_col().p_4().child(body))
            .child(
                div()
                    .px_4()
                    .py_2()
                    .bg(rgb(BG_SURFACE))
                    .text_xs()
                    .text_color(rgb(TEXT_MUTED))
                    .child(self.status_message.clone()),
            )
    }
}
