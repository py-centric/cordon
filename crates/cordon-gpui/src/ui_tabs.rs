#![forbid(unsafe_code)]
//! Interactive Terminal and MicroVM Manager tab renderers for `cordon-gpui`.

use gpui::{
    Context, InteractiveElement, IntoElement, ParentElement, StatefulInteractiveElement, Styled,
    div, rgb,
};

use crate::microvm::{MicroVmField, MicroVmStatus};
use crate::terminal::{LineStream, TERMINAL_PRESETS};
use crate::ui::{
    ACCENT, AMBER, BG_BASE, BG_CARD, BG_SURFACE, CordonWorkspace, GREEN, RED, TEXT_MUTED,
    TEXT_PRIMARY,
};

impl CordonWorkspace {
    pub(crate) fn render_terminal_tab(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let mut presets_row = div().flex().flex_row().flex_wrap().gap_2();
        for preset in TERMINAL_PRESETS {
            let cmd = preset.command.to_string();
            presets_row = presets_row.child(
                div()
                    .id(preset.id)
                    .px_3()
                    .py_1()
                    .rounded_md()
                    .cursor_pointer()
                    .bg(rgb(BG_CARD))
                    .text_xs()
                    .text_color(rgb(TEXT_PRIMARY))
                    .on_click(cx.listener(move |this, _ev, window, cx| {
                        window.focus(&this.focus_handle, cx);
                        this.run_terminal_input(cmd.clone(), cx);
                    }))
                    .child(preset.label),
            );
        }

        let mut output_col = div().flex().flex_col().gap_1();
        for line in &self.terminal.lines {
            let color = match line.stream {
                LineStream::System => TEXT_MUTED,
                LineStream::Command => ACCENT,
                LineStream::Stdout => TEXT_PRIMARY,
                LineStream::Stderr => RED,
            };
            output_col = output_col.child(div().text_xs().text_color(rgb(color)).child(format!(
                "{} {}",
                line.stream.prefix(),
                line.text
            )));
        }

        let input_display = if self.terminal.input.is_empty() {
            "Type command (e.g. cordon doctor) and press Enter...".to_string()
        } else {
            format!("{}_", self.terminal.input)
        };
        let input_color = if self.terminal.input.is_empty() {
            TEXT_MUTED
        } else {
            TEXT_PRIMARY
        };

        div()
            .flex_1()
            .min_h_0()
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
                            .child("Interactive Cordon Terminal (Up/Down history, Enter to run)"),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .child(
                                div()
                                    .id("term-mode-toggle")
                                    .px_3()
                                    .py_1()
                                    .rounded_md()
                                    .cursor_pointer()
                                    .bg(rgb(BG_CARD))
                                    .text_xs()
                                    .text_color(rgb(if self.terminal.confined_shell {
                                        GREEN
                                    } else {
                                        AMBER
                                    }))
                                    .on_click(cx.listener(|this, _ev, _win, cx| {
                                        this.terminal.confined_shell =
                                            !this.terminal.confined_shell;
                                        cx.notify();
                                    }))
                                    .child(if self.terminal.confined_shell {
                                        format!("Shell: Confined ({})", self.profile.slug())
                                    } else {
                                        "Shell: Direct CLI / Host sh".to_string()
                                    }),
                            )
                            .child(
                                div()
                                    .id("term-clear-btn")
                                    .px_3()
                                    .py_1()
                                    .rounded_md()
                                    .cursor_pointer()
                                    .bg(rgb(BG_CARD))
                                    .text_xs()
                                    .text_color(rgb(TEXT_PRIMARY))
                                    .on_click(cx.listener(|this, _ev, _win, cx| {
                                        this.terminal.clear_output();
                                        cx.notify();
                                    }))
                                    .child("Clear Output"),
                            ),
                    ),
            )
            .child(presets_row)
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap_2()
                    .items_center()
                    .child(
                        div()
                            .id("term-input-box")
                            .flex_1()
                            .px_3()
                            .py_2()
                            .rounded_md()
                            .bg(rgb(BG_SURFACE))
                            .border_1()
                            .border_color(rgb(ACCENT))
                            .cursor_text()
                            .text_sm()
                            .text_color(rgb(input_color))
                            .on_click(cx.listener(|this, _ev, window, cx| {
                                window.focus(&this.focus_handle, cx);
                                cx.notify();
                            }))
                            .child(format!("$ {input_display}")),
                    )
                    .child(
                        div()
                            .id("term-run-btn")
                            .px_4()
                            .py_2()
                            .rounded_md()
                            .cursor_pointer()
                            .bg(rgb(if self.terminal.running { AMBER } else { ACCENT }))
                            .text_xs()
                            .text_color(rgb(TEXT_PRIMARY))
                            .on_click(cx.listener(|this, _ev, window, cx| {
                                window.focus(&this.focus_handle, cx);
                                let cmd = this.terminal.input.clone();
                                if !cmd.trim().is_empty() {
                                    this.terminal.clear_input();
                                    this.run_terminal_input(cmd, cx);
                                }
                            }))
                            .child(if self.terminal.running {
                                "Running..."
                            } else {
                                "Run"
                            }),
                    ),
            )
            .child(
                div()
                    .id("terminal-output-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .track_scroll(&self.term_scroll)
                    .p_3()
                    .rounded_md()
                    .bg(rgb(0x0B0A10))
                    .child(output_col),
            )
    }

    pub(crate) fn render_microvm_tab(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let vm = &self.microvm;
        let mut inst_list = div().flex().flex_col().gap_2();
        for (idx, inst) in vm.instances.iter().enumerate() {
            let selected = idx == vm.selected_instance;
            let status_color = match inst.status {
                MicroVmStatus::Running => GREEN,
                MicroVmStatus::Stopped => AMBER,
                MicroVmStatus::Failed => RED,
            };
            inst_list = inst_list.child(
                div()
                    .id(("vm-inst", idx))
                    .flex()
                    .flex_row()
                    .justify_between()
                    .items_center()
                    .p_3()
                    .rounded_md()
                    .cursor_pointer()
                    .bg(rgb(if selected { 0x312652 } else { BG_CARD }))
                    .on_click(cx.listener(move |this, _ev, _win, cx| {
                        this.microvm.select_instance(idx);
                        cx.notify();
                    }))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(div().text_sm().text_color(rgb(TEXT_PRIMARY)).child(format!(
                                "{} [{}] - {} vCPU, {} MiB RAM",
                                inst.config.name, inst.id, inst.config.vcpus, inst.config.ram_mib
                            )))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(TEXT_MUTED))
                                    .child(inst.last_event.clone()),
                            ),
                    )
                    .child(
                        div()
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgb(status_color))
                            .text_xs()
                            .text_color(rgb(0x0B0A10))
                            .child(inst.status.label()),
                    ),
            );
        }

        let mut allow_chips = div().flex().flex_row().flex_wrap().gap_2();
        for (idx, host) in vm.custom_allowlist.iter().enumerate() {
            allow_chips = allow_chips.child(
                div()
                    .id(("vm-allow-chip", idx))
                    .px_2()
                    .py_1()
                    .rounded_sm()
                    .cursor_pointer()
                    .bg(rgb(BG_SURFACE))
                    .text_xs()
                    .text_color(rgb(GREEN))
                    .on_click(cx.listener(move |this, _ev, _win, cx| {
                        this.microvm.remove_allowlist_entry(idx);
                        let g4 = this.gate4_enabled();
                        this.microvm.evaluate_test_url(g4);
                        cx.notify();
                    }))
                    .child(format!("{host} [x]")),
            );
        }

        let eval_banner = if let Some(ev) = &vm.last_eval {
            let color = if ev.allowed { GREEN } else { RED };
            div()
                .p_2()
                .rounded_sm()
                .bg(rgb(BG_BASE))
                .text_xs()
                .text_color(rgb(color))
                .child(format!(
                    "[{}] {}:{} (rule: {}) - {}",
                    if ev.allowed { "ALLOW" } else { "DENY" },
                    ev.host,
                    ev.port,
                    ev.matched_rule,
                    ev.reason
                ))
        } else {
            div()
                .text_xs()
                .text_color(rgb(TEXT_MUTED))
                .child("No evaluation yet")
        };

        let field_border = |field: MicroVmField| {
            if vm.active_field == field {
                ACCENT
            } else {
                BG_SURFACE
            }
        };

        div()
            .id("microvm-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .track_scroll(&self.vm_scroll)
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
                            .child("Gate 3.5 MicroVM Manager (KVM / Firecracker)"),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .child(
                                div()
                                    .id("vm-launch-btn")
                                    .px_3()
                                    .py_1()
                                    .rounded_md()
                                    .cursor_pointer()
                                    .bg(rgb(GREEN))
                                    .text_xs()
                                    .text_color(rgb(0x0B0A10))
                                    .on_click(cx.listener(|this, _ev, _win, cx| {
                                        let dry = this.dry_run_launch;
                                        match this.microvm.launch_selected(dry) {
                                            Ok(m) | Err(m) => this.status_message = m,
                                        }
                                        cx.notify();
                                    }))
                                    .child(if self.dry_run_launch {
                                        "Launch (Dry-Run)"
                                    } else {
                                        "Launch MicroVM"
                                    }),
                            )
                            .child(
                                div()
                                    .id("vm-stop-btn")
                                    .px_3()
                                    .py_1()
                                    .rounded_md()
                                    .cursor_pointer()
                                    .bg(rgb(RED))
                                    .text_xs()
                                    .text_color(rgb(TEXT_PRIMARY))
                                    .on_click(cx.listener(|this, _ev, _win, cx| {
                                        this.status_message = this.microvm.stop_selected();
                                        cx.notify();
                                    }))
                                    .child("Stop"),
                            )
                            .child(
                                div()
                                    .id("vm-inspect-btn")
                                    .px_3()
                                    .py_1()
                                    .rounded_md()
                                    .cursor_pointer()
                                    .bg(rgb(ACCENT))
                                    .text_xs()
                                    .text_color(rgb(TEXT_PRIMARY))
                                    .on_click(cx.listener(|this, _ev, _win, cx| {
                                        this.microvm.inspect_selected();
                                        this.status_message =
                                            "Refreshed MicroVM inspection JSON".to_string();
                                        cx.notify();
                                    }))
                                    .child("Inspect"),
                            ),
                    ),
            )
            .child(inst_list)
            .child(
                div()
                    .p_3()
                    .rounded_md()
                    .bg(rgb(BG_CARD))
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(TEXT_PRIMARY))
                            .child("Hardware & Image Configuration"),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_4()
                            .items_center()
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .gap_2()
                                    .items_center()
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgb(TEXT_MUTED))
                                            .child(format!("vCPUs: {}", vm.config.vcpus)),
                                    )
                                    .child(
                                        div()
                                            .id("vcpu-dec")
                                            .px_2()
                                            .py_1()
                                            .rounded_sm()
                                            .cursor_pointer()
                                            .bg(rgb(BG_SURFACE))
                                            .text_xs()
                                            .on_click(cx.listener(|this, _ev, _win, cx| {
                                                this.microvm.adjust_vcpus(-1);
                                                cx.notify();
                                            }))
                                            .child("-"),
                                    )
                                    .child(
                                        div()
                                            .id("vcpu-inc")
                                            .px_2()
                                            .py_1()
                                            .rounded_sm()
                                            .cursor_pointer()
                                            .bg(rgb(BG_SURFACE))
                                            .text_xs()
                                            .on_click(cx.listener(|this, _ev, _win, cx| {
                                                this.microvm.adjust_vcpus(1);
                                                cx.notify();
                                            }))
                                            .child("+"),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .gap_2()
                                    .items_center()
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgb(TEXT_MUTED))
                                            .child(format!("RAM: {} MiB", vm.config.ram_mib)),
                                    )
                                    .child(
                                        div()
                                            .id("ram-dec")
                                            .px_2()
                                            .py_1()
                                            .rounded_sm()
                                            .cursor_pointer()
                                            .bg(rgb(BG_SURFACE))
                                            .text_xs()
                                            .on_click(cx.listener(|this, _ev, _win, cx| {
                                                this.microvm.adjust_ram_mib(-256);
                                                cx.notify();
                                            }))
                                            .child("-256"),
                                    )
                                    .child(
                                        div()
                                            .id("ram-inc")
                                            .px_2()
                                            .py_1()
                                            .rounded_sm()
                                            .cursor_pointer()
                                            .bg(rgb(BG_SURFACE))
                                            .text_xs()
                                            .on_click(cx.listener(|this, _ev, _win, cx| {
                                                this.microvm.adjust_ram_mib(256);
                                                cx.notify();
                                            }))
                                            .child("+256"),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .id("vm-kernel-input")
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgb(BG_SURFACE))
                            .border_1()
                            .border_color(rgb(field_border(MicroVmField::KernelPath)))
                            .cursor_text()
                            .text_xs()
                            .on_click(cx.listener(|this, _ev, window, cx| {
                                this.microvm.active_field = MicroVmField::KernelPath;
                                window.focus(&this.focus_handle, cx);
                                cx.notify();
                            }))
                            .child(format!("Kernel: {}", vm.config.kernel_path)),
                    )
                    .child(
                        div()
                            .id("vm-rootfs-input")
                            .px_2()
                            .py_1()
                            .rounded_sm()
                            .bg(rgb(BG_SURFACE))
                            .border_1()
                            .border_color(rgb(field_border(MicroVmField::RootfsPath)))
                            .cursor_text()
                            .text_xs()
                            .on_click(cx.listener(|this, _ev, window, cx| {
                                this.microvm.active_field = MicroVmField::RootfsPath;
                                window.focus(&this.focus_handle, cx);
                                cx.notify();
                            }))
                            .child(format!("Rootfs: {}", vm.config.rootfs_path)),
                    ),
            )
            .child(
                div()
                    .p_3()
                    .rounded_md()
                    .bg(rgb(BG_CARD))
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div().text_sm().text_color(rgb(TEXT_PRIMARY)).child(
                            "L7 Egress Allowlist Editor & URL Tester (Click chip to remove)",
                        ),
                    )
                    .child(allow_chips)
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .child(
                                div()
                                    .id("vm-allow-input")
                                    .flex_1()
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgb(BG_SURFACE))
                                    .border_1()
                                    .border_color(rgb(field_border(MicroVmField::AllowlistInput)))
                                    .cursor_text()
                                    .text_xs()
                                    .on_click(cx.listener(|this, _ev, window, cx| {
                                        this.microvm.active_field = MicroVmField::AllowlistInput;
                                        window.focus(&this.focus_handle, cx);
                                        cx.notify();
                                    }))
                                    .child(if vm.allowlist_input.is_empty() {
                                        "Add host pattern (e.g. *.github.com)...".to_string()
                                    } else {
                                        vm.allowlist_input.clone()
                                    }),
                            )
                            .child(
                                div()
                                    .id("vm-allow-add")
                                    .px_3()
                                    .py_1()
                                    .rounded_sm()
                                    .cursor_pointer()
                                    .bg(rgb(ACCENT))
                                    .text_xs()
                                    .on_click(cx.listener(|this, _ev, _win, cx| {
                                        let raw = this.microvm.allowlist_input.clone();
                                        match this.microvm.add_allowlist_entry(&raw) {
                                            Ok(h) => {
                                                let g4 = this.gate4_enabled();
                                                this.microvm.evaluate_test_url(g4);
                                                this.status_message = format!("Added host: {h}");
                                            }
                                            Err(e) => this.status_message = e,
                                        }
                                        cx.notify();
                                    }))
                                    .child("Add Host"),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .child(
                                div()
                                    .id("vm-test-url-input")
                                    .flex_1()
                                    .px_2()
                                    .py_1()
                                    .rounded_sm()
                                    .bg(rgb(BG_SURFACE))
                                    .border_1()
                                    .border_color(rgb(field_border(MicroVmField::TestUrlInput)))
                                    .cursor_text()
                                    .text_xs()
                                    .on_click(cx.listener(|this, _ev, window, cx| {
                                        this.microvm.active_field = MicroVmField::TestUrlInput;
                                        window.focus(&this.focus_handle, cx);
                                        cx.notify();
                                    }))
                                    .child(format!("Test URL: {}", vm.test_url_input)),
                            )
                            .child(
                                div()
                                    .id("vm-eval-btn")
                                    .px_3()
                                    .py_1()
                                    .rounded_sm()
                                    .cursor_pointer()
                                    .bg(rgb(ACCENT))
                                    .text_xs()
                                    .on_click(cx.listener(|this, _ev, _win, cx| {
                                        let g4 = this.gate4_enabled();
                                        let res = this.microvm.evaluate_test_url(g4);
                                        this.status_message = format!(
                                            "Evaluated {}: {}",
                                            res.url,
                                            if res.allowed { "ALLOW" } else { "DENY" }
                                        );
                                        cx.notify();
                                    }))
                                    .child("Test URL"),
                            ),
                    )
                    .child(eval_banner),
            )
            .child(
                div()
                    .p_3()
                    .rounded_md()
                    .bg(rgb(0x0B0A10))
                    .text_xs()
                    .text_color(rgb(TEXT_MUTED))
                    .child(vm.inspect_report.clone()),
            )
    }
}
