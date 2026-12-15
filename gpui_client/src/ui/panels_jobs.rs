//! Global job history with explicit job-level log selection.

use super::components::{button, chip};
use super::panels::{filter_row, message};
use super::{ConfirmAction, CordonApp, Field};
use gpui::{AnyElement, Context, Window, div, prelude::*};

pub(super) fn jobs(
    app: &mut CordonApp,
    colors: &crate::theme::Palette,
    window: &mut Window,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    let filter = filter_row(app, Field::JobSearch, colors, window, cx);
    let running = chip(
        "jobs-running",
        app.t("jobs.running_only"),
        app.job_running_only,
        colors,
    )
    .on_click(cx.listener(|app, _, _, cx| {
        app.job_running_only = !app.job_running_only;
        cx.notify();
    }));
    let jobs = app.filtered_jobs();
    let rows =
        jobs.into_iter()
            .take(200)
            .enumerate()
            .map(|(index, job)| {
                let sandbox = app
                    .sandboxes
                    .iter()
                    .find(|record| record.id == job.sandbox_id)
                    .map_or_else(|| job.sandbox_id.clone(), |record| record.name.clone());
                let target = job.clone();
                let stop_id = job.sandbox_id.clone();
                let running = job.status == crate::api::JobStatus::Running;
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .p_2()
                    .rounded_md()
                    .bg(colors.background)
                    .child(div().text_sm().child(format!("{sandbox} / {}", job.job_id)))
                    .child(div().text_xs().child(format!(
                            "{} | {} | {}",
                            job.status.label(),
                            job.started_at,
                            job.exit_code
                                .map_or_else(|| "-".to_owned(), |exit| exit.to_string())
                        )))
                    .child(div().text_xs().child(job.command.join(" ")))
                    .child(
                        div()
                            .flex()
                            .gap_1()
                            .child(
                                chip(("job-logs", index), app.t("nav.logs"), false, colors)
                                    .on_click(cx.listener(move |app, _, _, cx| {
                                        app.open_job(target.clone(), cx);
                                        cx.notify();
                                    })),
                            )
                            .child(
                                button(
                                    ("job-stop", index),
                                    app.t("toolbar.stop"),
                                    false,
                                    running && !app.busy,
                                    colors,
                                )
                                .on_click(cx.listener(
                                    move |app, _, _, cx| {
                                        if running && !app.busy {
                                            app.confirm =
                                                Some(ConfirmAction::StopSandbox(stop_id.clone()));
                                            cx.notify();
                                        }
                                    },
                                )),
                            ),
                    )
                    .into_any_element()
            })
            .collect::<Vec<_>>();
    div()
        .flex()
        .flex_col()
        .gap_2()
        .child(filter)
        .child(running)
        .when(rows.is_empty(), |this| {
            this.child(message(app.t("empty.jobs"), colors))
        })
        .children(rows)
        .into_any_element()
}
