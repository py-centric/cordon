//! Connection status and redacted diagnostics.

use gpui::{AnyElement, ClipboardItem, Context, Window, div, prelude::*};

use crate::theme::Palette;

use super::CordonApp;
use super::components::{button, row, status_dot};

pub(super) fn connection(
    app: &mut CordonApp,
    colors: &Palette,
    window: &mut Window,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    let url_input = super::panels::filter_row(app, super::Field::ConnectionUrl, colors, window, cx);
    let token_input =
        super::panels::filter_row(app, super::Field::ConnectionToken, colors, window, cx);
    let health = app
        .health
        .as_ref()
        .and_then(|value| value.get("status"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or(app.t("connection.unknown"));
    let readiness = app
        .readiness
        .as_ref()
        .and_then(|value| value.get("status"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or(app.t("connection.unknown"));
    let version = app
        .health
        .as_ref()
        .and_then(|value| value.get("version"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or(app.t("connection.unknown"));
    let auth = if app.api.has_token() {
        app.t("connection.auth_token")
    } else {
        app.t("connection.auth_none")
    };
    let rows = vec![
        row(app.t("connection.base"), app.api.base().to_owned(), colors).into_any_element(),
        row(app.t("connection.auth"), auth, colors).into_any_element(),
        row(app.t("connection.version"), version, colors).into_any_element(),
        row(app.t("connection.health"), health, colors).into_any_element(),
        row(app.t("connection.readiness"), readiness, colors).into_any_element(),
        row(
            app.t("connection.last_refresh"),
            format!("{}s ago", app.last_refresh.elapsed().as_secs()),
            colors,
        )
        .into_any_element(),
        row(
            app.t("connection.failures"),
            app.poll_failures.to_string(),
            colors,
        )
        .into_any_element(),
    ];
    let health_ok = health == "ok";
    let readiness_ok = readiness == "ready" || readiness == "ok";
    div()
        .flex()
        .flex_col()
        .gap_2()
        .child(div().text_lg().child(app.t("connection.title")))
        .child(div().text_sm().child(app.t("connection.base")))
        .child(url_input)
        .child(div().text_sm().child(app.t("connection.token")))
        .child(token_input)
        .child(
            button(
                "connection-reconnect",
                app.t("connection.reconnect"),
                true,
                !app.busy,
                colors,
            )
            .on_click(cx.listener(|app, _, _, cx| {
                app.reconnect(cx);
                cx.notify();
            })),
        )
        .child(div().text_xs().child(app.t("connection.session_only")))
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(status_dot(health_ok, colors))
                .child(status_dot(readiness_ok, colors)),
        )
        .children(rows)
        .child(
            div()
                .flex()
                .gap_2()
                .child(
                    button(
                        "connection-test",
                        app.t("connection.test"),
                        true,
                        !app.refreshing,
                        colors,
                    )
                    .on_click(cx.listener(|app, _, _, cx| {
                        app.refresh_async(cx, true);
                        cx.notify();
                    })),
                )
                .child(
                    button(
                        "connection-copy",
                        app.t("connection.copy"),
                        false,
                        true,
                        colors,
                    )
                    .on_click(cx.listener(|app, _, _, cx| {
                        cx.write_to_clipboard(ClipboardItem::new_string(app.diagnostics()));
                        app.status = app.t("connection.copied").to_owned();
                        cx.notify();
                    })),
                ),
        )
        .into_any_element()
}
