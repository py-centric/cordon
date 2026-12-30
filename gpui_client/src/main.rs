//! Cordon GPUI desktop client: sandbox CRUD, configuration, monitoring, MicroVM planning.

mod api;
mod api_support;
mod api_types;
mod cordonfile_builder;
mod form;
mod i18n;
mod i18n_locales;
mod model;
mod settings;
mod theme;
mod ui;

use gpui::{App, AppContext, Bounds, QuitMode, WindowBounds, WindowOptions, px, size};
use ui::CordonApp;

fn main() {
    let base =
        std::env::var("CORDON_API_URL").unwrap_or_else(|_| "http://127.0.0.1:8095".to_owned());
    let token = read_token().unwrap_or_else(|error| {
        eprintln!("cordon-gpui: {error}");
        std::process::exit(1);
    });
    let api = api::ApiClient::new(base, token).unwrap_or_else(|error| {
        eprintln!("cordon-gpui: {error}");
        std::process::exit(1);
    });

    gpui_platform::application()
        .with_quit_mode(QuitMode::LastWindowClosed)
        .run(move |cx: &mut App| {
            let api = api.clone();
            let bounds = Bounds::centered(None, size(px(1440.), px(900.)), cx);
            cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    ..Default::default()
                },
                move |_, cx| cx.new(|cx| CordonApp::new(api.clone(), cx)),
            )
            .expect("open Cordon GPUI window");
            cx.activate(true);
        });
}

/// Reads the bearer token from the environment or an explicit token file.
fn read_token() -> Result<Option<String>, String> {
    if let Ok(token) = std::env::var("CORDON_API_TOKEN") {
        let token = token.trim();
        if token.is_empty() {
            return Err("CORDON_API_TOKEN is set but empty".to_owned());
        }
        return Ok(Some(token.to_owned()));
    }
    if let Ok(path) = std::env::var("CORDON_API_TOKEN_FILE") {
        let raw = std::fs::read_to_string(&path)
            .map_err(|error| format!("read CORDON_API_TOKEN_FILE {path}: {error}"))?;
        let token = raw.trim();
        if token.is_empty() {
            return Err(format!("CORDON_API_TOKEN_FILE {path} is empty"));
        }
        return Ok(Some(token.to_owned()));
    }
    Ok(None)
}
