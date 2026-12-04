//! Cordon GPUI desktop client: sandbox CRUD, configuration, monitoring, MicroVM planning.

mod api;
mod api_types;
mod form;
mod i18n;
mod i18n_locales;
mod model;
mod theme;
mod ui;

use gpui::{App, AppContext, Bounds, QuitMode, WindowBounds, WindowOptions, px, size};
use ui::CordonApp;

fn main() {
    let base =
        std::env::var("CORDON_API_URL").unwrap_or_else(|_| "http://127.0.0.1:8095".to_owned());
    let token = std::env::var("CORDON_API_TOKEN").ok().or_else(|| {
        std::env::var("CORDON_API_TOKEN_FILE")
            .ok()
            .and_then(|path| std::fs::read_to_string(path).ok())
            .map(|token| token.trim().to_owned())
            .filter(|token| !token.is_empty())
    });
    gpui_platform::application()
        .with_quit_mode(QuitMode::LastWindowClosed)
        .run(move |cx: &mut App| {
            let base = base.clone();
            let token = token.clone();
            let bounds = Bounds::centered(None, size(px(1440.), px(900.)), cx);
            cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    ..Default::default()
                },
                move |_, cx| cx.new(|cx| CordonApp::new(base.clone(), token.clone(), cx)),
            )
            .expect("open Cordon GPUI window");
            cx.activate(true);
        });
}
