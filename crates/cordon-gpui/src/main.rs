#![forbid(unsafe_code)]
//! Native GPUI desktop companion entrypoint for Cordon (`cordon-gpui`).

use gpui::{App, Bounds, WindowBounds, WindowOptions, prelude::*, px, size};
use gpui_platform::application;

use cordon_gpui::ui::CordonWorkspace;

fn resolve_api_url<I: Iterator<Item = String>>(mut args: I, env_url: Option<String>) -> String {
    while let Some(arg) = args.next() {
        if arg == "--api-url"
            && let Some(val) = args.next()
        {
            return val;
        }
    }
    env_url.unwrap_or_else(|| "http://127.0.0.1:8095".to_string())
}

fn main() {
    let api_url = resolve_api_url(
        std::env::args().skip(1),
        std::env::var("CORDON_API_URL").ok(),
    );

    application().run(move |cx: &mut App| {
        let bounds = Bounds::centered(None, size(px(1280.0), px(840.0)), cx);
        let url_clone = api_url.clone();
        let _ = cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                ..Default::default()
            },
            |window, cx| {
                cx.new(|cx| {
                    let ws = CordonWorkspace::new(url_clone, cx);
                    window.focus(&ws.focus_handle, cx);
                    ws
                })
            },
        );
        cx.activate(true);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_default_and_override_api_url() {
        assert_eq!(
            resolve_api_url(std::iter::empty(), None),
            "http://127.0.0.1:8095"
        );
        assert_eq!(
            resolve_api_url(
                std::iter::empty(),
                Some("http://127.0.0.1:9095".to_string())
            ),
            "http://127.0.0.1:9095"
        );
        assert_eq!(
            resolve_api_url(
                vec!["--api-url".to_string(), "http://127.0.0.1:9999".to_string()].into_iter(),
                Some("http://127.0.0.1:9095".to_string())
            ),
            "http://127.0.0.1:9999"
        );
    }
}
