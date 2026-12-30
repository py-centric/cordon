//! Persisted workbench customization panel.

use gpui::{AnyElement, Context, div, prelude::*};

use crate::i18n::Locale;
use crate::settings::Density;
use crate::theme::{Palette, ThemePreset};

use super::CordonApp;
use super::components::{button, chip, row};
use super::panels::message;

pub(super) fn settings(
    app: &mut CordonApp,
    colors: &Palette,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    let theme_chips = [
        (ThemePreset::Light, "theme.light"),
        (ThemePreset::Dark, "theme.dark"),
        (ThemePreset::WarmPaper, "theme.warm_paper"),
        (ThemePreset::HighContrast, "theme.high_contrast"),
    ]
    .into_iter()
    .enumerate()
    .map(|(index, (theme, key))| {
        chip(
            ("settings-theme", index),
            app.t(key),
            app.theme == theme,
            colors,
        )
        .on_click(cx.listener(move |app, _, _, cx| {
            app.set_theme(theme);
            cx.notify();
        }))
    });
    let locale_chips = [
        (Locale::En, "EN"),
        (Locale::Af, "AF"),
        (Locale::Zu, "ZU"),
        (Locale::Ve, "VE"),
        (Locale::Es, "ES"),
    ]
    .into_iter()
    .enumerate()
    .map(|(index, (locale, label))| {
        chip(
            ("settings-locale", index),
            label,
            app.locale == locale,
            colors,
        )
        .on_click(cx.listener(move |app, _, _, cx| {
            app.set_locale(locale);
            cx.notify();
        }))
    });
    let density_chips = [
        (Density::Compact, "settings.density_compact"),
        (Density::Comfortable, "settings.density_comfortable"),
        (Density::Spacious, "settings.density_spacious"),
    ]
    .into_iter()
    .enumerate()
    .map(|(index, (density, key))| {
        chip(
            ("settings-density", index),
            app.t(key),
            app.settings.density == density,
            colors,
        )
        .on_click(cx.listener(move |app, _, _, cx| {
            app.set_density(density);
            cx.notify();
        }))
    });
    div()
        .flex()
        .flex_col()
        .gap_2()
        .child(div().text_lg().child(app.t("settings.title")))
        .child(row(
            app.t("settings.theme"),
            app.t(theme_key(app.theme)),
            colors,
        ))
        .child(div().flex().flex_wrap().gap_1().children(theme_chips))
        .child(row(
            app.t("settings.locale"),
            app.locale.code().to_owned(),
            colors,
        ))
        .child(div().flex().flex_wrap().gap_1().children(locale_chips))
        .child(row(
            app.t("settings.density"),
            app.t(density_key(app.settings.density)),
            colors,
        ))
        .child(div().flex().flex_wrap().gap_1().children(density_chips))
        .child(row(
            app.t("settings.font_size"),
            format!("{:.0} px", app.settings.font_size),
            colors,
        ))
        .child(
            div()
                .flex()
                .gap_1()
                .child(
                    chip("settings-font-down", "-", false, colors).on_click(cx.listener(
                        |app, _, _, cx| {
                            app.adjust_font_size(-1.0);
                            cx.notify();
                        },
                    )),
                )
                .child(
                    chip("settings-font-up", "+", false, colors).on_click(cx.listener(
                        |app, _, _, cx| {
                            app.adjust_font_size(1.0);
                            cx.notify();
                        },
                    )),
                ),
        )
        .child(row(
            app.t("settings.tab_size"),
            app.settings.tab_size.to_string(),
            colors,
        ))
        .child(
            div()
                .flex()
                .gap_1()
                .child(
                    chip("settings-tab-down", "-", false, colors).on_click(cx.listener(
                        |app, _, _, cx| {
                            app.adjust_tab_size(-1);
                            cx.notify();
                        },
                    )),
                )
                .child(
                    chip("settings-tab-up", "+", false, colors).on_click(cx.listener(
                        |app, _, _, cx| {
                            app.adjust_tab_size(1);
                            cx.notify();
                        },
                    )),
                ),
        )
        .child(
            chip(
                "settings-line-numbers",
                if app.settings.show_line_numbers {
                    app.t("settings.line_numbers_on")
                } else {
                    app.t("settings.line_numbers_off")
                },
                app.settings.show_line_numbers,
                colors,
            )
            .on_click(cx.listener(|app, _, _, cx| {
                app.toggle_line_numbers();
                cx.notify();
            })),
        )
        .child(
            chip(
                "settings-soft-wrap",
                if app.settings.soft_wrap {
                    app.t("settings.soft_wrap_on")
                } else {
                    app.t("settings.soft_wrap_off")
                },
                app.settings.soft_wrap,
                colors,
            )
            .on_click(cx.listener(|app, _, _, cx| {
                app.toggle_soft_wrap();
                cx.notify();
            })),
        )
        .child(
            button(
                "settings-reset-panes",
                app.t("settings.reset_panes"),
                false,
                true,
                colors,
            )
            .on_click(cx.listener(|app, _, _, cx| {
                app.reset_panes();
                cx.notify();
            })),
        )
        .child(row(
            app.t("settings.path"),
            app.settings_path.display().to_string(),
            colors,
        ))
        .child(message(app.t("settings.persisted"), colors))
        .into_any_element()
}

const fn theme_key(theme: ThemePreset) -> &'static str {
    match theme {
        ThemePreset::Light => "theme.light",
        ThemePreset::Dark => "theme.dark",
        ThemePreset::WarmPaper => "theme.warm_paper",
        ThemePreset::HighContrast => "theme.high_contrast",
    }
}

const fn density_key(density: Density) -> &'static str {
    match density {
        Density::Compact => "settings.density_compact",
        Density::Comfortable => "settings.density_comfortable",
        Density::Spacious => "settings.density_spacious",
    }
}
