//! Shaped, clipped editor surfaces with native input and exact mouse hit testing.

use super::editor::{geometry::EditorGeometry, syntax::Language};
use super::{CordonApp, Field, TextEditor};
use gpui::{
    AnyElement, Bounds, ContentMask, Context, CursorStyle, ElementInputHandler, MouseButton,
    PaintQuad, Role, TextAlign, Window, canvas, div, point, prelude::*, px, rgb_to_hsla, size,
    solid_background,
};
use std::rc::Rc;

#[path = "editor/decorations.rs"]
mod decorations;

#[derive(Clone, Copy, PartialEq)]
enum Target {
    Document,
    Query,
    Replacement,
}

fn editor(app: &CordonApp, field: Field, target: Target) -> Option<&TextEditor> {
    let document = app.editor(field)?;
    match target {
        Target::Document => Some(document),
        Target::Query => document.find.as_ref().map(|panel| &panel.query),
        Target::Replacement => document.find.as_ref().map(|panel| &panel.replacement),
    }
}

fn editor_mut(app: &mut CordonApp, field: Field, target: Target) -> Option<&mut TextEditor> {
    let document = app.editor_mut(field)?;
    match target {
        Target::Document => Some(document),
        Target::Query => document.find.as_mut().map(|panel| &mut panel.query),
        Target::Replacement => document.find.as_mut().map(|panel| &mut panel.replacement),
    }
}

/// All editable field renderers should use this surface instead of a text child.
pub(super) fn editor_value(
    app: &CordonApp,
    field: Field,
    _window: &Window,
    colors: &crate::theme::Palette,
    _fallback: &str,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    let panel = app.editor(field).and_then(|editor| editor.find.as_ref());
    div()
        .flex()
        .flex_col()
        .w_full()
        .min_w_0()
        .child(surface(app, field, Target::Document, colors, cx))
        .when_some(panel, |this, panel| {
            this.child(div().text_xs().child(app.t("editor.find")))
                .child(surface(app, field, Target::Query, colors, cx))
                .when(panel.replace, |this| {
                    this.child(div().text_xs().child(app.t("editor.replace")))
                        .child(surface(app, field, Target::Replacement, colors, cx))
                })
                .child(div().text_xs().child(app.t("editor.find_help")))
        })
        .into_any_element()
}

fn surface(
    app: &CordonApp,
    field: Field,
    target: Target,
    colors: &crate::theme::Palette,
    cx: &mut Context<CordonApp>,
) -> AnyElement {
    let Some(model) = editor(app, field, target) else {
        return div().into_any_element();
    };
    let multiline = model.multiline();
    let masked = field == Field::ConnectionToken;
    // Preserve byte offsets without ever painting credential contents.
    let text = if masked {
        "*".repeat(model.text().len())
    } else {
        model.text().to_owned()
    };
    let active = app.active_field == field
        && match (target, model.find.as_ref()) {
            (Target::Document, Some(_)) => false,
            (Target::Document, None) => true,
            (Target::Query, _) => app
                .editor(field)
                .and_then(|e| e.find.as_ref())
                .is_some_and(|panel| !panel.replacement_active),
            (Target::Replacement, _) => app
                .editor(field)
                .and_then(|e| e.find.as_ref())
                .is_some_and(|panel| panel.replacement_active),
        };
    let cursor = model.cursor();
    let selection = model.selection();
    let marked = model.marked.clone();
    let wrap = app.settings.soft_wrap && multiline;
    let numbers = app.settings.show_line_numbers && multiline;
    let language = match field {
        Field::Config if target == Target::Document => match app.form.config_format.as_str() {
            "json" => Language::Json,
            "toml" => Language::Toml,
            _ => Language::Cordonfile,
        },
        Field::SimBody if target == Target::Document => Language::Json,
        _ => Language::Plain,
    };
    let palette = *colors;
    let view = cx.entity();
    let paint_view = view.clone();
    let focus = app.focus.clone();
    let label = match target {
        Target::Document => app.t(field.label_key()),
        Target::Query => app.t("editor.find"),
        Target::Replacement => app.t("editor.replace"),
    }
    .to_owned();
    let draw = canvas(
        move |bounds, window, cx| {
            let gutter = if numbers { px(48.) } else { px(0.) };
            let text_bounds = Bounds::new(
                bounds.origin + point(gutter, px(0.)),
                size((bounds.size.width - gutter).max(px(1.)), bounds.size.height),
            );
            let mut style = window.text_style();
            style.font_family = "monospace".into();
            style.color = rgb_to_hsla(palette.text);
            let runs = decorations::runs(&text, language, selection, marked, &style, &palette);
            let shaped = window
                .text_system()
                .shape_text(
                    text.clone(),
                    px(14.),
                    &runs,
                    wrap.then_some(text_bounds.size.width),
                    None,
                )
                .ok()
                .map(Rc::new)?;
            let geometry = view.update(cx, |app, _| {
                let model = editor_mut(app, field, target)?;
                let scroll = model
                    .geometry
                    .as_ref()
                    .map_or(point(px(0.), px(0.)), |g| g.scroll);
                let mut geometry = EditorGeometry {
                    shaped,
                    bounds: text_bounds,
                    origin: text_bounds.origin - scroll,
                    scroll,
                    line_height: px(20.),
                };
                // Clamp after resizing, wrapping, deletion or external replacement.
                geometry.scroll_by(point(px(0.), px(0.)));
                if model.reveal_cursor && active {
                    geometry.reveal(cursor);
                }
                model.reveal_cursor = false;
                model.geometry = Some(geometry.clone());
                Some(geometry)
            })?;
            let mut labels = Vec::new();
            if numbers {
                let mut offset = 0;
                for (index, line) in text.split('\n').enumerate() {
                    if let Some(position) = geometry
                        .shaped
                        .visual_position_for_byte_index(offset, px(20.))
                    {
                        let number = (index + 1).to_string();
                        if let Ok(label) = window.text_system().shape_text(
                            number.clone(),
                            px(14.),
                            &[style.to_run(number.len())],
                            None,
                            None,
                        ) {
                            labels.push((
                                label,
                                point(bounds.origin.x, geometry.origin.y + position.y),
                            ));
                        }
                    }
                    offset += line.len() + 1;
                }
            }
            Some((geometry, labels))
        },
        move |bounds, state, window, cx| {
            let Some((geometry, labels)) = state else {
                return;
            };
            if active {
                window.handle_input(&focus, ElementInputHandler::new(bounds, paint_view), cx);
            }
            window.with_content_mask(
                Some(ContentMask {
                    bounds,
                    ..Default::default()
                }),
                |window| {
                    for (label, position) in labels {
                        let _ = label.paint(position, px(20.), TextAlign::Left, None, window, cx);
                    }
                },
            );
            window.with_content_mask(
                Some(ContentMask {
                    bounds: geometry.bounds,
                    ..Default::default()
                }),
                |window| {
                    let _ = geometry.shaped.paint_background(
                        geometry.origin,
                        px(20.),
                        TextAlign::Left,
                        None,
                        window,
                        cx,
                    );
                    let _ = geometry.shaped.paint(
                        geometry.origin,
                        px(20.),
                        TextAlign::Left,
                        None,
                        window,
                        cx,
                    );
                    if active && let Some(caret) = geometry.caret(cursor) {
                        window.paint_quad(
                            PaintQuad::new(caret).background(solid_background(palette.text)),
                        );
                    }
                },
            );
        },
    )
    .w_full()
    .h(px(if multiline { 160. } else { 48. }));
    div()
        .id(("editor-surface", field as usize * 3 + target as usize))
        .role(if masked {
            Role::PasswordInput
        } else if multiline {
            Role::MultilineTextInput
        } else {
            Role::TextInput
        })
        .aria_label(label)
        .min_w(px(48.))
        .min_h(px(48.))
        .w_full()
        .cursor(CursorStyle::IBeam)
        .child(draw)
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |app, event: &gpui::MouseDownEvent, window, cx| {
                app.active_field = field;
                window.focus(&app.focus, cx);
                if target == Target::Document {
                    if let Some(editor) = app.editor_mut(field) {
                        editor.find = None;
                    }
                } else if let Some(editor) = app.editor_mut(field)
                    && let Some(panel) = editor.find.as_mut()
                {
                    panel.replacement_active = target == Target::Replacement;
                }
                if let Some(model) = editor_mut(app, field, target)
                    && let Some(geometry) = model.geometry.as_ref()
                {
                    let offset = geometry.hit(event.position);
                    model.place_cursor(offset, event.modifiers.shift);
                    if event.click_count >= 3 {
                        model.select_all();
                    }
                    model.dragging = true;
                }
                cx.stop_propagation();
                cx.notify();
            }),
        )
        .on_mouse_move(
            cx.listener(move |app, event: &gpui::MouseMoveEvent, _, cx| {
                if let Some(model) = editor_mut(app, field, target)
                    && model.dragging
                {
                    if !event.dragging() {
                        model.dragging = false;
                        return;
                    }
                    if let Some(geometry) = model.geometry.as_ref() {
                        let offset = geometry.hit(event.position);
                        model.place_cursor(offset, true);
                        cx.notify();
                    }
                }
            }),
        )
        .on_mouse_up(
            MouseButton::Left,
            cx.listener(move |app, _, _, _| {
                if let Some(model) = editor_mut(app, field, target) {
                    model.dragging = false;
                }
            }),
        )
        .on_mouse_up_out(
            MouseButton::Left,
            cx.listener(move |app, _, _, _| {
                if let Some(model) = editor_mut(app, field, target) {
                    model.dragging = false;
                }
            }),
        )
        .on_scroll_wheel(
            cx.listener(move |app, event: &gpui::ScrollWheelEvent, _, cx| {
                if let Some(model) = editor_mut(app, field, target)
                    && let Some(geometry) = model.geometry.as_mut()
                {
                    geometry.scroll_by(event.delta.pixel_delta(px(20.)));
                    model.reveal_cursor = false;
                    cx.stop_propagation();
                    cx.notify();
                }
            }),
        )
        .into_any_element()
}
