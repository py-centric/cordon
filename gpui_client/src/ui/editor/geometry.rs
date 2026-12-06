//! Shared shaped geometry for hit testing, IME candidate placement and scrolling.

use gpui::{Bounds, Pixels, Point, ShapedText, point, px, size};
use std::rc::Rc;

#[derive(Debug, Clone)]
pub(crate) struct EditorGeometry {
    pub shaped: Rc<ShapedText>,
    pub bounds: Bounds<Pixels>,
    pub origin: Point<Pixels>,
    pub scroll: Point<Pixels>,
    pub line_height: Pixels,
}

impl EditorGeometry {
    pub fn hit(&self, position: Point<Pixels>) -> usize {
        self.shaped
            .closest_byte_index_for_pixel_point(position - self.origin, self.line_height)
            .unwrap_or_else(|index| index)
    }

    pub fn caret(&self, offset: usize) -> Option<Bounds<Pixels>> {
        self.shaped
            .visual_position_for_byte_index(offset, self.line_height)
            .map(|position| Bounds::new(self.origin + position, size(px(1.), self.line_height)))
    }

    pub fn reveal(&mut self, offset: usize) {
        let Some(caret) = self
            .shaped
            .visual_position_for_byte_index(offset, self.line_height)
        else {
            return;
        };
        let visible = self.bounds.size;
        self.scroll.x = self
            .scroll
            .x
            .max(caret.x - visible.width + px(8.))
            .min(caret.x)
            .max(px(0.));
        self.scroll.y = self
            .scroll
            .y
            .max(caret.y + self.line_height - visible.height)
            .min(caret.y)
            .max(px(0.));
        self.origin = self.bounds.origin - self.scroll;
    }

    pub fn scroll_by(&mut self, delta: Point<Pixels>) {
        let extent = self.shaped.size(self.line_height);
        self.scroll = point(
            (self.scroll.x - delta.x)
                .clamp(px(0.), (extent.width - self.bounds.size.width).max(px(0.))),
            (self.scroll.y - delta.y).clamp(
                px(0.),
                (extent.height - self.bounds.size.height).max(px(0.)),
            ),
        );
        self.origin = self.bounds.origin - self.scroll;
    }
}
