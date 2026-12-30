//! Shared shaped geometry for hit testing, IME candidate placement and scrolling.

use gpui::{App, Bounds, Pixels, Point, Size, TextAlign, Window, WrappedLine, point, px, size};
use std::rc::Rc;

/// Multi-line shaped text with byte-offset mapping across logical lines.
#[derive(Debug)]
pub(crate) struct ShapedText {
    lines: Vec<WrappedLine>,
}

impl ShapedText {
    pub(crate) fn new(lines: impl IntoIterator<Item = WrappedLine>) -> Self {
        Self {
            lines: lines.into_iter().collect(),
        }
    }

    fn len(&self) -> usize {
        self.lines
            .iter()
            .map(|line| line.len() + 1)
            .sum::<usize>()
            .saturating_sub(1)
    }

    fn line_start(&self, target: usize) -> usize {
        self.lines
            .iter()
            .take(target)
            .map(|line| line.len() + 1)
            .sum()
    }

    pub(crate) fn size(&self, line_height: Pixels) -> Size<Pixels> {
        self.lines
            .iter()
            .fold(size(px(0.), px(0.)), |extent, line| {
                let line_size = line.size(line_height);
                size(
                    extent.width.max(line_size.width),
                    extent.height + line_size.height,
                )
            })
    }

    pub(crate) fn closest_byte_index_for_pixel_point(
        &self,
        position: Point<Pixels>,
        line_height: Pixels,
    ) -> Result<usize, usize> {
        if self.lines.is_empty() || position.y < px(0.) {
            return Err(0);
        }
        if position.y >= self.size(line_height).height {
            return Err(self.len());
        }
        let line_index = ((position.y / line_height) as usize).min(self.lines.len() - 1);
        let line = &self.lines[line_index];
        let start = self.line_start(line_index);
        let local = point(position.x, position.y - line_height * line_index);
        match line.closest_index_for_position(local, line_height) {
            Ok(index) => Ok(start + index),
            Err(index) => Err(start + index),
        }
    }

    pub(crate) fn visual_position_for_byte_index(
        &self,
        offset: usize,
        line_height: Pixels,
    ) -> Option<Point<Pixels>> {
        if offset > self.len() {
            return None;
        }
        let mut start = 0;
        let mut y = px(0.);
        for (index, line) in self.lines.iter().enumerate() {
            let end = start + line.len();
            if offset >= start && offset <= end {
                let relative = line.position_for_index(offset - start, line_height)?;
                return Some(point(relative.x, y + relative.y));
            }
            start = end + 1;
            y += line.size(line_height).height;
            if index + 1 == self.lines.len() && offset == start.saturating_sub(1) {
                return Some(point(px(0.), y));
            }
        }
        None
    }

    pub(crate) fn paint(
        &self,
        origin: Point<Pixels>,
        line_height: Pixels,
        align: TextAlign,
        bounds: Option<Bounds<Pixels>>,
        window: &mut Window,
        cx: &mut App,
    ) -> gpui::Result<()> {
        let mut y = px(0.);
        for line in &self.lines {
            line.paint(
                origin + point(px(0.), y),
                line_height,
                align,
                bounds,
                window,
                cx,
            )?;
            y += line.size(line_height).height;
        }
        Ok(())
    }

    pub(crate) fn paint_background(
        &self,
        origin: Point<Pixels>,
        line_height: Pixels,
        align: TextAlign,
        bounds: Option<Bounds<Pixels>>,
        window: &mut Window,
        cx: &mut App,
    ) -> gpui::Result<()> {
        let mut y = px(0.);
        for line in &self.lines {
            line.paint_background(
                origin + point(px(0.), y),
                line_height,
                align,
                bounds,
                window,
                cx,
            )?;
            y += line.size(line_height).height;
        }
        Ok(())
    }
}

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
