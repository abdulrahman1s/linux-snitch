//! Names of countries, seas and cities: which ones there is room for.

use crate::data::{Kind, LABELS};
use crate::projection::{View, shortest};
use gtk::{gdk, graphene, gsk, pango, prelude::*};
use std::collections::HashMap;

struct Placed {
    index: usize,
    /// From the point to the text, and the size of the text.
    offset: (f64, f64),
}

/// What they were placed for.
#[derive(Clone, Copy, PartialEq)]
struct Room {
    zoom: f64,
    /// Left, top, right, bottom in the world.
    area: [f64; 4],
}

#[derive(Default)]
pub struct Labels {
    layouts: HashMap<usize, (pango::Layout, f64, f64)>,
    /// As drawn, with the edge around the letters: that takes the graphics card a step of its
    /// own for each, which is too much in every frame.
    pictures: HashMap<usize, gdk::Texture>,
    dot: Option<gdk::Texture>,
    /// The scale of the screen and the colors that they are for.
    made_for: (f64, bool),
    placed: Vec<Placed>,
    room: Option<Room>,
}

/// Around the letters in a picture, for their edge.
const EDGE: f64 = 3.0;

/// How far around the widget names are placed, so that few moves need new ones.
const AROUND: f64 = 400.0;
const DOT: f64 = 2.6;

impl Labels {
    /// Another font or size of text.
    pub fn clear(&mut self) {
        *self = Self::default();
    }

    fn layout(&mut self, widget: &gtk::Widget, index: usize) -> (pango::Layout, f64, f64) {
        let make = || {
            let label = &LABELS[index];
            let layout = widget.create_pango_layout(Some(&label.text));
            let mut font = widget.pango_context().font_description().unwrap_or_default();
            let attributes = pango::AttrList::new();
            let (size, weight, spacing) = match label.kind {
                Kind::Country => (10.0, pango::Weight::Bold, 0.7),
                Kind::Sea => (11.0, pango::Weight::Medium, 1.6),
                Kind::Capital => (12.0, pango::Weight::Semibold, 0.0),
                Kind::City => (11.0, pango::Weight::Medium, 0.0),
            };
            // Letters of Arabic are joined, have no italics, and are lower in the same size.
            let latin = label.text.chars().all(|c| c < '\u{590}');
            let size = if latin { size } else { size + 1.5 };
            font.set_absolute_size(size * f64::from(pango::SCALE));
            font.set_weight(weight);
            if latin {
                if label.kind == Kind::Sea {
                    font.set_style(pango::Style::Italic);
                }
                let spacing = (spacing * f64::from(pango::SCALE)) as i32;
                attributes.insert(pango::AttrInt::new_letter_spacing(spacing));
            }
            layout.set_attributes(Some(&attributes));
            layout.set_font_description(Some(&font));
            layout.set_alignment(pango::Alignment::Center);
            if matches!(label.kind, Kind::Country | Kind::Sea) {
                layout.set_width(84 * pango::SCALE);
                layout.set_wrap(pango::WrapMode::Word);
                // As wide as its longest line, not as it might be.
                let (width, _) = layout.pixel_size();
                layout.set_width((width + 2) * pango::SCALE);
            }
            let (width, height) = layout.pixel_size();
            (layout, f64::from(width), f64::from(height))
        };
        self.layouts.entry(index).or_insert_with(make).clone()
    }

    fn place(&mut self, widget: &gtk::Widget, view: &View) {
        let world = view.world();
        let margin = |size: f64| (size / 2.0 + AROUND) / world;
        let (x, y) = view.center;
        let (wide, high) = (margin(view.width), margin(view.height));
        let fits = self.room.is_some_and(|room| {
            let (half_w, half_h) = (view.width / 2.0 / world, view.height / 2.0 / world);
            (room.zoom - view.zoom).abs() < 1e-9
                && (shortest(room.area[0] + wide, x).abs() + half_w <= wide || wide >= 0.5)
                && y - half_h >= room.area[1].min(0.0)
                && (y - half_h - room.area[1]).min(room.area[3] - y - half_h) >= -1e-9
        });
        if fits {
            return;
        }
        self.room = Some(Room { zoom: view.zoom, area: [x - wide, y - high, x + wide, y + high] });
        self.placed.clear();
        let mut taken: Vec<[f64; 4]> = Vec::new();
        for (index, label) in LABELS.iter().enumerate() {
            let from = match label.kind {
                Kind::Country => label.zoom - 0.3,
                Kind::Sea => label.zoom - 0.2,
                Kind::Capital => (label.zoom - 0.2).max(3.2),
                Kind::City => label.zoom + 0.2,
            };
            let too_late = label.kind == Kind::Country && view.zoom > 7.5;
            let dx = shortest(x, label.at.0);
            let dy = label.at.1 - y;
            if view.zoom < from || too_late || dx.abs() > wide || dy.abs() > high {
                continue;
            }
            let (_, width, height) = self.layout(widget, index);
            let (px, py) = (dx * world, dy * world);
            let city = matches!(label.kind, Kind::Capital | Kind::City);
            let beside = DOT + 2.5;
            let places: &[(f64, f64)] = if city {
                &[(beside, -height * 0.55), (-beside - width, -height * 0.55)]
            } else {
                &[(-width / 2.0, -height / 2.0)]
            };
            let free = places.iter().find(|(left, top)| {
                let area = [px + left - 3.0, py + top, px + left + width + 3.0, py + top + height];
                !taken.iter().any(|other| overlap(other, &area))
            });
            if let Some(&offset) = free {
                let (left, top) = (px + offset.0, py + offset.1);
                taken.push([left - 6.0, top - 1.0, left + width + 6.0, top + height + 1.0]);
                if city {
                    taken.push([px - DOT, py - DOT, px + DOT, py + DOT]);
                }
                self.placed.push(Placed { index, offset });
            }
        }
    }

    /// Without the cities for which `covered` says that a marker is on them.
    pub fn draw(
        &mut self,
        widget: &gtk::Widget,
        snapshot: &gtk::Snapshot,
        view: &View,
        dark: bool,
        covered: impl Fn((f64, f64)) -> bool,
    ) {
        self.place(widget, view);
        let native = widget.native();
        let scale = native.as_ref().and_then(|n| n.surface()).map_or(1.0, |s| s.scale());
        if self.made_for != (scale, dark) {
            self.made_for = (scale, dark);
            self.pictures.clear();
            self.dot = None;
        }
        let Some(renderer) = native.and_then(|native| native.renderer()) else { return };
        let dot = self.dot.get_or_insert_with(|| dot(&renderer, dark, scale)).clone();
        let city = |kind| matches!(kind, Kind::Capital | Kind::City);
        let shown: Vec<&Placed> = self
            .placed
            .iter()
            .filter(|placed| {
                let label = &LABELS[placed.index];
                !(city(label.kind) && covered(label.at))
            })
            .collect();
        for copy in view.copies(AROUND) {
            for placed in &shown {
                let label = &LABELS[placed.index];
                let (x, y) = view.to_screen((label.at.0 + f64::from(copy), label.at.1));
                let (left, top) = (x + placed.offset.0, y + placed.offset.1);
                let (layout, width, height) = &self.layouts[&placed.index];
                let outside = left > view.width || left + width + 20.0 < 0.0;
                if outside || top > view.height || top + height < 0.0 {
                    continue;
                }
                if city(label.kind) {
                    snapshot.append_texture(&dot, &around((x, y), DOT + 1.0));
                }
                let round = |at: f64| ((at * scale).round() / scale) as f32;
                let picture = self
                    .pictures
                    .entry(placed.index)
                    .or_insert_with(|| picture(&renderer, layout, label.kind, dark, scale));
                let edge = EDGE as f32;
                let area = graphene::Rect::new(
                    round(left) - edge,
                    round(top) - edge,
                    (f64::from(picture.width()) / scale) as f32,
                    (f64::from(picture.height()) / scale) as f32,
                );
                snapshot.append_texture(picture, &area);
            }
        }
    }
}

fn color(kind: Kind, dark: bool) -> gdk::RGBA {
    match (kind, dark) {
        (Kind::Country, false) => rgba(0x93, 0x40, 0x88, 1.0),
        (Kind::Country, true) => rgba(0xd3, 0xa5, 0xdb, 1.0),
        (Kind::Sea, false) => rgba(0x1c, 0x6c, 0xa8, 0.9),
        (Kind::Sea, true) => rgba(0x74, 0xa9, 0xcc, 0.9),
        (_, false) => rgba(0x20, 0x28, 0x2c, 1.0),
        (_, true) => rgba(0xe2, 0xe8, 0xea, 1.0),
    }
}

fn around((x, y): (f64, f64), radius: f64) -> graphene::Rect {
    let size = radius as f32 * 2.0;
    graphene::Rect::new((x - radius) as f32, (y - radius) as f32, size, size)
}

fn dot(renderer: &gsk::Renderer, dark: bool, scale: f64) -> gdk::Texture {
    let ground = if dark { rgba(0x15, 0x22, 0x2e, 1.0) } else { gdk::RGBA::WHITE };
    let snapshot = gtk::Snapshot::new();
    snapshot.scale(scale as f32, scale as f32);
    let middle = (DOT + 1.0, DOT + 1.0);
    disc(&snapshot, middle, DOT, &color(Kind::City, dark));
    disc(&snapshot, middle, DOT - 1.1, &ground);
    let size = ((DOT + 1.0) * 2.0 * scale).ceil() as f32;
    let area = graphene::Rect::new(0.0, 0.0, size, size);
    renderer.render_texture(snapshot.to_node().expect("two discs"), Some(&area))
}

/// The text in the pixels of the screen.
fn picture(
    renderer: &gsk::Renderer,
    layout: &pango::Layout,
    kind: Kind,
    dark: bool,
    scale: f64,
) -> gdk::Texture {
    let halo = if dark { rgba(0x10, 0x1c, 0x28, 0.85) } else { rgba(255, 255, 255, 0.75) };
    let snapshot = gtk::Snapshot::new();
    snapshot.scale(scale as f32, scale as f32);
    snapshot.translate(&graphene::Point::new(EDGE as f32, EDGE as f32));
    let text = color(kind, dark);
    if kind == Kind::Sea {
        snapshot.append_layout(layout, &text);
    } else {
        let shadows = [(-0.8, 0.0), (0.8, 0.0), (0.0, -0.8), (0.0, 0.8)]
            .map(|(x, y)| gsk::Shadow::new(halo, x, y, 0.0));
        snapshot.push_shadow(&shadows);
        snapshot.append_layout(layout, &text);
        snapshot.pop();
    }
    let (width, height) = layout.pixel_size();
    let size = |length: i32| ((f64::from(length) + 2.0 * EDGE) * scale).ceil() as f32;
    let area = graphene::Rect::new(0.0, 0.0, size(width), size(height));
    let nothing = || gsk::ColorNode::new(&gdk::RGBA::TRANSPARENT, &area).upcast();
    renderer.render_texture(snapshot.to_node().unwrap_or_else(nothing), Some(&area))
}

fn overlap(a: &[f64; 4], b: &[f64; 4]) -> bool {
    a[0] < b[2] && b[0] < a[2] && a[1] < b[3] && b[1] < a[3]
}

pub fn rgba(red: u8, green: u8, blue: u8, alpha: f32) -> gdk::RGBA {
    let part = |value: u8| f32::from(value) / 255.0;
    gdk::RGBA::new(part(red), part(green), part(blue), alpha)
}

pub fn disc(snapshot: &gtk::Snapshot, at: (f64, f64), radius: f64, color: &gdk::RGBA) {
    let bounds = around(at, radius);
    snapshot.push_rounded_clip(&gsk::RoundedRect::from_rect(bounds, radius as f32));
    snapshot.append_color(color, &bounds);
    snapshot.pop();
}
