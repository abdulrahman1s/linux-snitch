//! The picture of a site: its icon, or a tile with its first letter.

use gtk::prelude::*;
use gtk::subclass::prelude::*;
use gtk::{gdk, glib, graphene, gsk, pango};

mod imp {
    use super::*;
    use std::cell::OnceCell;

    pub enum Look {
        Icon(gdk::Texture),
        Letter(pango::Layout, gdk::RGBA),
    }

    #[derive(Default)]
    pub struct Tile {
        pub look: OnceCell<Look>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for Tile {
        const NAME: &'static str = "SnitchTile";
        type Type = super::Tile;
        type Interfaces = (gdk::Paintable,);
    }

    impl ObjectImpl for Tile {}

    impl PaintableImpl for Tile {
        fn flags(&self) -> gdk::PaintableFlags {
            gdk::PaintableFlags::STATIC_SIZE | gdk::PaintableFlags::STATIC_CONTENTS
        }

        fn intrinsic_aspect_ratio(&self) -> f64 {
            1.0
        }

        fn snapshot(&self, snapshot: &gdk::Snapshot, width: f64, height: f64) {
            let Some(snapshot) = snapshot.downcast_ref::<gtk::Snapshot>() else { return };
            let (width, height) = (width as f32, height as f32);
            match self.look.get() {
                Some(Look::Icon(texture)) => {
                    let scale =
                        (width / texture.width() as f32).min(height / texture.height() as f32);
                    let (w, h) = (texture.width() as f32 * scale, texture.height() as f32 * scale);
                    let area = graphene::Rect::new((width - w) / 2.0, (height - h) / 2.0, w, h);
                    // It is much larger than it is shown.
                    snapshot.append_scaled_texture(texture, gsk::ScalingFilter::Trilinear, &area);
                }
                Some(Look::Letter(layout, color)) => {
                    let area = graphene::Rect::new(0.0, 0.0, width, height);
                    let round = gsk::RoundedRect::from_rect(area, width.min(height) * 0.24);
                    snapshot.push_rounded_clip(&round);
                    snapshot.append_color(color, &area);
                    snapshot.pop();
                    // Its own size is that of the font, and it is drawn as large as needed.
                    let scale = height * 0.68 / super::FONT as f32;
                    let (ink, _) = layout.pixel_extents();
                    let middle = |start: i32, size: i32| start as f32 + size as f32 / 2.0;
                    snapshot.save();
                    snapshot.translate(&graphene::Point::new(width / 2.0, height / 2.0));
                    snapshot.scale(scale, scale);
                    snapshot.translate(&graphene::Point::new(
                        -middle(ink.x(), ink.width()),
                        -middle(ink.y(), ink.height()),
                    ));
                    snapshot.append_layout(layout, &gdk::RGBA::WHITE);
                    snapshot.restore();
                }
                None => {}
            }
        }
    }
}

/// Large, so that rounding to pixels does not move the letter.
const FONT: i32 = 64;

glib::wrapper! {
    pub struct Tile(ObjectSubclass<imp::Tile>) @implements gdk::Paintable;
}

impl Tile {
    fn with(look: imp::Look) -> Self {
        let tile: Self = glib::Object::new();
        let _ = tile.imp().look.set(look);
        tile
    }

    pub fn icon(texture: gdk::Texture) -> Self {
        Self::with(imp::Look::Icon(texture))
    }

    pub fn letter(widget: &impl IsA<gtk::Widget>, domain: &str) -> Self {
        let layout = widget.create_pango_layout(Some(&first_letter(domain)));
        let mut font = pango::FontDescription::new();
        font.set_family("sans-serif");
        font.set_weight(pango::Weight::Bold);
        font.set_absolute_size(f64::from(FONT * pango::SCALE));
        layout.set_font_description(Some(&font));
        let (red, green, blue) = color(domain);
        Self::with(imp::Look::Letter(layout, gdk::RGBA::new(red, green, blue, 1.0)))
    }
}

fn first_letter(domain: &str) -> String {
    let name = glib::hostname_to_unicode(domain);
    let name = name.as_ref().map_or(domain, |name| name.as_str());
    let first = name.chars().find(|letter| letter.is_alphanumeric());
    first.map_or_else(|| "?".into(), |letter| letter.to_uppercase().collect())
}

/// The same one each time, and dark enough for white on it, in a light or a dark window.
fn color(domain: &str) -> (f32, f32, f32) {
    // FNV: the one of the standard library may change.
    let hash = domain
        .bytes()
        .fold(0x811c_9dc5_u32, |hash, byte| (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193));
    let hue = ((hash ^ (hash >> 16)) % 360) as f32;
    let mut light = 0.75;
    loop {
        let color = from_hue(hue, light);
        if contrast_with_white(color) >= 4.5 {
            return color;
        }
        light -= 0.02;
    }
}

fn from_hue(hue: f32, light: f32) -> (f32, f32, f32) {
    let reach = 0.5 * light.min(1.0 - light);
    let part = |shift: f32| {
        let at = (shift + hue / 30.0) % 12.0;
        light - reach * (at - 3.0).min(9.0 - at).clamp(-1.0, 1.0)
    };
    (part(0.0), part(8.0), part(4.0))
}

fn contrast_with_white((red, green, blue): (f32, f32, f32)) -> f32 {
    let linear = |part: f32| {
        if part <= 0.040_45 { part / 12.92 } else { ((part + 0.055) / 1.055).powf(2.4) }
    };
    1.05 / (0.2126 * linear(red) + 0.7152 * linear(green) + 0.0722 * linear(blue) + 0.05)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letters() {
        assert_eq!(first_letter("example.com"), "E");
        assert_eq!(first_letter("xn--mgbh0fb.net"), "م");
        assert_eq!(first_letter("-"), "?");
    }

    #[test]
    fn colors() {
        assert_eq!(color("example.com"), color("example.com"));
        assert_ne!(color("example.com"), color("example.net"));
        for at in 0..500 {
            let contrast = contrast_with_white(color(&format!("site{at}.com")));
            // Not so dark that it is lost on a dark window.
            assert!((4.5..5.0).contains(&contrast), "{at}: {contrast}");
        }
    }
}
