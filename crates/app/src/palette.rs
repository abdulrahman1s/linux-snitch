//! Colours of what is drawn without a style sheet.

use gtk::gdk::RGBA;

fn rgb(hex: u32, alpha: f32) -> RGBA {
    let part = |shift: u32| ((hex >> shift) & 0xff) as f32 / 255.0;
    RGBA::new(part(16), part(8), part(0), alpha)
}

pub fn dark() -> bool {
    adw::StyleManager::default().is_dark()
}

pub fn up() -> RGBA {
    rgb(if dark() { 0xd96bee } else { 0xe478f5 }, 1.0)
}

pub fn down() -> RGBA {
    rgb(if dark() { 0x2f95ff } else { 0x178cff }, 1.0)
}

/// Behind a bar.
pub fn track() -> RGBA {
    if dark() { rgb(0xffffff, 0.07) } else { rgb(0x000000, 0.06) }
}

pub fn mark() -> RGBA {
    if dark() { rgb(0xffffff, 0.13) } else { rgb(0x000000, 0.12) }
}

pub fn line() -> RGBA {
    if dark() { rgb(0xffffff, 0.35) } else { rgb(0x000000, 0.35) }
}

pub fn label() -> RGBA {
    if dark() { rgb(0xffffff, 0.7) } else { rgb(0x000000, 0.65) }
}

pub fn label_background() -> RGBA {
    if dark() { rgb(0x2b2b2d, 0.85) } else { rgb(0xf3f3f4, 0.85) }
}

pub fn chosen() -> RGBA {
    rgb(0x178cff, if dark() { 0.28 } else { 0.2 })
}

/// Over the blurred map.
pub fn glass() -> RGBA {
    if dark() { rgb(0x1f2422, 0.78) } else { rgb(0xf2fbe9, 0.72) }
}
