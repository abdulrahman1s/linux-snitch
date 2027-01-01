//! A picture of the window, for the README and to compare it with the last one.

use adw::prelude::*;
use anyhow::{Context, Result};
use gtk::{gdk, graphene};
use std::path::Path;

/// For screens with many pixels, as most pictures are looked at on one.
const SCALE: f32 = 2.0;

/// The paintable has what was drawn since it was made, so it has to be older than this.
pub fn save(window: &gtk::Window, paintable: &gtk::WidgetPaintable, path: &Path) -> Result<()> {
    let (width, height) = (paintable.intrinsic_width(), paintable.intrinsic_height());
    let snapshot = gtk::Snapshot::new();
    snapshot.scale(SCALE, SCALE);
    paintable.snapshot(snapshot.upcast_ref::<gdk::Snapshot>(), width.into(), height.into());
    let node = snapshot.to_node().context("the window is empty")?;
    let area = graphene::Rect::new(0.0, 0.0, width as f32 * SCALE, height as f32 * SCALE);
    let renderer = window.renderer().context("the window is not shown")?;
    renderer.render_texture(node, Some(&area)).save_to_png(path)?;
    Ok(())
}
