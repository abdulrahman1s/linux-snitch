//! The bar over the pages while everything that goes out is allowed.

use crate::icons;
use gtk::pango;
use gtk::prelude::*;
use snitch_core::{pause, tr};

pub struct PauseBar {
    pub widget: gtk::Revealer,
    title: gtk::Label,
}

impl PauseBar {
    pub fn new() -> Self {
        let label = |class: &str| {
            gtk::Label::builder()
                .xalign(0.0)
                .wrap(true)
                .wrap_mode(pango::WrapMode::WordChar)
                .css_classes([class])
                .build()
        };
        let (title, about) = (label("title"), label("about"));
        title.add_css_class("numeric");
        about.set_text(&tr!("pause-about"));
        let texts = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .hexpand(true)
            .valign(gtk::Align::Center)
            .build();
        texts.append(&title);
        texts.append(&about);
        let resume = gtk::Button::builder()
            .label(tr!("pause-resume"))
            .valign(gtk::Align::Center)
            .action_name("win.resume")
            .build();
        let bar = gtk::Box::builder().spacing(10).css_classes(["pause"]).build();
        bar.append(&icons::symbol("paused"));
        bar.append(&texts);
        bar.append(&resume);
        Self { widget: gtk::Revealer::builder().child(&bar).build(), title }
    }

    /// With the seconds that are left, or `None` without a pause.
    pub fn show(&self, left: Option<i64>) {
        if let Some(left) = left {
            self.title.set_text(&tr!("pause-title", left = pause::clock(left)));
        }
        self.widget.set_reveal_child(left.is_some());
    }
}
