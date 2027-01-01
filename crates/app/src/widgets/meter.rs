//! Two rows of small marks that light up with the traffic of now: sent above, received
//! below.

use crate::{palette, period};
use gtk::prelude::*;
use gtk::subclass::prelude::*;
use gtk::{glib, graphene};
use snitch_core::{format, tr};

const MARKS: u32 = 7;
const WIDTH: f32 = 2.0;
const GAP: f32 = 1.0;
const HEIGHT: f32 = 6.5;

mod imp {
    use super::*;
    use std::cell::Cell;

    #[derive(Default)]
    pub struct Meter {
        pub rates: Cell<(u64, u64)>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for Meter {
        const NAME: &'static str = "SnitchMeter";
        type Type = super::Meter;
        type ParentType = gtk::Widget;
        fn class_init(class: &mut Self::Class) {
            class.set_accessible_role(gtk::AccessibleRole::Img);
        }
    }

    impl ObjectImpl for Meter {}

    impl WidgetImpl for Meter {
        fn measure(&self, orientation: gtk::Orientation, _: i32) -> (i32, i32, i32, i32) {
            let size = match orientation {
                gtk::Orientation::Horizontal => MARKS as f32 * (WIDTH + GAP) - GAP,
                _ => 2.0 * HEIGHT + GAP,
            };
            (size.ceil() as i32, size.ceil() as i32, -1, -1)
        }

        fn snapshot(&self, snapshot: &gtk::Snapshot) {
            let widget = self.obj();
            let (up, down) = self.rates.get();
            let top = (widget.height() as f32 - 2.0 * HEIGHT - GAP) / 2.0;
            let rtl = widget.direction() == gtk::TextDirection::Rtl;
            for (row, (rate, colour)) in
                [(up, palette::up()), (down, palette::down())].into_iter().enumerate()
            {
                let lit = period::marks(rate, MARKS);
                for mark in 0..MARKS {
                    let place = if rtl { MARKS - 1 - mark } else { mark };
                    let x = place as f32 * (WIDTH + GAP);
                    let y = top + row as f32 * (HEIGHT + GAP);
                    let colour = if mark < lit { colour } else { palette::mark() };
                    snapshot.append_color(&colour, &graphene::Rect::new(x, y, WIDTH, HEIGHT));
                }
            }
        }
    }
}

glib::wrapper! {
    pub struct Meter(ObjectSubclass<imp::Meter>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl Meter {
    pub fn new() -> Self {
        glib::Object::builder().property("valign", gtk::Align::Center).build()
    }

    pub fn set_rates(&self, up: u64, down: u64) {
        if self.imp().rates.replace((up, down)) == (up, down) {
            return;
        }
        let text = tr!("traffic-now", up = format::rate(up), down = format::rate(down));
        self.update_property(&[gtk::accessible::Property::Label(&text)]);
        self.set_tooltip_text((up + down > 0).then_some(&text));
        self.queue_draw();
    }
}
