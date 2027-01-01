//! A panel through which the map next to it shines, out of focus.

use crate::palette;
use gtk::prelude::*;
use gtk::subclass::prelude::*;
use gtk::{glib, graphene};

const BLUR: f64 = 48.0;

mod imp {
    use super::*;
    use std::cell::{Cell, RefCell};

    #[derive(Default)]
    pub struct Glass {
        pub behind: RefCell<Option<gtk::WidgetPaintable>>,
        pub shines: Cell<bool>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for Glass {
        const NAME: &'static str = "SnitchGlass";
        type Type = super::Glass;
        type ParentType = gtk::Widget;
        fn class_init(class: &mut Self::Class) {
            class.set_layout_manager_type::<gtk::BinLayout>();
            class.set_css_name("glass");
        }
    }

    impl ObjectImpl for Glass {
        fn dispose(&self) {
            while let Some(child) = self.obj().first_child() {
                child.unparent();
            }
        }
    }

    impl WidgetImpl for Glass {
        fn snapshot(&self, snapshot: &gtk::Snapshot) {
            let widget = self.obj();
            let (width, height) = (widget.width() as f64, widget.height() as f64);
            if let Some(behind) = self.behind.borrow().as_ref().filter(|_| self.shines.get()) {
                let (w, h) = (behind.intrinsic_width() as f64, behind.intrinsic_height() as f64);
                if w > 0.0 && h > 0.0 {
                    snapshot.push_clip(&graphene::Rect::new(0.0, 0.0, width as f32, height as f32));
                    snapshot.push_blur(BLUR);
                    // The edge of the map, mirrored, so that colours go on where it ends.
                    // Larger than the panel, as a blur fades at its edges.
                    snapshot.save();
                    let rtl = widget.direction() == gtk::TextDirection::Rtl;
                    let x = if rtl { width as f32 } else { 0.0 };
                    snapshot.translate(&graphene::Point::new(x, 0.0));
                    snapshot.scale(-1.0, 1.0);
                    let left = if rtl { -BLUR } else { -w };
                    snapshot.translate(&graphene::Point::new(left as f32, -BLUR as f32));
                    behind.snapshot(snapshot, w + BLUR, height + 2.0 * BLUR);
                    snapshot.restore();
                    snapshot.pop();
                    let all = graphene::Rect::new(0.0, 0.0, width as f32, height as f32);
                    snapshot.append_color(&palette::glass(), &all);
                    snapshot.pop();
                }
            }
            self.parent_snapshot(snapshot);
        }
    }
}

glib::wrapper! {
    pub struct Glass(ObjectSubclass<imp::Glass>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl Glass {
    pub fn new(child: &impl IsA<gtk::Widget>, behind: &impl IsA<gtk::Widget>) -> Self {
        let glass: Self = glib::Object::new();
        child.set_parent(&glass);
        let paintable = gtk::WidgetPaintable::new(Some(behind));
        paintable.connect_invalidate_contents(glib::clone!(
            #[weak]
            glass,
            move |_| {
                if glass.imp().shines.get() {
                    glass.queue_draw();
                }
            }
        ));
        glass.imp().behind.replace(Some(paintable));
        glass
    }

    /// Only while the map is there.
    pub fn set_shines(&self, shines: bool) {
        self.imp().shines.set(shines);
        if shines {
            self.remove_css_class("solid");
        } else {
            self.add_css_class("solid");
        }
        self.queue_draw();
    }
}
