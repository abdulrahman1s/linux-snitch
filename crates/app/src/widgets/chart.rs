//! The bars of the past: sent goes up, received goes down. A part can be chosen by
//! dragging. Time goes from left to right in every language.

use crate::{palette, period};
use gtk::prelude::*;
use gtk::subclass::prelude::*;
use gtk::{glib, graphene, gsk, pango};
use snitch_core::{format, tr};

/// How much of the height is for what was sent.
const MIDDLE: f32 = 0.5;

/// A text above the bars, from this one on.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Mark {
    pub bar: usize,
    pub text: String,
    /// With a dashed line in front of it.
    pub line: bool,
}

type Chosen = Box<dyn Fn(Option<(usize, usize)>)>;
type Times = Box<dyn Fn(usize) -> String>;

mod imp {
    use super::*;
    use std::cell::{Cell, RefCell};

    #[derive(Default)]
    pub struct Chart {
        pub bars: RefCell<Vec<(u64, u64)>>,
        pub marks: RefCell<Vec<Mark>>,
        pub chosen: Cell<Option<(usize, usize)>>,
        pub when_chosen: RefCell<Option<Chosen>>,
        pub times: RefCell<Option<Times>>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for Chart {
        const NAME: &'static str = "SnitchChart";
        type Type = super::Chart;
        type ParentType = gtk::Widget;
        fn class_init(class: &mut Self::Class) {
            class.set_accessible_role(gtk::AccessibleRole::Img);
            class.set_css_name("chart");
        }
    }

    impl ObjectImpl for Chart {
        fn constructed(&self) {
            self.parent_constructed();
            let widget = self.obj();
            let drag = gtk::GestureDrag::new();
            drag.connect_drag_update(glib::clone!(
                #[weak]
                widget,
                move |drag, moved, _| {
                    if let Some((x, _)) = drag.start_point().filter(|_| moved.abs() > 3.0) {
                        let (a, b) = (widget.bar_at(x), widget.bar_at(x + moved));
                        widget.imp().chosen.set(Some((a.min(b), a.max(b))));
                        widget.queue_draw();
                    }
                }
            ));
            drag.connect_drag_end(glib::clone!(
                #[weak]
                widget,
                move |_, moved, _| {
                    // A click takes the choice back.
                    if moved.abs() <= 3.0 {
                        widget.imp().chosen.set(None);
                        widget.queue_draw();
                    }
                    if let Some(tell) = &*widget.imp().when_chosen.borrow() {
                        tell(widget.imp().chosen.get());
                    }
                }
            ));
            widget.add_controller(drag);
            widget.set_has_tooltip(true);
            widget.connect_query_tooltip(|widget, x, _, _, tooltip| {
                let bar = widget.bar_at(x.into());
                let Some((up, down)) = widget.imp().bars.borrow().get(bar).copied() else {
                    return false;
                };
                let time = widget.imp().times.borrow().as_ref().map(|time| time(bar));
                tooltip.set_text(Some(&tr!(
                    "chart-bar",
                    time = time.unwrap_or_default(),
                    up = format::bytes(up),
                    down = format::bytes(down)
                )));
                true
            });
        }
    }

    impl WidgetImpl for Chart {
        fn measure(&self, orientation: gtk::Orientation, _: i32) -> (i32, i32, i32, i32) {
            let size = if orientation == gtk::Orientation::Horizontal { 120 } else { 96 };
            (size, size, -1, -1)
        }

        fn snapshot(&self, snapshot: &gtk::Snapshot) {
            let widget = self.obj();
            let bars = self.bars.borrow();
            if bars.is_empty() {
                return;
            }
            let height = widget.height() as f32;
            let slot = widget.width() as f32 / bars.len() as f32;
            let width = (slot * 0.84).min(slot - 1.0).max(1.0);
            let middle = (height * MIDDLE).round();
            let most = bars.iter().map(|(up, down)| *up.max(down)).max().unwrap_or(0);
            let pill = |x: f32, y: f32, height: f32, radius: [f32; 2], colour| {
                let rect = graphene::Rect::new(x, y, width, height);
                let round = |radius: f32| {
                    let radius = radius.min(height);
                    graphene::Size::new(radius, radius)
                };
                let [top, bottom] = radius.map(round);
                let clip = gsk::RoundedRect::new(rect, top, top, bottom, bottom);
                snapshot.push_rounded_clip(&clip);
                snapshot.append_color(&colour, &rect);
                snapshot.pop();
            };
            let radius = (width / 2.0).min(5.0);
            // The least that is shown, also for nothing, as a line through the middle.
            let least = (width / 2.0).clamp(1.0, 3.5);
            for (at, (up, down)) in bars.iter().enumerate() {
                let x = at as f32 * slot + (slot - width) / 2.0;
                pill(x, 0.0, height, [radius.min(4.0); 2], palette::track());
                let long = |amount: u64| {
                    let full = middle - 2.0;
                    (period::height(amount, most) as f32 * full).max(least)
                };
                let (up, down) = (long(*up), long(*down));
                pill(x, middle - up, up, [radius, 0.0], palette::up());
                pill(x, middle, down, [0.0, radius], palette::down());
            }
            if let Some((first, last)) = self.chosen.get() {
                let x = first as f32 * slot;
                let wide = (last + 1 - first) as f32 * slot;
                let rect = graphene::Rect::new(x, 0.0, wide, height);
                let clip = gsk::RoundedRect::from_rect(rect, 5.0);
                snapshot.push_rounded_clip(&clip);
                snapshot.append_color(&palette::chosen(), &rect);
                snapshot.pop();
                let mut edge = palette::down();
                edge.set_alpha(0.9);
                snapshot.append_border(&clip, &[1.0; 4], &[edge; 4]);
            }
            let mut free = 0.0_f32;
            let marks = self.marks.borrow();
            for (at, mark) in marks.iter().enumerate() {
                let x = mark.bar as f32 * slot;
                if mark.line {
                    let path = gsk::PathBuilder::new();
                    path.move_to(x, 0.0);
                    path.line_to(x, height);
                    let stroke = gsk::Stroke::new(1.0);
                    stroke.set_dash(&[2.5, 2.0]);
                    snapshot.append_stroke(&path.to_path(), &stroke, &palette::line());
                }
                let layout = widget.create_pango_layout(Some(&mark.text));
                let mut font = pango::FontDescription::new();
                font.set_absolute_size(9.5 * f64::from(pango::SCALE));
                layout.set_font_description(Some(&font));
                let (wide, high) = layout.pixel_size();
                let x = x + if mark.line { 4.0 } else { 0.0 };
                let rect = graphene::Rect::new(x, 3.0, wide as f32 + 8.0, high as f32 + 2.0);
                // A short day has no room for its name, which would hide that of the next.
                let next = marks[at + 1..].iter().find(|mark| mark.line);
                let end = next.map_or(widget.width() as f32, |mark| mark.bar as f32 * slot);
                if x < free || x + rect.width() > end {
                    continue;
                }
                free = x + rect.width();
                snapshot.push_rounded_clip(&gsk::RoundedRect::from_rect(rect, 3.0));
                snapshot.append_color(&palette::label_background(), &rect);
                snapshot.pop();
                snapshot.save();
                snapshot.translate(&graphene::Point::new(x + 4.0, 4.0));
                snapshot.append_layout(&layout, &palette::label());
                snapshot.restore();
            }
        }
    }
}

glib::wrapper! {
    pub struct Chart(ObjectSubclass<imp::Chart>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl Chart {
    pub fn new() -> Self {
        glib::Object::new()
    }

    pub fn set_bars(&self, bars: Vec<(u64, u64)>, marks: Vec<Mark>) {
        if *self.imp().bars.borrow() == bars && *self.imp().marks.borrow() == marks {
            return;
        }
        let (up, down) = bars.iter().fold((0, 0), |(a, b), (up, down)| (a + up, b + down));
        let text = tr!("chart-label", up = format::bytes(up), down = format::bytes(down));
        self.update_property(&[gtk::accessible::Property::Label(&text)]);
        self.imp().bars.replace(bars);
        self.imp().marks.replace(marks);
        self.queue_draw();
    }

    pub fn choose(&self, bars: Option<(usize, usize)>) {
        self.imp().chosen.set(bars);
        self.queue_draw();
    }

    pub fn connect_chosen(&self, tell: impl Fn(Option<(usize, usize)>) + 'static) {
        self.imp().when_chosen.replace(Some(Box::new(tell)));
    }

    /// How the time of a bar is written.
    pub fn set_times(&self, times: impl Fn(usize) -> String + 'static) {
        self.imp().times.replace(Some(Box::new(times)));
    }

    fn bar_at(&self, x: f64) -> usize {
        let bars = self.imp().bars.borrow().len().max(1);
        let bar = x / f64::from(self.width().max(1)) * bars as f64;
        (bar.max(0.0) as usize).min(bars - 1)
    }
}
