//! The widget.

use crate::cluster::{Cluster, clusters};
use crate::labels::{Labels, disc, rgba};
use crate::projection::{MAX_ZOOM, View, project, shortest};
use crate::tiles::{Key, SIZE, Tiles};
use crate::{Point, data};
use gtk::subclass::prelude::*;
use gtk::{gdk, glib, graphene, gsk, pango, prelude::*};
use snitch_core::tr;
use std::cell::{Cell, RefCell};

glib::wrapper! {
    pub struct MapView(ObjectSubclass<imp::MapView>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

const HOME: f64 = 17.0;
const MARKER: f64 = 12.5;
const PILL: f64 = 22.0;
const ARC: f64 = 3.6;
/// Seconds that a light needs from one end of a line to the other.
const TRIP: f64 = 2.8;

struct Marker {
    cluster: Cluster,
    /// The name, if there is room for it, and its width.
    pill: Option<(pango::Layout, f64)>,
}

impl Marker {
    /// Around its middle.
    fn half(&self) -> (f64, f64) {
        self.pill.as_ref().map_or((MARKER, MARKER), |(_, width)| (width / 2.0 + 10.0, PILL / 2.0))
    }

    fn contains(&self, (x, y): (f64, f64), (px, py): (f64, f64)) -> bool {
        let (wide, high) = self.half();
        (px - x).abs() <= wide + 3.0 && (py - y).abs() <= high + 3.0
    }
}

mod imp {
    use super::*;

    type Selected = Box<dyn Fn(&super::MapView, Vec<u64>)>;

    pub struct MapView {
        pub view: Cell<View>,
        /// Where a zoom that is under way ends, and the point that stays where it is.
        pub target: Cell<Option<(f64, (f64, f64))>>,
        pub home: Cell<(f64, f64)>,
        pub points: RefCell<Vec<Point>>,
        pub(super) markers: RefCell<Vec<Marker>>,
        /// The zoom that the markers are for.
        pub step: Cell<Option<i32>>,
        pub selected: RefCell<Vec<u64>>,
        pub callbacks: RefCell<Vec<Selected>>,
        pub dark: Cell<bool>,
        pub tiles: RefCell<Option<Tiles>>,
        pub labels: RefCell<Labels>,
        pub tick: RefCell<Option<gtk::TickCallbackId>>,
        pub last_frame: Cell<i64>,
        pub pointer: Cell<(f64, f64)>,
        pub controls: RefCell<Option<(gtk::Box, gtk::Button, gtk::Button)>>,
        /// To be done once the size is known.
        /// As soon as there is a size: all of the map, or without the empty part.
        pub show_later: Cell<Option<bool>>,
    }

    impl Default for MapView {
        fn default() -> Self {
            let center = (0.5, 0.4);
            Self {
                view: Cell::new(View { center, zoom: 4.6, width: 0.0, height: 0.0 }),
                target: Cell::default(),
                home: Cell::new(center),
                points: RefCell::default(),
                markers: RefCell::default(),
                step: Cell::default(),
                selected: RefCell::default(),
                callbacks: RefCell::default(),
                dark: Cell::default(),
                tiles: RefCell::default(),
                labels: RefCell::default(),
                tick: RefCell::default(),
                last_frame: Cell::default(),
                pointer: Cell::default(),
                controls: RefCell::default(),
                show_later: Cell::default(),
            }
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for MapView {
        const NAME: &'static str = "SnitchMapView";
        type Type = super::MapView;
        type ParentType = gtk::Widget;

        fn class_init(class: &mut Self::Class) {
            class.set_css_name("map");
            class.set_accessible_role(gtk::AccessibleRole::Img);
        }
    }

    impl ObjectImpl for MapView {
        fn constructed(&self) {
            self.parent_constructed();
            self.obj().build();
        }

        fn dispose(&self) {
            if let Some((controls, ..)) = self.controls.take() {
                controls.unparent();
            }
            self.tiles.take();
        }
    }

    impl WidgetImpl for MapView {
        fn measure(&self, orientation: gtk::Orientation, _for_size: i32) -> (i32, i32, i32, i32) {
            let controls = self.controls.borrow();
            let needs = controls
                .as_ref()
                .map_or(0, |(controls, ..)| controls.measure(orientation, -1).0 + 32);
            (needs.max(160), needs.max(400), -1, -1)
        }

        fn size_allocate(&self, width: i32, height: i32, _baseline: i32) {
            let view = self.view.get();
            self.view
                .set(View { width: f64::from(width), height: f64::from(height), ..view }.limited());
            if let Some(all) = self.show_later.take() {
                self.obj().show(all);
            }
            if let Some((controls, ..)) = &*self.controls.borrow() {
                let (_, size) = controls.preferred_size();
                // At the end of a line: on the left where one reads from the right.
                let right = self.obj().direction() != gtk::TextDirection::Rtl;
                let x = if right { width - size.width() - 16 } else { 16 };
                let y = height - size.height() - 16;
                let area = gtk::Allocation::new(x, y, size.width(), size.height());
                controls.size_allocate(&area, -1);
            }
        }

        fn snapshot(&self, snapshot: &gtk::Snapshot) {
            self.obj().draw(snapshot);
            self.parent_snapshot(snapshot);
        }

        fn unmap(&self) {
            if let Some(tick) = self.tick.take() {
                tick.remove();
            }
            self.parent_unmap();
        }

        fn map(&self) {
            self.parent_map();
            self.obj().animate();
        }

        fn focus(&self, direction: gtk::DirectionType) -> bool {
            // The map first, then its buttons.
            if self.obj().is_focus() || self.obj().focus_child().is_some() {
                return self.parent_focus(direction);
            }
            self.obj().grab_focus()
        }

        fn query_tooltip(&self, x: i32, y: i32, _keyboard: bool, tooltip: &gtk::Tooltip) -> bool {
            self.obj().tooltip((f64::from(x), f64::from(y)), tooltip)
        }
    }
}

impl Default for MapView {
    fn default() -> Self {
        Self::new()
    }
}

impl MapView {
    pub fn new() -> Self {
        glib::Object::new()
    }

    /// Where this computer is. The map starts there.
    pub fn set_home(&self, latitude: f64, longitude: f64) {
        let imp = self.imp();
        let home = project(latitude, longitude);
        if imp.home.replace(home) != home {
            self.set_view(View { center: home, ..imp.view.get() });
        }
    }

    /// Leaves the part of the world that is shown as it is.
    pub fn set_points(&self, points: Vec<Point>) {
        let imp = self.imp();
        if *imp.points.borrow() == points {
            return;
        }
        let places = {
            let mut places: Vec<(u64, u64)> =
                points.iter().map(|p| (p.latitude.to_bits(), p.longitude.to_bits())).collect();
            places.sort_unstable();
            places.dedup();
            places.len()
        };
        imp.points.replace(points);
        imp.step.set(None);
        let description = tr!("map-description", count = places as i64);
        self.update_property(&[gtk::accessible::Property::Description(&description)]);
        self.queue_draw();
        self.animate();
    }

    /// Shows these more than the others. None: all alike.
    pub fn set_selected(&self, ids: &[u64]) {
        let imp = self.imp();
        if *imp.selected.borrow() != ids {
            imp.selected.replace(ids.to_vec());
            self.queue_draw();
        }
    }

    /// Calls it with the points of a marker that was clicked, or with none for the map itself.
    pub fn connect_selected(&self, callback: impl Fn(&Self, Vec<u64>) + 'static) {
        self.imp().callbacks.borrow_mut().push(Box::new(callback));
    }

    pub fn set_dark(&self, dark: bool) {
        if self.imp().dark.replace(dark) != dark {
            if let Some((controls, ..)) = &*self.imp().controls.borrow() {
                if dark {
                    controls.add_css_class("dark");
                } else {
                    controls.remove_css_class("dark");
                }
            }
            self.queue_draw();
        }
    }

    /// Moves so that all points and this computer can be seen.
    pub fn show_all(&self) {
        self.show(true);
    }

    /// The same to start with, but closer, so that Antarctica is not a third of it.
    pub fn show_start(&self) {
        self.show(false);
    }

    fn show(&self, all: bool) {
        let imp = self.imp();
        let view = imp.view.get();
        if view.width < 1.0 {
            imp.show_later.set(Some(all));
            return;
        }
        let points = imp.points.borrow();
        let places: Vec<_> =
            points.iter().map(|point| project(point.latitude, point.longitude)).collect();
        let home = imp.home.get();
        let mut view = view.around(home, places.iter().copied());
        if !all {
            view = view.without_south(home, &places);
        }
        drop(points);
        self.set_view(view);
    }

    fn set_view(&self, view: View) {
        let imp = self.imp();
        imp.target.set(None);
        imp.view.set(view.limited());
        self.view_changed();
    }

    fn view_changed(&self) {
        let view = self.imp().view.get();
        if let Some((_, closer, farther)) = &*self.imp().controls.borrow() {
            closer.set_sensitive(view.zoom < MAX_ZOOM - 1e-3);
            farther.set_sensitive(view.zoom > view.min_zoom() + 1e-3);
        }
        self.queue_draw();
    }

    fn pan(&self, x: f64, y: f64) {
        let view = self.imp().view.get();
        let center = (view.center.0 - x / view.world(), view.center.1 - y / view.world());
        self.set_view(View { center, ..view });
    }

    fn zoom_by(&self, steps: f64, at: (f64, f64)) {
        let imp = self.imp();
        let view = imp.view.get();
        let from = imp.target.get().map_or(view.zoom, |(zoom, _)| zoom);
        let zoom = View { zoom: from + steps, ..view }.limited().zoom;
        if self.settings().is_gtk_enable_animations() && self.is_mapped() {
            imp.target.set(Some((zoom, at)));
            self.animate();
        } else {
            self.set_view(view.zoomed(zoom, at));
        }
    }

    fn middle(&self) -> (f64, f64) {
        let view = self.imp().view.get();
        (view.width / 2.0, view.height / 2.0)
    }

    fn build(&self) {
        let imp = self.imp();
        static STYLE: std::sync::Once = std::sync::Once::new();
        STYLE.call_once(|| {
            let provider = gtk::CssProvider::new();
            provider.load_from_string(&data::style());
            // Themes in the folder of the user also style buttons.
            let priority = gtk::STYLE_PROVIDER_PRIORITY_USER + 1;
            gtk::style_context_add_provider_for_display(&self.display(), &provider, priority);
        });
        self.set_overflow(gtk::Overflow::Hidden);
        self.set_focusable(true);
        self.set_has_tooltip(true);
        self.update_property(&[gtk::accessible::Property::Label(&tr!("map"))]);

        let button = |icon: &str, text: String, steps: f64| {
            let button = gtk::Button::from_icon_name(icon);
            button.set_tooltip_text(Some(&text));
            button.update_property(&[gtk::accessible::Property::Label(&text)]);
            let map = self.downgrade();
            button.connect_clicked(move |_| {
                if let Some(map) = map.upgrade() {
                    map.zoom_by(steps, map.middle());
                }
            });
            button
        };
        let controls = gtk::Box::new(gtk::Orientation::Vertical, 0);
        controls.add_css_class("map-zoom");
        let closer = button("zoom-in-symbolic", tr!("map-zoom-in"), 1.0);
        let farther = button("zoom-out-symbolic", tr!("map-zoom-out"), -1.0);
        for (button, name) in [(&closer, "+"), (&farther, "−")] {
            let label = gtk::Label::new(Some(name));
            label.add_css_class("title-3");
            button.set_child(Some(&label));
            controls.append(button);
        }
        controls.set_parent(self);
        imp.controls.replace(Some((controls, closer, farther)));

        let map = glib::SendWeakRef::from(self.downgrade());
        let tiles = Tiles::new(move |key, texture| {
            if let Some(map) = map.upgrade() {
                if let Some(tiles) = &mut *map.imp().tiles.borrow_mut() {
                    tiles.add(key, texture);
                }
                map.queue_draw();
            }
        });
        imp.tiles.replace(Some(tiles));

        let map = self.downgrade();
        self.settings().connect_gtk_font_name_notify(move |_| {
            if let Some(map) = map.upgrade() {
                map.imp().labels.borrow_mut().clear();
                map.imp().step.set(None);
                map.queue_draw();
            }
        });
        self.add_input();
    }

    fn add_input(&self) {
        let drag = gtk::GestureDrag::new();
        // How far the map went with it so far. `None`: it may still become a click.
        let before = std::rc::Rc::new(Cell::new(None));
        let moved = before.clone();
        let map = self.downgrade();
        drag.connect_drag_update(move |drag, x, y| {
            let Some(map) = map.upgrade() else { return };
            if let Some((old_x, old_y)) = moved.get() {
                moved.set(Some((x, y)));
                map.pan(x - old_x, y - old_y);
            } else if x.hypot(y) > 4.0 {
                drag.set_state(gtk::EventSequenceState::Claimed);
                moved.set(Some((x, y)));
                map.set_cursor_from_name(Some("grabbing"));
                map.pan(x, y);
            }
        });
        let map = self.downgrade();
        drag.connect_drag_end(move |_, _, _| {
            before.set(None);
            if let Some(map) = map.upgrade() {
                map.set_cursor(None);
            }
        });
        self.add_controller(drag);

        let click = gtk::GestureClick::new();
        let map = self.downgrade();
        click.connect_released(move |_, times, x, y| {
            let Some(map) = map.upgrade() else { return };
            map.grab_focus();
            let hit = map.marker_at((x, y));
            if times == 2 && hit.is_none() {
                map.zoom_by(1.0, (x, y));
            } else if times == 1 {
                let ids = hit
                    .map(|index| map.imp().markers.borrow()[index].cluster.ids.clone())
                    .unwrap_or_default();
                for callback in &*map.imp().callbacks.borrow() {
                    callback(&map, ids.clone());
                }
            }
        });
        self.add_controller(click);

        let motion = gtk::EventControllerMotion::new();
        let map = self.downgrade();
        motion.connect_motion(move |_, x, y| {
            let Some(map) = map.upgrade() else { return };
            map.imp().pointer.set((x, y));
            let over = map.marker_at((x, y)).is_some();
            if map.cursor().and_then(|cursor| cursor.name()).is_none_or(|name| name != "grabbing") {
                map.set_cursor_from_name(over.then_some("pointer"));
            }
        });
        self.add_controller(motion);

        let flags = gtk::EventControllerScrollFlags::VERTICAL;
        let scroll = gtk::EventControllerScroll::new(flags);
        let map = self.downgrade();
        scroll.connect_scroll(move |scroll, _, y| {
            let Some(map) = map.upgrade() else { return glib::Propagation::Proceed };
            let at = map.imp().pointer.get();
            if scroll.unit() == gdk::ScrollUnit::Surface {
                // A touchpad follows the fingers.
                let view = map.imp().view.get();
                map.set_view(view.zoomed(view.zoom - y * 0.01, at));
            } else {
                map.zoom_by(-y * 0.5, at);
            }
            glib::Propagation::Stop
        });
        self.add_controller(scroll);

        let pinch = gtk::GestureZoom::new();
        let start = std::rc::Rc::new(Cell::new(0.0));
        let map = self.downgrade();
        let begin = start.clone();
        pinch.connect_begin(move |pinch, _| {
            if let Some(map) = map.upgrade() {
                pinch.set_state(gtk::EventSequenceState::Claimed);
                begin.set(map.imp().view.get().zoom);
            }
        });
        let map = self.downgrade();
        pinch.connect_scale_changed(move |pinch, scale| {
            let Some(map) = map.upgrade() else { return };
            let at = pinch.bounding_box_center().unwrap_or_else(|| map.middle());
            map.set_view(map.imp().view.get().zoomed(start.get() + scale.log2(), at));
        });
        self.add_controller(pinch);

        let keys = gtk::EventControllerKey::new();
        let map = self.downgrade();
        keys.connect_key_pressed(move |_, key, _, state| {
            let Some(map) = map.upgrade() else { return glib::Propagation::Proceed };
            let others = gdk::ModifierType::CONTROL_MASK | gdk::ModifierType::ALT_MASK;
            if state.intersects(others) {
                return glib::Propagation::Proceed;
            }
            const STEP: f64 = 80.0;
            match key {
                gdk::Key::Left | gdk::Key::KP_Left => map.pan(STEP, 0.0),
                gdk::Key::Right | gdk::Key::KP_Right => map.pan(-STEP, 0.0),
                gdk::Key::Up | gdk::Key::KP_Up => map.pan(0.0, STEP),
                gdk::Key::Down | gdk::Key::KP_Down => map.pan(0.0, -STEP),
                gdk::Key::plus | gdk::Key::equal | gdk::Key::KP_Add => {
                    map.zoom_by(0.5, map.middle());
                }
                gdk::Key::minus | gdk::Key::KP_Subtract => map.zoom_by(-0.5, map.middle()),
                gdk::Key::_0 | gdk::Key::KP_0 | gdk::Key::Home => map.show_all(),
                _ => return glib::Propagation::Proceed,
            }
            glib::Propagation::Stop
        });
        self.add_controller(keys);
    }

    /// Runs while something moves.
    fn animate(&self) {
        let imp = self.imp();
        if imp.tick.borrow().is_some() || !self.is_mapped() {
            return;
        }
        imp.last_frame.set(0);
        let tick = self.add_tick_callback(|map, clock| {
            let imp = map.imp();
            let now = clock.frame_time();
            let before = imp.last_frame.get();
            if let Some((zoom, at)) = imp.target.get() {
                imp.last_frame.set(now);
                let seconds = if before == 0 { 0.016 } else { (now - before) as f64 / 1e6 };
                let view = imp.view.get();
                let left = (zoom - view.zoom) * (-seconds * 14.0).exp();
                if left.abs() < 0.004 {
                    imp.target.set(None);
                    imp.view.set(view.zoomed(zoom, at));
                } else {
                    imp.view.set(view.zoomed(zoom - left, at));
                }
                map.view_changed();
                return glib::ControlFlow::Continue;
            }
            if map.lights() {
                // Half of the frames are enough for something that small.
                if now - before > 30_000 {
                    imp.last_frame.set(now);
                    map.queue_draw();
                }
                return glib::ControlFlow::Continue;
            }
            imp.tick.replace(None);
            glib::ControlFlow::Break
        });
        imp.tick.replace(Some(tick));
    }

    fn lights(&self) -> bool {
        self.settings().is_gtk_enable_animations()
            && self.imp().points.borrow().iter().any(|point| point.active)
    }

    /// In the middle of this step of zoom, so that markers do not change with each pixel.
    fn update_markers(&self, view: &View) {
        let imp = self.imp();
        let step = (view.zoom * 4.0).round() as i32;
        if imp.step.replace(Some(step)) == Some(step) {
            return;
        }
        let world = View { zoom: f64::from(step) / 4.0, ..*view }.world();
        let found = clusters(&imp.points.borrow(), MARKER * 1.9 / world);
        let screen = |at: (f64, f64)| (at.0 * world, at.1 * world);
        let home = screen(imp.home.get());
        let gap = |a: (f64, f64), b: (f64, f64)| {
            ((shortest(a.0 / world, b.0 / world) * world).abs(), (a.1 - b.1).abs())
        };
        let places: Vec<(f64, f64)> = found.iter().map(|cluster| screen(cluster.at)).collect();
        // The loneliest first.
        let mut order: Vec<(f64, usize)> = (0..found.len())
            .map(|index| {
                let others = places.iter().enumerate().filter(|(other, _)| *other != index);
                let distance = |(_, place): (usize, &(f64, f64))| {
                    let (x, y) = gap(places[index], *place);
                    x.hypot(y)
                };
                (others.map(distance).fold(f64::MAX, f64::min), index)
            })
            .collect();
        order.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
        let mut markers: Vec<Marker> =
            found.into_iter().map(|cluster| Marker { cluster, pill: None }).collect();
        for (distance, index) in order {
            let Some(name) = markers[index].cluster.labels.first() else { continue };
            if distance < 52.0 {
                break;
            }
            let layout = self.create_pango_layout(Some(name));
            let mut font = self.pango_context().font_description().unwrap_or_default();
            font.set_absolute_size(12.5 * f64::from(pango::SCALE));
            font.set_weight(pango::Weight::Medium);
            layout.set_font_description(Some(&font));
            let width = f64::from(layout.pixel_size().0);
            let half = (width / 2.0 + 14.0, PILL / 2.0 + 4.0);
            let free = |place: (f64, f64), (wide, high): (f64, f64)| {
                let (x, y) = gap(places[index], place);
                x > half.0 + wide || y > half.1 + high
            };
            let others = markers.iter().enumerate().filter(|(other, _)| *other != index);
            let fits = free(home, (HOME, HOME))
                && others.into_iter().all(|(other, marker)| free(places[other], marker.half()));
            if fits {
                markers[index].pill = Some((layout, width));
            }
        }
        imp.markers.replace(markers);
    }

    fn marker_at(&self, point: (f64, f64)) -> Option<usize> {
        let view = self.imp().view.get();
        let markers = self.imp().markers.borrow();
        view.copies(80.0).find_map(|copy| {
            markers.iter().rposition(|marker| {
                let (x, y) = marker.cluster.at;
                marker.contains(view.to_screen((x + f64::from(copy), y)), point)
            })
        })
    }

    fn tooltip(&self, point: (f64, f64), tooltip: &gtk::Tooltip) -> bool {
        const MOST: usize = 8;
        let Some(index) = self.marker_at(point) else { return false };
        let markers = self.imp().markers.borrow();
        let cluster = &markers[index].cluster;
        let mut lines: Vec<String> = cluster.labels.iter().take(MOST).cloned().collect();
        if cluster.labels.len() > MOST {
            lines.push(tr!("map-more", count = (cluster.labels.len() - MOST) as i64));
        }
        lines.push(tr!("map-connections", count = cluster.ids.len() as i64));
        if cluster.denied {
            lines.push(tr!("map-denied"));
        }
        tooltip.set_text(Some(&lines.join("\n")));
        true
    }

    fn draw(&self, snapshot: &gtk::Snapshot) {
        let imp = self.imp();
        let view = imp.view.get();
        if view.width < 1.0 || view.height < 1.0 {
            return;
        }
        let dark = imp.dark.get();
        let all = graphene::Rect::new(0.0, 0.0, view.width as f32, view.height as f32);
        let sea = if dark { rgba(0x14, 0x25, 0x38, 1.0) } else { rgba(0x2d, 0x9b, 0xf0, 1.0) };
        snapshot.append_color(&sea, &all);
        self.draw_tiles(snapshot, &view, dark);
        self.update_markers(&view);
        let markers = imp.markers.borrow();
        let world = view.world();
        let covered = |(x, y): (f64, f64)| {
            let markers = markers.iter().map(|marker| (marker.cluster.at, marker.half()));
            markers.chain([(imp.home.get(), (HOME, HOME))]).any(|(at, (wide, high))| {
                (shortest(at.0, x) * world).abs() < wide && ((y - at.1) * world).abs() < high
            })
        };
        imp.labels.borrow_mut().draw(self.upcast_ref(), snapshot, &view, dark, covered);
        drop(markers);
        self.draw_arcs(snapshot, &view, dark);
        self.draw_markers(snapshot, &view, dark);
        if self.is_focus()
            && self.root().and_downcast::<gtk::Window>().is_some_and(|w| w.gets_focus_visible())
        {
            let edge = gsk::RoundedRect::from_rect(all, 0.0);
            let color = rgba(0x1b, 0x73, 0xd0, 0.9);
            snapshot.append_border(&edge, &[2.0; 4], &[color; 4]);
        }
    }

    fn draw_tiles(&self, snapshot: &gtk::Snapshot, view: &View, dark: bool) {
        let scale = self.native().and_then(|native| native.surface()).map_or(1.0, |s| s.scale());
        let size = f64::from(SIZE);
        let world = view.world() * scale;
        // Up to a fifth larger than drawn is still sharp.
        let level = ((world / size).log2() - 0.26).ceil().clamp(0.0, 16.0) as u32;
        let across = f64::from(1 << level);
        let (left, top) = view.to_world((0.0, 0.0));
        let (right, bottom) = view.to_world((view.width, view.height));
        let first = |at: f64| (at * across).floor() as i64;
        let count = 1i64 << level;
        let rows = first(top).max(0)..=first(bottom).min(count - 1);
        let middle = (view.center.0 * across - 0.5, view.center.1 * across - 0.5);
        let mut places: Vec<(f64, i64, i64)> = rows
            .flat_map(|y| (first(left)..=first(right)).map(move |x| (x, y)))
            .map(|(x, y)| ((x as f64 - middle.0).hypot(y as f64 - middle.1), x, y))
            .collect();
        places.sort_by(|a, b| b.0.total_cmp(&a.0));
        let key = |x: i64, y: i64| Key {
            level,
            x: x.rem_euclid(count) as u32,
            y: y as u32,
            scale: scale.round().clamp(1.0, 4.0) as u8,
            dark,
        };
        let mut tiles = imp_tiles(self);
        let Some(tiles) = tiles.as_mut() else { return };

        let mut wanted: Vec<Key> = places.iter().map(|(_, x, y)| key(*x, *y)).collect();
        // The whole world first, to have something everywhere.
        let coarse = 2.min(level);
        let edge = 1u32 << coarse;
        wanted.extend((0..edge * edge).map(|index| Key {
            level: coarse,
            x: index % edge,
            y: index / edge,
            ..key(0, 0)
        }));
        tiles.want(wanted.into_iter());

        // On whole pixels of the screen, or there are lines between them.
        let on_screen = |x: i64, y: i64| {
            let (x, y) = view.to_screen((x as f64 / across, y as f64 / across));
            (((x * scale).round() / scale) as f32, ((y * scale).round() / scale) as f32)
        };
        for (_, x, y) in places {
            let Some((found, texture)) = tiles.get(key(x, y)) else { continue };
            let (from, to) = (on_screen(x, y), on_screen(x + 1, y + 1));
            let area = graphene::Rect::new(from.0, from.1, to.0 - from.0, to.1 - from.1);
            if found.level == level {
                snapshot.append_texture(&texture, &area);
                continue;
            }
            let parts = 1i64 << (level - found.level);
            let (part_x, part_y) = (x.rem_euclid(parts), y.rem_euclid(parts));
            let (wide, high) = (area.width() * parts as f32, area.height() * parts as f32);
            let whole = graphene::Rect::new(
                from.0 - area.width() * part_x as f32,
                from.1 - area.height() * part_y as f32,
                wide,
                high,
            );
            snapshot.push_clip(&area);
            snapshot.append_texture(&texture, &whole);
            snapshot.pop();
        }
    }

    fn is_selected(&self, cluster: &Cluster) -> bool {
        let selected = self.imp().selected.borrow();
        cluster.ids.iter().any(|id| selected.contains(id))
    }

    fn draw_arcs(&self, snapshot: &gtk::Snapshot, view: &View, dark: bool) {
        let imp = self.imp();
        let markers = imp.markers.borrow();
        let some_selected = !imp.selected.borrow().is_empty();
        let normal = if dark { rgba(0x5a, 0xa6, 0xb6, 1.0) } else { rgba(0x39, 0x78, 0x85, 1.0) };
        let denied = if dark { rgba(0xf4, 0x74, 0x74, 1.0) } else { rgba(0xfb, 0x7d, 0x7d, 1.0) };
        let light = if dark { rgba(0xe6, 0xfb, 0xff, 0.95) } else { rgba(0xd3, 0xf4, 0xfa, 0.95) };
        let lights = self.lights();
        let now = self.frame_clock().map_or(0.0, |clock| clock.frame_time() as f64 / 1e6);
        let home = imp.home.get();
        // Denied ones on top, and selected ones on top of those.
        let mut order: Vec<(bool, &Marker)> = markers
            .iter()
            .map(|marker| (some_selected && self.is_selected(&marker.cluster), marker))
            .collect();
        order.sort_by_key(|(selected, marker)| (*selected, marker.cluster.denied));
        for faint in [true, false] {
            let part = order.iter().filter(|(selected, _)| (some_selected && !selected) == faint);
            // As one picture, or it would be darker where lines cross. That is an image of
            // the size of the window for the graphics card, so only if it is needed.
            let group = faint && some_selected;
            if group {
                snapshot.push_opacity(0.28);
            }
            for (_, marker) in part {
                let color = if marker.cluster.denied { &denied } else { &normal };
                for copy in view.copies(view.world() / 2.0) {
                    let x = home.0 + f64::from(copy);
                    let from = view.to_screen((x, home.1));
                    let to_x = x + shortest(home.0, marker.cluster.at.0);
                    let to = view.to_screen((to_x, marker.cluster.at.1));
                    let arc = Arc::new(from, to);
                    arc.draw(snapshot, view, color);
                    if lights && marker.cluster.active && !faint {
                        // Each at another time.
                        let seed = marker.cluster.at.0 * 97.0 + marker.cluster.at.1 * 61.0;
                        let t = (now / TRIP + seed).fract();
                        let size = ARC * 0.5 * (t * std::f64::consts::PI).sin().max(0.0).sqrt();
                        disc(snapshot, arc.at(t), size, &light);
                    }
                }
            }
            if group {
                snapshot.pop();
            }
        }
    }

    fn draw_markers(&self, snapshot: &gtk::Snapshot, view: &View, dark: bool) {
        let imp = self.imp();
        let some_selected = !imp.selected.borrow().is_empty();
        let ground = if dark { rgba(0x2a, 0x33, 0x3c, 1.0) } else { gdk::RGBA::WHITE };
        let text = if dark { rgba(0xf0, 0xf3, 0xf5, 1.0) } else { rgba(0x22, 0x26, 0x2a, 1.0) };
        let grey = if dark { rgba(0x87, 0x92, 0x9b, 1.0) } else { rgba(0xc9, 0xcc, 0xce, 1.0) };
        let accent = rgba(0x1b, 0x84, 0xff, 1.0);
        let pill = |x: f64, y: f64, wide: f64, high: f64, ring: bool| {
            let area = graphene::Rect::new(
                (x - wide) as f32,
                (y - high) as f32,
                wide as f32 * 2.0,
                high as f32 * 2.0,
            );
            let shape = gsk::RoundedRect::from_rect(area, high as f32);
            snapshot.append_outset_shadow(&shape, &rgba(0, 0, 0, 0.28), 0.0, 1.0, 0.0, 4.0);
            snapshot.push_rounded_clip(&shape);
            snapshot.append_color(&ground, &area);
            snapshot.pop();
            if ring {
                snapshot.append_border(&shape, &[2.5; 4], &[accent; 4]);
            }
        };
        let markers = imp.markers.borrow();
        for copy in view.copies(120.0) {
            let copy = f64::from(copy);
            for marker in &*markers {
                let (x, y) = marker.cluster.at;
                let (x, y) = view.to_screen((x + copy, y));
                let (wide, high) = marker.half();
                if x + wide < 0.0
                    || x - wide > view.width
                    || y + high < 0.0
                    || y - high > view.height
                {
                    continue;
                }
                let ring = some_selected && self.is_selected(&marker.cluster);
                pill(x, y, wide, high, ring);
                if let Some((layout, width)) = &marker.pill {
                    let height = f64::from(layout.pixel_size().1);
                    let at =
                        graphene::Point::new((x - width / 2.0) as f32, (y - height / 2.0) as f32);
                    snapshot.save();
                    snapshot.translate(&at);
                    snapshot.append_layout(layout, &text);
                    snapshot.restore();
                } else {
                    disc(snapshot, (x, y), MARKER * 0.5, &grey);
                }
            }
            let home = imp.home.get();
            let (x, y) = view.to_screen((home.0 + copy, home.1));
            if x > -40.0 && x < view.width + 40.0 {
                pill(x, y, HOME, HOME, false);
                laptop(snapshot, x, y, &text);
            }
        }
    }
}

fn imp_tiles(map: &MapView) -> std::cell::RefMut<'_, Option<Tiles>> {
    map.imp().tiles.borrow_mut()
}

fn laptop(snapshot: &gtk::Snapshot, x: f64, y: f64, color: &gdk::RGBA) {
    let (x, y) = (x as f32, y as f32);
    let path = gsk::PathBuilder::new();
    let screen = graphene::Rect::new(x - 6.5, y - 5.5, 13.0, 8.8);
    path.add_rounded_rect(&gsk::RoundedRect::from_rect(screen, 1.4));
    path.move_to(x - 9.0, y + 5.6);
    path.line_to(x + 9.0, y + 5.6);
    let stroke = gsk::Stroke::new(1.6);
    stroke.set_line_cap(gsk::LineCap::Round);
    snapshot.append_stroke(&path.to_path(), &stroke, color);
}

/// A line that goes a bit to the north, as the shortest way does on this kind of map.
#[derive(Clone, Copy, Debug)]
struct Arc {
    from: (f64, f64),
    middle: (f64, f64),
    to: (f64, f64),
}

impl Arc {
    fn new(from: (f64, f64), to: (f64, f64)) -> Self {
        let (dx, dy) = (to.0 - from.0, to.1 - from.1);
        let middle = (
            (from.0 + to.0) / 2.0 + dy.abs() * 0.05 * dx.signum(),
            (from.1 + to.1) / 2.0 - dx.abs() * 0.2,
        );
        Self { from, middle, to }
    }

    fn at(&self, t: f64) -> (f64, f64) {
        let part =
            |a: f64, b: f64, c: f64| (1.0 - t).powi(2) * a + 2.0 * t * (1.0 - t) * b + t * t * c;
        (part(self.from.0, self.middle.0, self.to.0), part(self.from.1, self.middle.1, self.to.1))
    }

    /// In how many straight pieces it still looks round.
    fn pieces(&self) -> usize {
        let bend = |a: f64, b: f64, c: f64| a - 2.0 * b + c;
        let bend = bend(self.from.0, self.middle.0, self.to.0).hypot(bend(
            self.from.1,
            self.middle.1,
            self.to.1,
        ));
        ((bend / (4.0 * 0.25)).sqrt().ceil() as usize).clamp(1, 64)
    }

    /// As turned rectangles: the graphics card draws those itself, while a path of the size
    /// of the window would be drawn by the processor in each frame.
    fn draw(&self, snapshot: &gtk::Snapshot, view: &View, color: &gdk::RGBA) {
        let pieces = self.pieces();
        let mut from = self.from;
        for piece in 1..=pieces {
            let to = self.at(piece as f64 / pieces as f64);
            let (dx, dy) = (to.0 - from.0, to.1 - from.1);
            let outside = |a: f64, b: f64, size: f64| a.max(b) < -ARC || a.min(b) > size + ARC;
            if !outside(from.0, to.0, view.width) && !outside(from.1, to.1, view.height) {
                let length = dx.hypot(dy) as f32;
                snapshot.save();
                snapshot.translate(&graphene::Point::new(from.0 as f32, from.1 as f32));
                snapshot.rotate(dy.atan2(dx).to_degrees() as f32);
                let half = ARC as f32 / 2.0;
                let area = graphene::Rect::new(-0.4, -half, length + 0.8, half * 2.0);
                snapshot.append_color(color, &area);
                snapshot.restore();
            }
            from = to;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arcs() {
        let arc = Arc::new((0.0, 100.0), (400.0, 100.0));
        assert_eq!(arc.at(0.0), arc.from);
        assert_eq!(arc.at(1.0), arc.to);
        assert!(arc.at(0.5).1 < 100.0);
        // Far enough from the real curve to be cheap, near enough to look like it.
        assert!((4..=32).contains(&arc.pieces()), "{}", arc.pieces());
        assert_eq!(Arc::new((5.0, 5.0), (5.0, 5.0)).pieces(), 1);
    }
}
