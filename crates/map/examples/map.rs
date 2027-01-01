//! `cargo run -p snitch-map --example map`: the map with made up connections.
//!
//! `MAP_PICTURE=file.png` writes what it shows after two seconds and ends. `MAP_DARK=1`,
//! `MAP_ZOOM=5.2` and `LANGUAGE=ar` are for that, too.

use gtk::{gio, glib, graphene, prelude::*};
use snitch_map::{MapView, Point};

const PLACES: &[(&str, f64, f64, bool)] = &[
    ("Stockholm", 59.33, 18.07, false),
    ("Manchester", 53.48, -2.24, true),
    ("Warsaw", 52.23, 21.01, false),
    ("Sofia", 42.70, 23.32, true),
    ("Madrid", 40.42, -3.70, false),
    ("Marseille", 43.30, 5.37, true),
    ("Berlin", 52.52, 13.40, false),
    ("London", 51.51, -0.13, false),
    ("Amsterdam", 52.37, 4.90, false),
    ("Brussels", 50.85, 4.35, false),
    ("Düsseldorf", 51.23, 6.78, false),
    ("Zürich", 47.38, 8.54, false),
    ("Munich", 48.14, 11.58, false),
    ("Budapest", 47.50, 19.04, false),
    ("Ashburn", 39.04, -77.49, false),
    ("New York", 40.71, -74.01, true),
    ("San Jose", 37.34, -121.89, false),
    ("Seattle", 47.61, -122.33, false),
    ("Dallas", 32.78, -96.80, false),
    ("São Paulo", -23.55, -46.63, false),
    ("Tokyo", 35.68, 139.69, false),
    ("Singapore", 1.35, 103.82, false),
    ("Sydney", -33.87, 151.21, false),
    ("Mumbai", 19.08, 72.88, false),
    ("Moscow", 55.76, 37.62, false),
    ("Kyiv", 50.45, 30.52, false),
    ("Lisbon", 38.72, -9.14, false),
    ("Cairo", 30.04, 31.24, false),
    ("Istanbul", 41.01, 28.98, false),
    ("Johannesburg", -26.20, 28.05, false),
];

fn main() -> glib::ExitCode {
    let language = snitch_core::i18n::start(None);
    let app = gtk::Application::new(None::<&str>, gio::ApplicationFlags::NON_UNIQUE);
    app.connect_activate(move |app| {
        if language.right_to_left {
            gtk::Widget::set_default_direction(gtk::TextDirection::Rtl);
        }
        let number = |name| std::env::var(name).ok().and_then(|text| text.parse::<f64>().ok());
        let map = MapView::new();
        map.set_home(48.21, 16.37);
        map.set_dark(number("MAP_DARK").is_some());
        let points = PLACES.iter().cycle().take(40).enumerate();
        let point =
            |(id, (label, latitude, longitude, denied)): (usize, &(&str, f64, f64, bool))| Point {
                id: id as u64,
                latitude: *latitude,
                longitude: *longitude,
                label: label.to_string(),
                denied: *denied,
                active: id % 3 == 0,
            };
        map.set_points(points.map(point).collect());
        map.connect_selected(|map, ids| {
            println!("{ids:?}");
            map.set_selected(&ids);
        });
        if let Some(id) = number("MAP_SELECT") {
            map.set_selected(&[id as u64]);
        }
        if number("MAP_ALL").is_some() {
            map.show_all();
        }
        let window = gtk::ApplicationWindow::new(app);
        let size = |name, usual| number(name).unwrap_or(usual) as i32;
        window.set_default_size(size("MAP_WIDTH", 760.0), size("MAP_HEIGHT", 880.0));
        window.set_title(Some("Map"));
        window.set_child(Some(&map));
        window.present();
        if let Some(frames) = number("MAP_FRAMES") {
            measure(&map, frames as u32);
        }
        if let Some(path) = std::env::var("MAP_PICTURE").ok().filter(|path| !path.is_empty()) {
            glib::timeout_add_local_once(std::time::Duration::from_secs(3), move || {
                let paintable = gtk::WidgetPaintable::new(Some(&map));
                let snapshot = gtk::Snapshot::new();
                let (width, height) = (f64::from(map.width()), f64::from(map.height()));
                paintable.snapshot(&snapshot, width, height);
                let node = snapshot.to_node().expect("something to see");
                let area = graphene::Rect::new(0.0, 0.0, width as f32, height as f32);
                let renderer = window.native().and_then(|n| n.renderer()).expect("a renderer");
                renderer.render_texture(&node, Some(&area)).save_to_png(path).expect("write it");
                window.close();
            });
        }
    });
    app.run_with_args::<&str>(&[])
}

/// Moves the map 80 pixels in every fourth frame, redraws it in each, and says how many
/// frames there were in a second.
fn measure(map: &MapView, frames: u32) {
    let work = std::rc::Rc::new(std::cell::Cell::new(0.0));
    let (count, start) = (std::cell::Cell::new(0), std::cell::Cell::new(0));
    map.add_tick_callback(move |map, clock| {
        let keys = map.observe_controllers();
        let keys = (0..keys.n_items())
            .find_map(|at| keys.item(at).and_downcast::<gtk::EventControllerKey>());
        let keys = keys.expect("the map has keys");
        let (code, state) = (0u32, gtk::gdk::ModifierType::empty());
        let key: u32 = if count.get() / 60 % 2 == 0 { 0xff51 } else { 0xff53 };
        if count.get() % 4 == 0 {
            keys.emit_by_name::<bool>("key-pressed", &[&key, &code, &state]);
        }
        map.queue_draw();
        count.set(count.get() + 1);
        if count.get() == 30 {
            start.set(clock.frame_time());
            // How long this thread works for a frame, which the limit of a screen does not hide.
            let begin = std::rc::Rc::new(std::cell::Cell::new(None));
            let (first, spent) = (begin.clone(), work.clone());
            clock.connect_before_paint(move |_| first.set(Some(std::time::Instant::now())));
            clock.connect_after_paint(move |_| {
                if let Some(begin) = begin.take() {
                    spent.set(spent.get() + begin.elapsed().as_secs_f64());
                }
            });
        }
        if count.get() < frames {
            return glib::ControlFlow::Continue;
        }
        let seconds = (clock.frame_time() - start.get()) as f64 / 1e6;
        let counted = f64::from(frames - 30);
        let each = work.get() / counted * 1000.0;
        println!("{:.1} frames per second, {each:.1} ms of work for each", counted / seconds);
        map.activate_action("window.close", None).expect("it is in a window");
        glib::ControlFlow::Break
    });
}
