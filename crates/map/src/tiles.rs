//! Land, sea and borders as images. Threads draw them once for each step of zoom, so that
//! moving the map only moves images.

use crate::data::{self, Line, SHAPES, WORLD};
use gtk::cairo::{self, Context, Format, ImageSurface};
use gtk::{gdk, glib, prelude::*};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Condvar, Mutex};

/// In pixels of the screen.
pub const SIZE: i32 = 512;
/// How many to keep. Each has a megabyte, here and on the graphics card.
const KEEP: usize = 192;
/// Images of land to keep decoded, with four megabytes each.
const KEEP_LAND: usize = 12;
const LAND_SIZE: f64 = 1024.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Key {
    /// The world is 2^level tiles wide.
    pub level: u32,
    pub x: u32,
    pub y: u32,
    /// How wide lines are, for screens with small pixels.
    pub scale: u8,
    pub dark: bool,
}

impl Key {
    pub fn parent(self) -> Option<Self> {
        let level = self.level.checked_sub(1)?;
        Some(Self { level, x: self.x / 2, y: self.y / 2, ..self })
    }
}

#[derive(Default)]
struct Queue {
    /// The next one is at the end.
    wanted: Vec<Key>,
    working: HashSet<Key>,
    stop: bool,
}

#[derive(Default)]
struct Shared {
    queue: Mutex<Queue>,
    more: Condvar,
    land: Mutex<Vec<(String, Arc<Pixels>)>>,
}

pub struct Tiles {
    shared: Arc<Shared>,
    ready: HashMap<Key, (gdk::Texture, u64)>,
    now: u64,
}

impl Tiles {
    /// `done` is called in the main thread for each tile.
    pub fn new(done: impl Fn(Key, gdk::Texture) + Clone + Send + 'static) -> Self {
        let shared = Arc::new(Shared::default());
        let threads = std::thread::available_parallelism().map_or(2, |n| n.get() / 2).clamp(1, 4);
        for _ in 0..threads {
            let (shared, done) = (shared.clone(), done.clone());
            let work = move || {
                while let Some(key) = shared.next() {
                    let texture = draw(key, &shared);
                    shared.queue.lock().unwrap().working.remove(&key);
                    if let Some(texture) = texture {
                        let done = done.clone();
                        glib::idle_add_once(move || done(key, texture));
                    }
                }
            };
            std::thread::Builder::new().name("map".into()).spawn(work).expect("start a thread");
        }
        Self { shared, ready: HashMap::new(), now: 0 }
    }

    /// The image, or a part of a coarser one until it is there.
    pub fn get(&mut self, key: Key) -> Option<(Key, gdk::Texture)> {
        let mut next = Some(key);
        while let Some(key) = next {
            if let Some((texture, used)) = self.ready.get_mut(&key) {
                *used = self.now;
                return Some((key, texture.clone()));
            }
            next = key.parent();
        }
        None
    }

    /// Forgets what was wanted before. The most urgent one is at the end.
    pub fn want(&mut self, keys: impl Iterator<Item = Key>) {
        self.now += 1;
        let mut queue = self.shared.queue.lock().unwrap();
        queue.wanted.clear();
        let missing: Vec<Key> = keys
            .filter(|key| !self.ready.contains_key(key) && !queue.working.contains(key))
            .collect();
        queue.wanted.extend(missing);
        if !queue.wanted.is_empty() {
            self.shared.more.notify_all();
        }
    }

    pub fn add(&mut self, key: Key, texture: gdk::Texture) {
        self.ready.insert(key, (texture, self.now));
        if self.ready.len() > KEEP {
            // The coarse ones stay, for when nothing else is there.
            let oldest = self.ready.iter().filter(|(key, _)| key.level > 2);
            if let Some(key) = oldest.min_by_key(|(_, (_, used))| *used).map(|(key, _)| *key) {
                self.ready.remove(&key);
            }
        }
    }
}

impl Drop for Tiles {
    fn drop(&mut self) {
        self.shared.queue.lock().unwrap().stop = true;
        self.shared.more.notify_all();
    }
}

impl Shared {
    fn next(&self) -> Option<Key> {
        let mut queue = self.queue.lock().unwrap();
        loop {
            if queue.stop {
                return None;
            }
            if let Some(key) = queue.wanted.pop() {
                queue.working.insert(key);
                return Some(key);
            }
            queue = self.more.wait(queue).unwrap();
        }
    }

    fn land(&self, name: &str) -> Option<Arc<Pixels>> {
        let find = |known: &mut Vec<(String, Arc<Pixels>)>| {
            let at = known.iter().position(|(other, _)| other == name)?;
            let found = known.remove(at);
            known.push(found.clone());
            Some(found.1)
        };
        if let Some(pixels) = find(&mut self.land.lock().unwrap()) {
            return Some(pixels);
        }
        let pixels = Arc::new(Pixels::load(name)?);
        let mut known = self.land.lock().unwrap();
        if let Some(pixels) = find(&mut known) {
            return Some(pixels);
        }
        if known.len() >= KEEP_LAND {
            known.remove(0);
        }
        known.push((name.to_owned(), pixels.clone()));
        Some(pixels)
    }
}

struct Pixels {
    data: Vec<u8>,
    width: i32,
    height: i32,
}

impl Pixels {
    fn load(name: &str) -> Option<Self> {
        let image = data::image(name)?;
        let (width, height) = (image.width(), image.height());
        // Rows of whole pixels with four bytes, as cairo has them.
        let mut data = vec![0; (width * height * 4) as usize];
        image.download(&mut data, width as usize * 4);
        Some(Self { data, width, height })
    }

    /// The copy for cairo is for one tile, which wants it to itself.
    fn paint(&self, context: &Context, x: f64, y: f64, size: f64) -> Result<(), cairo::Error> {
        // Only what is visible of a big picture.
        let scale = size / f64::from(self.width);
        let first = |start: f64| ((-start / scale).floor() as i32 - 2).clamp(0, self.width - 1);
        let last = |start: f64| {
            (((f64::from(SIZE) - start) / scale).ceil() as i32 + 2).clamp(1, self.width)
        };
        let (left, top) = (first(x), first(y));
        let (right, bottom) = (last(x), last(y).min(self.height));
        if right <= left || bottom <= top {
            return Ok(());
        }
        let (width, height) = (right - left, bottom - top);
        let mut part = Vec::with_capacity((width * height * 4) as usize);
        for row in top..bottom {
            let start = ((row * self.width + left) * 4) as usize;
            part.extend_from_slice(&self.data[start..start + width as usize * 4]);
        }
        let surface =
            ImageSurface::create_for_data(part, Format::ARgb32, width, height, width * 4)?;
        context.save()?;
        // One pixel over the edge, as the neighbour does it: no gap between them.
        context.rectangle(x - 0.5, y - 0.5, size + 1.0, size + 1.0);
        context.clip();
        context.translate(x, y);
        context.scale(scale, scale);
        context.set_source_surface(&surface, f64::from(left), f64::from(top))?;
        context.source().set_extend(cairo::Extend::Pad);
        context.source().set_filter(cairo::Filter::Bilinear);
        context.paint()?;
        context.restore()
    }
}

/// From places in the files to pixels of a tile.
struct Frame {
    left: f64,
    top: f64,
    scale: f64,
}

impl Frame {
    fn at(&self, [x, y]: [i32; 2]) -> (f64, f64) {
        ((f64::from(x) - self.left) * self.scale, (f64::from(y) - self.top) * self.scale)
    }

    fn visible(&self, line: &Line) -> bool {
        let [left, top, right, bottom] = line.bounds;
        let (low, high) = (self.at([left, top]), self.at([right, bottom]));
        let end = f64::from(SIZE) + MARGIN;
        low.0 < end && low.1 < end && high.0 > -MARGIN && high.1 > -MARGIN
    }

    /// Without what is too small to see.
    fn points(&self, line: &Line) -> Vec<(f64, f64)> {
        let mut result: Vec<(f64, f64)> = Vec::with_capacity(line.points.len());
        let last = line.points.len() - 1;
        for (index, point) in line.points.iter().enumerate() {
            let (x, y) = self.at(*point);
            let near = result.last().is_some_and(|(a, b)| (x - a).abs() + (y - b).abs() < 0.7);
            if !near || index == last {
                result.push((x, y));
            }
        }
        result
    }
}

/// Lines may go this far over the edge of a tile.
const MARGIN: f64 = 12.0;

fn draw(key: Key, shared: &Shared) -> Option<gdk::Texture> {
    let surface = ImageSurface::create(Format::ARgb32, SIZE, SIZE).ok()?;
    let context = Context::new(&surface).ok()?;
    paint(key, shared, &context).ok()?;
    drop(context);
    let stride = surface.stride() as usize;
    let data = surface.take_data().ok()?;
    let bytes = glib::Bytes::from_owned(data);
    Some(
        gdk::MemoryTexture::new(
            SIZE,
            SIZE,
            gdk::MemoryFormat::B8g8r8a8Premultiplied,
            &bytes,
            stride,
        )
        .upcast(),
    )
}

fn paint(key: Key, shared: &Shared, context: &Context) -> Result<(), cairo::Error> {
    let size = f64::from(SIZE);
    let across = f64::from(1 << key.level);
    let frame = Frame {
        left: f64::from(key.x) / across * WORLD,
        top: f64::from(key.y) / across * WORLD,
        scale: size * across / WORLD,
    };
    let wide = size * across;
    let (left, top) = (-f64::from(key.x) * size, -f64::from(key.y) * size);
    let line_width = f64::from(key.scale);

    context.set_source_rgb(0.18, 0.61, 0.94);
    context.paint()?;
    if let Some(sea) = shared.land("sea.jpg") {
        sea.paint(context, left, top, wide)?;
    }

    let land: Vec<Vec<(f64, f64)>> = SHAPES
        .land
        .iter()
        .filter(|line| frame.visible(line))
        .map(|line| clipped(frame.points(line)))
        .filter(|points| points.len() > 2)
        .collect();
    if !land.is_empty() {
        context.save()?;
        trace(context, &land);
        context.clip();
        let (level, count) = if wide <= 2.0 * LAND_SIZE { (0, 2) } else { (1, 8) };
        let part = wide / f64::from(count);
        for x in 0..count {
            for y in 0..count {
                let (at_x, at_y) = (left + f64::from(x) * part, top + f64::from(y) * part);
                if at_x > size || at_y > size || at_x + part < 0.0 || at_y + part < 0.0 {
                    continue;
                }
                if let Some(image) = shared.land(&format!("land/{level}-{x}-{y}.jpg")) {
                    image.paint(context, at_x, at_y, part)?;
                }
            }
        }
        context.restore()?;
    }

    let lakes: Vec<_> = SHAPES
        .lakes
        .iter()
        .filter(|line| frame.visible(line))
        .map(|line| clipped(frame.points(line)))
        .collect();
    trace(context, &lakes);
    context.set_source_rgb(0.42, 0.77, 0.97);
    context.fill()?;

    if key.dark {
        // Dark and with less color, the land a bit lighter than the sea.
        context.set_source_rgba(0.045, 0.085, 0.14, 0.80);
        context.paint()?;
        trace(context, &land);
        context.set_source_rgba(0.55, 0.66, 0.66, 0.10);
        context.fill()?;
    }

    // The coast, without the edge of the map at the date line.
    let edge = |point: &[i32; 2]| point[0] <= 0 || f64::from(point[0]) >= WORLD;
    context.set_line_join(cairo::LineJoin::Round);
    for line in SHAPES.land.iter().filter(|line| frame.visible(line)) {
        if line.bounds[0] <= 0 || f64::from(line.bounds[2]) >= WORLD {
            for pair in line.points.windows(2).filter(|pair| !(edge(&pair[0]) && edge(&pair[1]))) {
                let (from, to) = (frame.at(pair[0]), frame.at(pair[1]));
                context.move_to(from.0, from.1);
                context.line_to(to.0, to.1);
            }
        } else {
            trace(context, &[clipped(frame.points(line))]);
        }
    }
    let coast = if key.dark { (0.55, 0.72, 0.82, 0.35) } else { (0.28, 0.55, 0.62, 0.45) };
    context.set_source_rgba(coast.0, coast.1, coast.2, coast.3);
    context.set_line_width(0.8 * line_width);
    context.stroke()?;

    let color = if key.dark { (0.72, 0.56, 0.78, 0.55) } else { (0.66, 0.38, 0.62, 0.75) };
    context.set_source_rgba(color.0, color.1, color.2, color.3);
    context.set_line_width(1.1 * line_width);
    for unclear in [false, true] {
        let dashes = [4.0 * line_width, 3.0 * line_width];
        context.set_dash(if unclear { &dashes } else { &[] }, 0.0);
        let borders = SHAPES.borders.iter().filter(|line| line.unclear == unclear);
        for line in borders.filter(|line| frame.visible(line)) {
            // Pieces that leave the tile and come back are separate.
            let mut inside = false;
            for pair in frame.points(line).windows(2) {
                let outside = |a: f64, b: f64| a.min(b) > size + MARGIN || a.max(b) < -MARGIN;
                if outside(pair[0].0, pair[1].0) || outside(pair[0].1, pair[1].1) {
                    inside = false;
                    continue;
                }
                if !inside {
                    context.move_to(pair[0].0, pair[0].1);
                    inside = true;
                }
                context.line_to(pair[1].0, pair[1].1);
            }
        }
        context.stroke()?;
    }
    Ok(())
}

/// Adds these areas to the path.
fn trace(context: &Context, areas: &[Vec<(f64, f64)>]) {
    for points in areas {
        // Without it, it would go on where the last one ended.
        context.new_sub_path();
        for (x, y) in points {
            context.line_to(*x, *y);
        }
        context.close_path();
    }
}

/// An area without what is far outside of the tile: a continent has thousands of points.
fn clipped(mut points: Vec<(f64, f64)>) -> Vec<(f64, f64)> {
    let end = f64::from(SIZE) + MARGIN;
    type Part = fn((f64, f64)) -> f64;
    let sides: [(Part, f64, f64); 4] = [
        (|p| p.0, -MARGIN, 1.0),
        (|p| p.0, end, -1.0),
        (|p| p.1, -MARGIN, 1.0),
        (|p| p.1, end, -1.0),
    ];
    for (part, limit, sign) in sides {
        let depth = |point| (part(point) - limit) * sign;
        let Some(mut before) = points.last().copied() else { break };
        let mut kept = Vec::with_capacity(points.len());
        for point in points {
            let (a, b) = (depth(before), depth(point));
            if (a < 0.0) != (b < 0.0) {
                let t = a / (a - b);
                let between = |from: f64, to: f64| from + (to - from) * t;
                kept.push((between(before.0, point.0), between(before.1, point.1)));
            }
            if b >= 0.0 {
                kept.push(point);
            }
            before = point;
        }
        points = kept;
    }
    points
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn areas_end_at_the_tile() {
        let big = vec![(-1e6, -1e6), (1e6, -1e6), (1e6, 1e6), (-1e6, 1e6)];
        let end = f64::from(SIZE) + MARGIN;
        let result = clipped(big);
        assert_eq!(result.len(), 4);
        assert!(
            result.iter().all(|(x, y)| (-MARGIN..=end).contains(x) && (-MARGIN..=end).contains(y))
        );
        let outside = vec![(-100.0, 0.0), (-50.0, 0.0), (-50.0, 50.0)];
        assert!(clipped(outside).is_empty());
        let inside = vec![(1.0, 1.0), (5.0, 1.0), (5.0, 5.0)];
        assert_eq!(clipped(inside.clone()), inside);
    }

    #[test]
    fn land_and_sea() {
        let shared = Shared::default();
        let key = Key { level: 3, x: 4, y: 3, scale: 1, dark: false };
        let texture = draw(key, &shared).unwrap();
        let mut data = vec![0; (SIZE * SIZE * 4) as usize];
        texture.download(&mut data, SIZE as usize * 4);
        // Blue, green, red. The Atlantic is in the south of it, the Sahara in the middle.
        let pixel = |x: usize, y: usize| &data[(y * SIZE as usize + x) * 4..][..3];
        let (sea, land) = (pixel(30, 480), pixel(200, 200));
        assert!(sea[0] > sea[2] + 50, "{sea:?}");
        assert!(land[2] > land[0], "{land:?}");
    }
}
