//! Web Mercator: the world is a square from 0 to 1, with north at the top.

use std::f64::consts::PI;

/// Further to the poles there is no map.
const LIMIT: f64 = 85.0511;
/// The size of the world at zoom 0.
pub const TILE: f64 = 256.0;

pub fn project(latitude: f64, longitude: f64) -> (f64, f64) {
    let latitude = latitude.clamp(-LIMIT, LIMIT).to_radians();
    let y = (PI / 4.0 + latitude / 2.0).tan().ln();
    ((longitude / 360.0 + 0.5).rem_euclid(1.0), (0.5 - y / (2.0 * PI)).clamp(0.0, 1.0))
}

/// The way from one place to another around the world, whichever side is shorter.
pub fn shortest(from: f64, to: f64) -> f64 {
    (to - from + 0.5).rem_euclid(1.0) - 0.5
}

/// What part of the world is where in the widget.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct View {
    /// In the middle of the widget.
    pub center: (f64, f64),
    pub zoom: f64,
    pub width: f64,
    pub height: f64,
}

pub const MAX_ZOOM: f64 = 9.0;

impl View {
    /// The width of the world in pixels.
    pub fn world(&self) -> f64 {
        TILE * self.zoom.exp2()
    }

    pub fn min_zoom(&self) -> f64 {
        (self.height.max(TILE) / TILE).log2()
    }

    /// Never shows anything above or below the world.
    pub fn limited(mut self) -> Self {
        self.zoom = self.zoom.clamp(self.min_zoom().min(MAX_ZOOM), MAX_ZOOM);
        let half = self.height / 2.0 / self.world();
        self.center.0 = self.center.0.rem_euclid(1.0);
        self.center.1 = self.center.1.clamp(half.min(0.5), (1.0 - half).max(0.5));
        self
    }

    pub fn to_screen(self, (x, y): (f64, f64)) -> (f64, f64) {
        let world = self.world();
        (
            (x - self.center.0) * world + self.width / 2.0,
            (y - self.center.1) * world + self.height / 2.0,
        )
    }

    pub fn to_world(self, (x, y): (f64, f64)) -> (f64, f64) {
        let world = self.world();
        (
            (x - self.width / 2.0) / world + self.center.0,
            (y - self.height / 2.0) / world + self.center.1,
        )
    }

    /// Another zoom, with the same place under this point of the widget.
    pub fn zoomed(self, zoom: f64, at: (f64, f64)) -> Self {
        let before = self.to_world(at);
        let zoomed = Self { zoom, ..self }.limited();
        let after = zoomed.to_world(at);
        let center = (zoomed.center.0 + before.0 - after.0, zoomed.center.1 + before.1 - after.1);
        Self { center, ..zoomed }.limited()
    }

    /// How many worlds to the side each copy is that can be seen.
    pub fn copies(&self, margin: f64) -> std::ops::RangeInclusive<i32> {
        let (left, _) = self.to_world((-margin, 0.0));
        let (right, _) = self.to_world((self.width + margin, 0.0));
        left.floor() as i32..=right.floor() as i32
    }

    /// The closest view with all of these in it, and some space around them.
    pub fn around(&self, from: (f64, f64), points: impl Iterator<Item = (f64, f64)>) -> Self {
        let (mut low, mut high) = (from, from);
        for (x, y) in points {
            let x = from.0 + shortest(from.0, x);
            low = (low.0.min(x), low.1.min(y));
            high = (high.0.max(x), high.1.max(y));
        }
        let space = |size: f64| (size - 160.0).max(size / 2.0);
        let fit = |size: f64, span: f64| (space(size) / TILE / span.max(1e-6)).log2();
        let zoom = fit(self.width, high.0 - low.0).min(fit(self.height, high.1 - low.1)).min(5.5);
        let center = ((low.0 + high.0) / 2.0, (low.1 + high.1) / 2.0);
        Self { center, zoom, ..*self }.limited()
    }
}

/// Nothing is connected to from further south than this, but it is a large part of the map.
const EMPTY: f64 = -58.0;

impl View {
    /// Close enough that Antarctica is not in it, unless one of these is there. In a narrow
    /// window that can leave some of them out at the sides: as few as possible, and never
    /// `from`.
    pub fn without_south(self, from: (f64, f64), points: &[(f64, f64)]) -> Self {
        let lowest = points.iter().map(|point| point.1).fold(from.1, f64::max);
        let south = project(EMPTY, 0.0).1.max(lowest + 0.02).min(1.0);
        if self.to_world((0.0, self.height)).1 <= south {
            return self;
        }
        let zoom = self.zoom.max((self.height / south / TILE).log2()).min(MAX_ZOOM);
        let view = Self { zoom, ..self };
        let center = |x: f64| (x, south - view.height / 2.0 / view.world());
        // How far the middle of a marker has to be from the sides.
        let wide = (view.width - 60.0).max(view.width / 2.0) / view.world();
        let mut places: Vec<f64> =
            points.iter().map(|point| from.0 + shortest(from.0, point.0)).collect();
        places.push(from.0);
        places.sort_by(f64::total_cmp);
        let mut best = (0, from.0);
        for first in places.iter().copied().filter(|first| (from.0 - wide..=from.0).contains(first))
        {
            let inside = places.iter().filter(|place| (first..=first + wide).contains(place));
            let (count, last) = inside.fold((0, first), |(count, _), last| (count + 1, *last));
            if count > best.0 {
                best = (count, (first + last) / 2.0);
            }
        }
        Self { center: center(best.1), ..view }.limited()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VIEW: View = View { center: (0.5, 0.5), zoom: 3.0, width: 1000.0, height: 800.0 };

    fn near(a: (f64, f64), b: (f64, f64)) -> bool {
        (a.0 - b.0).abs() < 1e-6 && (a.1 - b.1).abs() < 1e-6
    }

    #[test]
    fn places() {
        assert!(near(project(0.0, 0.0), (0.5, 0.5)));
        assert!(near(project(0.0, 180.0), (0.0, 0.5)));
        let (_, top) = project(90.0, 0.0);
        assert!(top.abs() < 1e-5);
        // Where the tiles of every web map have Cairo.
        let (x, y) = project(30.0444, 31.2357);
        assert!((x - 0.586_766).abs() < 1e-5 && (y - 0.412_45).abs() < 1e-4, "{x} {y}");
    }

    #[test]
    fn around_the_world() {
        assert!((shortest(0.9, 0.1) - 0.2).abs() < 1e-9);
        assert!((shortest(0.1, 0.9) + 0.2).abs() < 1e-9);
        assert!((shortest(0.4, 0.5) - 0.1).abs() < 1e-9);
        let view = View { center: (0.01, 0.5), ..VIEW };
        assert_eq!(view.copies(0.0), -1..=0);
        assert_eq!(VIEW.copies(0.0), 0..=0);
        // A wide window shows the same place more than once.
        assert_eq!(View { zoom: 2.0, width: 3000.0, ..VIEW }.copies(0.0), -1..=1);
    }

    #[test]
    fn there_and_back() {
        let point = (123.0, 456.0);
        assert!(near(VIEW.to_screen(VIEW.to_world(point)), point));
        let zoomed = VIEW.zoomed(5.0, point);
        assert!(near(zoomed.to_world(point), VIEW.to_world(point)));
    }

    #[test]
    fn limits() {
        let far = View { center: (1.25, 2.0), zoom: 0.0, ..VIEW }.limited();
        assert!((far.world() - 800.0).abs() < 1e-6);
        assert!(near(far.center, (0.25, 0.5)));
        assert_eq!(VIEW.zoomed(99.0, (0.0, 0.0)).zoom, MAX_ZOOM);
        let empty = View { width: 0.0, height: 0.0, ..VIEW }.limited();
        assert!(empty.zoom.is_finite() && empty.center.1.is_finite());
    }

    #[test]
    fn all_points() {
        let home = project(30.0, 31.0);
        let points = [project(60.0, 20.0), project(-30.0, 150.0), project(35.0, -120.0)];
        let view = VIEW.around(home, points.into_iter());
        for (x, y) in points {
            let x = home.0 + shortest(home.0, x);
            let copy = view.center.0 + shortest(view.center.0, x);
            let (x, y) = view.to_screen((copy, y));
            assert!((0.0..=1000.0).contains(&x) && (0.0..=800.0).contains(&y), "{x} {y}");
        }
        assert!(VIEW.around(home, std::iter::empty()).zoom <= 5.5);
    }

    #[test]
    fn no_empty_south() {
        let view = View { width: 590.0, height: 680.0, ..VIEW };
        let at = |latitude, longitude| project(latitude, longitude);
        let home = at(50.0, 8.0);
        let places = [at(37.8, -122.4), at(39.0, -77.5), at(35.7, 139.7), at(1.3, 103.8)];
        let whole = view.around(home, places.iter().copied());
        assert!(whole.to_world((0.0, 680.0)).1 > 0.99, "the world is as high as the window");
        let better = whole.without_south(home, &places);
        let bottom = better.to_world((0.0, 680.0)).1;
        assert!((bottom - project(EMPTY, 0.0).1).abs() < 1e-6, "{bottom}");
        let seen = |place: &(f64, f64)| (0.0..=590.0).contains(&better.to_screen(*place).0);
        assert!(seen(&home));
        // More do not fit: any three are wider apart than what can be seen, 54 % of the world.
        assert_eq!(places.iter().filter(|place| seen(place)).count(), 2);
        // Nothing to do.
        let near = view.around(home, [at(52.0, 5.0)].into_iter());
        assert_eq!(near.without_south(home, &[at(52.0, 5.0)]), near);
        // Someone is there.
        let station = [at(-77.8, 166.7)];
        let polar = view.around(home, station.iter().copied()).without_south(home, &station);
        assert!(polar.to_world((0.0, 680.0)).1 > station[0].1);
    }
}
