//! Points that would cover each other are one marker.

use crate::Point;
use crate::projection::{project, shortest};

#[derive(Clone, Debug, PartialEq)]
pub struct Cluster {
    /// In the world, from 0 to 1.
    pub at: (f64, f64),
    pub ids: Vec<u64>,
    /// Each name once, the most frequent first.
    pub labels: Vec<String>,
    pub denied: bool,
    pub active: bool,
}

/// `distance` is how near two markers may be, in parts of the world.
pub fn clusters(points: &[Point], distance: f64) -> Vec<Cluster> {
    // All of one place first. There are far more connections than places.
    let mut places: Vec<(u64, u64, Vec<&Point>)> = Vec::new();
    let mut known = std::collections::HashMap::new();
    for point in points {
        let key = (point.latitude.to_bits(), point.longitude.to_bits());
        let at = *known.entry(key).or_insert_with(|| {
            places.push((key.0, key.1, Vec::new()));
            places.len() - 1
        });
        places[at].2.push(point);
    }
    // The biggest places keep theirs. The coordinates make the order the same each time.
    places.sort_by(|a, b| b.2.len().cmp(&a.2.len()).then((a.0, a.1).cmp(&(b.0, b.1))));

    let mut groups: Vec<((f64, f64), Vec<&Point>)> = Vec::new();
    for (.., points) in places {
        let (x, y) = project(points[0].latitude, points[0].longitude);
        let near = groups
            .iter_mut()
            .find(|((gx, gy), _)| shortest(*gx, x).powi(2) + (gy - y).powi(2) < distance.powi(2));
        match near {
            Some((_, group)) => group.extend(points),
            None => groups.push(((x, y), points)),
        }
    }
    groups.into_iter().map(|(at, points)| cluster(at, &points)).collect()
}

fn cluster(at: (f64, f64), points: &[&Point]) -> Cluster {
    let mut labels: Vec<(&str, usize)> = Vec::new();
    for label in points.iter().map(|point| point.label.as_str()).filter(|label| !label.is_empty()) {
        match labels.iter_mut().find(|(known, _)| *known == label) {
            Some((_, count)) => *count += 1,
            None => labels.push((label, 1)),
        }
    }
    labels.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
    Cluster {
        at,
        ids: points.iter().map(|point| point.id).collect(),
        labels: labels.into_iter().map(|(label, _)| crate::data::city(label).to_owned()).collect(),
        denied: points.iter().any(|point| point.denied),
        active: points.iter().any(|point| point.active),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn point(id: u64, latitude: f64, longitude: f64, label: &str) -> Point {
        let label = label.to_owned();
        Point { id, latitude, longitude, label, denied: id == 3, active: id == 1 }
    }

    #[test]
    fn near_ones_are_one() {
        let points = [
            point(1, 52.5, 13.4, "Berlin"),
            point(2, 48.9, 2.3, "Paris"),
            point(3, 52.4, 13.1, "Potsdam"),
            point(4, 52.5, 13.4, "Berlin"),
        ];
        let found = clusters(&points, 0.005);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].ids, [1, 4, 3]);
        assert_eq!(found[0].labels, ["Berlin", "Potsdam"]);
        assert!(found[0].denied && found[0].active);
        assert!(!found[1].denied && !found[1].active);
        // Closer up they are apart.
        assert_eq!(clusters(&points, 0.0001).len(), 3);
        assert!(clusters(&[], 1.0).is_empty());
    }

    #[test]
    fn across_the_date_line() {
        let points = [point(1, 0.0, 179.9, "a"), point(2, 0.0, -179.9, "b")];
        assert_eq!(clusters(&points, 0.005).len(), 1);
    }

    #[test]
    fn the_order_of_the_points_does_not_matter() {
        let mut points: Vec<Point> =
            (0..50).map(|i| point(i, (i * 7 % 60) as f64, (i * 13 % 90) as f64, "x")).collect();
        let places = |points: &[Point]| {
            clusters(points, 0.03).into_iter().map(|cluster| cluster.at).collect::<Vec<_>>()
        };
        let before = places(&points);
        points.reverse();
        assert_eq!(places(&points), before);
    }
}
