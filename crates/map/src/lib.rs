//! The world with a line to each place that this computer is connected to. Everything is
//! part of the program: looking at the map asks nobody for anything.

mod cluster;
mod data;
mod labels;
mod projection;
mod tiles;
mod view;

pub use data::{city as city_name, country as country_name};
pub use view::MapView;

/// The other end of one or more connections.
#[derive(Clone, Debug, PartialEq)]
pub struct Point {
    pub id: u64,
    pub latitude: f64,
    pub longitude: f64,
    /// The name of the place. May be empty.
    pub label: String,
    pub denied: bool,
    /// Something is sent or received right now.
    pub active: bool,
}
