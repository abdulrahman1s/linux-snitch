//! About where an address is, from a database on this computer.

use maxminddb::{Mmap, Reader, geoip2};
use snitch_core::net::{Zone, zone};
use snitch_core::protocol::Place;
use std::net::IpAddr;
use std::path::Path;

pub struct Places(Option<Reader<Mmap>>);

impl Places {
    pub fn open(path: &Path) -> Self {
        // SAFETY: nobody changes the file. A new one takes its place.
        match unsafe { Reader::open_mmap(path) } {
            Ok(reader) => Self(Some(reader)),
            Err(problem) => {
                eprintln!("no places: {}: {problem}", path.display());
                Self(None)
            }
        }
    }

    pub fn known(&self) -> bool {
        self.0.is_some()
    }

    pub fn of(&self, address: IpAddr) -> Option<Place> {
        if zone(address) != Zone::Internet {
            return None;
        }
        let found = self.0.as_ref()?.lookup(address).ok()?;
        let city: geoip2::City = found.decode().ok()??;
        Some(Place {
            latitude: city.location.latitude?,
            longitude: city.location.longitude?,
            city: city.city.names.english.unwrap_or_default().to_owned(),
            country: city.country.names.english.unwrap_or_default().to_owned(),
            code: city.country.iso_code.unwrap_or_default().to_owned(),
        })
    }
}
