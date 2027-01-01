//! The icon inside of a program for Windows, as a PNG file in the cache of the user.
//!
//! Only for the window and the command, never for the service: such a file can come from
//! anywhere. Nothing in it is trusted, and everything has a limit.

use std::collections::HashMap;
use std::fs::{self, File};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

const LARGEST_SECTION: u32 = 64 * 1024 * 1024;
const LARGEST_SIDE: usize = 256;
/// In pixels. The smallest that has at least this is taken, as it also shows on sharp screens.
const WANTED_SIDE: usize = 48;

/// What to show for the `icon` of an app: for a program of Windows the file with its
/// picture, `None` if it has none. All others stay as they are.
pub fn resolve(icon: &str) -> Option<String> {
    static KNOWN: LazyLock<Mutex<HashMap<String, Option<String>>>> = LazyLock::new(Mutex::default);
    if !(icon.starts_with('/') && icon.to_lowercase().ends_with(".exe")) {
        return Some(icon.to_owned());
    }
    let mut known = KNOWN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let found = known.entry(icon.to_owned());
    found.or_insert_with(|| Some(cached(&find(icon)?)?.to_str()?.to_owned())).clone()
}

/// Windows does not care about the case of letters, so a program may be there under
/// another name.
fn find(path: &str) -> Option<PathBuf> {
    let mut found = PathBuf::from("/");
    for part in path.split('/').filter(|part| !part.is_empty()) {
        let exact = found.join(part);
        found = if exact.exists() {
            exact
        } else {
            let wanted = part.to_lowercase();
            let mut files = fs::read_dir(&found).ok()?.flatten().take(10_000);
            files.find(|file| file.file_name().to_string_lossy().to_lowercase() == wanted)?.path()
        };
    }
    Some(found)
}

fn cached(program: &Path) -> Option<PathBuf> {
    // A pipe would never end.
    let file = File::options().read(true).custom_flags(0o4000).open(program).ok()?;
    let about = file.metadata().ok().filter(fs::Metadata::is_file)?;
    let mut hasher = DefaultHasher::new();
    (program, about.len(), about.modified().ok()).hash(&mut hasher);
    let variable = |name| std::env::var_os(name).filter(|value| !value.is_empty());
    let cache = variable("XDG_CACHE_HOME").map(PathBuf::from);
    let cache = cache.or_else(|| Some(Path::new(&variable("HOME")?).join(".cache")))?;
    let folder = cache.join("linux-snitch/programs");
    let picture = folder.join(format!("{:016x}.png", hasher.finish()));
    if !picture.exists() {
        let png = icon(&Program::open(&file)?)?;
        fs::create_dir_all(&folder).ok()?;
        // Another window may be doing the same.
        let new = folder.join(format!("{:016x}.{}", hasher.finish(), std::process::id()));
        fs::write(&new, png).and_then(|()| fs::rename(&new, &picture)).ok()?;
    }
    Some(picture)
}

fn u16_at(data: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(data.get(at..at.checked_add(2)?)?.try_into().ok()?).into())
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

/// The part of the file with the pictures and texts.
struct Program {
    resources: Vec<u8>,
    /// Where this part is in the memory of the running program, which its addresses are about.
    address: u32,
}

impl Program {
    fn open(file: &File) -> Option<Self> {
        let read = |at: u64, length: usize| {
            let mut data = vec![0; length];
            let length = file.read_at(&mut data, at).ok()?;
            data.truncate(length);
            Some(data)
        };
        let start = read(0, 64)?;
        let header = u32_at(&start, 60).filter(|_| start.starts_with(b"MZ"))?;
        let header = read(header.into(), 64 * 1024)?;
        if !header.starts_with(b"PE\0\0") {
            return None;
        }
        let (sections, optional) = (u16_at(&header, 6)?, u16_at(&header, 20)?);
        let folders = match u16_at(&header, 24)? {
            0x10b => 24 + 96,
            0x20b => 24 + 112,
            _ => return None,
        };
        let wanted = u32_at(&header, folders + 2 * 8).filter(|address| *address != 0)?;
        (0..sections).find_map(|number| {
            let at = 24 + optional + number * 40;
            let (size, address) = (u32_at(&header, at + 8)?, u32_at(&header, at + 12)?);
            let (stored, place) = (u32_at(&header, at + 16)?, u32_at(&header, at + 20)?);
            let skipped = wanted.checked_sub(address).filter(|n| *n < size.max(stored))?;
            let length = stored.checked_sub(skipped).filter(|n| *n <= LARGEST_SECTION)?;
            let resources = read(u64::from(place) + u64::from(skipped), length as usize)?;
            Some(Self { resources, address: wanted })
        })
    }

    /// The entries of a folder: their number, and where they are. With the highest bit it
    /// is another folder.
    fn entries(&self, folder: usize) -> Vec<(u32, u32)> {
        let data = &self.resources;
        let count = |at| u16_at(data, folder + at).unwrap_or_default();
        let all = (0..count(12) + count(14)).map(|number| folder + 16 + number * 8);
        all.map_while(|at| Some((u32_at(data, at)?, u32_at(data, at + 4)?))).collect()
    }

    /// The first, or the one with this number, of a kind. Each can be in several languages.
    fn resource(&self, kind: u32, number: Option<u32>) -> Option<&[u8]> {
        const FOLDER: u32 = 1 << 31;
        let inside = |place: u32| (place & FOLDER != 0).then_some((place & !FOLDER) as usize);
        let (_, kind) = self.entries(0).into_iter().find(|(id, _)| *id == kind)?;
        let mut all = self.entries(inside(kind)?).into_iter();
        let (_, one) = all.find(|(id, _)| number.is_none_or(|number| number == *id))?;
        let (_, place) = *self.entries(inside(one)?).first()?;
        let place = Some(place).filter(|place| place & FOLDER == 0)? as usize;
        let start = u32_at(&self.resources, place)?.checked_sub(self.address)? as usize;
        let length = u32_at(&self.resources, place + 4)? as usize;
        self.resources.get(start..start.checked_add(length)?)
    }
}

fn icon(program: &Program) -> Option<Vec<u8>> {
    const ICON: u32 = 3;
    const GROUP: u32 = 14;
    let group = program.resource(GROUP, None)?;
    let mut sizes: Vec<(usize, usize, u32)> = (0..u16_at(group, 4)?)
        .map_while(|number| {
            let at = 6 + number * 14;
            let side = match *group.get(at)? {
                0 => 256,
                side => side.into(),
            };
            Some((side, u16_at(group, at + 6)?, u32::try_from(u16_at(group, at + 12)?).ok()?))
        })
        .collect();
    // The best first: large enough, then the closest, then the one with the most colors.
    sizes.sort_by_key(|(side, bits, _)| {
        let small = *side < WANTED_SIDE;
        (small, side.abs_diff(WANTED_SIDE), std::cmp::Reverse(*bits))
    });
    sizes.iter().take(20).find_map(|(.., number)| picture(program.resource(ICON, Some(*number))?))
}

/// A PNG file, or a bitmap without its header, from the bottom to the top, followed by
/// a mask of what can be seen through.
fn picture(data: &[u8]) -> Option<Vec<u8>> {
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some(data.to_vec());
    }
    let header = u32_at(data, 0)? as usize;
    let side = |at| Some(u32_at(data, at)? as usize).filter(|n| (1..=2 * LARGEST_SIDE).contains(n));
    let (width, height) = (side(4)?, side(8)? / 2);
    let (bits, packed) = (u16_at(data, 14)?, u32_at(data, 16)?);
    if header < 40 || packed != 0 || width > LARGEST_SIDE || height == 0 {
        return None;
    }
    let colors = match (bits, u32_at(data, 32)? as usize) {
        (1 | 4 | 8, 0) => 1 << bits,
        (1 | 4 | 8, count) => count.min(1 << bits),
        (24 | 32, count) => count.min(256),
        _ => return None,
    };
    let pixels = header.checked_add(colors * 4)?;
    let line = |bits: usize| (width * bits).div_ceil(32) * 4;
    let mask = pixels + line(bits) * height;
    let mut image = Vec::with_capacity(width * height * 4);
    for row in (0..height).rev() {
        for column in 0..width {
            let bit = column * bits;
            let at = pixels + row * line(bits) + bit / 8;
            let color = match bits {
                24 | 32 => at,
                _ => {
                    let byte = usize::from(*data.get(at)?);
                    let index = byte >> (8 - bits - bit % 8) & ((1 << bits) - 1);
                    header + index * 4
                }
            };
            let &[blue, green, red] = data.get(color..color + 3)? else { return None };
            let alpha = if bits == 32 {
                *data.get(color + 3)?
            } else {
                let byte = data.get(mask + row * line(1) + column / 8).copied().unwrap_or(0);
                if byte >> (7 - column % 8) & 1 == 1 { 0 } else { 255 }
            };
            image.extend([red, green, blue, alpha]);
        }
    }
    // Old ones have four bytes for each pixel, but nothing in the last.
    if bits == 32 && image.as_chunks::<4>().0.iter().all(|pixel| pixel[3] == 0) {
        for (number, pixel) in image.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let (row, column) = (height - 1 - number / width, number % width);
            let byte = data.get(mask + row * line(1) + column / 8).copied().unwrap_or(0);
            pixel[3] = if byte >> (7 - column % 8) & 1 == 1 { 0 } else { 255 };
        }
    }
    Some(png(width, height, &image))
}

/// Not compressed: these are small, and that needs no library.
fn png(width: usize, height: usize, pixels: &[u8]) -> Vec<u8> {
    let mut lines = Vec::with_capacity(pixels.len() + height);
    for line in pixels.chunks_exact(width * 4) {
        lines.push(0);
        lines.extend(line);
    }
    let mut data = vec![0x78, 0x01];
    let blocks = lines.chunks(0xffff).collect::<Vec<_>>();
    for (number, block) in blocks.iter().enumerate() {
        let length = block.len() as u16;
        data.push(u8::from(number + 1 == blocks.len()));
        data.extend(length.to_le_bytes());
        data.extend((!length).to_le_bytes());
        data.extend(*block);
    }
    let (a, b) = lines.iter().fold((1, 0), |(a, b), byte| {
        let a = (a + u32::from(*byte)) % 65_521;
        (a, (b + a) % 65_521)
    });
    data.extend((b << 16 | a).to_be_bytes());

    let mut file = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut part = |name: &[u8; 4], content: &[u8]| {
        file.extend((content.len() as u32).to_be_bytes());
        let start = file.len();
        file.extend(name);
        file.extend(content);
        let sum = !file[start..].iter().fold(!0u32, |sum, byte| {
            (0..8).fold(sum ^ u32::from(*byte), |sum, _| sum >> 1 ^ (0xedb8_8320 * (sum & 1)))
        });
        file.extend(sum.to_be_bytes());
    };
    let mut header = Vec::new();
    header.extend((width as u32).to_be_bytes());
    header.extend((height as u32).to_be_bytes());
    header.extend([8, 6, 0, 0, 0]);
    part(b"IHDR", &header);
    part(b"IDAT", &data);
    part(b"IEND", &[]);
    file
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two pixels side by side, red and one that is seen through, with 24 bits each.
    fn bitmap() -> Vec<u8> {
        let mut data = Vec::new();
        for number in [40u32, 2, 2, 24 << 16 | 1, 0, 0, 0, 0, 0, 0] {
            data.extend(number.to_le_bytes());
        }
        data.extend([0, 0, 255, 9, 9, 9, 0, 0]);
        data.extend([0b0100_0000, 0, 0, 0]);
        data
    }

    /// The smallest program that has an icon.
    fn program() -> Vec<u8> {
        const ADDRESS: u32 = 0x1000;
        let icon = bitmap();
        let group =
            [&[0u8, 0, 1, 0, 1, 0, 2, 1, 0, 0, 1, 0, 24, 0][..], &[60, 0, 0, 0, 7, 0]].concat();
        let mut resources = Vec::new();
        let folder = |to: &mut Vec<u8>, entries: &[(u32, u32)]| {
            to.extend([0; 12]);
            to.extend(0u16.to_le_bytes());
            to.extend((entries.len() as u16).to_le_bytes());
            for (id, place) in entries {
                to.extend(id.to_le_bytes());
                to.extend(place.to_le_bytes());
            }
        };
        let inside = |place: u32| place | 1 << 31;
        folder(&mut resources, &[(3, inside(32)), (14, inside(80))]);
        for (id, place) in [(7, 128), (1, 144)] {
            let here = resources.len() as u32;
            folder(&mut resources, &[(id, inside(here + 24))]);
            folder(&mut resources, &[(1033, place)]);
        }
        for (start, length) in
            [(160, icon.len() as u32), (160 + icon.len() as u32, group.len() as u32)]
        {
            for number in [ADDRESS + start, length, 0, 0] {
                resources.extend(number.to_le_bytes());
            }
        }
        resources.extend(icon);
        resources.extend(group);

        let mut file = b"MZ".to_vec();
        file.resize(60, 0);
        file.extend(64u32.to_le_bytes());
        file.extend(b"PE\0\0");
        file.resize(64 + 24 + 240 + 40, 0);
        let mut put =
            |at: usize, bytes: &[u8]| file[64 + at..64 + at + bytes.len()].copy_from_slice(bytes);
        put(6, &1u16.to_le_bytes());
        put(20, &240u16.to_le_bytes());
        put(24, &0x20bu16.to_le_bytes());
        put(24 + 112 + 16, &ADDRESS.to_le_bytes());
        let length = resources.len() as u32;
        for (at, number) in [(8, length), (12, ADDRESS), (16, length), (20, 368)] {
            put(264 + at, &number.to_le_bytes());
        }
        file.extend(resources);
        file
    }

    fn read(data: &[u8], name: &str) -> Option<Vec<u8>> {
        let path = std::env::temp_dir().join(format!("snitch-exe-{}-{name}", std::process::id()));
        fs::write(&path, data).unwrap();
        let found = File::open(&path).ok().and_then(|file| icon(&Program::open(&file)?));
        fs::remove_file(&path).unwrap();
        found
    }

    #[test]
    fn an_icon_becomes_a_picture() {
        let found = read(&program(), "good").unwrap();
        assert_eq!(found, png(2, 1, &[255, 0, 0, 255, 9, 9, 9, 0]));
        // Sums of the well-known smallest parts.
        assert!(found.ends_with(&[0xae, 0x42, 0x60, 0x82]));
    }

    #[test]
    fn broken_programs_have_none() {
        let good = program();
        for length in 0..good.len() {
            // It may still be whole if only the end is missing, but it must not panic.
            let _ = read(&good[..length], "short");
        }
        for at in 0..good.len() {
            for value in [0, 0x7f, 0xff] {
                let mut bad = good.clone();
                bad[at] = value;
                let _ = read(&bad, "bad");
            }
        }
        assert_eq!(read(b"#!/bin/sh", "other"), None);
    }

    #[test]
    fn names_in_any_case() {
        let folder = std::env::temp_dir().join(format!("snitch-case-{}", std::process::id()));
        fs::create_dir_all(folder.join("Program Files")).unwrap();
        fs::write(folder.join("Program Files/Tool.EXE"), "").unwrap();
        let path = format!("{}/program files/tool.exe", folder.display());
        assert!(find(&path).unwrap().ends_with("Program Files/Tool.EXE"));
        assert_eq!(resolve(&path), None);
        assert_eq!(resolve("firefox").as_deref(), Some("firefox"));
        fs::remove_dir_all(folder).unwrap();
    }
}
