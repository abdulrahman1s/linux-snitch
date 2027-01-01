//! A time in which everything that goes out is allowed, and after which it is as before by
//! itself. The service holds it: see `pause.rs` there.

/// What the menus offer, in minutes.
pub const CHOICES: [u32; 4] = [5, 10, 30, 60];
pub const USUAL: u32 = 10;
/// A day, in minutes.
pub const LONGEST: u32 = 24 * 60;

/// Is it a time that one can ask for?
pub fn possible(minutes: u32) -> bool {
    (1..=LONGEST).contains(&minutes)
}

/// `9:05` or `1:00:00`, from seconds.
pub fn clock(seconds: i64) -> String {
    let seconds = seconds.max(0);
    let (hours, minutes, seconds) = (seconds / 3600, seconds / 60 % 60, seconds % 60);
    match hours {
        0 => format!("{minutes}:{seconds:02}"),
        _ => format!("{hours}:{minutes:02}:{seconds:02}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        assert!(CHOICES.into_iter().all(possible) && possible(USUAL) && possible(LONGEST));
        assert!(!possible(0) && !possible(LONGEST + 1));
        assert_eq!([-5, 0, 65, 600].map(clock), ["0:00", "0:00", "1:05", "10:00"]);
        assert_eq!([3600, 86_399].map(clock), ["1:00:00", "23:59:59"]);
    }
}
