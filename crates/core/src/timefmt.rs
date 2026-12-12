//! FILETIME (100 ns ticks since 1601-01-01 UTC) to a printable UTC timestamp.
//!
//! Implemented here rather than pulled from a date crate: the whole engine
//! needs exactly one conversion, and a recovery tool that runs offline on an
//! evidence machine is better off with fewer dependencies.

const TICKS_PER_SEC: u64 = 10_000_000;
/// Seconds between 1601-01-01 and 1970-01-01.
const EPOCH_DIFF_SECS: i64 = 11_644_473_600;

pub fn filetime_to_string(ft: u64) -> Option<String> {
    if ft == 0 {
        return None;
    }
    let secs = (ft / TICKS_PER_SEC) as i64 - EPOCH_DIFF_SECS;
    civil_from_unix(secs)
}

/// Days-to-civil conversion (Howard Hinnant's algorithm), valid for any
/// representable date.
fn civil_from_unix(secs: i64) -> Option<String> {
    if !(-62_135_596_800..=253_402_300_799).contains(&secs) {
        return None;
    }
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (hour, minute, second) = (rem / 3600, (rem % 3600) / 60, rem % 60);

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    Some(format!(
        "{year:04}-{m:02}-{d:02} {hour:02}:{minute:02}:{second:02}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch() {
        // 1970-01-01T00:00:00Z in FILETIME ticks.
        assert_eq!(
            filetime_to_string(116_444_736_000_000_000).as_deref(),
            Some("1970-01-01 00:00:00")
        );
    }

    #[test]
    fn known_value() {
        // 2026-12-12T20:27:55Z
        assert_eq!(
            filetime_to_string(134_415_808_750_000_000).as_deref(),
            Some("2026-12-12 20:27:55")
        );
    }

    #[test]
    fn zero_is_none() {
        assert_eq!(filetime_to_string(0), None);
    }
}
