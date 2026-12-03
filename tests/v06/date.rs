// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Proleptic Gregorian dates as days since 1970-01-01 (Howard Hinnant).
//! Years are 0001..=9999. A day that does not exist is `None`.

/// Days since 1970-01-01, or `None` when the calendar day does not exist.
pub fn date_to_days(y: i32, m: u32, d: u32) -> Option<i32> {
    if !(1..=9999).contains(&y) || !(1..=12).contains(&m) || d == 0 || d > 31 {
        return None;
    }
    let days = days_from_civil(y, m, d);
    let (yy, mm, dd) = days_to_civil(days);
    if yy == y && mm == m && dd == d {
        Some(days)
    } else {
        None
    }
}

/// `YYYY-MM-DD` of a day count. The count is not range-checked.
pub fn format_date(days: i32) -> String {
    let (y, m, d) = days_to_civil(days);
    format!("{y:04}-{m:02}-{d:02}")
}

/// `y-m-d` of a day count. The count is not range-checked.
pub fn days_to_civil(z: i32) -> (i32, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i32 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

fn days_from_civil(mut y: i32, m: u32, d: u32) -> i32 {
    y -= i32::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u32;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe as i32 - 719468
}

/// `YYYY-MM-DD` to days, or `None` when the text is not that date.
pub fn parse_date(s: &str) -> Option<i32> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let y = four(b, 0)?;
    let m = two(b, 5)?;
    let d = two(b, 8)?;
    date_to_days(y, m, d)
}

pub fn four(b: &[u8], i: usize) -> Option<i32> {
    let hi = two(b, i)?;
    let lo = two(b, i + 2)?;
    Some((hi as i32) * 100 + lo as i32)
}

pub fn two(b: &[u8], i: usize) -> Option<u32> {
    let h = *b.get(i)?;
    let l = *b.get(i + 1)?;
    if !h.is_ascii_digit() || !l.is_ascii_digit() {
        return None;
    }
    Some(u32::from(h - b'0') * 10 + u32::from(l - b'0'))
}
