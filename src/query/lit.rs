// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Literal forms of the query language: `INT`, `DATE`, `TIME`, `HASH`.
//!
//! Dates are proleptic Gregorian, 0001-01-01 to 9999-12-31, counted as
//! days from 1970-01-01 (negative before it). Times are UTC milliseconds
//! since the Unix epoch.

use crate::digest::Hash;

/// Whether `s` has the shape `-?[0-9]+` (it may still overflow `i64`).
#[must_use]
pub fn is_int_shape(s: &str) -> bool {
    let digits = s.strip_prefix('-').unwrap_or(s);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

/// `INT`: `-?[0-9]+` within `i64`.
#[must_use]
pub fn parse_int(s: &str) -> Option<i64> {
    if !is_int_shape(s) {
        return None;
    }
    s.parse().ok()
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn month_days(y: i64, m: i64) -> i64 {
    match m {
        2 if is_leap(y) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days from 1970-01-01 to a valid civil date.
#[must_use]
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The civil date `(year, month, day)` of a day number.
#[must_use]
pub fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn digits(s: &[u8]) -> Option<i64> {
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(s.iter().fold(0i64, |acc, b| acc * 10 + i64::from(b - b'0')))
}

fn civil(s: &[u8]) -> Option<(i64, i64, i64)> {
    if s.len() != 10 || s[4] != b'-' || s[7] != b'-' {
        return None;
    }
    let (y, m, d) = (digits(&s[..4])?, digits(&s[5..7])?, digits(&s[8..])?);
    if y < 1 || !(1..=12).contains(&m) || d < 1 || d > month_days(y, m) {
        return None;
    }
    Some((y, m, d))
}

/// Whether `s` has the shape `YYYY-MM-DD` (the date may still not exist).
#[must_use]
pub fn is_date_shape(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b.iter().enumerate().all(|(i, c)| if i == 4 || i == 7 { *c == b'-' } else { c.is_ascii_digit() })
}

/// `DATE`: `YYYY-MM-DD`, an existing date from 0001-01-01 to 9999-12-31,
/// as days from 1970-01-01.
#[must_use]
pub fn parse_date(s: &str) -> Option<i64> {
    let (y, m, d) = civil(s.as_bytes())?;
    Some(days_from_civil(y, m, d))
}

/// `YYYY-MM-DD` of a day number.
#[must_use]
pub fn format_date(days: i64) -> String {
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

/// `TIME`: `YYYY-MM-DDTHH:MM:SS[.mmm]Z`, as UTC milliseconds since the
/// Unix epoch.
#[must_use]
pub fn parse_time(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 20 && b.len() != 24 {
        return None;
    }
    let (date, rest) = b.split_at(10);
    let (y, m, d) = civil(date)?;
    if rest[0] != b'T' || rest[3] != b':' || rest[6] != b':' || *rest.last()? != b'Z' {
        return None;
    }
    let (hh, mm, ss) = (digits(&rest[1..3])?, digits(&rest[4..6])?, digits(&rest[7..9])?);
    if hh > 23 || mm > 59 || ss > 59 {
        return None;
    }
    let ms = if b.len() == 24 {
        if rest[9] != b'.' {
            return None;
        }
        digits(&rest[10..13])?
    } else {
        0
    };
    let secs = days_from_civil(y, m, d) * 86_400 + hh * 3600 + mm * 60 + ss;
    Some(secs * 1000 + ms)
}

/// `HASH`: 64 lower-case hex digits.
#[must_use]
pub fn parse_hash(s: &str) -> Option<Hash> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = (nib(b[2 * i])? << 4) | nib(b[2 * i + 1])?;
    }
    Some(Hash(out))
}
