// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0

use aws_lc_rs::digest;
use cel::{FunctionContext, ResolveResult, extractors::This};
use data_encoding::{BASE64, HEXLOWER, HEXLOWER_PERMISSIVE};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

// Default functions available:
// https://github.com/cel-rust/cel-rust/blob/v0.16.1/cel/src/context.rs

// String Functions

pub fn is_empty(This(this): This<Arc<String>>) -> bool {
    this.is_empty()
}

pub fn to_lowercase(This(this): This<Arc<String>>) -> String {
    this.to_lowercase()
}

pub fn to_uppercase(This(this): This<Arc<String>>) -> String {
    this.to_uppercase()
}

// Hash Functions

pub fn sha256_hash(This(this): This<Arc<String>>) -> String {
    let digest = digest::digest(&digest::SHA256, this.as_bytes());
    HEXLOWER.encode(digest.as_ref())
}

pub fn sha384_hash(This(this): This<Arc<String>>) -> String {
    let digest = digest::digest(&digest::SHA384, this.as_bytes());
    HEXLOWER.encode(digest.as_ref())
}

pub fn sha512_hash(This(this): This<Arc<String>>) -> String {
    let digest = digest::digest(&digest::SHA512, this.as_bytes());
    HEXLOWER.encode(digest.as_ref())
}

// Hex Functions

pub fn hex_encode(This(this): This<Arc<String>>) -> String {
    HEXLOWER.encode(this.as_bytes())
}

pub fn hex_decode(ftx: &FunctionContext, This(this): This<Arc<String>>) -> ResolveResult {
    match HEXLOWER_PERMISSIVE.decode(this.as_bytes()) {
        Ok(val) => match String::from_utf8(val) {
            Ok(result) => Ok(result.into()),
            Err(e) => ftx.error(e.to_string()).into(),
        },
        Err(e) => ftx.error(e.to_string()).into(),
    }
}

// Base64 Functions

pub fn base64_encode(This(this): This<Arc<String>>) -> String {
    BASE64.encode(this.as_bytes())
}

pub fn base64_decode(ftx: &FunctionContext, This(this): This<Arc<String>>) -> ResolveResult {
    match BASE64.decode(this.as_bytes()) {
        Ok(val) => match String::from_utf8(val) {
            Ok(result) => Ok(result.into()),
            Err(e) => ftx.error(e.to_string()).into(),
        },
        Err(e) => ftx.error(e.to_string()).into(),
    }
}

// Datetime Functions
//
// Dates are represented in CEL as RFC 3339 strings at midnight UTC
// (`YYYY-MM-DDT00:00:00+00:00`). Because the format is fixed-width and
// always UTC, ordinary string comparison (`<`, `==`, ...) orders dates
// chronologically. The calendar math below is the proleptic Gregorian
// calendar implemented with the standard library only, so the enclave does
// not depend on `chrono` (RUSTSEC-2026-0543 / RUSTSEC-2026-0555).

/// Suffix appended to a `YYYY-MM-DD` date to form an RFC 3339 timestamp at
/// midnight UTC. Matches the output format previously produced by CEL's
/// chrono-backed `Timestamp` values.
const MIDNIGHT_UTC_SUFFIX: &str = "T00:00:00+00:00";

/// Alternate midnight-UTC suffix accepted on input by [`age`].
const MIDNIGHT_ZULU_SUFFIX: &str = "T00:00:00Z";

/// Seconds in one day.
const SECONDS_PER_DAY: u64 = 86_400;

/// A calendar date in the proleptic Gregorian calendar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct CivilDate {
    year: u32,
    month: u32,
    day: u32,
}

impl CivilDate {
    /// Builds a date, returning `None` unless it is a real calendar day in
    /// years 0000 through 9999 (the range a four-digit year can express).
    pub(crate) fn new(year: u32, month: u32, day: u32) -> Option<Self> {
        if year > 9999 || !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month)
        {
            return None;
        }
        Some(Self { year, month, day })
    }

    /// Parses a strict `YYYY-MM-DD` string.
    pub(crate) fn parse(s: &str) -> Option<Self> {
        let bytes = s.as_bytes();
        if bytes.len() != 10 || bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
            return None;
        }
        let year = parse_digits(s.get(0..4)?)?;
        let month = parse_digits(s.get(5..7)?)?;
        let day = parse_digits(s.get(8..10)?)?;
        Self::new(year, month, day)
    }

    /// Converts a count of days since 1970-01-01 into a calendar date.
    ///
    /// Howard Hinnant's `civil_from_days` algorithm, restricted to
    /// non-negative day counts (dates on or after the Unix epoch).
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "inputs are bounded (see guard); every intermediate value is far below u64::MAX"
    )]
    pub(crate) fn from_days_since_epoch(days: u64) -> Option<Self> {
        // Day 2_932_896 is 9999-12-31; anything past that is out of range.
        if days > 2_932_896 {
            return None;
        }
        let z = days + 719_468;
        let era = z / 146_097;
        let doe = z - era * 146_097; // [0, 146096]
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
        let mp = (5 * doy + 2) / 153; // [0, 11]
        let day = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
        let month = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
        let year = yoe + era * 400 + u64::from(month <= 2);
        Self::new(
            u32::try_from(year).ok()?,
            u32::try_from(month).ok()?,
            u32::try_from(day).ok()?,
        )
    }

    /// Today's date in UTC according to the enclave's wall clock.
    pub(crate) fn today_utc() -> Option<Self> {
        let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
        Self::from_days_since_epoch(since_epoch.as_secs() / SECONDS_PER_DAY)
    }

    /// Number of full years elapsed from `self` until `other`, or 0 if
    /// `other` is earlier than `self`. A 29 February anniversary is only
    /// reached on 1 March in non-leap years.
    pub(crate) fn years_until(self, other: Self) -> u32 {
        let Some(years) = other.year.checked_sub(self.year) else {
            return 0;
        };
        if (other.month, other.day) < (self.month, self.day) {
            years.saturating_sub(1)
        } else {
            years
        }
    }

    /// Formats as an RFC 3339 timestamp at midnight UTC.
    pub(crate) fn to_rfc3339(self) -> String {
        format!(
            "{:04}-{:02}-{:02}{MIDNIGHT_UTC_SUFFIX}",
            self.year, self.month, self.day
        )
    }
}

/// Parses a fixed-width, all-ASCII-digit string into a `u32`.
fn parse_digits(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Parses `YYYY-MM-DD` and returns it as an RFC 3339 timestamp at midnight
/// UTC, e.g. `date("1979-04-05") == "1979-04-05T00:00:00+00:00"`.
pub fn date(ftx: &FunctionContext, This(this): This<Arc<String>>) -> ResolveResult {
    match CivilDate::parse(&this) {
        Some(date) => Ok(date.to_rfc3339().into()),
        None => ftx.error("invalid date: expected YYYY-MM-DD").into(),
    }
}

/// Returns today's date at midnight UTC as an RFC 3339 string.
///
/// # Threat model
///
/// This exposes the enclave's wall clock to the CEL expression caller. The
/// parent already supplies the request and knows wall-clock time, so under
/// the current threat model (parent trusted, CEL expressions authored by
/// trusted operators) the marginal information leak is zero — the caller
/// learns at most "the enclave clock agrees with mine to within request
/// latency". If the model ever shifts to one where CEL expression authors
/// are adversarial relative to the parent, treat this as a low-bandwidth
/// side channel and remove the function. Same applies to [`age`].
pub fn today_utc(ftx: &FunctionContext) -> ResolveResult {
    match CivilDate::today_utc() {
        Some(today) => Ok(today.to_rfc3339().into()),
        None => ftx.error("failed to read the current UTC date").into(),
    }
}

/// Returns the integer number of full years between `this` and the current
/// UTC date (0 if `this` is in the future). `this` is either a bare
/// `YYYY-MM-DD` date or the midnight-UTC form returned by [`date`] /
/// [`today_utc`]. Like [`today_utc`], this reads the enclave clock; same
/// threat-model note applies.
pub fn age(ftx: &FunctionContext, This(this): This<Arc<String>>) -> ResolveResult {
    let date_part = this
        .strip_suffix(MIDNIGHT_UTC_SUFFIX)
        .or_else(|| this.strip_suffix(MIDNIGHT_ZULU_SUFFIX))
        .unwrap_or(&this);
    let Some(birth) = CivilDate::parse(date_part) else {
        return ftx.error("invalid date: expected YYYY-MM-DD").into();
    };
    let Some(today) = CivilDate::today_utc() else {
        return ftx.error("failed to read the current UTC date").into();
    };
    Ok(u64::from(birth.years_until(today)).into())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::arithmetic_side_effects,
        reason = "test code"
    )]

    use super::*;
    use proptest::prelude::*;

    fn d(year: u32, month: u32, day: u32) -> CivilDate {
        CivilDate::new(year, month, day).unwrap()
    }

    #[test]
    fn parse_accepts_valid_dates() {
        assert_eq!(CivilDate::parse("1979-04-05"), Some(d(1979, 4, 5)));
        assert_eq!(CivilDate::parse("2024-02-29"), Some(d(2024, 2, 29)));
        assert_eq!(CivilDate::parse("2000-02-29"), Some(d(2000, 2, 29)));
        assert_eq!(CivilDate::parse("0000-01-01"), Some(d(0, 1, 1)));
        assert_eq!(CivilDate::parse("9999-12-31"), Some(d(9999, 12, 31)));
    }

    #[test]
    fn parse_rejects_invalid_dates() {
        for s in [
            "",
            "1979-4-5",
            "1979/04/05",
            "1979-04-05T00:00:00Z",
            "1979-00-10",
            "1979-13-10",
            "1979-04-00",
            "1979-04-31",
            "2023-02-29",
            "1900-02-29",
            "+979-04-05",
            "1979-+4-05",
            "１９７９-04-05",
            "abcd-ef-gh",
        ] {
            assert_eq!(CivilDate::parse(s), None, "{s:?} should be rejected");
        }
    }

    #[test]
    fn from_days_since_epoch_known_values() {
        assert_eq!(CivilDate::from_days_since_epoch(0), Some(d(1970, 1, 1)));
        assert_eq!(CivilDate::from_days_since_epoch(59), Some(d(1970, 3, 1)));
        assert_eq!(
            CivilDate::from_days_since_epoch(10_956),
            Some(d(1999, 12, 31))
        );
        assert_eq!(
            CivilDate::from_days_since_epoch(11_016),
            Some(d(2000, 2, 29))
        );
        assert_eq!(
            CivilDate::from_days_since_epoch(19_782),
            Some(d(2024, 2, 29))
        );
        assert_eq!(
            CivilDate::from_days_since_epoch(2_932_896),
            Some(d(9999, 12, 31))
        );
        assert_eq!(CivilDate::from_days_since_epoch(2_932_897), None);
        assert_eq!(CivilDate::from_days_since_epoch(u64::MAX), None);
    }

    /// Walks every day from the epoch to 9999-12-31 and checks that each
    /// conversion is exactly one calendar day after the previous one.
    #[test]
    fn from_days_since_epoch_is_contiguous() {
        let mut prev = d(1970, 1, 1);
        for days in 1..=2_932_896u64 {
            let next = CivilDate::from_days_since_epoch(days).unwrap();
            let expected = if prev.day < days_in_month(prev.year, prev.month) {
                d(prev.year, prev.month, prev.day + 1)
            } else if prev.month < 12 {
                d(prev.year, prev.month + 1, 1)
            } else {
                d(prev.year + 1, 1, 1)
            };
            assert_eq!(next, expected, "day {days}");
            prev = next;
        }
    }

    #[test]
    fn years_until_handles_anniversaries() {
        assert_eq!(d(1979, 1, 1).years_until(d(2024, 1, 1)), 45);
        assert_eq!(d(1979, 6, 15).years_until(d(2024, 6, 14)), 44);
        assert_eq!(d(1979, 6, 15).years_until(d(2024, 6, 15)), 45);
        assert_eq!(d(2000, 2, 29).years_until(d(2023, 2, 28)), 22);
        assert_eq!(d(2000, 2, 29).years_until(d(2023, 3, 1)), 23);
        assert_eq!(d(2000, 2, 29).years_until(d(2024, 2, 29)), 24);
        assert_eq!(d(2024, 1, 1).years_until(d(2024, 1, 1)), 0);
        assert_eq!(d(2025, 1, 1).years_until(d(2024, 1, 1)), 0);
        assert_eq!(d(2024, 6, 1).years_until(d(2024, 1, 1)), 0);
    }

    #[test]
    fn to_rfc3339_is_zero_padded() {
        assert_eq!(d(1979, 4, 5).to_rfc3339(), "1979-04-05T00:00:00+00:00");
        assert_eq!(d(7, 1, 9).to_rfc3339(), "0007-01-09T00:00:00+00:00");
    }

    #[test]
    fn today_utc_is_after_2026() {
        assert!(CivilDate::today_utc().unwrap() >= d(2026, 1, 1));
    }

    proptest! {
        #[test]
        fn prop_parse_never_panics(s in "\\PC{0,16}") {
            let _ = CivilDate::parse(&s);
        }

        #[test]
        fn prop_rfc3339_roundtrips_and_orders(a in 0u64..=2_932_896, b in 0u64..=2_932_896) {
            let da = CivilDate::from_days_since_epoch(a).unwrap();
            let db = CivilDate::from_days_since_epoch(b).unwrap();
            let sa = da.to_rfc3339();
            let sb = db.to_rfc3339();
            prop_assert_eq!(CivilDate::parse(sa.strip_suffix(MIDNIGHT_UTC_SUFFIX).unwrap()), Some(da));
            // String order matches chronological order, so CEL `<` works.
            prop_assert_eq!(sa.cmp(&sb), a.cmp(&b));
        }
    }
}
