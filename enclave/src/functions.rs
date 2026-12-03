// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0

use aws_lc_rs::digest;
use cel::{FunctionContext, ResolveResult, extractors::This};
use data_encoding::{BASE64, HEXLOWER, HEXLOWER_PERMISSIVE};
use jiff::Timestamp;
use jiff::civil::Date;
use jiff::tz::TimeZone;
use std::sync::Arc;
use std::time::SystemTime;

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
// chronologically. Calendar validation and the clock go through `jiff`
// (cel's chrono integration is disabled: RUSTSEC-2026-0543 /
// RUSTSEC-2026-0555).

/// Suffix appended to a `YYYY-MM-DD` date to form an RFC 3339 timestamp at
/// midnight UTC. Matches the output format previously produced by CEL's
/// chrono-backed `Timestamp` values.
const MIDNIGHT_UTC_SUFFIX: &str = "T00:00:00+00:00";

/// Alternate midnight-UTC suffix accepted on input by [`age`].
const MIDNIGHT_ZULU_SUFFIX: &str = "T00:00:00Z";

/// Parses a strict `YYYY-MM-DD` string into a calendar date.
///
/// Only four-digit, non-negative years are accepted so every date formats
/// to the same width and string order matches chronological order.
fn parse_date(s: &str) -> Option<Date> {
    let bytes = s.as_bytes();
    if bytes.len() != 10 || bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return None;
    }
    let year = parse_digits(s.get(0..4)?)?;
    let month = parse_digits(s.get(5..7)?)?;
    let day = parse_digits(s.get(8..10)?)?;
    Date::new(
        i16::try_from(year).ok()?,
        i8::try_from(month).ok()?,
        i8::try_from(day).ok()?,
    )
    .ok()
}

/// Parses a fixed-width, all-ASCII-digit string.
fn parse_digits(s: &str) -> Option<u16> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Today's date in UTC according to the enclave's wall clock.
///
/// Uses the fallible `SystemTime` conversion rather than
/// `Timestamp::now()`, which panics if the clock is out of jiff's range.
fn today_utc_date() -> Option<Date> {
    let now = Timestamp::try_from(SystemTime::now()).ok()?;
    Some(TimeZone::UTC.to_datetime(now).date())
}

/// Formats a date as an RFC 3339 timestamp at midnight UTC.
fn to_rfc3339(date: Date) -> String {
    format!("{date}{MIDNIGHT_UTC_SUFFIX}")
}

/// Number of full years elapsed from `from` until `to`, or 0 if `to` is
/// earlier. A 29 February anniversary is only reached on 1 March in
/// non-leap years (matching the previous chrono `years_since` behaviour;
/// jiff's span arithmetic would instead clamp to 28 February).
fn years_between(from: Date, to: Date) -> u64 {
    let years = i32::from(to.year()).saturating_sub(i32::from(from.year()));
    let years = if (to.month(), to.day()) < (from.month(), from.day()) {
        years.saturating_sub(1)
    } else {
        years
    };
    u64::try_from(years).unwrap_or(0)
}

/// Parses `YYYY-MM-DD` and returns it as an RFC 3339 timestamp at midnight
/// UTC, e.g. `date("1979-04-05") == "1979-04-05T00:00:00+00:00"`.
pub fn date(ftx: &FunctionContext, This(this): This<Arc<String>>) -> ResolveResult {
    match parse_date(&this) {
        Some(date) => Ok(to_rfc3339(date).into()),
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
    match today_utc_date() {
        Some(today) => Ok(to_rfc3339(today).into()),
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
    let Some(birth) = parse_date(date_part) else {
        return ftx.error("invalid date: expected YYYY-MM-DD").into();
    };
    let Some(today) = today_utc_date() else {
        return ftx.error("failed to read the current UTC date").into();
    };
    Ok(years_between(birth, today).into())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use super::*;
    use jiff::civil::date as d;
    use proptest::prelude::*;

    #[test]
    fn parse_accepts_valid_dates() {
        assert_eq!(parse_date("1979-04-05"), Some(d(1979, 4, 5)));
        assert_eq!(parse_date("2024-02-29"), Some(d(2024, 2, 29)));
        assert_eq!(parse_date("2000-02-29"), Some(d(2000, 2, 29)));
        assert_eq!(parse_date("0000-01-01"), Some(d(0, 1, 1)));
        assert_eq!(parse_date("9999-12-31"), Some(d(9999, 12, 31)));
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
            "-979-04-05",
            "1979-+4-05",
            "１９７９-04-05",
            "abcd-ef-gh",
        ] {
            assert_eq!(parse_date(s), None, "{s:?} should be rejected");
        }
    }

    #[test]
    fn years_between_handles_anniversaries() {
        assert_eq!(years_between(d(1979, 1, 1), d(2024, 1, 1)), 45);
        assert_eq!(years_between(d(1979, 6, 15), d(2024, 6, 14)), 44);
        assert_eq!(years_between(d(1979, 6, 15), d(2024, 6, 15)), 45);
        assert_eq!(years_between(d(2000, 2, 29), d(2023, 2, 28)), 22);
        assert_eq!(years_between(d(2000, 2, 29), d(2023, 3, 1)), 23);
        assert_eq!(years_between(d(2000, 2, 29), d(2024, 2, 29)), 24);
        assert_eq!(years_between(d(2024, 1, 1), d(2024, 1, 1)), 0);
        assert_eq!(years_between(d(2025, 1, 1), d(2024, 1, 1)), 0);
        assert_eq!(years_between(d(2024, 6, 1), d(2024, 1, 1)), 0);
    }

    #[test]
    fn to_rfc3339_is_zero_padded() {
        assert_eq!(to_rfc3339(d(1979, 4, 5)), "1979-04-05T00:00:00+00:00");
        assert_eq!(to_rfc3339(d(7, 1, 9)), "0007-01-09T00:00:00+00:00");
    }

    #[test]
    fn today_utc_is_after_2026() {
        assert!(today_utc_date().unwrap() >= d(2026, 1, 1));
    }

    proptest! {
        #[test]
        fn prop_parse_never_panics(s in "\\PC{0,16}") {
            let _ = parse_date(&s);
        }

        #[test]
        fn prop_rfc3339_roundtrips_and_orders(a in 0i32..=3_652_058, b in 0i32..=3_652_058) {
            // Day offsets from 0000-01-01 spanning the full 0000..=9999 range.
            let base = d(0, 1, 1);
            let da = base.checked_add(jiff::Span::new().days(a)).unwrap();
            let db = base.checked_add(jiff::Span::new().days(b)).unwrap();
            let sa = to_rfc3339(da);
            let sb = to_rfc3339(db);
            prop_assert_eq!(parse_date(sa.strip_suffix(MIDNIGHT_UTC_SUFFIX).unwrap()), Some(da));
            // String order matches chronological order, so CEL `<` works.
            prop_assert_eq!(sa.cmp(&sb), a.cmp(&b));
        }
    }
}
