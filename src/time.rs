// SPDX-License-Identifier: MIT OR Apache-2.0
//! The instant type of the public API: a [`jiff::Timestamp`] whose text is fixed here.
//!
//! The text of an instant is part of the wire format, of stored records and of signed bytes, and it
//! was set by what `chrono` printed: a fraction of 0, 3, 6 or 9 digits, never trimmed further.
//! `jiff` trims trailing zeros (`.120` becomes `.12`), so its own printer is not used for output.

use std::fmt;
use std::ops::{Add, AddAssign, Sub, SubAssign};
use std::str::FromStr;

pub use jiff::SignedDuration;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A UTC instant, to the nanosecond.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(jiff::Timestamp);

/// `9999-12-31T23:59:59Z`. `jiff` ends 26 hours earlier; instants between the two are read as the
/// latest `Timestamp`, so a "never expires" value `chrono` wrote still loads.
const END_OF_9999: i64 = 253_402_300_799;

/// The latest instant for a count of seconds past `jiff`'s range but still in year 9999.
fn late(secs: i64) -> Option<jiff::Timestamp> {
    let max = jiff::Timestamp::MAX;
    (secs >= max.as_second() && secs <= END_OF_9999).then_some(max)
}

/// How many fraction digits to print.
#[derive(Clone, Copy)]
enum Fraction {
    /// As few of 0, 3, 6 or 9 digits as hold the value.
    Auto,
    Digits(usize),
}

impl Timestamp {
    /// 1970-01-01T00:00:00Z.
    pub const UNIX_EPOCH: Timestamp = Timestamp(jiff::Timestamp::UNIX_EPOCH);

    pub fn now() -> Self {
        Self(jiff::Timestamp::now())
    }

    /// `None` when out of range (see [`END_OF_9999`] for the late end).
    pub fn from_secs(secs: i64) -> Option<Self> {
        jiff::Timestamp::from_second(secs)
            .ok()
            .or_else(|| late(secs))
            .map(Self)
    }

    /// `None` when out of range (see [`END_OF_9999`] for the late end).
    pub fn from_millis(millis: i64) -> Option<Self> {
        jiff::Timestamp::from_millisecond(millis)
            .ok()
            .or_else(|| late(millis.div_euclid(1_000)))
            .map(Self)
    }

    /// `None` when out of range (see [`END_OF_9999`] for the late end).
    pub fn from_micros(micros: i64) -> Option<Self> {
        jiff::Timestamp::from_microsecond(micros)
            .ok()
            .or_else(|| late(micros.div_euclid(1_000_000)))
            .map(Self)
    }

    /// Whole seconds since the epoch, rounded down.
    pub fn secs(self) -> i64 {
        self.nanos().div_euclid(1_000_000_000) as i64
    }

    /// Whole milliseconds since the epoch, rounded down.
    pub fn millis(self) -> i64 {
        self.nanos().div_euclid(1_000_000) as i64
    }

    /// Whole microseconds since the epoch, rounded down.
    pub fn micros(self) -> i64 {
        self.nanos().div_euclid(1_000) as i64
    }

    /// The part of the instant below a whole second, `0..1_000_000_000`.
    pub fn subsec_nanos(self) -> u32 {
        self.nanos().rem_euclid(1_000_000_000) as u32
    }

    /// The instant without its fraction of a second, rounded down.
    pub fn trunc_secs(self) -> Self {
        Self::from_secs(self.secs()).unwrap_or(self)
    }

    fn nanos(self) -> i128 {
        self.0.as_nanosecond()
    }

    pub fn as_jiff(self) -> jiff::Timestamp {
        self.0
    }

    /// `2026-01-02T03:04:05.120+00:00`.
    pub fn to_rfc3339(self) -> String {
        self.render('T', Fraction::Auto, "+00:00")
    }

    /// `2026-01-02T03:04:05Z`; the fraction is dropped.
    pub fn to_rfc3339_secs(self) -> String {
        self.render('T', Fraction::Digits(0), "Z")
    }

    /// `2026-01-02T03:04:05.120Z`.
    pub fn to_rfc3339_millis(self) -> String {
        self.render('T', Fraction::Digits(3), "Z")
    }

    /// `2026-01-02T03:04:05.120000Z`.
    pub fn to_rfc3339_micros(self) -> String {
        self.render('T', Fraction::Digits(6), "Z")
    }

    fn render(self, separator: char, fraction: Fraction, zone: &str) -> String {
        let at = jiff::tz::Offset::UTC.to_datetime(self.0);
        let year = at.year();
        let year = if (0..=9999).contains(&year) {
            format!("{year:04}")
        } else {
            format!("{year:+05}")
        };
        let nanos = self.subsec_nanos();
        let digits = match fraction {
            Fraction::Digits(n) => n,
            Fraction::Auto if nanos == 0 => 0,
            Fraction::Auto if nanos.is_multiple_of(1_000_000) => 3,
            Fraction::Auto if nanos.is_multiple_of(1_000) => 6,
            Fraction::Auto => 9,
        };
        let mut fraction = String::new();
        if digits > 0 {
            fraction = format!(".{nanos:09}");
            fraction.truncate(digits + 1);
        }
        format!(
            "{year}-{:02}-{:02}{separator}{:02}:{:02}:{:02}{fraction}{zone}",
            at.month(),
            at.day(),
            at.hour(),
            at.minute(),
            at.second(),
        )
    }
}

/// `2026-01-02 03:04:05.120 UTC`.
impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&self.render(' ', Fraction::Auto, " UTC"))
    }
}

/// `2026-01-02T03:04:05.120Z`.
impl fmt::Debug for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render('T', Fraction::Auto, "Z"))
    }
}

/// The other spellings `chrono` accepted or printed, as `jiff` reads them: a trailing ` UTC`, a
/// space before the offset, and a negative year of four digits (`jiff` wants six).
fn normalise(text: &str) -> String {
    let mut text = match text.strip_suffix(" UTC") {
        Some(head) => format!("{head}Z"),
        None => text.to_string(),
    };
    if let Some(space) = text.rfind(' ')
        && space > 10
        && text[space + 1..].starts_with(['+', '-'])
    {
        text.remove(space);
    }
    if text.starts_with('-') && text.as_bytes().get(5) == Some(&b'-') {
        text.insert_str(1, "00");
    }
    text
}

/// Any RFC 3339 instant with an offset, and what [`Timestamp`] itself prints.
impl FromStr for Timestamp {
    type Err = jiff::Error;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = normalise(text);
        text.parse::<jiff::Timestamp>()
            .or_else(|error| {
                // Past `jiff`'s end but a valid instant of year 9999: valid if the same text a year
                // earlier parses (neither year is a leap year).
                match text.strip_prefix("9999-12-3") {
                    Some(rest)
                        if format!("9998-12-3{rest}")
                            .parse::<jiff::Timestamp>()
                            .is_ok() =>
                    {
                        Ok(jiff::Timestamp::MAX)
                    }
                    _ => Err(error),
                }
            })
            .map(Self)
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.render('T', Fraction::Auto, "Z"))
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = std::borrow::Cow::<str>::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

impl From<jiff::Timestamp> for Timestamp {
    fn from(at: jiff::Timestamp) -> Self {
        Self(at)
    }
}

impl From<std::time::SystemTime> for Timestamp {
    /// Saturates at the ends of the range.
    fn from(at: std::time::SystemTime) -> Self {
        Self(
            jiff::Timestamp::try_from(at).unwrap_or(if at < std::time::SystemTime::UNIX_EPOCH {
                jiff::Timestamp::MIN
            } else {
                jiff::Timestamp::MAX
            }),
        )
    }
}

/// Saturates at the ends of the range: a huge duration means "never", not a panic.
impl Add<SignedDuration> for Timestamp {
    type Output = Timestamp;

    fn add(self, by: SignedDuration) -> Timestamp {
        Timestamp(self.0.checked_add(by).unwrap_or(if by.is_negative() {
            jiff::Timestamp::MIN
        } else {
            jiff::Timestamp::MAX
        }))
    }
}

/// Saturates at the ends of the range.
impl Sub<SignedDuration> for Timestamp {
    type Output = Timestamp;

    fn sub(self, by: SignedDuration) -> Timestamp {
        Timestamp(self.0.checked_sub(by).unwrap_or(if by.is_negative() {
            jiff::Timestamp::MAX
        } else {
            jiff::Timestamp::MIN
        }))
    }
}

impl Sub for Timestamp {
    type Output = SignedDuration;

    fn sub(self, earlier: Timestamp) -> SignedDuration {
        self.0.duration_since(earlier.0)
    }
}

impl AddAssign<SignedDuration> for Timestamp {
    fn add_assign(&mut self, by: SignedDuration) {
        *self = *self + by;
    }
}

impl SubAssign<SignedDuration> for Timestamp {
    fn sub_assign(&mut self, by: SignedDuration) {
        *self = *self - by;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `(seconds, nanoseconds, serde text)`, as `chrono` 0.4.45 printed them.
    const PINNED: [(i64, u32, &str); 7] = [
        (0, 0, "1970-01-01T00:00:00Z"),
        (1_800_000_000, 0, "2027-01-15T08:00:00Z"),
        (1_800_000_000, 120_000_000, "2027-01-15T08:00:00.120Z"),
        (1_800_000_000, 100_000, "2027-01-15T08:00:00.000100Z"),
        (1_800_000_000, 123_456_000, "2027-01-15T08:00:00.123456Z"),
        (1_800_000_000, 123_456_700, "2027-01-15T08:00:00.123456700Z"),
        (-1, 500_000_000, "1969-12-31T23:59:59.500Z"),
    ];

    fn at(secs: i64, nanos: u32) -> Timestamp {
        Timestamp::from_secs(secs).unwrap() + SignedDuration::from_nanos(i64::from(nanos))
    }

    #[test]
    fn the_text_is_the_pinned_text() {
        for (secs, nanos, text) in PINNED {
            let t = at(secs, nanos);
            assert_eq!(serde_json::to_string(&t).unwrap(), format!("\"{text}\""));
            assert_eq!(t.to_rfc3339(), text.replace('Z', "+00:00"));
            assert_eq!(t.to_string(), text.replace('T', " ").replace('Z', " UTC"));
            assert_eq!(format!("{t:?}"), text);
            assert_eq!(
                serde_json::from_str::<Timestamp>(&format!("\"{text}\"")).unwrap(),
                t
            );
            assert_eq!(text.replace('Z', "+00:00").parse::<Timestamp>().unwrap(), t);
            assert_eq!((t.secs(), t.subsec_nanos()), (secs, nanos));
        }
    }

    #[test]
    fn arithmetic_saturates() {
        let now = Timestamp::from_secs(1_800_000_000).unwrap();
        let max = Timestamp(jiff::Timestamp::MAX);
        let min = Timestamp(jiff::Timestamp::MIN);
        assert_eq!(now + SignedDuration::MAX, max);
        assert_eq!(now - SignedDuration::MAX, min);
        assert_eq!(now + SignedDuration::MIN, min);
        assert_eq!(now - SignedDuration::MIN, max);
    }

    #[test]
    fn what_is_printed_parses_back() {
        for text in [
            "2026-01-02T03:04:05.120Z",
            "-0001-03-04T05:06:07Z",
            "0000-03-04T05:06:07Z",
        ] {
            let t: Timestamp = text.parse().unwrap();
            assert_eq!(format!("{t:?}"), text);
            for printed in [t.to_string(), t.to_rfc3339()] {
                assert_eq!(printed.parse::<Timestamp>().unwrap(), t, "{printed}");
            }
            let spaced = t
                .to_rfc3339()
                .replace('T', " ")
                .replace("+00:00", " +00:00");
            assert_eq!(spaced.parse::<Timestamp>().unwrap(), t, "{spaced}");
        }
    }

    #[test]
    fn the_end_of_year_9999_reads_as_the_latest_instant() {
        let max = Timestamp(jiff::Timestamp::MAX);
        assert_eq!("9999-12-31T23:59:59Z".parse::<Timestamp>().unwrap(), max);
        assert_eq!(Timestamp::from_secs(END_OF_9999), Some(max));
        assert_eq!(Timestamp::from_millis(END_OF_9999 * 1_000), Some(max));
        assert_eq!(Timestamp::from_micros(END_OF_9999 * 1_000_000), Some(max));
        assert_eq!(Timestamp::from_secs(END_OF_9999 + 1), None);
        assert!("9999-12-32T00:00:00Z".parse::<Timestamp>().is_err());
        assert!("10000-01-01T00:00:00Z".parse::<Timestamp>().is_err());
    }
}
