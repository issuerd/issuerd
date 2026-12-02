// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>

use std::ops::{Add, AddAssign, Sub, SubAssign};
use std::time::SystemTime;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime, UtcOffset};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TimestampParseError {
    InvalidSeparator,
    Time(time::error::Parse),
}

impl std::fmt::Display for TimestampParseError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidSeparator => {
                formatter.write_str("RFC 3339 separator must be 'T', 't', or ' '")
            }
            Self::Time(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for TimestampParseError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidSeparator => None,
            Self::Time(error) => Some(error),
        }
    }
}

impl From<time::error::Parse> for TimestampParseError {
    fn from(error: time::error::Parse) -> Self {
        Self::Time(error)
    }
}

/// A UTC timestamp with chrono-compatible Unix and RFC 3339 conversions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, utoipa::ToSchema)]
#[schema(value_type = String, format = DateTime)]
pub struct Timestamp(OffsetDateTime);

impl Timestamp {
    pub fn now() -> Self {
        Self(OffsetDateTime::now_utc())
    }

    pub fn from_timestamp(seconds: i64, nanoseconds: u32) -> Option<Self> {
        if nanoseconds >= 2_000_000_000 || (nanoseconds >= 1_000_000_000 && seconds % 60 != 59) {
            return None;
        }
        Self::from_unix_timestamp_nanos(
            i128::from(seconds) * 1_000_000_000 + i128::from(nanoseconds),
        )
    }

    pub fn from_timestamp_millis(milliseconds: i64) -> Option<Self> {
        Self::from_unix_timestamp_nanos(i128::from(milliseconds) * 1_000_000)
    }

    pub fn from_timestamp_micros(microseconds: i64) -> Option<Self> {
        Self::from_unix_timestamp_nanos(i128::from(microseconds) * 1_000)
    }

    pub fn from_unix_timestamp_nanos(nanoseconds: i128) -> Option<Self> {
        OffsetDateTime::from_unix_timestamp_nanos(nanoseconds).ok().map(Self)
    }

    pub fn parse_from_rfc3339(input: &str) -> Result<Self, TimestampParseError> {
        if !matches!(input.as_bytes().get(10), Some(&b't' | &b'T' | &b' ')) {
            return Err(TimestampParseError::InvalidSeparator);
        }
        OffsetDateTime::parse(input, &Rfc3339).map(Self::from).map_err(Into::into)
    }

    pub fn timestamp(self) -> i64 {
        self.0.unix_timestamp()
    }

    pub fn timestamp_millis(self) -> i64 {
        i64::try_from(self.0.unix_timestamp_nanos().div_euclid(1_000_000))
            .expect("timestamp milliseconds fit in i64")
    }

    pub fn timestamp_micros(self) -> i64 {
        i64::try_from(self.0.unix_timestamp_nanos().div_euclid(1_000))
            .expect("timestamp microseconds fit in i64")
    }

    pub fn to_rfc3339(self) -> String {
        let nanoseconds = self.0.nanosecond();
        let format = if nanoseconds == 0 {
            time::macros::format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]Z")
        } else if nanoseconds.is_multiple_of(1_000_000) {
            time::macros::format_description!(
                "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z"
            )
        } else if nanoseconds.is_multiple_of(1_000) {
            time::macros::format_description!(
                "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:6]Z"
            )
        } else {
            time::macros::format_description!(
                "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:9]Z"
            )
        };
        self.0.format(format).expect("UTC timestamp is RFC 3339 representable")
    }

    pub fn signed_duration_since(self, other: Self) -> Duration {
        self - other
    }

    pub fn checked_add_signed(self, duration: Duration) -> Option<Self> {
        self.0.checked_add(duration).map(Self)
    }

    pub const fn into_offset_date_time(self) -> OffsetDateTime {
        self.0
    }
}

impl Default for Timestamp {
    fn default() -> Self {
        Self(OffsetDateTime::UNIX_EPOCH)
    }
}

impl From<OffsetDateTime> for Timestamp {
    fn from(value: OffsetDateTime) -> Self {
        Self(value.to_offset(UtcOffset::UTC))
    }
}

impl From<Timestamp> for OffsetDateTime {
    fn from(value: Timestamp) -> Self {
        value.0
    }
}

impl From<SystemTime> for Timestamp {
    fn from(value: SystemTime) -> Self {
        Self(OffsetDateTime::from(value))
    }
}

impl From<Timestamp> for SystemTime {
    fn from(value: Timestamp) -> Self {
        value.0.into()
    }
}

impl Add<Duration> for Timestamp {
    type Output = Self;

    fn add(self, rhs: Duration) -> Self::Output {
        Self(self.0 + rhs)
    }
}

impl AddAssign<Duration> for Timestamp {
    fn add_assign(&mut self, rhs: Duration) {
        self.0 += rhs;
    }
}

impl Sub<Duration> for Timestamp {
    type Output = Self;

    fn sub(self, rhs: Duration) -> Self::Output {
        Self(self.0 - rhs)
    }
}

impl SubAssign<Duration> for Timestamp {
    fn sub_assign(&mut self, rhs: Duration) {
        self.0 -= rhs;
    }
}

impl Sub<Timestamp> for Timestamp {
    type Output = Duration;

    fn sub(self, rhs: Timestamp) -> Self::Output {
        self.0 - rhs.0
    }
}

impl Serialize for Timestamp {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_rfc3339())
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse_from_rfc3339(&value).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn rfc3339_matches_chrono_fractional_second_format() {
        let cases = [
            (0, "2023-11-14T22:13:20Z"),
            (1, "2023-11-14T22:13:20.000000001Z"),
            (1_000, "2023-11-14T22:13:20.000001Z"),
            (1_000_000, "2023-11-14T22:13:20.001Z"),
            (100_000_000, "2023-11-14T22:13:20.100Z"),
            (123_000_000, "2023-11-14T22:13:20.123Z"),
            (123_400_000, "2023-11-14T22:13:20.123400Z"),
            (123_456_000, "2023-11-14T22:13:20.123456Z"),
            (123_456_789, "2023-11-14T22:13:20.123456789Z"),
        ];
        for (nanoseconds, expected) in cases {
            let timestamp = Timestamp::from_timestamp(1_700_000_000, nanoseconds).unwrap();
            assert_eq!(timestamp.to_rfc3339(), expected);
            assert_eq!(serde_json::to_value(timestamp).unwrap(), json!(expected));
            assert_eq!(serde_json::from_value::<Timestamp>(json!(expected)).unwrap(), timestamp);
        }
    }

    #[test]
    fn rfc3339_offsets_are_normalized_to_utc() {
        let timestamp = Timestamp::parse_from_rfc3339("2023-11-15T00:13:20.123+02:00").unwrap();
        assert_eq!(timestamp.to_rfc3339(), "2023-11-14T22:13:20.123Z");
        assert_eq!(timestamp.timestamp(), 1_700_000_000);
    }

    #[test]
    fn unix_conversions_preserve_pre_epoch_subseconds() {
        let timestamp = Timestamp::from_timestamp_millis(-500).unwrap();
        assert_eq!(timestamp.to_rfc3339(), "1969-12-31T23:59:59.500Z");
        assert_eq!(timestamp.timestamp(), -1);
        assert_eq!(timestamp.timestamp_millis(), -500);
        assert_eq!(timestamp.timestamp_micros(), -500_000);
        assert_eq!(Timestamp::from_timestamp_micros(-500_000).unwrap(), timestamp);
    }

    #[test]
    fn default_is_unix_epoch() {
        assert_eq!(Timestamp::default().to_rfc3339(), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn rfc3339_separator_matches_chrono() {
        for separator in ["T", "t", " "] {
            let input = format!("2023-11-14{separator}22:13:20Z");
            assert!(Timestamp::parse_from_rfc3339(&input).is_ok(), "{input}");
        }
        for separator in ["X", "_", "0"] {
            let input = format!("2023-11-14{separator}22:13:20Z");
            assert!(Timestamp::parse_from_rfc3339(&input).is_err(), "{input}");
        }
    }

    #[test]
    fn timestamp_rejects_invalid_leap_second_nanoseconds() {
        assert!(Timestamp::from_timestamp(59, 1_000_000_000).is_some());
        assert!(Timestamp::from_timestamp(0, 1_000_000_000).is_none());
        assert!(Timestamp::from_timestamp(59, 2_000_000_000).is_none());
    }
}
