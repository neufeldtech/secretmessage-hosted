use thiserror::Error;

pub const DEFAULT_EXPIRY_DAYS: i64 = 7;
pub const MAX_EXPIRY_DAYS: i64 = 30;
pub const SECS_PER_DAY: i64 = 86_400;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ExpiryError {
    #[error("invalid expiry date format; expected YYYY-MM-DD")]
    InvalidDate,
    #[error("expiry date cannot be in the past")]
    InPast,
}

/// Returns the default expiration timestamp (7 days from `now_unix_secs`).
pub fn default_expiry(now_unix_secs: i64) -> i64 {
    now_unix_secs + DEFAULT_EXPIRY_DAYS * SECS_PER_DAY
}

/// Formats a Unix timestamp (seconds) as a UTC `YYYY-MM-DD` date string.
pub fn format_utc_date(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(SECS_PER_DAY);
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}

/// Parses a `YYYY-MM-DD` date as `23:59:59 UTC` of that date.
///
/// Rejects invalid calendar dates and dates already in the past relative to `now_unix_secs`.
/// Dates more than 30 days ahead are clamped to `now_unix_secs + 30 days`.
pub fn parse_expiry_date_eod_utc(date_str: &str, now_unix_secs: i64) -> Result<i64, ExpiryError> {
    let trimmed = date_str.trim();
    let mut parts = trimmed.split('-');
    let year_s = parts.next().ok_or(ExpiryError::InvalidDate)?;
    let month_s = parts.next().ok_or(ExpiryError::InvalidDate)?;
    let day_s = parts.next().ok_or(ExpiryError::InvalidDate)?;
    if parts.next().is_some() || year_s.len() != 4 || month_s.len() != 2 || day_s.len() != 2 {
        return Err(ExpiryError::InvalidDate);
    }

    let year: i64 = year_s.parse().map_err(|_| ExpiryError::InvalidDate)?;
    let month: u32 = month_s.parse().map_err(|_| ExpiryError::InvalidDate)?;
    let day: u32 = day_s.parse().map_err(|_| ExpiryError::InvalidDate)?;

    if !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return Err(ExpiryError::InvalidDate);
    }

    let days = days_from_civil(year, month, day);
    let eod = days * SECS_PER_DAY + (SECS_PER_DAY - 1);

    if eod <= now_unix_secs {
        return Err(ExpiryError::InPast);
    }

    let max_ts = now_unix_secs + MAX_EXPIRY_DAYS * SECS_PER_DAY;
    Ok(eod.min(max_ts))
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Howard Hinnant's civil_from_days: Unix day count -> (year, month, day).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

/// Howard Hinnant's days_from_civil: (year, month, day) -> Unix day count.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64; // [0, 399]
    let m = m as u64;
    let d = d as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe as i64 - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_known_utc_dates_including_leap_day() {
        assert_eq!(format_utc_date(0), "1970-01-01");
        assert_eq!(format_utc_date(1_709_164_800), "2024-02-29");
        assert_eq!(format_utc_date(1_798_675_199), "2026-12-30");
    }

    #[test]
    fn parses_valid_date_and_clamps_to_30_days() {
        // 2026-12-30T12:00:00Z
        let now = days_from_civil(2026, 12, 30) * SECS_PER_DAY + 12 * 3600;
        let same_day = parse_expiry_date_eod_utc("2026-12-30", now).unwrap();
        assert_eq!(
            same_day,
            days_from_civil(2026, 12, 30) * SECS_PER_DAY + 86_399
        );

        let far = parse_expiry_date_eod_utc("2027-06-01", now).unwrap();
        assert_eq!(far, now + MAX_EXPIRY_DAYS * SECS_PER_DAY);
    }

    #[test]
    fn rejects_past_and_invalid_dates() {
        let now = days_from_civil(2026, 12, 30) * SECS_PER_DAY + 12 * 3600;
        assert_eq!(
            parse_expiry_date_eod_utc("2026-12-29", now).unwrap_err(),
            ExpiryError::InPast
        );
        assert_eq!(
            parse_expiry_date_eod_utc("2026-02-29", now).unwrap_err(),
            ExpiryError::InvalidDate
        );
        assert_eq!(
            parse_expiry_date_eod_utc("2024-02-29", now).unwrap_err(),
            ExpiryError::InPast
        );
        assert_eq!(
            parse_expiry_date_eod_utc("2027-13-01", now).unwrap_err(),
            ExpiryError::InvalidDate
        );
        assert_eq!(
            parse_expiry_date_eod_utc("not-a-date", now).unwrap_err(),
            ExpiryError::InvalidDate
        );
    }

    #[test]
    fn default_expiry_is_7_days_ahead() {
        let now = 1_700_000_000;
        assert_eq!(default_expiry(now), now + 7 * SECS_PER_DAY);
    }
}
