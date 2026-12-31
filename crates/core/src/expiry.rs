use thiserror::Error;

pub const DEFAULT_EXPIRY_DAYS: i64 = 7;
pub const MAX_EXPIRY_DAYS: i64 = 30;
pub const SECS_PER_DAY: i64 = 86_400;

pub const PRESET_4H_SECS: i64 = 4 * 3_600;
pub const PRESET_1D_SECS: i64 = SECS_PER_DAY;
pub const PRESET_7D_SECS: i64 = 7 * SECS_PER_DAY;
pub const PRESET_14D_SECS: i64 = 14 * SECS_PER_DAY;
pub const PRESET_30D_SECS: i64 = MAX_EXPIRY_DAYS * SECS_PER_DAY;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ExpiryError {
    #[error("Expiry time must be in the future.")]
    InPast,
    #[error("Expiry cannot be more than {max_days} days from now.")]
    TooFarInFuture { max_days: i64 },
}

/// Returns the default expiration timestamp (7 days from `now_unix_secs`).
pub fn default_expiry(now_unix_secs: i64) -> i64 {
    now_unix_secs + DEFAULT_EXPIRY_DAYS * SECS_PER_DAY
}

/// Returns a modal expiration timestamp `duration_secs` ahead, rounded up to a whole minute
/// without exceeding `now_unix_secs + MAX_EXPIRY_DAYS * SECS_PER_DAY`.
pub fn modal_expiry_after(now_unix_secs: i64, duration_secs: i64) -> i64 {
    let max_ts = now_unix_secs + MAX_EXPIRY_DAYS * SECS_PER_DAY;
    let target = (now_unix_secs + duration_secs).min(max_ts);
    let rounded_up = (target + 59).div_euclid(60) * 60;
    if rounded_up > max_ts {
        max_ts.div_euclid(60) * 60
    } else {
        rounded_up
    }
}

/// Returns the default modal expiration timestamp (7 days ahead, rounded up to a whole minute).
pub fn default_modal_expiry(now_unix_secs: i64) -> i64 {
    modal_expiry_after(now_unix_secs, PRESET_7D_SECS)
}

/// Validates that an expiration Unix timestamp is in the future and at most 30 days ahead.
pub fn validate_expiry_timestamp(
    expires_at_unix: i64,
    now_unix_secs: i64,
) -> Result<i64, ExpiryError> {
    if expires_at_unix <= now_unix_secs {
        return Err(ExpiryError::InPast);
    }
    let max_ts = now_unix_secs + MAX_EXPIRY_DAYS * SECS_PER_DAY;
    if expires_at_unix > max_ts {
        return Err(ExpiryError::TooFarInFuture {
            max_days: MAX_EXPIRY_DAYS,
        });
    }
    Ok(expires_at_unix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_expiry_is_7_days_ahead() {
        let now = 1_700_000_000;
        assert_eq!(default_expiry(now), now + 7 * SECS_PER_DAY);
    }

    #[test]
    fn default_modal_expiry_rounds_up_to_whole_minute() {
        let exact = 1_700_000_040; // divisible by 60
        assert_eq!(default_modal_expiry(exact), exact + 7 * SECS_PER_DAY);
        assert_eq!(default_modal_expiry(exact) % 60, 0);

        let mid_minute = 1_700_000_055; // 15 seconds past minute
        assert_eq!(
            default_modal_expiry(mid_minute),
            exact + 60 + 7 * SECS_PER_DAY
        );
        assert_eq!(default_modal_expiry(mid_minute) % 60, 0);
    }

    #[test]
    fn modal_expiry_after_supports_presets() {
        let now = 1_700_000_040; // divisible by 60
        assert_eq!(modal_expiry_after(now, PRESET_4H_SECS), now + 4 * 3_600);
        assert_eq!(modal_expiry_after(now, PRESET_1D_SECS), now + SECS_PER_DAY);
        assert_eq!(
            modal_expiry_after(now, PRESET_7D_SECS),
            now + 7 * SECS_PER_DAY
        );
        assert_eq!(
            modal_expiry_after(now, PRESET_14D_SECS),
            now + 14 * SECS_PER_DAY
        );
        assert_eq!(
            modal_expiry_after(now, PRESET_30D_SECS),
            now + 30 * SECS_PER_DAY
        );
    }

    #[test]
    fn modal_expiry_after_clamps_30d_mid_minute() {
        let now = 1_700_000_055; // 15s past minute
        let max_ts = now + MAX_EXPIRY_DAYS * SECS_PER_DAY;
        let ts = modal_expiry_after(now, PRESET_30D_SECS);
        assert_eq!(ts % 60, 0);
        assert!(ts <= max_ts);
        assert_eq!(validate_expiry_timestamp(ts, now), Ok(ts));
    }

    #[test]
    fn validates_expiry_timestamp_bounds() {
        let now = 1_798_676_000;
        let max_ts = now + MAX_EXPIRY_DAYS * SECS_PER_DAY;

        assert_eq!(validate_expiry_timestamp(now + 60, now), Ok(now + 60));
        assert_eq!(validate_expiry_timestamp(max_ts, now), Ok(max_ts));

        assert_eq!(
            validate_expiry_timestamp(now, now).unwrap_err(),
            ExpiryError::InPast
        );
        assert_eq!(
            validate_expiry_timestamp(now - 3600, now).unwrap_err(),
            ExpiryError::InPast
        );
        assert_eq!(
            validate_expiry_timestamp(max_ts + 1, now).unwrap_err(),
            ExpiryError::TooFarInFuture {
                max_days: MAX_EXPIRY_DAYS
            }
        );
    }
}
