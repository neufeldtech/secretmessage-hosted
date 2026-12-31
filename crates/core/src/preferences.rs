use crate::expiry::{
    modal_expiry_after, PRESET_14D_SECS, PRESET_1D_SECS, PRESET_30D_SECS, PRESET_4H_SECS,
    PRESET_7D_SECS,
};

pub const EXPIRY_PRESET_4H: &str = "4h";
pub const EXPIRY_PRESET_1D: &str = "1d";
pub const EXPIRY_PRESET_7D: &str = "7d";
pub const EXPIRY_PRESET_14D: &str = "14d";
pub const EXPIRY_PRESET_30D: &str = "30d";

pub const DELIVERY_SLACK: &str = "slack";
pub const DELIVERY_WEB_NOTIFY: &str = "web_notify";
pub const DELIVERY_WEB_SILENT: &str = "web_silent";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserPreferences {
    pub always_open_modal: bool,
    pub default_expiry_preset: String,
    pub default_delivery: String,
}

impl Default for UserPreferences {
    fn default() -> Self {
        Self {
            always_open_modal: true,
            default_expiry_preset: EXPIRY_PRESET_7D.to_string(),
            default_delivery: DELIVERY_SLACK.to_string(),
        }
    }
}

pub fn normalize_expiry_preset(raw: &str) -> &'static str {
    match raw.trim() {
        EXPIRY_PRESET_4H => EXPIRY_PRESET_4H,
        EXPIRY_PRESET_1D => EXPIRY_PRESET_1D,
        EXPIRY_PRESET_7D => EXPIRY_PRESET_7D,
        EXPIRY_PRESET_14D => EXPIRY_PRESET_14D,
        EXPIRY_PRESET_30D => EXPIRY_PRESET_30D,
        _ => EXPIRY_PRESET_7D,
    }
}

pub fn expiry_preset_secs(raw: &str) -> i64 {
    match normalize_expiry_preset(raw) {
        EXPIRY_PRESET_4H => PRESET_4H_SECS,
        EXPIRY_PRESET_1D => PRESET_1D_SECS,
        EXPIRY_PRESET_7D => PRESET_7D_SECS,
        EXPIRY_PRESET_14D => PRESET_14D_SECS,
        EXPIRY_PRESET_30D => PRESET_30D_SECS,
        _ => PRESET_7D_SECS,
    }
}

pub fn normalize_delivery(raw: &str) -> &'static str {
    match raw.trim() {
        DELIVERY_SLACK => DELIVERY_SLACK,
        DELIVERY_WEB_NOTIFY => DELIVERY_WEB_NOTIFY,
        DELIVERY_WEB_SILENT => DELIVERY_WEB_SILENT,
        _ => DELIVERY_SLACK,
    }
}

impl UserPreferences {
    pub fn sanitized(&self) -> Self {
        Self {
            always_open_modal: self.always_open_modal,
            default_expiry_preset: normalize_expiry_preset(&self.default_expiry_preset).to_string(),
            default_delivery: normalize_delivery(&self.default_delivery).to_string(),
        }
    }

    pub fn default_expiry_secs(&self) -> i64 {
        expiry_preset_secs(&self.default_expiry_preset)
    }

    pub fn default_modal_expiry(&self, now_unix_secs: i64) -> i64 {
        modal_expiry_after(now_unix_secs, self.default_expiry_secs())
    }

    pub fn active_quick_preset(&self) -> Option<&'static str> {
        match normalize_expiry_preset(&self.default_expiry_preset) {
            EXPIRY_PRESET_4H => Some(EXPIRY_PRESET_4H),
            EXPIRY_PRESET_1D => Some(EXPIRY_PRESET_1D),
            EXPIRY_PRESET_7D => Some(EXPIRY_PRESET_7D),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::expiry::validate_expiry_timestamp;

    #[test]
    fn defaults_match_existing_behavior() {
        let prefs = UserPreferences::default();
        assert!(prefs.always_open_modal);
        assert_eq!(prefs.default_expiry_preset, EXPIRY_PRESET_7D);
        assert_eq!(prefs.default_delivery, DELIVERY_SLACK);
        assert_eq!(prefs.active_quick_preset(), Some(EXPIRY_PRESET_7D));
        assert_eq!(prefs.default_expiry_secs(), PRESET_7D_SECS);
    }

    #[test]
    fn normalizes_unknown_values_safely() {
        assert_eq!(normalize_expiry_preset("999d"), EXPIRY_PRESET_7D);
        assert_eq!(normalize_expiry_preset(" 14d "), EXPIRY_PRESET_14D);
        assert_eq!(normalize_expiry_preset("30d"), EXPIRY_PRESET_30D);
        assert_eq!(normalize_delivery("email"), DELIVERY_SLACK);
        assert_eq!(normalize_delivery(" web_notify "), DELIVERY_WEB_NOTIFY);
        assert_eq!(normalize_delivery("web_silent"), DELIVERY_WEB_SILENT);

        let dirty = UserPreferences {
            always_open_modal: false,
            default_expiry_preset: "invalid".to_string(),
            default_delivery: "bogus".to_string(),
        };
        assert_eq!(
            dirty.sanitized(),
            UserPreferences {
                always_open_modal: false,
                default_expiry_preset: EXPIRY_PRESET_7D.to_string(),
                default_delivery: DELIVERY_SLACK.to_string(),
            }
        );
    }

    #[test]
    fn active_quick_preset_only_highlights_4h_1d_7d() {
        for (preset, expected) in [
            ("4h", Some("4h")),
            ("1d", Some("1d")),
            ("7d", Some("7d")),
            ("14d", None),
            ("30d", None),
        ] {
            let prefs = UserPreferences {
                default_expiry_preset: preset.to_string(),
                ..Default::default()
            };
            assert_eq!(prefs.active_quick_preset(), expected);
        }
    }

    #[test]
    fn thirty_day_default_expiry_passes_validation_mid_minute() {
        let now = 1_700_000_055; // 15s past minute
        let prefs = UserPreferences {
            default_expiry_preset: EXPIRY_PRESET_30D.to_string(),
            ..Default::default()
        };
        let ts = prefs.default_modal_expiry(now);
        assert_eq!(ts % 60, 0);
        assert!(validate_expiry_timestamp(ts, now).is_ok());
    }
}
