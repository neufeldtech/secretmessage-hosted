pub mod api;
pub mod crypto;
pub mod expiry;
pub mod manifest;
pub mod preferences;
pub mod slack_models;
pub mod slack_ui;
pub mod slack_verify;
pub mod upgrade;

pub const PROJECT_SITE_URL: &str = "https://secretmessage.xyz";
pub const PROJECT_REPO_URL: &str = "https://github.com/neufeldtech/secretmessage-hosted";

pub use api::{
    build_bots_info_url, build_lookup_by_email_url, build_users_info_url, extract_bearer_token,
    format_api_token_scope_summary, is_delivery_target_permitted, is_valid_api_token_id,
    is_valid_id_hash, is_valid_secret_id, normalize_allowed_modes, normalize_allowed_targets,
    parse_api_token_expiry_days, validate_api_token_name, validate_create_secret_request,
    validate_label, ApiValidationError, CreateSecretRequest, DeliveryTarget,
    ValidatedCreateSecretRequest, MAX_API_LABEL_CHARS, MAX_API_TOKEN_ALLOWED_TARGETS,
    MAX_API_TOKEN_EXPIRY_DAYS, MAX_API_TOKEN_NAME_CHARS,
};
pub use crypto::{
    api_token_prefix, decrypt_token_v1, decrypt_v1, encode_api_token, encode_api_token_id,
    encode_secret_id, encrypt_token_v1, encrypt_v1, hash_api_token, hash_secret_id, CryptoError,
    API_TOKEN_ID_RANDOM_LEN, API_TOKEN_RANDOM_LEN, MAX_SECRET_CHARS, MIN_PEPPER_LEN, NONCE_LEN,
    RECOMMENDED_PEPPER_LEN, SECRET_ID_RANDOM_LEN, TOKEN_PURPOSE_SLACK_BOT,
    TOKEN_PURPOSE_SLACK_CONFIG_REFRESH,
};
pub use expiry::{
    default_expiry, default_modal_expiry, modal_expiry_after, validate_expiry_timestamp,
    ExpiryError, DEFAULT_EXPIRY_DAYS, MAX_EXPIRY_DAYS, PRESET_14D_SECS, PRESET_1D_SECS,
    PRESET_30D_SECS, PRESET_4H_SECS, PRESET_7D_SECS,
};
pub use manifest::{
    build_manifest_deep_link, normalize_command, normalize_public_origin,
    render_slack_manifest_json, render_slack_manifest_yaml,
};
pub use preferences::{
    expiry_preset_secs, normalize_delivery, normalize_expiry_preset, UserPreferences,
    DELIVERY_SLACK, DELIVERY_WEB_NOTIFY, DELIVERY_WEB_SILENT, EXPIRY_PRESET_14D, EXPIRY_PRESET_1D,
    EXPIRY_PRESET_30D, EXPIRY_PRESET_4H, EXPIRY_PRESET_7D,
};
pub use slack_models::{
    extract_interaction_payload, parse_slack_event, parse_slash_command, validate_response_url,
    BlockAction, InteractionPayload, ModalMetadata, PreferencesModalMetadata, SelectedOption,
    SlackError, SlackEvent, SlackEventEnvelope, SlackTeam, SlackUser, SlashCommand, ViewPayload,
    ACTION_DELETE_EPHEMERAL, ACTION_EXPIRY_PRESET_1D, ACTION_EXPIRY_PRESET_4H,
    ACTION_EXPIRY_PRESET_7D, ACTION_EXPIRY_PRESET_SELECT, ACTION_HOME_PREF_DELIVERY,
    ACTION_HOME_PREF_EXPIRY, ACTION_HOME_PREF_INLINE_MODE, ACTION_HOME_REVOKE_API_TOKEN,
    ACTION_HOME_REVOKE_WEB_SECRET, ACTION_HOME_RUN_DOCTOR, ACTION_MODAL_REVOKE_API_TOKEN,
    ACTION_OPEN_API_DOCS_MODAL, ACTION_OPEN_API_TOKENS_MODAL, ACTION_OPEN_APP_SETTINGS,
    ACTION_OPEN_CREATE_API_TOKEN_MODAL, ACTION_OPEN_LOGO_DOWNLOAD, ACTION_OPEN_PREFERENCES,
    ACTION_OPEN_UPGRADE_GUIDE_MODAL, ACTION_OPEN_UPGRADE_URL, ACTION_READ_SECRET,
    ACTION_REVOKE_SECRET, API_DOCS_MODAL_CALLBACK_ID, API_TOKENS_MODAL_CALLBACK_ID,
    API_TOKEN_CREATED_MODAL_CALLBACK_ID, CREATE_API_TOKEN_MODAL_CALLBACK_ID, MODAL_CALLBACK_ID,
    PREFERENCES_MODAL_CALLBACK_ID, UPGRADE_GUIDE_MODAL_CALLBACK_ID,
};
pub use slack_ui::{
    build_api_docs_modal, build_api_secret_chat_message, build_api_token_created_modal,
    build_api_tokens_modal, build_app_home_view, build_create_api_token_modal,
    build_create_secret_modal, build_delete_original, build_error_ephemeral,
    build_modal_validation_errors, build_modal_view_update_response, build_preferences_modal,
    build_revealed_secret_ephemeral, build_revoked_ephemeral, build_secret_envelope,
    build_token_reconnect_ephemeral, build_upgrade_guide_modal, build_web_link_ephemeral,
    build_web_opened_notification, chunk_secret_text, delivery_mode_block_id,
    expiry_datetime_block_id, expiry_presets_block_id, ActiveApiTokenSummary,
    ActiveWebSecretSummary, AppHomeApiTokens, AppHomeDoctorSummary, UpgradeNotice,
    API_TOKEN_EXPIRY_30D, API_TOKEN_EXPIRY_365D, API_TOKEN_EXPIRY_90D, API_TOKEN_EXPIRY_ACTION_ID,
    API_TOKEN_EXPIRY_BLOCK_ID, API_TOKEN_EXPIRY_NEVER, API_TOKEN_MODES_ACTION_ID,
    API_TOKEN_MODES_ALL, API_TOKEN_MODES_BLOCK_ID, API_TOKEN_NAME_ACTION_ID,
    API_TOKEN_NAME_BLOCK_ID, API_TOKEN_TARGETS_ACTION_ID, API_TOKEN_TARGETS_BLOCK_ID,
    API_TOKEN_VALUE_ACTION_ID, API_TOKEN_VALUE_BLOCK_ID, INLINE_MODE_INSTANT, INLINE_MODE_MODAL,
    MAX_BLOCK_TEXT_CHARS, MAX_MODAL_INPUT_CHARS, MAX_UI_API_TOKENS, UPGRADE_NOTICE_BLOCK_ID,
};
pub use slack_verify::{verify_slack_signature, VerifyError, MAX_TIMESTAMP_DRIFT_SECS};
pub use upgrade::{
    build_oauth_authorize_url, check_admin_allowlist, classify_slack_bot_icon_url,
    derive_upgrade_csrf_token, encode_form_pairs, evaluate_upgrade, extract_cookie,
    has_dm_alert_scopes, is_admin_user, is_newer_version, is_same_origin_post,
    is_valid_slack_app_id, is_valid_slack_team_id, missing_required_scopes, normalize_scopes_csv,
    parse_form_param, parse_scopes_csv, parse_semver, parse_slack_user_is_workspace_admin,
    sign_oauth_state, sign_upgrade_handoff_token, sign_upgrade_token, slack_app_general_url,
    slack_app_manifest_url, slack_app_oauth_url, slack_app_redirect_url, verify_oauth_state,
    verify_upgrade_csrf_token, verify_upgrade_handoff_token, verify_upgrade_token,
    OAuthStateClaims, UpgradeEvaluation, UpgradeTokenClaims, OAUTH_STATE_TTL_SECS,
    REQUIRED_BOT_SCOPES, UPGRADE_HANDOFF_TTL_SECS, UPGRADE_TOKEN_TTL_SECS,
};
