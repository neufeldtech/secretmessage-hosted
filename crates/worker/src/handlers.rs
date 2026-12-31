use crate::config::{
    allowed_team_id, config_status, load_secrets, log_error, log_warn, now_unix_secs, random_bytes,
    slack_command, AppSecrets, APP_VERSION,
};
use crate::db::{
    delete_secret_by_owner, delete_secret_by_user, delete_secret_unconditional,
    find_active_api_token, get_user_preferences, get_web_secret_status, insert_secret,
    list_user_active_web_secrets, ping_db, take_secret_atomic, touch_api_token_last_used,
    upsert_user_preferences, ActiveApiToken, NewSecretRow,
};
use crate::html::{render_home_page, render_setup_page, render_web_reveal_page};
use crate::slack_http::{
    lookup_user_by_email, open_dm_channel, open_modal, post_chat_message, post_response_url,
    publish_home_view, push_modal, update_modal, SlackApiError,
};
use futures_util::StreamExt;
use secretmessage_core::slack_ui::{
    DELIVERY_MODE_ACTION_ID, DELIVERY_MODE_BLOCK_ID, DELIVERY_SLACK, DELIVERY_WEB_NOTIFY,
    DELIVERY_WEB_SILENT, EXPIRY_DATETIME_ACTION_ID, EXPIRY_DATETIME_BLOCK_ID, INLINE_MODE_INSTANT,
    PREF_DELIVERY_ACTION_ID, PREF_DELIVERY_BLOCK_ID, PREF_EXPIRY_ACTION_ID, PREF_EXPIRY_BLOCK_ID,
    PREF_INLINE_MODE_ACTION_ID, PREF_INLINE_MODE_BLOCK_ID, SECRET_LABEL_ACTION_ID,
    SECRET_LABEL_BLOCK_ID, SECRET_TEXT_ACTION_ID, SECRET_TEXT_BLOCK_ID,
};
use secretmessage_core::{
    build_api_secret_chat_message, build_app_home_view, build_create_secret_modal,
    build_delete_original, build_error_ephemeral, build_modal_validation_errors,
    build_preferences_modal, build_revealed_secret_ephemeral, build_revoked_ephemeral,
    build_secret_envelope, build_web_link_ephemeral, build_web_opened_notification, decrypt_v1,
    default_expiry, encode_secret_id, encrypt_v1, expiry_preset_secs, extract_bearer_token,
    extract_interaction_payload, hash_api_token, hash_secret_id, is_valid_id_hash,
    is_valid_secret_id, modal_expiry_after, normalize_expiry_preset, parse_slack_event,
    parse_slash_command, validate_create_secret_request, validate_expiry_timestamp, validate_label,
    validate_response_url, verify_slack_signature, CreateSecretRequest, DeliveryTarget,
    InteractionPayload, ModalMetadata, PreferencesModalMetadata, SlackEventEnvelope,
    UserPreferences, ACTION_DELETE_EPHEMERAL, ACTION_EXPIRY_PRESET_1D, ACTION_EXPIRY_PRESET_4H,
    ACTION_EXPIRY_PRESET_7D, ACTION_EXPIRY_PRESET_SELECT, ACTION_HOME_PREF_DELIVERY,
    ACTION_HOME_PREF_EXPIRY, ACTION_HOME_PREF_INLINE_MODE, ACTION_HOME_REVOKE_WEB_SECRET,
    ACTION_OPEN_PREFERENCES, ACTION_READ_SECRET, ACTION_REVOKE_SECRET, MAX_MODAL_INPUT_CHARS,
    MAX_SECRET_CHARS, MODAL_CALLBACK_ID, NONCE_LEN, PREFERENCES_MODAL_CALLBACK_ID,
    SECRET_ID_RANDOM_LEN,
};
use serde_json::{json, Value};
use worker::{Context, D1Database, Env, Method, Request, Response, Result};

const MAX_SLASH_BODY_BYTES: usize = 64 * 1024;
const MAX_INTERACTIVE_BODY_BYTES: usize = 128 * 1024;
const MAX_EVENTS_BODY_BYTES: usize = 64 * 1024;
const MAX_API_BODY_BYTES: usize = 64 * 1024;
const LOGO_SVG: &str = include_str!("../../../assets/logo.svg");
const LOGO_PNG: &[u8] = include_bytes!("../../../assets/logo.png");

enum BodyReadError {
    TooLarge,
    ReadFailed,
}

async fn read_body_capped(
    req: &mut Request,
    max_bytes: usize,
) -> std::result::Result<Vec<u8>, BodyReadError> {
    if let Ok(Some(cl)) = req.headers().get("content-length") {
        if let Ok(parsed) = cl.trim().parse::<usize>() {
            if parsed > max_bytes {
                return Err(BodyReadError::TooLarge);
            }
        }
    }

    let mut stream = req.stream().map_err(|_| BodyReadError::ReadFailed)?;
    let mut buf = Vec::new();
    while let Some(chunk) = stream.next().await {
        let bytes = chunk.map_err(|_| BodyReadError::ReadFailed)?;
        if buf.len().saturating_add(bytes.len()) > max_bytes {
            return Err(BodyReadError::TooLarge);
        }
        buf.extend_from_slice(&bytes);
    }
    Ok(buf)
}

fn json_status(status: u16, value: &Value) -> Result<Response> {
    Ok(Response::from_json(value)?.with_status(status))
}

fn no_store_json_status(status: u16, value: &Value) -> Result<Response> {
    let mut resp = json_status(status, value)?;
    let _ = resp.headers_mut().set("Cache-Control", "no-store");
    let _ = resp.headers_mut().set("Referrer-Policy", "no-referrer");
    let _ = resp.headers_mut().set("X-Content-Type-Options", "nosniff");
    Ok(resp)
}

fn web_reveal_html_page(body: String, script_nonce: &str) -> Result<Response> {
    let mut resp = Response::from_html(body)?;
    let _ = resp.headers_mut().set("X-Content-Type-Options", "nosniff");
    let _ = resp.headers_mut().set("Referrer-Policy", "no-referrer");
    let _ = resp.headers_mut().set("Cache-Control", "no-store");
    let _ = resp.headers_mut().set("X-Robots-Tag", "noindex, nofollow");
    let _ = resp.headers_mut().set(
        "Content-Security-Policy",
        &format!(
            "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; script-src 'nonce-{script_nonce}'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
        ),
    );
    Ok(resp)
}

fn hex_encode_16(bytes: [u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn html_page(body: String) -> Result<Response> {
    let mut resp = Response::from_html(body)?;
    let _ = resp.headers_mut().set("X-Content-Type-Options", "nosniff");
    let _ = resp.headers_mut().set("Referrer-Policy", "no-referrer");
    let _ = resp.headers_mut().set(
        "Content-Security-Policy",
        "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
    );
    Ok(resp)
}

fn svg_asset(body: &str) -> Result<Response> {
    let mut resp = Response::ok(body)?;
    let _ = resp
        .headers_mut()
        .set("Content-Type", "image/svg+xml; charset=utf-8");
    let _ = resp
        .headers_mut()
        .set("Cache-Control", "public, max-age=86400");
    let _ = resp.headers_mut().set("X-Content-Type-Options", "nosniff");
    Ok(resp)
}

fn png_asset(bytes: &[u8]) -> Result<Response> {
    let mut resp = Response::from_bytes(bytes.to_vec())?;
    let _ = resp.headers_mut().set("Content-Type", "image/png");
    let _ = resp
        .headers_mut()
        .set("Cache-Control", "public, max-age=86400");
    let _ = resp.headers_mut().set("X-Content-Type-Options", "nosniff");
    Ok(resp)
}

fn request_origin(req: &Request) -> String {
    match req.url() {
        Ok(url) => {
            let origin = url.origin().ascii_serialization();
            if origin == "null" {
                String::new()
            } else {
                origin
            }
        }
        Err(_) => String::new(),
    }
}

fn verify_request_signature(req: &Request, raw_body: &[u8], secrets: &AppSecrets) -> bool {
    let ts = req
        .headers()
        .get("x-slack-request-timestamp")
        .ok()
        .flatten()
        .unwrap_or_default();
    let sig = req
        .headers()
        .get("x-slack-signature")
        .ok()
        .flatten()
        .unwrap_or_default();
    verify_slack_signature(
        &secrets.signing_secret,
        &ts,
        &sig,
        raw_body,
        now_unix_secs(),
    )
    .is_ok()
}

fn is_team_allowed(env: &Env, team_id: &str) -> bool {
    match allowed_team_id(env) {
        Some(expected) => team_id == expected,
        None => true,
    }
}

fn store_secret_params(
    plaintext: &str,
    pepper: &str,
) -> std::result::Result<(String, String, String), &'static str> {
    let id_rand = random_bytes::<SECRET_ID_RANDOM_LEN>().map_err(|_| "rng_failed")?;
    let nonce = random_bytes::<NONCE_LEN>().map_err(|_| "rng_failed")?;
    let secret_id = encode_secret_id(id_rand);
    let id_hash = hash_secret_id(&secret_id);
    let ciphertext =
        encrypt_v1(plaintext, &secret_id, pepper, nonce).map_err(|_| "encrypt_failed")?;
    Ok((secret_id, id_hash, ciphertext))
}

pub async fn handle_fetch(mut req: Request, env: Env, ctx: Context) -> Result<Response> {
    let method = req.method();
    let path = req.path();

    match (method, path.as_str()) {
        (Method::Get, "/") => handle_home(&req, &env).await,
        (Method::Get, "/setup") => handle_setup(&req, &env).await,
        (Method::Get, "/health") => handle_health(&env).await,
        (Method::Get, "/logo.svg") => svg_asset(LOGO_SVG),
        (Method::Get, "/logo.png") => png_asset(LOGO_PNG),
        (Method::Get, "/favicon.ico") => png_asset(LOGO_PNG),
        (Method::Get, "/s") => handle_web_reveal_page().await,
        (Method::Get, p) if p.starts_with("/api/s/status/") => {
            let id_hash = &p["/api/s/status/".len()..];
            handle_web_secret_status(&env, id_hash).await
        }
        (Method::Post, "/api/s/reveal") => handle_web_secret_reveal(&mut req, &env, &ctx).await,
        (Method::Post, "/slash") => handle_slash(&mut req, &env, &ctx).await,
        (Method::Post, "/interactive") => handle_interactive(&mut req, &env, &ctx).await,
        (Method::Post, "/events") => handle_events(&mut req, &env, &ctx).await,
        (Method::Post, "/api/v1/secrets") => handle_api_create_secret(&mut req, &env, &ctx).await,
        (Method::Delete, p) if p.starts_with("/api/v1/secrets/") => {
            let id_hash = &p["/api/v1/secrets/".len()..];
            handle_api_revoke_secret(&req, &env, &ctx, id_hash).await
        }
        _ => Response::error("Not Found", 404),
    }
}

async fn handle_home(req: &Request, env: &Env) -> Result<Response> {
    let origin = request_origin(req);
    let command = slack_command(env);
    let status = config_status(env);
    let d1_ok = match env.d1("DB") {
        Ok(db) => ping_db(&db).await.is_ok(),
        Err(_) => false,
    };
    html_page(render_home_page(
        &origin,
        &command,
        &status,
        d1_ok,
        APP_VERSION,
    ))
}

async fn handle_setup(req: &Request, env: &Env) -> Result<Response> {
    let origin = request_origin(req);
    let command = slack_command(env);
    let status = config_status(env);
    let d1_ok = match env.d1("DB") {
        Ok(db) => ping_db(&db).await.is_ok(),
        Err(_) => false,
    };
    html_page(render_setup_page(
        &origin,
        &command,
        &status,
        d1_ok,
        APP_VERSION,
    ))
}

async fn handle_health(env: &Env) -> Result<Response> {
    let status = config_status(env);
    let d1_ok = match env.d1("DB") {
        Ok(db) => ping_db(&db).await.is_ok(),
        Err(_) => false,
    };

    let http_code = if d1_ok { 200 } else { 503 };
    json_status(
        http_code,
        &json!({
            "status": if d1_ok { "ok" } else { "degraded" },
            "version": APP_VERSION,
            "d1": if d1_ok { "ok" } else { "error" },
            "configured": status.configured,
            "missing_secrets": status.missing_secrets,
        }),
    )
}

async fn refresh_app_home(
    db: &D1Database,
    bot_token: &str,
    user_id: &str,
    command: &str,
    status_banner: Option<&str>,
) {
    let prefs = match get_user_preferences(db, user_id).await {
        Ok(p) => p,
        Err(err) => {
            log_warn(
                "home_load_prefs_failed",
                json!({ "error": err.to_string() }),
            );
            UserPreferences::default()
        }
    };
    let active_links = match list_user_active_web_secrets(db, user_id, now_unix_secs()).await {
        Ok(links) => links,
        Err(err) => {
            log_warn(
                "home_list_web_links_failed",
                json!({ "error": err.to_string() }),
            );
            Vec::new()
        }
    };
    let view = build_app_home_view(&prefs, &active_links, command, status_banner, APP_VERSION);
    if let Err(err) = publish_home_view(bot_token, user_id, &view).await {
        log_error("home_publish_failed", json!({ "error": err.to_string() }));
    }
}

async fn handle_events(req: &mut Request, env: &Env, ctx: &Context) -> Result<Response> {
    let secrets = match load_secrets(env) {
        Ok(s) => s,
        Err(missing) => {
            log_warn("events_unconfigured", json!({ "missing": missing }));
            return json_status(
                503,
                &json!({
                    "error": "worker_unconfigured",
                    "missing_secrets": missing,
                }),
            );
        }
    };

    let raw_body = match read_body_capped(req, MAX_EVENTS_BODY_BYTES).await {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => return Response::error("Payload Too Large", 413),
        Err(BodyReadError::ReadFailed) => return Response::error("Bad Request", 400),
    };

    if !verify_request_signature(req, &raw_body, &secrets) {
        log_warn("events_invalid_signature", json!({}));
        return Response::error("Unauthorized", 401);
    }

    let body_str = match std::str::from_utf8(&raw_body) {
        Ok(s) => s,
        Err(_) => return Response::error("Bad Request", 400),
    };

    let envelope = match parse_slack_event(body_str) {
        Ok(e) => e,
        Err(_) => return Response::error("Bad Request", 400),
    };

    match envelope {
        SlackEventEnvelope::UrlVerification { challenge } => {
            json_status(200, &json!({ "challenge": challenge }))
        }
        SlackEventEnvelope::EventCallback { team_id, event } => {
            if !is_team_allowed(env, &team_id) {
                log_warn("events_team_denied", json!({ "team_id": team_id }));
                return Response::error("Forbidden", 403);
            }
            if event.event_type == "app_home_opened" && event.tab.as_deref() == Some("home") {
                if let Some(user_id) = event.user.filter(|s| !s.is_empty()) {
                    if let Ok(db) = env.d1("DB") {
                        let bot_token = secrets.bot_token;
                        let command = slack_command(env);
                        ctx.wait_until(async move {
                            refresh_app_home(&db, &bot_token, &user_id, &command, None).await;
                        });
                    }
                }
            }
            Response::empty()
        }
        SlackEventEnvelope::Ignored => Response::empty(),
    }
}

async fn handle_slash(req: &mut Request, env: &Env, ctx: &Context) -> Result<Response> {
    let secrets = match load_secrets(env) {
        Ok(s) => s,
        Err(missing) => {
            log_warn("slash_unconfigured", json!({ "missing": missing }));
            return json_status(
                503,
                &json!({
                    "error": "worker_unconfigured",
                    "missing_secrets": missing,
                }),
            );
        }
    };

    let raw_body = match read_body_capped(req, MAX_SLASH_BODY_BYTES).await {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => return Response::error("Payload Too Large", 413),
        Err(BodyReadError::ReadFailed) => return Response::error("Bad Request", 400),
    };

    if !verify_request_signature(req, &raw_body, &secrets) {
        log_warn("slash_invalid_signature", json!({}));
        return Response::error("Unauthorized", 401);
    }

    let body_str = match std::str::from_utf8(&raw_body) {
        Ok(s) => s,
        Err(_) => return Response::error("Bad Request", 400),
    };

    let cmd = match parse_slash_command(body_str) {
        Ok(c) => c,
        Err(_) => return Response::error("Bad Request", 400),
    };

    if !is_team_allowed(env, &cmd.team_id) {
        log_warn("slash_team_denied", json!({ "team_id": cmd.team_id }));
        return Response::error("Forbidden", 403);
    }

    let expected_command = slack_command(env);
    if cmd.command != expected_command {
        return Response::empty();
    }

    if validate_response_url(&cmd.response_url).is_err() {
        return Response::error("Bad Request", 400);
    }

    let prefs = match env.d1("DB") {
        Ok(db) => match get_user_preferences(&db, &cmd.user_id).await {
            Ok(p) => p,
            Err(err) => {
                log_warn(
                    "slash_load_prefs_failed",
                    json!({ "error": err.to_string() }),
                );
                UserPreferences::default()
            }
        },
        Err(err) => {
            log_warn(
                "slash_db_binding_missing",
                json!({ "error": err.to_string() }),
            );
            UserPreferences::default()
        }
    };

    let now = now_unix_secs();
    let prefill = if cmd.text.trim().is_empty() {
        None
    } else {
        Some(cmd.text.as_str())
    };

    if let Some(secret_text) = prefill.filter(|_| !prefs.always_open_modal) {
        if secret_text.chars().count() > MAX_SECRET_CHARS {
            return Response::from_json(&build_error_ephemeral(
                ":warning: Secret too long",
                "Secret messages are limited to 10,000 characters.",
            ));
        }

        let (is_web_link, notify_on_open) = match prefs.default_delivery.as_str() {
            DELIVERY_WEB_NOTIFY => (true, true),
            DELIVERY_WEB_SILENT => (true, false),
            _ => (false, false),
        };
        let delivery_mode = if is_web_link { "web" } else { "slack" };
        let expires_at = now + prefs.default_expiry_secs();

        let (secret_id, id_hash, ciphertext) =
            match store_secret_params(secret_text, &secrets.encryption_key) {
                Ok(v) => v,
                Err(reason) => {
                    log_error("slash_encrypt_failed", json!({ "reason": reason }));
                    return Response::from_json(&build_error_ephemeral(
                        ":x: Could not encrypt secret",
                        "Please try again.",
                    ));
                }
            };

        let db = match env.d1("DB") {
            Ok(d) => d,
            Err(err) => {
                log_error(
                    "slash_db_binding_missing",
                    json!({ "error": err.to_string() }),
                );
                return Response::from_json(&build_error_ephemeral(
                    ":x: Database unavailable",
                    "Please try again.",
                ));
            }
        };

        if let Err(err) = insert_secret(
            &db,
            NewSecretRow {
                id_hash: &id_hash,
                ciphertext: &ciphertext,
                expires_at,
                created_at: now,
                delivery_mode,
                label: None,
                created_by_token_id: None,
                created_by_user_id: Some(&cmd.user_id),
                notify_on_open,
            },
        )
        .await
        {
            log_error(
                "slash_db_insert_failed",
                json!({ "error": err.to_string() }),
            );
            return Response::from_json(&build_error_ephemeral(
                ":x: Could not store secret",
                "Please try again.",
            ));
        }

        let response_payload = if is_web_link {
            let url = format!(
                "{}/s#{secret_id}",
                request_origin(req).trim_end_matches('/')
            );
            build_web_link_ephemeral(&url, None, &id_hash, expires_at, notify_on_open)
        } else {
            build_secret_envelope(&cmd.user_id, &cmd.user_name, None, &secret_id, expires_at)
        };
        let response_url = cmd.response_url;
        let user_id = cmd.user_id;
        let bot_token = secrets.bot_token;
        ctx.wait_until(async move {
            if let Err(err) = post_response_url(&response_url, &response_payload).await {
                log_error(
                    "slash_post_envelope_failed",
                    json!({ "error": err.to_string() }),
                );
            }
            if is_web_link {
                refresh_app_home(&db, &bot_token, &user_id, &expected_command, None).await;
            }
        });

        return Response::empty();
    }

    if prefill.map(|s| s.chars().count()).unwrap_or(0) > MAX_MODAL_INPUT_CHARS {
        return Response::from_json(&build_error_ephemeral(
            ":warning: Secret too long",
            "Secret messages are limited to 3,000 characters in Slack (up to 10,000 via the REST API).",
        ));
    }

    let initial_expiry = prefs.default_modal_expiry(now);
    let modal = build_create_secret_modal(
        &cmd.response_url,
        initial_expiry,
        prefill,
        Some(prefs.normalized_expiry_preset()),
        &prefs.default_delivery,
        &prefs.short_summary(),
        0,
        0,
    );
    if let Err(err) = open_modal(&secrets.bot_token, &cmd.trigger_id, &modal).await {
        log_error("open_modal_failed", json!({ "error": err.to_string() }));
        return Response::from_json(&build_error_ephemeral(
            ":x: Could not open secret modal",
            "Slack returned an error opening the modal. Please try again.",
        ));
    }

    Response::empty()
}

async fn handle_interactive(req: &mut Request, env: &Env, ctx: &Context) -> Result<Response> {
    let secrets = match load_secrets(env) {
        Ok(s) => s,
        Err(missing) => {
            log_warn("interactive_unconfigured", json!({ "missing": missing }));
            return json_status(
                503,
                &json!({
                    "error": "worker_unconfigured",
                    "missing_secrets": missing,
                }),
            );
        }
    };

    let raw_body = match read_body_capped(req, MAX_INTERACTIVE_BODY_BYTES).await {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => return Response::error("Payload Too Large", 413),
        Err(BodyReadError::ReadFailed) => return Response::error("Bad Request", 400),
    };

    if !verify_request_signature(req, &raw_body, &secrets) {
        log_warn("interactive_invalid_signature", json!({}));
        return Response::error("Unauthorized", 401);
    }

    let body_str = match std::str::from_utf8(&raw_body) {
        Ok(s) => s,
        Err(_) => return Response::error("Bad Request", 400),
    };

    let payload = match extract_interaction_payload(body_str) {
        Ok(p) => p,
        Err(_) => return Response::error("Bad Request", 400),
    };

    match payload {
        InteractionPayload::ViewSubmission { team, user, view } => {
            if !is_team_allowed(env, &team.id) {
                log_warn("view_submission_team_denied", json!({ "team_id": team.id }));
                return Response::error("Forbidden", 403);
            }

            if view.callback_id == PREFERENCES_MODAL_CALLBACK_ID {
                let meta: PreferencesModalMetadata =
                    match serde_json::from_str(&view.private_metadata) {
                        Ok(m) => m,
                        Err(_) => return Response::error("Bad Request", 400),
                    };
                if validate_response_url(&meta.parent_response_url).is_err() {
                    return Response::error("Bad Request", 400);
                }

                let inline_mode = view
                    .get_selected_option_value(
                        PREF_INLINE_MODE_BLOCK_ID,
                        PREF_INLINE_MODE_ACTION_ID,
                    )
                    .unwrap_or_default();
                let default_expiry_preset = view
                    .get_selected_option_value(PREF_EXPIRY_BLOCK_ID, PREF_EXPIRY_ACTION_ID)
                    .unwrap_or_else(|| "7d".to_string());
                let default_delivery = view
                    .get_selected_option_value(PREF_DELIVERY_BLOCK_ID, PREF_DELIVERY_ACTION_ID)
                    .unwrap_or_else(|| DELIVERY_SLACK.to_string());

                let prefs = UserPreferences {
                    always_open_modal: inline_mode != INLINE_MODE_INSTANT,
                    default_expiry_preset,
                    default_delivery,
                }
                .sanitized();

                let db = match env.d1("DB") {
                    Ok(d) => d,
                    Err(err) => {
                        log_error(
                            "prefs_db_binding_missing",
                            json!({ "error": err.to_string() }),
                        );
                        return Response::from_json(&build_modal_validation_errors(&[(
                            PREF_INLINE_MODE_BLOCK_ID,
                            "Database unavailable. Please try again.",
                        )]));
                    }
                };

                let now = now_unix_secs();
                if let Err(err) = upsert_user_preferences(&db, &user.id, &prefs, now).await {
                    log_error("prefs_upsert_failed", json!({ "error": err.to_string() }));
                    return Response::from_json(&build_modal_validation_errors(&[(
                        PREF_INLINE_MODE_BLOCK_ID,
                        "Could not save preferences. Please try again.",
                    )]));
                }

                let next_expiry_rev = meta.parent_expiry_rev.wrapping_add(1);
                let next_delivery_rev = meta.parent_delivery_rev.wrapping_add(1);
                let next_expiry = prefs.default_modal_expiry(now);
                let updated_view = build_create_secret_modal(
                    &meta.parent_response_url,
                    next_expiry,
                    None,
                    Some(prefs.normalized_expiry_preset()),
                    &prefs.default_delivery,
                    &prefs.short_summary(),
                    next_expiry_rev,
                    next_delivery_rev,
                );
                let bot_token = secrets.bot_token;
                let command = slack_command(env);
                let parent_view_id = meta.parent_view_id;
                let user_id = user.id;
                ctx.wait_until(async move {
                    if !parent_view_id.is_empty() {
                        if let Err(err) =
                            update_modal(&bot_token, &parent_view_id, None, &updated_view).await
                        {
                            log_error(
                                "prefs_parent_update_failed",
                                json!({ "error": err.to_string() }),
                            );
                        }
                    }
                    refresh_app_home(
                        &db,
                        &bot_token,
                        &user_id,
                        &command,
                        Some(":white_check_mark: Preferences saved."),
                    )
                    .await;
                });

                return Response::empty();
            }

            if view.callback_id != MODAL_CALLBACK_ID {
                return Response::empty();
            }

            let now = now_unix_secs();
            let secret_text = view
                .get_text_value(SECRET_TEXT_BLOCK_ID, SECRET_TEXT_ACTION_ID)
                .unwrap_or_default();
            if secret_text.trim().is_empty() {
                return Response::from_json(&build_modal_validation_errors(&[(
                    SECRET_TEXT_BLOCK_ID,
                    "Please enter a secret message.",
                )]));
            }
            if secret_text.chars().count() > MAX_SECRET_CHARS {
                let msg = format!("Secret messages are limited to {MAX_SECRET_CHARS} characters.");
                return Response::from_json(&build_modal_validation_errors(&[(
                    SECRET_TEXT_BLOCK_ID,
                    &msg,
                )]));
            }

            let raw_label = view.get_text_value(SECRET_LABEL_BLOCK_ID, SECRET_LABEL_ACTION_ID);
            let label = match validate_label(raw_label) {
                Ok(l) => l,
                Err(err) => {
                    let msg = err.to_string();
                    return Response::from_json(&build_modal_validation_errors(&[(
                        SECRET_LABEL_BLOCK_ID,
                        &msg,
                    )]));
                }
            };

            let delivery = view
                .find_selected_option_by_prefix(DELIVERY_MODE_BLOCK_ID, DELIVERY_MODE_ACTION_ID)
                .unwrap_or_else(|| DELIVERY_SLACK.to_string());
            let (is_web_link, notify_on_open) = match delivery.as_str() {
                DELIVERY_WEB_NOTIFY => (true, true),
                DELIVERY_WEB_SILENT => (true, false),
                _ => (false, false),
            };
            let delivery_mode = if is_web_link { "web" } else { "slack" };

            let expires_at = match view.find_selected_date_time_by_prefix(
                EXPIRY_DATETIME_BLOCK_ID,
                EXPIRY_DATETIME_ACTION_ID,
            ) {
                Some((block_id, ts)) => match validate_expiry_timestamp(ts, now) {
                    Ok(valid) => valid,
                    Err(err) => {
                        let msg = err.to_string();
                        return Response::from_json(&build_modal_validation_errors(&[(
                            &block_id, &msg,
                        )]));
                    }
                },
                None => default_expiry(now),
            };

            let meta: ModalMetadata = match serde_json::from_str(&view.private_metadata) {
                Ok(m) => m,
                Err(_) => return Response::error("Bad Request", 400),
            };
            if validate_response_url(&meta.response_url).is_err() {
                return Response::error("Bad Request", 400);
            }

            let (secret_id, id_hash, ciphertext) =
                match store_secret_params(&secret_text, &secrets.encryption_key) {
                    Ok(v) => v,
                    Err(reason) => {
                        log_error("modal_encrypt_failed", json!({ "reason": reason }));
                        return Response::from_json(&build_modal_validation_errors(&[(
                            SECRET_TEXT_BLOCK_ID,
                            "Could not encrypt your secret. Please try again.",
                        )]));
                    }
                };

            let db = match env.d1("DB") {
                Ok(d) => d,
                Err(err) => {
                    log_error(
                        "modal_db_binding_missing",
                        json!({ "error": err.to_string() }),
                    );
                    return Response::from_json(&build_modal_validation_errors(&[(
                        SECRET_TEXT_BLOCK_ID,
                        "Database unavailable. Please try again.",
                    )]));
                }
            };

            if let Err(err) = insert_secret(
                &db,
                NewSecretRow {
                    id_hash: &id_hash,
                    ciphertext: &ciphertext,
                    expires_at,
                    created_at: now,
                    delivery_mode,
                    label: label.as_deref(),
                    created_by_token_id: None,
                    created_by_user_id: Some(&user.id),
                    notify_on_open,
                },
            )
            .await
            {
                log_error(
                    "modal_db_insert_failed",
                    json!({ "error": err.to_string() }),
                );
                return Response::from_json(&build_modal_validation_errors(&[(
                    SECRET_TEXT_BLOCK_ID,
                    "Could not store your secret. Please try again.",
                )]));
            }

            let response_payload = if is_web_link {
                let url = format!(
                    "{}/s#{secret_id}",
                    request_origin(req).trim_end_matches('/')
                );
                build_web_link_ephemeral(
                    &url,
                    label.as_deref(),
                    &id_hash,
                    expires_at,
                    notify_on_open,
                )
            } else {
                build_secret_envelope(
                    &user.id,
                    user.display_name(),
                    label.as_deref(),
                    &secret_id,
                    expires_at,
                )
            };
            let response_url = meta.response_url;
            let bot_token = secrets.bot_token;
            let command = slack_command(env);
            let user_id = user.id;
            ctx.wait_until(async move {
                if let Err(err) = post_response_url(&response_url, &response_payload).await {
                    log_error(
                        "modal_post_envelope_failed",
                        json!({ "error": err.to_string() }),
                    );
                }
                if is_web_link {
                    refresh_app_home(&db, &bot_token, &user_id, &command, None).await;
                }
            });

            Response::empty()
        }
        InteractionPayload::BlockActions {
            team,
            user,
            trigger_id,
            response_url,
            view,
            actions,
        } => {
            if !is_team_allowed(env, &team.id) {
                log_warn("block_actions_team_denied", json!({ "team_id": team.id }));
                return Response::error("Forbidden", 403);
            }

            let Some(action) = actions.into_iter().next() else {
                return Response::empty();
            };

            if action.action_id == ACTION_OPEN_PREFERENCES {
                let Some(trigger_id) = trigger_id.filter(|s| !s.is_empty()) else {
                    return Response::empty();
                };
                let Some(view) = view else {
                    return Response::empty();
                };
                let Some(view_id) = view.id.filter(|s| !s.is_empty()) else {
                    return Response::empty();
                };
                let meta: ModalMetadata = match serde_json::from_str(&view.private_metadata) {
                    Ok(m) => m,
                    Err(_) => return Response::empty(),
                };
                if validate_response_url(&meta.response_url).is_err() {
                    return Response::empty();
                }

                let prefs = match env.d1("DB") {
                    Ok(db) => match get_user_preferences(&db, &user.id).await {
                        Ok(p) => p,
                        Err(err) => {
                            log_warn(
                                "open_prefs_load_failed",
                                json!({ "error": err.to_string() }),
                            );
                            UserPreferences::default()
                        }
                    },
                    Err(_) => UserPreferences::default(),
                };
                let pref_meta = PreferencesModalMetadata {
                    parent_view_id: view_id,
                    parent_response_url: meta.response_url,
                    parent_expiry_rev: meta.expiry_rev,
                    parent_delivery_rev: meta.delivery_rev,
                };
                let modal = build_preferences_modal(&prefs, &pref_meta);
                if let Err(err) = push_modal(&secrets.bot_token, &trigger_id, &modal).await {
                    log_error("push_modal_failed", json!({ "error": err.to_string() }));
                }
                return Response::empty();
            }

            if matches!(
                action.action_id.as_str(),
                ACTION_HOME_PREF_INLINE_MODE | ACTION_HOME_PREF_EXPIRY | ACTION_HOME_PREF_DELIVERY
            ) {
                let Some(selected) = action.selected_option.map(|o| o.value) else {
                    return Response::empty();
                };
                let db = match env.d1("DB") {
                    Ok(d) => d,
                    Err(err) => {
                        log_error(
                            "home_pref_db_binding_missing",
                            json!({ "error": err.to_string() }),
                        );
                        return Response::empty();
                    }
                };
                let mut prefs = match get_user_preferences(&db, &user.id).await {
                    Ok(p) => p,
                    Err(err) => {
                        log_warn("home_pref_load_failed", json!({ "error": err.to_string() }));
                        UserPreferences::default()
                    }
                };
                match action.action_id.as_str() {
                    ACTION_HOME_PREF_INLINE_MODE => {
                        prefs.always_open_modal = selected != INLINE_MODE_INSTANT;
                    }
                    ACTION_HOME_PREF_EXPIRY => {
                        prefs.default_expiry_preset = selected;
                    }
                    ACTION_HOME_PREF_DELIVERY => {
                        prefs.default_delivery = selected;
                    }
                    _ => {}
                }
                let clean = prefs.sanitized();
                if let Err(err) =
                    upsert_user_preferences(&db, &user.id, &clean, now_unix_secs()).await
                {
                    log_error(
                        "home_pref_upsert_failed",
                        json!({ "error": err.to_string() }),
                    );
                    return Response::empty();
                }

                let bot_token = secrets.bot_token;
                let command = slack_command(env);
                let user_id = user.id;
                ctx.wait_until(async move {
                    refresh_app_home(
                        &db,
                        &bot_token,
                        &user_id,
                        &command,
                        Some(":white_check_mark: Preferences saved."),
                    )
                    .await;
                });
                return Response::empty();
            }

            if action.action_id == ACTION_HOME_REVOKE_WEB_SECRET {
                let id_hash = action.value.unwrap_or_default();
                let db = match env.d1("DB") {
                    Ok(d) => d,
                    Err(err) => {
                        log_error(
                            "home_revoke_db_binding_missing",
                            json!({ "error": err.to_string() }),
                        );
                        return Response::empty();
                    }
                };
                let revoked = if !is_valid_id_hash(&id_hash) {
                    false
                } else {
                    match delete_secret_by_user(&db, &id_hash, &user.id).await {
                        Ok(deleted) => deleted,
                        Err(err) => {
                            log_error(
                                "home_revoke_db_delete_failed",
                                json!({ "error": err.to_string() }),
                            );
                            false
                        }
                    }
                };
                let banner = if revoked {
                    ":wastebasket: External link revoked."
                } else {
                    ":question: Link was already opened, revoked, or expired."
                };
                let bot_token = secrets.bot_token;
                let command = slack_command(env);
                let user_id = user.id;
                ctx.wait_until(async move {
                    refresh_app_home(&db, &bot_token, &user_id, &command, Some(banner)).await;
                });
                return Response::empty();
            }

            let selected_preset = match action.action_id.as_str() {
                ACTION_EXPIRY_PRESET_SELECT => action
                    .selected_option
                    .map(|o| normalize_expiry_preset(&o.value)),
                ACTION_EXPIRY_PRESET_4H => Some("4h"),
                ACTION_EXPIRY_PRESET_1D => Some("1d"),
                ACTION_EXPIRY_PRESET_7D => Some("7d"),
                _ => None,
            };
            if let Some(preset_label) = selected_preset {
                let Some(view) = view else {
                    return Response::empty();
                };
                let Some(view_id) = view.id.clone().filter(|s| !s.is_empty()) else {
                    return Response::empty();
                };
                let meta: ModalMetadata = match serde_json::from_str(&view.private_metadata) {
                    Ok(m) => m,
                    Err(_) => return Response::empty(),
                };
                if validate_response_url(&meta.response_url).is_err() {
                    return Response::empty();
                }

                let prefs = match env.d1("DB") {
                    Ok(db) => match get_user_preferences(&db, &user.id).await {
                        Ok(p) => p,
                        Err(err) => {
                            log_warn(
                                "preset_load_prefs_failed",
                                json!({ "error": err.to_string() }),
                            );
                            UserPreferences::default()
                        }
                    },
                    Err(_) => UserPreferences::default(),
                };
                let selected_delivery = view
                    .find_selected_option_by_prefix(DELIVERY_MODE_BLOCK_ID, DELIVERY_MODE_ACTION_ID)
                    .unwrap_or_else(|| DELIVERY_SLACK.to_string());
                let next_rev = meta.expiry_rev.wrapping_add(1);
                let next_expiry =
                    modal_expiry_after(now_unix_secs(), expiry_preset_secs(preset_label));
                let updated_view = build_create_secret_modal(
                    &meta.response_url,
                    next_expiry,
                    None,
                    Some(preset_label),
                    &selected_delivery,
                    &prefs.short_summary(),
                    next_rev,
                    meta.delivery_rev,
                );
                let bot_token = secrets.bot_token;
                let view_hash = view.hash;
                ctx.wait_until(async move {
                    if let Err(err) =
                        update_modal(&bot_token, &view_id, view_hash.as_deref(), &updated_view)
                            .await
                    {
                        log_error("update_modal_failed", json!({ "error": err.to_string() }));
                    }
                });
                return Response::empty();
            }

            let Some(response_url) = response_url else {
                return Response::empty();
            };
            if validate_response_url(&response_url).is_err() {
                return Response::error("Bad Request", 400);
            }

            match action.action_id.as_str() {
                ACTION_READ_SECRET => {
                    let mut followup = match action.value.filter(|s| !s.is_empty()) {
                        None => build_error_ephemeral(
                            ":question: Secret not found",
                            "This secret has already been retrieved or has expired.",
                        ),
                        Some(secret_id) => {
                            let id_hash = hash_secret_id(&secret_id);
                            let now = now_unix_secs();
                            match env.d1("DB") {
                                Err(err) => {
                                    log_error(
                                        "read_db_binding_missing",
                                        json!({ "error": err.to_string() }),
                                    );
                                    build_error_ephemeral(
                                        ":x: Sorry, an error occurred",
                                        "Could not access storage.",
                                    )
                                }
                                Ok(db) => match take_secret_atomic(&db, &id_hash, "slack").await {
                                    Err(err) => {
                                        log_error(
                                            "read_db_delete_failed",
                                            json!({ "error": err.to_string() }),
                                        );
                                        build_error_ephemeral(
                                            ":x: Sorry, an error occurred",
                                            "An error occurred attempting to retrieve the secret.",
                                        )
                                    }
                                    Ok(None) => build_error_ephemeral(
                                        ":question: Secret not found",
                                        "This secret has already been retrieved or has expired.",
                                    ),
                                    Ok(Some(row)) if row.expires_at <= now => {
                                        build_error_ephemeral(
                                            ":hourglass: Secret expired",
                                            "This secret has expired and was deleted.",
                                        )
                                    }
                                    Ok(Some(row)) => {
                                        match decrypt_v1(
                                            &row.ciphertext,
                                            &secret_id,
                                            &secrets.encryption_key,
                                        ) {
                                            Ok(plaintext) => {
                                                build_revealed_secret_ephemeral(&plaintext)
                                            }
                                            Err(err) => {
                                                log_error(
                                                    "read_decrypt_failed",
                                                    json!({ "error": err.to_string() }),
                                                );
                                                build_error_ephemeral(
                                                    ":x: Sorry, an error occurred",
                                                    "Could not decrypt this secret.",
                                                )
                                            }
                                        }
                                    }
                                },
                            }
                        }
                    };

                    // Never overwrite the public channel envelope with a private reveal or error.
                    followup["replace_original"] = json!(false);

                    ctx.wait_until(async move {
                        if let Err(err) = post_response_url(&response_url, &followup).await {
                            log_error(
                                "read_post_reveal_failed",
                                json!({ "error": err.to_string() }),
                            );
                        }
                        if let Err(err) =
                            post_response_url(&response_url, &build_delete_original()).await
                        {
                            log_error(
                                "read_delete_original_failed",
                                json!({ "error": err.to_string() }),
                            );
                        }
                    });

                    Response::empty()
                }
                ACTION_REVOKE_SECRET => {
                    let id_hash = action.value.unwrap_or_default();
                    let revoked = if !is_valid_id_hash(&id_hash) {
                        false
                    } else {
                        match env.d1("DB") {
                            Err(err) => {
                                log_error(
                                    "revoke_db_binding_missing",
                                    json!({ "error": err.to_string() }),
                                );
                                false
                            }
                            Ok(db) => match delete_secret_by_user(&db, &id_hash, &user.id).await {
                                Ok(deleted) => deleted,
                                Err(err) => {
                                    log_error(
                                        "revoke_db_delete_failed",
                                        json!({ "error": err.to_string() }),
                                    );
                                    false
                                }
                            },
                        }
                    };
                    let payload = build_revoked_ephemeral(revoked);
                    ctx.wait_until(async move {
                        if let Err(err) = post_response_url(&response_url, &payload).await {
                            log_error(
                                "revoke_ephemeral_update_failed",
                                json!({ "error": err.to_string() }),
                            );
                        }
                    });
                    Response::empty()
                }
                ACTION_DELETE_EPHEMERAL => {
                    ctx.wait_until(async move {
                        if let Err(err) =
                            post_response_url(&response_url, &build_delete_original()).await
                        {
                            log_error(
                                "delete_ephemeral_failed",
                                json!({ "error": err.to_string() }),
                            );
                        }
                    });
                    Response::empty()
                }
                _ => Response::empty(),
            }
        }
    }
}

async fn authenticate_api_request(
    req: &Request,
    env: &Env,
    ctx: &Context,
    now: i64,
) -> std::result::Result<ActiveApiToken, Result<Response>> {
    let auth_header = req.headers().get("authorization").ok().flatten();
    let Some(raw_token) = extract_bearer_token(auth_header.as_deref()) else {
        log_warn("api_missing_or_malformed_bearer", json!({}));
        return Err(json_status(
            401,
            &json!({ "ok": false, "error": "unauthorized" }),
        ));
    };

    let db = match env.d1("DB") {
        Ok(d) => d,
        Err(err) => {
            log_error(
                "api_db_binding_missing",
                json!({ "error": err.to_string() }),
            );
            return Err(json_status(
                503,
                &json!({ "ok": false, "error": "database_unavailable" }),
            ));
        }
    };

    let token_hash = hash_api_token(raw_token);
    let token = match find_active_api_token(&db, &token_hash).await {
        Ok(Some(t)) => t,
        Ok(None) => {
            log_warn("api_invalid_or_revoked_token", json!({}));
            return Err(json_status(
                401,
                &json!({ "ok": false, "error": "unauthorized" }),
            ));
        }
        Err(err) => {
            log_error(
                "api_token_lookup_failed",
                json!({ "error": err.to_string() }),
            );
            return Err(json_status(
                503,
                &json!({ "ok": false, "error": "database_unavailable" }),
            ));
        }
    };

    if let Ok(touch_db) = env.d1("DB") {
        let tid = token.token_id.clone();
        ctx.wait_until(async move {
            if let Err(err) = touch_api_token_last_used(&touch_db, &tid, now).await {
                log_warn(
                    "api_token_touch_failed",
                    json!({ "token_id": tid, "error": err.to_string() }),
                );
            }
        });
    }

    Ok(token)
}

fn map_slack_api_error(err: &SlackApiError) -> Result<Response> {
    if err.code == "missing_scope" {
        return json_status(
            403,
            &json!({
                "ok": false,
                "error": "slack_missing_scope",
                "needed_scope": err.needed_scope,
                "message": "Slack bot token is missing a required scope. Add chat:write, im:write, and users:read.email under OAuth & Permissions, reinstall to your workspace, and update SLACK_BOT_TOKEN if rotated.",
            }),
        );
    }

    match err.code.as_str() {
        "users_not_found" | "user_not_found" | "channel_not_found" => json_status(
            404,
            &json!({
                "ok": false,
                "error": "slack_target_not_found",
                "slack_error": err.code,
            }),
        ),
        "not_in_channel" => json_status(
            422,
            &json!({
                "ok": false,
                "error": "slack_delivery_rejected",
                "slack_error": err.code,
                "message": "Invite the Secret Message bot to that channel before posting to it via the API.",
            }),
        ),
        "is_archived" | "cannot_dm_bot" | "user_is_bot" | "cannot_find_channel" => json_status(
            422,
            &json!({
                "ok": false,
                "error": "slack_delivery_rejected",
                "slack_error": err.code,
            }),
        ),
        _ => json_status(
            502,
            &json!({
                "ok": false,
                "error": "slack_api_error",
                "slack_error": err.code,
            }),
        ),
    }
}

async fn handle_api_create_secret(req: &mut Request, env: &Env, ctx: &Context) -> Result<Response> {
    let secrets = match load_secrets(env) {
        Ok(s) => s,
        Err(missing) => {
            log_warn("api_unconfigured", json!({ "missing": missing }));
            return json_status(
                503,
                &json!({
                    "ok": false,
                    "error": "worker_unconfigured",
                    "missing_secrets": missing,
                }),
            );
        }
    };

    let now = now_unix_secs();
    let token = match authenticate_api_request(req, env, ctx, now).await {
        Ok(t) => t,
        Err(resp) => return resp,
    };

    let raw_body = match read_body_capped(req, MAX_API_BODY_BYTES).await {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => {
            return json_status(413, &json!({ "ok": false, "error": "payload_too_large" }));
        }
        Err(BodyReadError::ReadFailed) => {
            return json_status(400, &json!({ "ok": false, "error": "bad_request" }));
        }
    };

    let parsed_req: CreateSecretRequest = match serde_json::from_slice(&raw_body) {
        Ok(r) => r,
        Err(_) => {
            return json_status(
                400,
                &json!({
                    "ok": false,
                    "error": "invalid_json",
                    "message": "Request body must be valid JSON containing 'secret' and one target.",
                }),
            );
        }
    };

    let validated = match validate_create_secret_request(parsed_req, now) {
        Ok(v) => v,
        Err(err) => {
            return json_status(
                400,
                &json!({
                    "ok": false,
                    "error": err.code(),
                    "message": err.to_string(),
                }),
            );
        }
    };

    let target_channel = match validated.target {
        DeliveryTarget::WebLink => {
            let (secret_id, id_hash, ciphertext) =
                match store_secret_params(&validated.secret, &secrets.encryption_key) {
                    Ok(v) => v,
                    Err(reason) => {
                        log_error(
                            "api_encrypt_failed",
                            json!({ "token_id": token.token_id, "reason": reason }),
                        );
                        return json_status(
                            500,
                            &json!({ "ok": false, "error": "encrypt_failed" }),
                        );
                    }
                };

            let db = match env.d1("DB") {
                Ok(d) => d,
                Err(err) => {
                    log_error(
                        "api_db_binding_missing",
                        json!({ "error": err.to_string() }),
                    );
                    return json_status(
                        503,
                        &json!({ "ok": false, "error": "database_unavailable" }),
                    );
                }
            };

            if let Err(err) = insert_secret(
                &db,
                NewSecretRow {
                    id_hash: &id_hash,
                    ciphertext: &ciphertext,
                    expires_at: validated.expires_at,
                    created_at: now,
                    delivery_mode: "web",
                    label: validated.label.as_deref(),
                    created_by_token_id: Some(&token.token_id),
                    created_by_user_id: None,
                    notify_on_open: false,
                },
            )
            .await
            {
                log_error(
                    "api_db_insert_failed",
                    json!({ "token_id": token.token_id, "error": err.to_string() }),
                );
                return json_status(500, &json!({ "ok": false, "error": "storage_failed" }));
            }

            let url = format!(
                "{}/s#{secret_id}",
                request_origin(req).trim_end_matches('/')
            );
            return no_store_json_status(
                201,
                &json!({
                    "ok": true,
                    "id_hash": id_hash,
                    "url": url,
                    "expires_at": validated.expires_at,
                }),
            );
        }
        DeliveryTarget::Channel(channel_id) => channel_id,
        DeliveryTarget::User(user_id) => {
            match open_dm_channel(&secrets.bot_token, &user_id).await {
                Ok(dm_id) => dm_id,
                Err(err) => {
                    log_error(
                        "api_open_dm_failed",
                        json!({ "token_id": token.token_id, "error": err.to_string() }),
                    );
                    return map_slack_api_error(&err);
                }
            }
        }
        DeliveryTarget::Email(email) => {
            let user_id = match lookup_user_by_email(&secrets.bot_token, &email).await {
                Ok(uid) => uid,
                Err(err) => {
                    log_error(
                        "api_lookup_email_failed",
                        json!({ "token_id": token.token_id, "error": err.to_string() }),
                    );
                    return map_slack_api_error(&err);
                }
            };
            match open_dm_channel(&secrets.bot_token, &user_id).await {
                Ok(dm_id) => dm_id,
                Err(err) => {
                    log_error(
                        "api_open_dm_failed",
                        json!({ "token_id": token.token_id, "error": err.to_string() }),
                    );
                    return map_slack_api_error(&err);
                }
            }
        }
    };

    let (secret_id, id_hash, ciphertext) =
        match store_secret_params(&validated.secret, &secrets.encryption_key) {
            Ok(v) => v,
            Err(reason) => {
                log_error(
                    "api_encrypt_failed",
                    json!({ "token_id": token.token_id, "reason": reason }),
                );
                return json_status(500, &json!({ "ok": false, "error": "encrypt_failed" }));
            }
        };

    let db = match env.d1("DB") {
        Ok(d) => d,
        Err(err) => {
            log_error(
                "api_db_binding_missing",
                json!({ "error": err.to_string() }),
            );
            return json_status(
                503,
                &json!({ "ok": false, "error": "database_unavailable" }),
            );
        }
    };

    if let Err(err) = insert_secret(
        &db,
        NewSecretRow {
            id_hash: &id_hash,
            ciphertext: &ciphertext,
            expires_at: validated.expires_at,
            created_at: now,
            delivery_mode: "slack",
            label: validated.label.as_deref(),
            created_by_token_id: Some(&token.token_id),
            created_by_user_id: None,
            notify_on_open: false,
        },
    )
    .await
    {
        log_error(
            "api_db_insert_failed",
            json!({ "token_id": token.token_id, "error": err.to_string() }),
        );
        return json_status(500, &json!({ "ok": false, "error": "storage_failed" }));
    }

    let message = build_api_secret_chat_message(
        &target_channel,
        &token.name,
        validated.label.as_deref(),
        &secret_id,
        validated.expires_at,
    );

    match post_chat_message(&secrets.bot_token, &message).await {
        Ok((posted_channel, ts)) => json_status(
            201,
            &json!({
                "ok": true,
                "id_hash": id_hash,
                "channel": posted_channel,
                "ts": ts,
                "expires_at": validated.expires_at,
            }),
        ),
        Err(err) => {
            log_error(
                "api_post_message_failed",
                json!({ "token_id": token.token_id, "error": err.to_string() }),
            );
            let _ = delete_secret_unconditional(&db, &id_hash).await;
            map_slack_api_error(&err)
        }
    }
}

async fn handle_api_revoke_secret(
    req: &Request,
    env: &Env,
    ctx: &Context,
    id_hash: &str,
) -> Result<Response> {
    let now = now_unix_secs();
    let token = match authenticate_api_request(req, env, ctx, now).await {
        Ok(t) => t,
        Err(resp) => return resp,
    };

    if !is_valid_id_hash(id_hash) {
        return json_status(
            400,
            &json!({
                "ok": false,
                "error": "invalid_id_hash",
                "message": "Expected a 64-character hex SHA-256 id_hash.",
            }),
        );
    }

    let db = match env.d1("DB") {
        Ok(d) => d,
        Err(err) => {
            log_error(
                "api_db_binding_missing",
                json!({ "error": err.to_string() }),
            );
            return json_status(
                503,
                &json!({ "ok": false, "error": "database_unavailable" }),
            );
        }
    };

    match delete_secret_by_owner(&db, id_hash, &token.token_id).await {
        Ok(true) => json_status(
            200,
            &json!({
                "ok": true,
                "revoked": true,
                "id_hash": id_hash,
            }),
        ),
        Ok(false) => json_status(
            404,
            &json!({
                "ok": false,
                "error": "secret_not_found",
            }),
        ),
        Err(err) => {
            log_error(
                "api_db_revoke_failed",
                json!({ "token_id": token.token_id, "error": err.to_string() }),
            );
            json_status(500, &json!({ "ok": false, "error": "storage_failed" }))
        }
    }
}

async fn handle_web_reveal_page() -> Result<Response> {
    let nonce_bytes = match random_bytes::<16>() {
        Ok(b) => b,
        Err(_) => return Response::error("Internal Server Error", 500),
    };
    let nonce = hex_encode_16(nonce_bytes);
    web_reveal_html_page(render_web_reveal_page(&nonce, APP_VERSION), &nonce)
}

async fn handle_web_secret_status(env: &Env, id_hash: &str) -> Result<Response> {
    if !is_valid_id_hash(id_hash) {
        return no_store_json_status(400, &json!({ "ok": false, "error": "invalid_id_hash" }));
    }
    let db = match env.d1("DB") {
        Ok(d) => d,
        Err(err) => {
            log_error(
                "web_status_db_binding_missing",
                json!({ "error": err.to_string() }),
            );
            return no_store_json_status(
                503,
                &json!({ "ok": false, "error": "database_unavailable" }),
            );
        }
    };
    let now = now_unix_secs();
    match get_web_secret_status(&db, id_hash).await {
        Ok(Some(row)) if row.expires_at > now => no_store_json_status(
            200,
            &json!({
                "ok": true,
                "available": true,
                "expires_at": row.expires_at,
                "label": row.label,
            }),
        ),
        Ok(_) => no_store_json_status(404, &json!({ "ok": false, "available": false })),
        Err(err) => {
            log_error(
                "web_status_query_failed",
                json!({ "error": err.to_string() }),
            );
            no_store_json_status(500, &json!({ "ok": false, "error": "storage_failed" }))
        }
    }
}

async fn handle_web_secret_reveal(req: &mut Request, env: &Env, ctx: &Context) -> Result<Response> {
    let secrets = match load_secrets(env) {
        Ok(s) => s,
        Err(missing) => {
            log_warn("web_reveal_unconfigured", json!({ "missing": missing }));
            return no_store_json_status(
                503,
                &json!({
                    "ok": false,
                    "error": "worker_unconfigured",
                }),
            );
        }
    };

    let raw_body = match read_body_capped(req, MAX_API_BODY_BYTES).await {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => {
            return no_store_json_status(
                413,
                &json!({ "ok": false, "error": "payload_too_large" }),
            );
        }
        Err(BodyReadError::ReadFailed) => {
            return no_store_json_status(400, &json!({ "ok": false, "error": "bad_request" }));
        }
    };

    #[derive(serde::Deserialize)]
    struct RevealRequest {
        secret_id: String,
    }

    let parsed: RevealRequest = match serde_json::from_slice(&raw_body) {
        Ok(r) => r,
        Err(_) => {
            return no_store_json_status(400, &json!({ "ok": false, "error": "invalid_json" }));
        }
    };
    let secret_id = parsed.secret_id.trim();
    if !is_valid_secret_id(secret_id) {
        return no_store_json_status(400, &json!({ "ok": false, "error": "invalid_secret_id" }));
    }

    let db = match env.d1("DB") {
        Ok(d) => d,
        Err(err) => {
            log_error(
                "web_reveal_db_binding_missing",
                json!({ "error": err.to_string() }),
            );
            return no_store_json_status(
                503,
                &json!({ "ok": false, "error": "database_unavailable" }),
            );
        }
    };

    let id_hash = hash_secret_id(secret_id);
    let now = now_unix_secs();

    let row = match take_secret_atomic(&db, &id_hash, "web").await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return no_store_json_status(404, &json!({ "ok": false, "error": "secret_not_found" }));
        }
        Err(err) => {
            log_error(
                "web_reveal_db_delete_failed",
                json!({ "error": err.to_string() }),
            );
            return no_store_json_status(500, &json!({ "ok": false, "error": "storage_failed" }));
        }
    };

    if row.expires_at <= now {
        return no_store_json_status(404, &json!({ "ok": false, "error": "secret_expired" }));
    }

    let plaintext = match decrypt_v1(&row.ciphertext, secret_id, &secrets.encryption_key) {
        Ok(p) => p,
        Err(err) => {
            log_error(
                "web_reveal_decrypt_failed",
                json!({ "error": err.to_string() }),
            );
            return no_store_json_status(500, &json!({ "ok": false, "error": "decrypt_failed" }));
        }
    };

    if row.notify_on_open != 0 {
        if let Some(uid) = row.created_by_user_id.filter(|s| !s.is_empty()) {
            let bot_token = secrets.bot_token;
            let notif_label = row.label.clone();
            ctx.wait_until(async move {
                match open_dm_channel(&bot_token, &uid).await {
                    Ok(dm_id) => {
                        let msg =
                            build_web_opened_notification(&dm_id, notif_label.as_deref(), now);
                        if let Err(err) = post_chat_message(&bot_token, &msg).await {
                            log_warn(
                                "web_open_notify_post_failed",
                                json!({ "error": err.to_string() }),
                            );
                        }
                    }
                    Err(err) => {
                        log_warn(
                            "web_open_notify_dm_failed",
                            json!({ "error": err.to_string() }),
                        );
                    }
                }
            });
        }
    }

    no_store_json_status(
        200,
        &json!({
            "ok": true,
            "secret": plaintext,
            "label": row.label,
        }),
    )
}
