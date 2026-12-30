mod config;
mod db;
mod handlers;
mod html;
mod slack_http;

use worker::{event, Context, Env, Request, Response, Result, ScheduleContext, ScheduledEvent};

#[event(fetch)]
pub async fn fetch(req: Request, env: Env, ctx: Context) -> Result<Response> {
    handlers::handle_fetch(req, env, ctx).await
}

#[event(scheduled)]
pub async fn scheduled(event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    let now = config::now_unix_secs();
    match env.d1("DB") {
        Ok(database) => match db::purge_expired(&database, now).await {
            Ok(deleted) => config::log_info(
                "cron_purge_expired",
                serde_json::json!({
                    "cron": event.cron(),
                    "deleted": deleted,
                }),
            ),
            Err(err) => config::log_error(
                "cron_purge_failed",
                serde_json::json!({
                    "cron": event.cron(),
                    "error": err.to_string(),
                }),
            ),
        },
        Err(err) => config::log_error(
            "cron_db_binding_missing",
            serde_json::json!({
                "cron": event.cron(),
                "error": err.to_string(),
            }),
        ),
    }
}
