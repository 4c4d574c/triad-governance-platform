mod accounts;
mod applications;
mod appointments;
mod audit_policy;
mod capabilities;
mod governance;
mod identity;
mod identity_sources;
mod level;
mod menus;
mod mode;
mod operations;
mod policies;
mod recovery;
mod roles;
mod view;
mod workbench;

use std::{collections::HashMap, env, num::NonZeroU32, sync::Arc};

use axum::{
    Form, Router,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, Uri, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    hmac, pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use serde::Deserialize;
use serde_json::json;
use sqlx::{PgPool, Postgres, Transaction};
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::store::{
    Bootstrap, DeactivateError, DisableOutcome, Mode, PasswordDigest, audit,
    bootstrap_with_accounts, check_slug, check_text, credential_digest, disable_person_in_tx,
    insert_organization, insert_person, password_digest, set_account_password,
};

const COOKIE: &str = "__Host-triad_session";
const CSRF_CONTEXT: &[u8] = b"triad-console-form";
const ITERATIONS: NonZeroU32 = NonZeroU32::new(600_000).unwrap();

#[derive(Clone)]
pub(super) struct Console {
    pool: PgPool,
    origin: String,
    setup_tag: Option<hmac::Tag>,
    hash_slots: Arc<Semaphore>,
    totp_key: Option<Arc<ring::aead::LessSafeKey>>,
}

#[derive(Clone)]
pub(super) struct Pager {
    pub prev: Option<String>,
    pub next: Option<String>,
}

/// Builds previous/next links while preserving filters. Page numbers are
/// one-based; an out-of-range page simply yields an empty list.
pub(super) fn pager(base: &str, page: i64, has_next: bool, filters: &[(&str, &str)]) -> Pager {
    let page = page.max(1);
    let href = |target: i64| {
        let mut url = reqwest::Url::parse(&format!("http://localhost{base}"))
            .expect("console pager base path is valid");
        {
            let mut pairs = url.query_pairs_mut();
            for (key, value) in filters {
                if !value.is_empty() {
                    pairs.append_pair(key, value);
                }
            }
            pairs.append_pair("page", &target.to_string());
        }
        let query = url.query().map(|q| format!("?{q}")).unwrap_or_default();
        format!("{}{query}", url.path())
    };
    Pager {
        prev: (page > 1).then(|| href(page - 1)),
        next: has_next.then(|| href(page + 1)),
    }
}

pub fn router_from_env(pool: PgPool) -> Result<Router, Box<dyn std::error::Error>> {
    let Ok(origin) = env::var("TRIAD_CONSOLE_ORIGIN") else {
        return Ok(Router::new());
    };
    let setup_token = env::var("TRIAD_CONSOLE_SETUP_TOKEN")
        .ok()
        .filter(|value| !value.is_empty());
    let totp_key = env::var("TRIAD_TOTP_KEY")
        .ok()
        .map(|raw| {
            crate::totp::key_from_base64(&raw)
                .map(Arc::new)
                .map_err(|message| std::io::Error::new(std::io::ErrorKind::InvalidInput, message))
        })
        .transpose()?;
    router_with_key(pool, &origin, setup_token.as_deref(), totp_key)
}

pub fn router_with_config(
    pool: PgPool,
    origin: &str,
    setup_token: Option<&str>,
) -> Result<Router, Box<dyn std::error::Error>> {
    router_with_key(pool, origin, setup_token, None)
}

fn router_with_key(
    pool: PgPool,
    origin: &str,
    setup_token: Option<&str>,
    totp_key: Option<Arc<ring::aead::LessSafeKey>>,
) -> Result<Router, Box<dyn std::error::Error>> {
    let url = reqwest::Url::parse(origin)?;
    let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if url.origin().ascii_serialization() != origin
        || (url.scheme() != "https" && !(url.scheme() == "http" && loopback))
    {
        return Err(
            "TRIAD_CONSOLE_ORIGIN must be an HTTPS origin or an HTTP loopback origin".into(),
        );
    }
    let setup_tag = setup_token
        .map(|token| {
            if !(32..=256).contains(&token.len()) {
                return Err("invalid console setup token length");
            }
            Ok(hmac::sign(&setup_mac(), token.as_bytes()))
        })
        .transpose()?;
    Ok(router(Console {
        pool,
        origin: origin.to_owned(),
        setup_tag,
        hash_slots: Arc::new(Semaphore::new(2)),
        totp_key,
    }))
}

fn router(state: Console) -> Router {
    Router::new()
        .route("/console", get(home))
        .route("/console/workbench", get(workbench::page))
        .route("/console/setup", get(setup_page).post(setup))
        .route("/console/login", get(login_page).post(login))
        .route("/console/logout", post(logout))
        .route("/login", get(identity::login_page).post(identity::login))
        .route("/logout", post(identity::logout))
        .route("/account", get(identity::account))
        .route(
            "/account/password",
            get(identity::password_page).post(identity::password_change),
        )
        .route("/console/people", get(people).post(create_person))
        .route("/console/organizations", post(create_organization))
        .route("/console/people/{id}/disable", post(disable_person))
        .route(
            "/console/people/{id}/organization",
            post(change_person_organization),
        )
        .route(
            "/console/people/{id}/login-password",
            post(accounts::set_login_password),
        )
        .route(
            "/console/people/accounts/import",
            post(accounts::import_accounts),
        )
        .route(
            "/console/applications",
            get(applications::page).post(applications::register),
        )
        .route(
            "/console/applications/{id}/disable",
            post(applications::disable),
        )
        .route(
            "/console/applications/{id}/enable",
            post(applications::enable),
        )
        .route(
            "/console/applications/{id}/rotate",
            post(applications::rotate),
        )
        .route(
            "/console/applications/key-rotate",
            post(applications::rotate_key),
        )
        .route(
            "/console/applications/service-actions",
            post(applications::grant_service_action),
        )
        .route(
            "/console/applications/service-actions/revoke",
            post(applications::revoke_service_action),
        )
        .route(
            "/console/applications/redirects",
            post(applications::add_redirect),
        )
        .route(
            "/console/applications/redirects/remove",
            post(applications::remove_redirect),
        )
        .route("/console/sso/authorize", get(sso_authorize))
        .route("/console/identities", post(applications::bind_identity))
        .route(
            "/console/authorizations",
            get(governance::authorizations_page).post(governance::submit_authorization),
        )
        .route(
            "/console/authorizations/{id}/revoke",
            post(governance::revoke_authorization),
        )
        .route("/console/approvals", get(governance::approvals_page))
        .route(
            "/console/approvals/{id}/approve",
            post(governance::approve_request),
        )
        .route(
            "/console/approvals/{id}/reject",
            post(governance::reject_request),
        )
        .route(
            "/console/approvals/{id}/withdraw",
            post(governance::withdraw_request),
        )
        .route(
            "/console/approvals/{id}/retry",
            post(governance::retry_request),
        )
        .route(
            "/console/appointments",
            get(appointments::page).post(appointments::submit),
        )
        .route(
            "/console/appointments/scoped",
            post(appointments::submit_scoped),
        )
        .route(
            "/console/appointments/{id}/revoke-request",
            post(appointments::submit_revoke),
        )
        .route(
            "/console/appointments/{id}/approve",
            post(appointments::approve),
        )
        .route(
            "/console/appointments/{id}/reject",
            post(appointments::reject),
        )
        .route(
            "/console/appointments/{id}/withdraw",
            post(appointments::withdraw),
        )
        .route("/console/mode", post(mode::submit))
        .route("/console/mode/{id}/approve", post(mode::approve))
        .route("/console/mode/{id}/reject", post(mode::reject))
        .route("/console/mode/{id}/withdraw", post(mode::withdraw))
        .route("/console/levels", post(level::submit))
        .route("/console/levels/{id}/approve", post(level::approve))
        .route("/console/levels/{id}/reject", post(level::reject))
        .route("/console/levels/{id}/withdraw", post(level::withdraw))
        .route("/console/menus", get(menus::page))
        .route("/console/menus/items", post(menus::save_item))
        .route("/console/menus/items/delete", post(menus::delete_item))
        .route("/console/menus/publish", post(menus::submit_publish))
        .route("/console/menus/{id}/approve", post(menus::approve))
        .route("/console/menus/{id}/reject", post(menus::reject))
        .route("/console/menus/{id}/withdraw", post(menus::withdraw))
        .route("/console/policies", get(policies::page))
        .route("/console/policies/rules", post(policies::save_rule))
        .route(
            "/console/policies/rules/delete",
            post(policies::delete_rule),
        )
        .route("/console/policies/publish", post(policies::submit_publish))
        .route("/console/policies/{id}/approve", post(policies::approve))
        .route("/console/policies/{id}/reject", post(policies::reject))
        .route("/console/policies/{id}/withdraw", post(policies::withdraw))
        .route("/console/capabilities", get(capabilities::page))
        .route("/console/capabilities/publish", post(capabilities::publish))
        .route("/console/operations", get(operations::page))
        .route(
            "/console/audit-policy",
            get(audit_policy::page).post(audit_policy::save),
        )
        .route("/console/audit-policy/delete", post(audit_policy::delete))
        .route(
            "/console/audit-policy/retention",
            post(audit_policy::set_retention),
        )
        .route(
            "/console/identity-sources",
            get(identity_sources::page).post(identity_sources::create),
        )
        .route(
            "/console/identity-sources/{id}/disable",
            post(identity_sources::disable),
        )
        .route(
            "/console/identity-sources/{id}/rotate-token",
            post(identity_sources::rotate_token),
        )
        .route(
            "/console/external-identities/rebind",
            post(identity_sources::rebind),
        )
        .route("/console/people/merge", post(identity_sources::merge))
        .route("/recovery", get(recovery::page))
        .route("/recovery/requests", post(recovery::create_request))
        .route("/recovery/confirm", post(recovery::confirm))
        .route("/console/recovery/credentials", post(recovery::rotate))
        .route("/console/recovery-rotation", get(recovery::rotation_page))
        .route(
            "/console/recovery-rotation/{id}/approve",
            post(recovery::approve_rotation),
        )
        .route(
            "/console/recovery-rotation/{id}/reject",
            post(recovery::reject_rotation),
        )
        .route(
            "/console/recovery-rotation/{id}/withdraw",
            post(recovery::withdraw_rotation),
        )
        .route("/console/mfa", get(mfa_page))
        .route("/console/mfa/begin", post(mfa_begin))
        .route("/console/mfa/confirm", post(mfa_confirm))
        .route("/console/mfa/disable", post(mfa_disable))
        .route("/console/mfa/verify", post(mfa_verify))
        .route("/console/roles", get(roles::page))
        .route("/console/roles/groups", post(roles::create_group))
        .route("/console/roles/members", post(roles::add_member))
        .route("/console/roles/members/remove", post(roles::remove_member))
        .route("/console/roles/business", post(roles::create_role))
        .route("/console/roles/rules", post(roles::add_rule))
        .route("/console/roles/rules/{id}/delete", post(roles::delete_rule))
        .route("/console/roles/scopes", post(roles::open_scope))
        .route("/console/roles/scopes/close", post(roles::close_scope))
        .route("/console/roles/grants", post(roles::submit_grant))
        .route(
            "/console/roles/grants/{id}/approve",
            post(roles::approve_grant),
        )
        .route(
            "/console/roles/grants/{id}/reject",
            post(roles::reject_grant),
        )
        .route(
            "/console/roles/grants/{id}/withdraw",
            post(roles::withdraw_grant),
        )
        .route(
            "/console/roles/grants/{id}/revoke",
            post(roles::revoke_grant),
        )
        .route(
            "/console/operations/{id}/approve",
            post(operations::approve),
        )
        .route("/console/operations/{id}/reject", post(operations::reject))
        .route("/console/audit", get(governance::audit_page))
        .route("/console/audit/export", get(governance::audit_export))
        .route(
            "/console/console.css",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
                    include_str!("console/console.css"),
                )
            }),
        )
        .route(
            "/console/console.js",
            get(|| async {
                (
                    [(
                        header::CONTENT_TYPE,
                        "application/javascript; charset=utf-8",
                    )],
                    include_str!("console/console.js"),
                )
            }),
        )
        .layer(DefaultBodyLimit::max(262_144))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_recent_mfa,
        ))
        .layer(middleware::from_fn(protect_requests))
        .with_state(state)
}

/// Sensitive console writes require a recent multi-factor verification when the
/// account has the factor enabled.
async fn require_recent_mfa(
    State(state): State<Console>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    if request.method() != axum::http::Method::POST {
        return next.run(request).await;
    }
    let path = request.uri().path().to_owned();
    if matches!(
        path.as_str(),
        "/console/login"
            | "/console/setup"
            | "/console/logout"
            | "/login"
            | "/logout"
            | "/account/password"
    ) || path.starts_with("/console/mfa")
    {
        return next.run(request).await;
    }
    // The connection is released before the handler runs. A database failure
    // must close the sensitive write rather than silently skipping the gate.
    let challenge = {
        let mut tx = match state.pool.begin().await {
            Ok(tx) => tx,
            Err(_) => return WebError::Unavailable.into_response(),
        };
        let session = match current_session(&mut tx, request.headers()).await {
            Ok(session) => session,
            Err(WebError::LoginRequired) => return next.run(request).await,
            Err(_) => return WebError::Unavailable.into_response(),
        };
        let state_row = match sqlx::query_as::<_, (bool, bool)>(
            "SELECT c.totp_enabled,
                    coalesce(s.mfa_verified_at > clock_timestamp() - interval '15 minutes', false)
             FROM console_session s JOIN console_account c ON c.person_id = s.person_id
             WHERE s.token_digest = $1",
        )
        .bind(credential_digest(&session.token).as_ref())
        .fetch_optional(&mut *tx)
        .await
        {
            Ok(row) => row,
            Err(_) => return WebError::Unavailable.into_response(),
        };
        let Some((enabled, recent)) = state_row else {
            return WebError::Unavailable.into_response();
        };
        if !enabled || recent {
            None
        } else {
            Some(view::mfa_required(&session.csrf(), &path))
        }
    };
    match challenge {
        Some(body) => (StatusCode::FORBIDDEN, Html(body)).into_response(),
        None => next.run(request).await,
    }
}

async fn mfa_locked(tx: &mut Transaction<'_, Postgres>, person_id: Uuid) -> Result<bool, WebError> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT coalesce(mfa_locked_until > clock_timestamp(), false)
         FROM console_account WHERE person_id = $1",
    )
    .bind(person_id)
    .fetch_optional(&mut **tx)
    .await?
    .unwrap_or(false))
}

async fn record_mfa_failure(
    tx: &mut Transaction<'_, Postgres>,
    person_id: Uuid,
) -> Result<bool, WebError> {
    Ok(sqlx::query_scalar::<_, bool>(
        "UPDATE console_account
         SET mfa_failed_attempts = mfa_failed_attempts + 1,
             mfa_locked_until = CASE
                 WHEN mfa_failed_attempts + 1 >= 5
                 THEN clock_timestamp() + interval '5 minutes'
                 ELSE mfa_locked_until
             END
         WHERE person_id = $1
         RETURNING coalesce(mfa_locked_until > clock_timestamp(), false)",
    )
    .bind(person_id)
    .fetch_one(&mut **tx)
    .await?)
}

async fn mfa_verify(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<MfaVerifyForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    let session = current_session(&mut tx, &headers).await?;
    session.verify_csrf(&input.csrf)?;
    if mfa_locked(&mut tx, session.person_id).await? {
        return Err(WebError::Input(
            StatusCode::TOO_MANY_REQUESTS,
            "验证码尝试次数过多，请 5 分钟后再试。",
        ));
    }
    let (secret, enabled) =
        mfa_state(&mut tx, session.person_id, state.totp_key.as_deref()).await?;
    let Some(secret) = secret.filter(|_| enabled) else {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "当前账号未启用多因素认证。",
        ));
    };
    let Some(step) = crate::totp::verify_step(&secret, &input.code, now_unix()?) else {
        record_mfa_failure(&mut tx, session.person_id).await?;
        tx.commit().await?;
        return Err(WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "验证码不正确，请核对时间后重试。",
        ));
    };
    let accepted = sqlx::query(
        "UPDATE console_account
         SET mfa_failed_attempts = 0, mfa_locked_until = NULL, totp_last_step = $2
         WHERE person_id = $1 AND (totp_last_step IS NULL OR totp_last_step < $2)",
    )
    .bind(session.person_id)
    .bind(step as i64)
    .execute(&mut *tx)
    .await?;
    if accepted.rows_affected() == 0 {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该验证码已使用，请等待下一个验证码。",
        ));
    }
    sqlx::query(
        "UPDATE console_session SET mfa_verified_at = clock_timestamp() WHERE token_digest = $1",
    )
    .bind(credential_digest(&session.token).as_ref())
    .execute(&mut *tx)
    .await?;
    let version = lock_installation(&mut tx).await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "console.mfa_reverified",
        &session.person_id.to_string(),
        version,
        json!({"role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    let target = input.return_to.trim();
    let safe = target.starts_with("/console")
        && !target.contains("//")
        && !target.contains(':')
        && !target.contains('\\');
    Ok(Redirect::to(if safe { target } else { "/console" }))
}

#[derive(Deserialize)]
struct MfaVerifyForm {
    csrf: String,
    code: String,
    #[serde(default)]
    return_to: String,
}

async fn protect_requests(request: axum::extract::Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    for (name, value) in [
        ("cache-control", "no-store"),
        (
            "content-security-policy",
            "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        ),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "same-origin"),
    ] {
        response
            .headers_mut()
            .insert(name, HeaderValue::from_static(value));
    }
    response
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Role {
    #[serde(rename = "system_admin")]
    System,
    #[serde(rename = "security_admin")]
    Security,
    #[serde(rename = "audit_admin")]
    Audit,
}

impl Role {
    pub(super) fn code(self) -> &'static str {
        match self {
            Self::System => "system_admin",
            Self::Security => "security_admin",
            Self::Audit => "audit_admin",
        }
    }
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::System => "系统管理员",
            Self::Security => "安全管理员",
            Self::Audit => "审计管理员",
        }
    }
    pub(super) fn page(self) -> &'static str {
        match self {
            Self::System => "/console/people",
            Self::Security => "/console/approvals",
            Self::Audit => "/console/audit",
        }
    }
    pub(super) fn nav_items(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::System => &[
                ("/console/workbench", "工作台"),
                ("/console/people", "人员与组织"),
                ("/console/identity-sources", "身份源"),
                ("/console/applications", "应用接入"),
                ("/console/authorizations", "授权管理"),
                ("/console/approvals", "审批收件箱"),
                ("/console/appointments", "三员任命"),
                ("/console/menus", "菜单管理"),
                ("/console/policies", "策略管理"),
                ("/console/roles", "角色与群组"),
                ("/console/capabilities", "接入能力"),
                ("/console/audit-policy", "审计粒度"),
                ("/console/operations", "受管操作"),
                ("/console/recovery-rotation", "恢复凭据"),
            ],
            Self::Security => &[
                ("/console/workbench", "工作台"),
                ("/console/approvals", "审批收件箱"),
                ("/console/authorizations", "授权管理"),
                ("/console/appointments", "三员任命"),
                ("/console/menus", "菜单管理"),
                ("/console/policies", "策略管理"),
                ("/console/roles", "角色与群组"),
                ("/console/capabilities", "接入能力"),
                ("/console/audit-policy", "审计粒度"),
                ("/console/operations", "受管操作"),
                ("/console/recovery-rotation", "恢复凭据"),
            ],
            Self::Audit => &[
                ("/console/workbench", "工作台"),
                ("/console/audit", "审计记录"),
                ("/console/mfa", "多因素认证"),
                ("/console/approvals", "审批收件箱"),
            ],
        }
    }
}

pub(super) struct Session {
    pub(super) person_id: Uuid,
    pub(super) username: String,
    pub(super) role: Role,
    pub(super) mode: String,
    pub(super) scope: Option<Uuid>,
    pub(super) mfa_enabled: bool,
    pub(super) mfa_verified_recent: bool,
    pub(super) mfa_verified_at: Option<String>,
    token: String,
}

impl Session {
    pub(super) fn csrf(&self) -> String {
        URL_SAFE_NO_PAD.encode(hmac::sign(&self.csrf_key(), CSRF_CONTEXT))
    }
    fn csrf_key(&self) -> hmac::Key {
        hmac::Key::new(hmac::HMAC_SHA256, self.token.as_bytes())
    }
    pub(super) fn verify_csrf(&self, raw: &str) -> Result<(), WebError> {
        let tag = URL_SAFE_NO_PAD
            .decode(raw)
            .map_err(|_| WebError::Forbidden)?;
        hmac::verify(&self.csrf_key(), CSRF_CONTEXT, &tag).map_err(|_| WebError::Forbidden)
    }
}

async fn current_session(
    tx: &mut Transaction<'_, Postgres>,
    headers: &HeaderMap,
) -> Result<Session, WebError> {
    let token = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            value.split(';').find_map(|entry| {
                let (key, value) = entry.trim().split_once('=')?;
                (key == COOKIE && value.len() == 43).then_some(value)
            })
        })
        .ok_or(WebError::LoginRequired)?;
    let row = sqlx::query_as::<
        _,
        (
            Uuid,
            String,
            String,
            String,
            Option<Uuid>,
            bool,
            bool,
            Option<String>,
        ),
    >(
        "SELECT p.id, p.username, s.role, i.governance_mode, a.organization_id,
                coalesce(c.totp_enabled, false),
                coalesce(s.mfa_verified_at > clock_timestamp() - interval '15 minutes', false),
                to_char(s.mfa_verified_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI')
         FROM console_session s
         JOIN person p ON p.id = s.person_id
         JOIN appointment a ON a.id = s.appointment_id AND a.person_id = p.id AND a.role = s.role
         JOIN console_account c ON c.person_id = p.id
         CROSS JOIN installation i
         WHERE p.active AND s.expires_at > clock_timestamp() AND s.token_digest = $1",
    )
    .bind(credential_digest(token).as_ref())
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(WebError::LoginRequired)?;
    let role = match row.2.as_str() {
        "system_admin" => Role::System,
        "security_admin" => Role::Security,
        "audit_admin" => Role::Audit,
        _ => return Err(WebError::Forbidden),
    };
    Ok(Session {
        person_id: row.0,
        username: row.1,
        role,
        mode: row.3,
        scope: row.4,
        mfa_enabled: row.5,
        mfa_verified_recent: row.6,
        mfa_verified_at: row.7,
        token: token.to_owned(),
    })
}

async fn home(State(state): State<Console>, headers: HeaderMap) -> Result<Redirect, WebError> {
    if !initialized(&state.pool).await? {
        return Ok(Redirect::to("/console/setup"));
    }
    let mut tx = state.pool.begin().await?;
    let _session = current_session(&mut tx, &headers).await?;
    Ok(Redirect::to("/console/workbench"))
}

async fn initialized(pool: &PgPool) -> Result<bool, WebError> {
    Ok(
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM installation)")
            .fetch_one(pool)
            .await?,
    )
}

fn setup_mac() -> hmac::Key {
    hmac::Key::new(hmac::HMAC_SHA256, b"triad-setup-local-token")
}

async fn setup_page(State(state): State<Console>) -> Result<Response, WebError> {
    if initialized(&state.pool).await? {
        return Ok(Redirect::to("/console/login").into_response());
    }
    if state.setup_tag.is_none() {
        return Err(WebError::Input(
            StatusCode::SERVICE_UNAVAILABLE,
            "初始化入口未配置，请联系部署负责人。",
        ));
    }
    Ok(Html(view::setup()).into_response())
}

#[derive(Deserialize)]
struct SetupForm {
    setup_token: String,
    name: String,
    mode: Mode,
    system_admin: String,
    system_password: String,
    security_admin: String,
    security_password: String,
    audit_admin: String,
    audit_password: String,
    recovery_first: String,
    recovery_second: String,
}

fn password_length(value: &str) -> bool {
    (12..=128).contains(&value.chars().count())
}

async fn setup(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<SetupForm>,
) -> Result<Html<String>, WebError> {
    state.verify_origin(&headers)?;
    if initialized(&state.pool).await? {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "平台已初始化，请直接登录。",
        ));
    }
    let tag = state.setup_tag.as_ref().ok_or(WebError::Forbidden)?;
    hmac::verify(&setup_mac(), input.setup_token.as_bytes(), tag.as_ref())
        .map_err(|_| WebError::Forbidden)?;
    let names = [
        &input.system_admin,
        &input.security_admin,
        &input.audit_admin,
    ];
    if names.into_iter().any(|name| check_slug(name).is_err()) {
        return Err(WebError::InvalidSetup);
    }
    let mut passwords = HashMap::new();
    for (name, password) in [
        (&input.system_admin, input.system_password),
        (&input.security_admin, input.security_password),
        (&input.audit_admin, input.audit_password),
    ] {
        if !password_length(&password)
            || passwords
                .get(name)
                .is_some_and(|existing| existing != &password)
        {
            return Err(WebError::InvalidSetup);
        }
        passwords.insert(name.to_owned(), password);
    }
    let permit = state
        .hash_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| WebError::Throttled)?;
    let accounts = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        passwords
            .into_iter()
            .map(|(name, password)| {
                let salt = random::<16>()?;
                let mut hash = [0; 32];
                pbkdf2::derive(
                    pbkdf2::PBKDF2_HMAC_SHA256,
                    ITERATIONS,
                    &salt,
                    password.as_bytes(),
                    &mut hash,
                );
                Ok((name, PasswordDigest { salt, hash }))
            })
            .collect::<Result<HashMap<_, _>, WebError>>()
    })
    .await
    .map_err(|_| WebError::Unavailable)??;
    let data = Bootstrap {
        name: input.name,
        mode: input.mode,
        system_admin: input.system_admin,
        security_admin: input.security_admin,
        audit_admin: input.audit_admin,
        recovery_contacts: [input.recovery_first, input.recovery_second],
    };
    let result = match bootstrap_with_accounts(&state.pool, data, accounts).await {
        Ok(result) => result,
        Err(error) => {
            if error.downcast_ref::<sqlx::Error>().is_some() {
                return Err(WebError::Unavailable);
            }
            return Err(WebError::InvalidSetup);
        }
    };
    let issued: Vec<(String, String)> = result["recovery_credentials"]
        .as_object()
        .map(|map| {
            map.iter()
                .map(|(name, value)| (name.clone(), value.as_str().unwrap_or_default().to_owned()))
                .collect()
        })
        .unwrap_or_default();
    Ok(Html(view::recovery_credentials(&issued)))
}

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
    role: Role,
    #[serde(default)]
    organization: String,
    #[serde(default)]
    totp: String,
}

async fn login_page(State(state): State<Console>) -> Result<Response, WebError> {
    if !initialized(&state.pool).await? {
        return Ok(Redirect::to("/console/setup").into_response());
    }
    let organizations =
        sqlx::query_as::<_, (Uuid, String)>("SELECT id, name FROM organization ORDER BY name, id")
            .fetch_all(&state.pool)
            .await?;
    Ok(Html(view::login(&organizations)).into_response())
}

async fn login(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<LoginForm>,
) -> Result<Response, WebError> {
    state.verify_origin(&headers)?;
    if check_slug(&input.username).is_err() || !password_length(&input.password) {
        return Err(WebError::InvalidLogin);
    }
    let permit = state
        .hash_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| WebError::Throttled)?;
    let account = sqlx::query_as::<_, (Uuid, Vec<u8>, Vec<u8>, i32, Option<Vec<u8>>, bool)>(
        "UPDATE console_account c SET
             attempts = CASE WHEN c.attempt_minute = date_trunc('minute', now()) THEN least(c.attempts + 1, 11) ELSE 1 END,
             attempt_minute = date_trunc('minute', now()) FROM person p
         WHERE p.id = c.person_id AND p.username = $1 AND p.active
         RETURNING c.person_id, c.password_salt, c.password_hash, c.attempts, c.totp_secret, c.totp_enabled",
    ).bind(&input.username).fetch_optional(&state.pool).await?;
    let account = account
        .map(|(id, salt, hash, attempts, secret, enabled)| {
            let secret = secret
                .map(|raw| {
                    crate::totp::open_secret(&raw, state.totp_key.as_deref())
                        .map_err(|_| WebError::Unavailable)
                })
                .transpose()?;
            Ok::<_, WebError>((id, salt, hash, attempts, secret, enabled))
        })
        .transpose()?;
    let totp_code = input.totp.clone();
    let (approved, mfa_verified, totp_step) = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let (id, salt, hash, attempts, secret, mfa_enabled) =
            account.unwrap_or((Uuid::nil(), vec![0; 16], vec![0; 32], 0, None, false));
        let matches = pbkdf2::verify(
            pbkdf2::PBKDF2_HMAC_SHA256,
            ITERATIONS,
            &salt,
            input.password.as_bytes(),
            &hash,
        )
        .is_ok();
        if !(matches && attempts <= 10 && !id.is_nil()) {
            return None;
        }
        if !mfa_enabled {
            return Some((id, false, None));
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs();
        let step = crate::totp::verify_step(&secret?, &totp_code, now)?;
        Some((id, true, Some(step)))
    })
    .await
    .map_err(|_| WebError::Unavailable)?
    .ok_or(WebError::InvalidLogin)?;
    let token = URL_SAFE_NO_PAD.encode(random::<32>()?);
    let scope = match input.organization.trim() {
        "" => None,
        raw => Some(Uuid::parse_str(raw).map_err(|_| WebError::InvalidLogin)?),
    };
    let mut tx = state.pool.begin().await?;
    let version = lock_installation(&mut tx).await?;
    if let Some(step) = totp_step {
        let accepted = sqlx::query(
            "UPDATE console_account
             SET totp_last_step = $2
             WHERE person_id = $1 AND (totp_last_step IS NULL OR totp_last_step < $2)",
        )
        .bind(approved)
        .bind(step as i64)
        .execute(&mut *tx)
        .await?;
        if accepted.rows_affected() == 0 {
            return Err(WebError::InvalidLogin);
        }
    }
    let added = sqlx::query(
        "INSERT INTO console_session (token_digest, person_id, role, appointment_id, expires_at, mfa_verified_at)
        SELECT $1, p.id, a.role, a.id, clock_timestamp() + interval '8 hours',
               CASE WHEN $5 THEN clock_timestamp() ELSE NULL END
        FROM person p JOIN appointment a ON a.person_id = p.id
        WHERE p.id = $2 AND p.active AND a.role = $3 AND a.organization_id IS NOT DISTINCT FROM $4",
    )
    .bind(credential_digest(&token).as_ref())
    .bind(approved)
    .bind(input.role.code())
    .bind(scope)
    .bind(mfa_verified)
    .execute(&mut *tx)
    .await?;
    if added.rows_affected() != 1 {
        return Err(WebError::InvalidLogin);
    }
    sqlx::query("DELETE FROM console_session WHERE expires_at <= clock_timestamp()")
        .execute(&mut *tx)
        .await?;
    audit(
        &mut tx,
        &format!("person:{approved}"),
        "console.login",
        &approved.to_string(),
        version,
        json!({"role": input.role.code(), "scope": scope, "mfa": mfa_verified}),
    )
    .await?;
    tx.commit().await?;
    let cookie =
        format!("{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=28800");
    Ok((
        [(header::SET_COOKIE, cookie)],
        Redirect::to(input.role.page()),
    )
        .into_response())
}

#[derive(Deserialize)]
pub(super) struct ProtectedForm {
    pub(super) csrf: String,
    #[serde(default)]
    pub(super) confirm: String,
}

pub(super) fn require_confirm(value: &str) -> Result<(), WebError> {
    if value.trim() != "yes" {
        return Err(WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "请勾选确认后再执行该操作。",
        ));
    }
    Ok(())
}

async fn logout(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<ProtectedForm>,
) -> Result<Response, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    let session = current_session(&mut tx, &headers).await?;
    session.verify_csrf(&input.csrf)?;
    sqlx::query("DELETE FROM console_session WHERE token_digest = $1")
        .bind(credential_digest(&session.token).as_ref())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let cookie = format!("{COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0");
    Ok((
        [(header::SET_COOKIE, cookie)],
        Redirect::to("/console/login"),
    )
        .into_response())
}

#[derive(Deserialize)]
struct PeopleQuery {
    added: Option<u8>,
    notice: Option<String>,
    page: Option<i64>,
    q: Option<String>,
    organization: Option<String>,
    status: Option<String>,
}

pub(super) struct PersonRow {
    pub id: Uuid,
    pub username: String,
    pub organization_id: Option<Uuid>,
    pub organization: Option<String>,
    pub active: bool,
    pub revocation_pending: bool,
    pub holds_appointment: bool,
    pub is_recovery_contact: bool,
    pub has_account: bool,
    pub pending_operations: Vec<Uuid>,
}

pub(super) struct OrgRow {
    pub id: Uuid,
    pub name: String,
    pub parent_id: Option<Uuid>,
}

async fn people(
    State(state): State<Console>,
    headers: HeaderMap,
    Query(query): Query<PeopleQuery>,
) -> Result<Html<String>, WebError> {
    let mut tx = state.pool.begin().await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    let page = query.page.unwrap_or(1).max(1);
    let q = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    if q.as_ref().is_some_and(|value| value.chars().count() > 100) {
        return Err(WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "搜索内容不能超过 100 个字符。",
        ));
    }
    let org_filter = query
        .organization
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .and_then(|raw| Uuid::parse_str(raw).ok());
    let status_filter = match query.status.as_deref() {
        Some("active") => Some("active"),
        Some("inactive") => Some("inactive"),
        _ => None,
    };
    let scope_filter = "WITH RECURSIVE scope_tree AS (
            SELECT id FROM organization WHERE id = $1
            UNION ALL SELECT c.id FROM organization c JOIN scope_tree s ON c.parent_id = s.id
        ), filter_tree AS (
            SELECT id FROM organization WHERE id = $3
            UNION ALL SELECT c.id FROM organization c JOIN filter_tree s ON c.parent_id = s.id
        )";
    let rows_sql = format!(
        "{scope_filter}
         SELECT p.id, p.username, p.organization_id, o.name, p.active, p.revocation_pending,
                EXISTS (SELECT FROM appointment a WHERE a.person_id = p.id),
                EXISTS (SELECT FROM recovery_contact r WHERE r.person_id = p.id),
                EXISTS (SELECT FROM console_account c WHERE c.person_id = p.id)
         FROM person p LEFT JOIN organization o ON o.id = p.organization_id
         WHERE ($1::uuid IS NULL OR p.organization_id IN (SELECT id FROM scope_tree))
           AND ($2::text IS NULL OR p.username ILIKE '%' || $2 || '%')
           AND ($3::uuid IS NULL OR p.organization_id IN (SELECT id FROM filter_tree))
           AND ($4::text IS NULL OR ($4 = 'active' AND p.active) OR ($4 = 'inactive' AND NOT p.active))
         ORDER BY p.username LIMIT 201 OFFSET $5"
    );
    let mut raw_rows = sqlx::query_as::<
        _,
        (
            Uuid,
            String,
            Option<Uuid>,
            Option<String>,
            bool,
            bool,
            bool,
            bool,
            bool,
        ),
    >(&rows_sql)
    .bind(session.scope)
    .bind(q.as_deref())
    .bind(org_filter)
    .bind(status_filter)
    .bind((page - 1) * 200)
    .fetch_all(&mut *tx)
    .await?;
    let has_next = raw_rows.len() > 200;
    raw_rows.truncate(200);
    let org_filter_text = org_filter.map(|id| id.to_string());
    let mut pager_filters: Vec<(&str, &str)> = Vec::new();
    if let Some(value) = q.as_deref() {
        pager_filters.push(("q", value));
    }
    if let Some(value) = org_filter_text.as_deref() {
        pager_filters.push(("organization", value));
    }
    if let Some(value) = status_filter {
        pager_filters.push(("status", value));
    }
    let pager = pager("/console/people", page, has_next, &pager_filters);
    let pending_ops = sqlx::query_as::<_, (Uuid, Uuid)>(
        "SELECT requester_id, operation_id FROM managed_operation
         WHERE status = 'executing' ORDER BY created_at, operation_id",
    )
    .fetch_all(&mut *tx)
    .await?;
    let mut ops_by_person: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    for (requester_id, op_id) in pending_ops {
        ops_by_person.entry(requester_id).or_default().push(op_id);
    }
    let rows: Vec<PersonRow> = raw_rows
        .into_iter()
        .map(
            |(
                id,
                username,
                organization_id,
                organization,
                active,
                revocation_pending,
                holds_appointment,
                is_recovery_contact,
                has_account,
            )| PersonRow {
                pending_operations: ops_by_person.remove(&id).unwrap_or_default(),
                id,
                username,
                organization_id,
                organization,
                active,
                revocation_pending,
                holds_appointment,
                is_recovery_contact,
                has_account,
            },
        )
        .collect();
    let count_sql = format!(
        "{scope_filter}
         SELECT count(*) FROM person p
         WHERE ($1::uuid IS NULL OR p.organization_id IN (SELECT id FROM scope_tree))
           AND ($2::text IS NULL OR p.username ILIKE '%' || $2 || '%')
           AND ($3::uuid IS NULL OR p.organization_id IN (SELECT id FROM filter_tree))
           AND ($4::text IS NULL OR ($4 = 'active' AND p.active) OR ($4 = 'inactive' AND NOT p.active))"
    );
    let all: i64 = sqlx::query_scalar(&count_sql)
        .bind(session.scope)
        .bind(q.as_deref())
        .bind(org_filter)
        .bind(status_filter)
        .fetch_one(&mut *tx)
        .await?;
    let organizations: Vec<OrgRow> = sqlx::query_as::<_, (Uuid, String, Option<Uuid>)>(
        "SELECT o.id, o.name, o.parent_id
         FROM organization o
         WHERE ($1::uuid IS NULL OR o.id IN (
             WITH RECURSIVE subtree AS (
                 SELECT id FROM organization WHERE id = $1
                 UNION ALL SELECT c.id FROM organization c JOIN subtree s ON c.parent_id = s.id)
             SELECT id FROM subtree))
         ORDER BY o.name, o.id",
    )
    .bind(session.scope)
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .map(|(id, name, parent_id)| OrgRow {
        id,
        name,
        parent_id,
    })
    .collect();
    let notice = if query.added == Some(1) {
        Some(("人员已登记。", false))
    } else {
        match query.notice.as_deref() {
            Some("org_added") => Some(("组织已创建。", false)),
            Some("person_org_changed") => Some(("人员所属组织已保存。", false)),
            Some("person_exists") => Some((
                "人员标识已存在。已在名录中定位该人员；如为已有人员，可点击「调整组织」将其加入组织。",
                true,
            )),
            Some("person_exists_protected") => Some((
                "人员标识已存在。该人员是三员任命或恢复联系人，受系统保护，不能调整组织或停用。",
                true,
            )),
            Some("person_disabled") => Some(("人员已停用，其受管访问与会话已立即失效。", false)),
            Some("person_revocation_pending") => {
                Some(("人员新访问已关闭，正在等待进行中的执行回执完成停用。", true))
            }
            Some("person_account_added") => Some((
                "人员已登记，统一登录账号已开通；首次登录时必须修改初始口令。",
                false,
            )),
            Some("login_password_set") => Some((
                "登录口令已设置，该人员原有登录会话已失效；下次登录时必须修改口令。",
                false,
            )),
            _ => None,
        }
    };
    Ok(Html(view::people(
        &session,
        rows,
        all,
        organizations,
        notice,
        &pager,
        q.as_deref(),
        org_filter,
        status_filter,
    )))
}

#[derive(Deserialize)]
struct OrganizationForm {
    csrf: String,
    name: String,
    parent_id: String,
}

async fn create_organization(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<OrganizationForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    let name = input.name.trim();
    check_text(name, 160).map_err(|_| {
        WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "组织名称不能为空且不能超过 160 个字符。",
        )
    })?;
    let parent_id = if input.parent_id.trim().is_empty() {
        None
    } else {
        Some(Uuid::parse_str(input.parent_id.trim()).map_err(|_| {
            WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "请选择有效的上级组织。")
        })?)
    };
    let id = insert_organization(&mut tx, name, parent_id)
        .await
        .map_err(|error| {
            if error
                .as_database_error()
                .is_some_and(|db| db.is_foreign_key_violation())
            {
                WebError::Input(StatusCode::CONFLICT, "上级组织不存在，请刷新后重试。")
            } else {
                WebError::Unavailable
            }
        })?;
    let version = bump_auth_version(&mut tx).await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "organization.created",
        &id.to_string(),
        version,
        json!({"name": name, "parent_id": parent_id, "role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/people?notice=org_added"))
}

async fn disable_person(
    State(state): State<Console>,
    Path(person_id): Path<Uuid>,
    headers: HeaderMap,
    Form(input): Form<ProtectedForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    session.verify_csrf(&input.csrf)?;
    require_confirm(&input.confirm)?;
    if person_id == session.person_id {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "不能在控制台停用当前正在使用的登录账号。",
        ));
    }
    if !person_in_scope(&mut tx, session.scope, person_id).await? {
        return Err(WebError::Input(
            StatusCode::FORBIDDEN,
            "该人员不在当前管理范围内，无法停用。",
        ));
    }
    let outcome = disable_person_in_tx(&mut tx, person_id)
        .await
        .map_err(|error| match error {
            DeactivateError::AppointmentHeld => WebError::Input(
                StatusCode::CONFLICT,
                "该人员仍担任三员岗位，请先办理任命变更或撤销后再停用。",
            ),
            DeactivateError::RecoveryContactHeld => WebError::Input(
                StatusCode::CONFLICT,
                "该人员是恢复联系人，不能在控制台停用。",
            ),
            DeactivateError::Database(error) => WebError::from(error),
        })?;
    let notice = match outcome {
        DisableOutcome::NotFound => {
            return Err(WebError::Input(StatusCode::NOT_FOUND, "未找到该人员。"));
        }
        DisableOutcome::AlreadyDisabled { pending } => {
            if pending {
                "person_revocation_pending"
            } else {
                "person_disabled"
            }
        }
        DisableOutcome::Changed { pending } => {
            sqlx::query("DELETE FROM console_session WHERE person_id = $1")
                .bind(person_id)
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM person_session WHERE person_id = $1")
                .bind(person_id)
                .execute(&mut *tx)
                .await?;
            let version = bump_auth_version(&mut tx).await?;
            audit(
                &mut tx,
                &format!("person:{}", session.person_id),
                if pending {
                    "person.revocation_pending"
                } else {
                    "person.disabled"
                },
                &person_id.to_string(),
                version,
                json!({"role": session.role.code()}),
            )
            .await?;
            tx.commit().await?;
            return Ok(Redirect::to(if pending {
                "/console/people?notice=person_revocation_pending"
            } else {
                "/console/people?notice=person_disabled"
            }));
        }
    };
    tx.rollback().await?;
    Ok(Redirect::to(&format!("/console/people?notice={notice}")))
}

#[derive(Deserialize)]
struct PersonForm {
    csrf: String,
    username: String,
    organization: String,
    #[serde(default)]
    password: String,
}

async fn create_person(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<PersonForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    session.verify_csrf(&input.csrf)?;
    check_slug(&input.username).map_err(|_| {
        WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "人员标识须使用小写英文字母、数字、点、连字符或下划线。",
        )
    })?;
    let digest = if input.password.is_empty() {
        None
    } else {
        if !password_length(&input.password) {
            return Err(WebError::Input(
                StatusCode::UNPROCESSABLE_ENTITY,
                "初始登录口令长度须为 12–128 个字符。",
            ));
        }
        let password = input.password.clone();
        let permit = state
            .hash_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| WebError::Throttled)?;
        Some(
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                password_digest(&password).ok_or(WebError::Unavailable)
            })
            .await
            .map_err(|_| WebError::Unavailable)??,
        )
    };
    let organization =
        if input.organization.is_empty() {
            None
        } else {
            Some(Uuid::parse_str(&input.organization).map_err(|_| {
                WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "请选择有效的组织。")
            })?)
        };
    if let Some(scope) = session.scope {
        let Some(organization_id) = organization else {
            return Err(WebError::Input(
                StatusCode::UNPROCESSABLE_ENTITY,
                "机构范围的管理员登记人员时必须选择本机构范围内的组织。",
            ));
        };
        if !organization_in_scope(&mut tx, Some(scope), organization_id).await? {
            return Err(WebError::Input(
                StatusCode::FORBIDDEN,
                "所选组织不在当前管理范围内，无法登记人员。",
            ));
        }
    }
    let id = match insert_person(&mut tx, &input.username, organization).await {
        Ok(id) => id,
        Err(error) => {
            let database = error.as_database_error();
            if database.is_some_and(|db| db.is_unique_violation()) {
                tx.rollback().await?;
                let protected: bool = sqlx::query_scalar(
                    "SELECT EXISTS (
                         SELECT FROM person p
                         WHERE p.username = $1
                           AND (EXISTS (SELECT FROM appointment a WHERE a.person_id = p.id)
                                OR EXISTS (SELECT FROM recovery_contact r WHERE r.person_id = p.id))
                     )",
                )
                .bind(&input.username)
                .fetch_one(&state.pool)
                .await
                .unwrap_or(false);
                let notice = if protected {
                    "person_exists_protected"
                } else {
                    "person_exists"
                };
                return Ok(Redirect::to(&format!(
                    "/console/people?notice={notice}&q={}",
                    input.username
                )));
            }
            if database.is_some_and(|db| db.is_foreign_key_violation()) {
                return Err(WebError::Input(
                    StatusCode::CONFLICT,
                    "该组织已不可用，请刷新后重选。",
                ));
            }
            return Err(WebError::Unavailable);
        }
    };
    let version = bump_auth_version(&mut tx).await?;
    let account_created = match &digest {
        Some(digest) => set_account_password(&mut tx, id, digest).await?,
        None => false,
    };
    audit(&mut tx, &format!("person:{}", session.person_id), "person.created", &id.to_string(), version,
        json!({"username": input.username, "role": session.role.code(), "organization_id": organization,
               "login_account_created": account_created})).await?;
    tx.commit().await?;
    Ok(Redirect::to(if account_created {
        "/console/people?notice=person_account_added"
    } else {
        "/console/people?added=1"
    }))
}

#[derive(Deserialize)]
struct PersonOrganizationForm {
    csrf: String,
    #[serde(default)]
    organization: String,
}

async fn change_person_organization(
    State(state): State<Console>,
    Path(person_id): Path<Uuid>,
    headers: HeaderMap,
    Form(input): Form<PersonOrganizationForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    session.verify_csrf(&input.csrf)?;
    if !person_in_scope(&mut tx, session.scope, person_id).await? {
        return Err(WebError::Input(
            StatusCode::FORBIDDEN,
            "该人员不在当前管理范围内，无法调整组织。",
        ));
    }
    let organization =
        if input.organization.trim().is_empty() {
            None
        } else {
            Some(Uuid::parse_str(input.organization.trim()).map_err(|_| {
                WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "请选择有效的组织。")
            })?)
        };
    if let Some(scope) = session.scope {
        let Some(organization_id) = organization else {
            return Err(WebError::Input(
                StatusCode::UNPROCESSABLE_ENTITY,
                "机构范围的管理员调整人员组织时必须选择本机构范围内的组织。",
            ));
        };
        if !organization_in_scope(&mut tx, Some(scope), organization_id).await? {
            return Err(WebError::Input(
                StatusCode::FORBIDDEN,
                "所选组织不在当前管理范围内，无法调整人员组织。",
            ));
        }
    }
    let Some((username, previous)) = sqlx::query_as::<_, (String, Option<Uuid>)>(
        "SELECT username, organization_id FROM person WHERE id = $1 FOR UPDATE",
    )
    .bind(person_id)
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Err(WebError::Input(StatusCode::NOT_FOUND, "未找到该人员。"));
    };
    let (holds_appointment, is_recovery_contact): (bool, bool) = sqlx::query_as(
        "SELECT EXISTS (SELECT FROM appointment WHERE person_id = $1),
                EXISTS (SELECT FROM recovery_contact WHERE person_id = $1)",
    )
    .bind(person_id)
    .fetch_one(&mut *tx)
    .await?;
    if holds_appointment {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该人员仍担任三员岗位，请先办理任命变更或撤销后再调整组织。",
        ));
    }
    if is_recovery_contact {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该人员是恢复联系人，不能调整所属组织。",
        ));
    }
    if previous != organization {
        sqlx::query("UPDATE person SET organization_id = $2 WHERE id = $1")
            .bind(person_id)
            .bind(organization)
            .execute(&mut *tx)
            .await
            .map_err(|error| {
                if error
                    .as_database_error()
                    .is_some_and(|db| db.is_foreign_key_violation())
                {
                    WebError::Input(StatusCode::CONFLICT, "该组织已不可用，请刷新后重选。")
                } else {
                    WebError::Unavailable
                }
            })?;
        let version = bump_auth_version(&mut tx).await?;
        audit(
            &mut tx,
            &format!("person:{}", session.person_id),
            "person.organization_changed",
            &person_id.to_string(),
            version,
            json!({
                "username": username,
                "from_organization_id": previous,
                "to_organization_id": organization,
                "role": session.role.code(),
            }),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Redirect::to("/console/people?notice=person_org_changed"))
}

#[derive(Deserialize)]
struct AuthorizeQuery {
    application_id: String,
    redirect_uri: String,
    #[serde(default)]
    state: String,
}

/// Issues a one-time code for a registered redirect URI and sends the browser
/// back to the application; the application exchanges it with its credential.
async fn sso_authorize(
    State(state): State<Console>,
    headers: HeaderMap,
    Query(query): Query<AuthorizeQuery>,
    uri: Uri,
) -> Result<Response, WebError> {
    let mut tx = state.pool.begin().await?;
    let current_path = uri
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or("/console/sso/authorize")
        .to_owned();
    let admin = match current_session(&mut tx, &headers).await {
        Ok(session) => Some(session),
        Err(WebError::LoginRequired) => None,
        Err(error) => return Err(error),
    };
    let (person_id, role) = if let Some(session) = admin {
        (session.person_id, Some(session.role.code()))
    } else {
        match identity::current_identity_session(&mut tx, &headers).await? {
            Some(session) if session.must_change_password => {
                tx.rollback().await?;
                return Ok(
                    Redirect::to(&identity::password_redirect(&current_path)).into_response()
                );
            }
            Some(session) => (session.person_id, None),
            None => {
                tx.rollback().await?;
                return Ok(Redirect::to(&identity::login_redirect(&current_path)).into_response());
            }
        }
    };
    let version = lock_installation(&mut tx).await?;
    if query.state.chars().count() > 512 || query.state.chars().any(char::is_control) {
        return Err(WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "state 参数过长或包含控制字符。",
        ));
    }
    let registered: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM application_redirect r
         JOIN application a ON a.id = r.application_id
         WHERE r.application_id = $1 AND r.uri = $2 AND a.active)",
    )
    .bind(query.application_id.trim())
    .bind(query.redirect_uri.trim())
    .fetch_one(&mut *tx)
    .await?;
    if !registered {
        return Err(WebError::Input(
            StatusCode::FORBIDDEN,
            "该应用未登记此回调地址或已停用，无法发起统一登录。",
        ));
    }
    let code = URL_SAFE_NO_PAD.encode(random::<32>()?);
    sqlx::query(
        "INSERT INTO sso_code (code_digest, application_id, person_id, redirect_uri, expires_at)
         VALUES ($1, $2, $3, $4, clock_timestamp() + interval '60 seconds')",
    )
    .bind(credential_digest(&code).as_ref())
    .bind(query.application_id.trim())
    .bind(person_id)
    .bind(query.redirect_uri.trim())
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        &format!("person:{person_id}"),
        "sso.code_issued",
        query.application_id.trim(),
        version,
        json!({"redirect_uri": query.redirect_uri.trim(), "role": role}),
    )
    .await?;
    tx.commit().await?;
    let mut target = reqwest::Url::parse(query.redirect_uri.trim())
        .map_err(|_| WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "登记的回调地址无效。"))?;
    target
        .query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &query.state);
    Ok(Redirect::to(target.as_str()).into_response())
}

async fn mfa_state(
    tx: &mut Transaction<'_, Postgres>,
    person_id: Uuid,
    key: Option<&ring::aead::LessSafeKey>,
) -> Result<(Option<Vec<u8>>, bool), WebError> {
    let (secret, enabled) = sqlx::query_as::<_, (Option<Vec<u8>>, bool)>(
        "SELECT totp_secret, totp_enabled FROM console_account WHERE person_id = $1",
    )
    .bind(person_id)
    .fetch_one(&mut **tx)
    .await?;
    let secret = secret
        .map(|raw| crate::totp::open_secret(&raw, key).map_err(|_| WebError::Unavailable))
        .transpose()?;
    Ok((secret, enabled))
}

fn now_unix() -> Result<u64, WebError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_secs())
        .map_err(|_| WebError::Unavailable)
}

async fn mfa_page(
    State(state): State<Console>,
    headers: HeaderMap,
) -> Result<Html<String>, WebError> {
    let mut tx = state.pool.begin().await?;
    let session = current_session(&mut tx, &headers).await?;
    let (secret, enabled) =
        mfa_state(&mut tx, session.person_id, state.totp_key.as_deref()).await?;
    let pending = match (&secret, enabled) {
        (Some(secret), false) => Some(crate::totp::base32(secret)),
        _ => None,
    };
    Ok(Html(view::mfa(&session, enabled, pending)))
}

async fn mfa_begin(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<ProtectedForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    let version = lock_installation(&mut tx).await?;
    let session = current_session(&mut tx, &headers).await?;
    session.verify_csrf(&input.csrf)?;
    let (_, enabled) = mfa_state(&mut tx, session.person_id, state.totp_key.as_deref()).await?;
    if enabled {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "多因素认证已启用，如需重新登记请先停用。",
        ));
    }
    let secret = crate::totp::generate_secret();
    let sealed = crate::totp::seal_secret(&secret, state.totp_key.as_deref())
        .map_err(|_| WebError::Unavailable)?;
    sqlx::query(
        "UPDATE console_account
         SET totp_secret = $2, totp_enabled = false, totp_last_step = NULL,
             mfa_failed_attempts = 0, mfa_locked_until = NULL
         WHERE person_id = $1",
    )
    .bind(session.person_id)
    .bind(&sealed)
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "console.mfa_enrollment_started",
        &session.person_id.to_string(),
        version,
        json!({"role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/mfa"))
}

#[derive(Deserialize)]
struct MfaForm {
    csrf: String,
    code: String,
}

async fn mfa_confirm(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<MfaForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    let version = lock_installation(&mut tx).await?;
    let session = current_session(&mut tx, &headers).await?;
    session.verify_csrf(&input.csrf)?;
    let (secret, enabled) =
        mfa_state(&mut tx, session.person_id, state.totp_key.as_deref()).await?;
    let Some(secret) = secret else {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "请先开始登记多因素认证。",
        ));
    };
    if enabled {
        return Err(WebError::Input(StatusCode::CONFLICT, "多因素认证已启用。"));
    }
    if !crate::totp::verify(&secret, &input.code, now_unix()?) {
        return Err(WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "验证码不正确，请核对时间后重试。",
        ));
    }
    sqlx::query("UPDATE console_account SET totp_enabled = true WHERE person_id = $1")
        .bind(session.person_id)
        .execute(&mut *tx)
        .await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "console.mfa_enabled",
        &session.person_id.to_string(),
        version,
        json!({"role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/mfa"))
}

async fn mfa_disable(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<MfaForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    let version = lock_installation(&mut tx).await?;
    let session = current_session(&mut tx, &headers).await?;
    session.verify_csrf(&input.csrf)?;
    if mfa_locked(&mut tx, session.person_id).await? {
        return Err(WebError::Input(
            StatusCode::TOO_MANY_REQUESTS,
            "验证码尝试次数过多，请 5 分钟后再试。",
        ));
    }
    let (secret, enabled) =
        mfa_state(&mut tx, session.person_id, state.totp_key.as_deref()).await?;
    let Some(secret) = secret.filter(|_| enabled) else {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "多因素认证尚未启用。",
        ));
    };
    let Some(step) = crate::totp::verify_step(&secret, &input.code, now_unix()?) else {
        record_mfa_failure(&mut tx, session.person_id).await?;
        tx.commit().await?;
        return Err(WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "验证码不正确，无法停用。",
        ));
    };
    let accepted = sqlx::query(
        "UPDATE console_account
         SET totp_secret = NULL, totp_enabled = false, totp_last_step = $2,
             mfa_failed_attempts = 0, mfa_locked_until = NULL
         WHERE person_id = $1 AND (totp_last_step IS NULL OR totp_last_step < $2)",
    )
    .bind(session.person_id)
    .bind(step as i64)
    .execute(&mut *tx)
    .await?;
    if accepted.rows_affected() == 0 {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该验证码已使用，请等待下一个验证码。",
        ));
    }
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "console.mfa_disabled",
        &session.person_id.to_string(),
        version,
        json!({"role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/mfa"))
}

pub(super) async fn session_as(
    tx: &mut Transaction<'_, Postgres>,
    headers: &HeaderMap,
    role: Role,
) -> Result<Session, WebError> {
    session_in(tx, headers, &[role]).await
}

pub(super) async fn session_in(
    tx: &mut Transaction<'_, Postgres>,
    headers: &HeaderMap,
    allowed: &[Role],
) -> Result<Session, WebError> {
    let session = current_session(tx, headers).await?;
    if !allowed.contains(&session.role) {
        return Err(WebError::Forbidden);
    }
    Ok(session)
}

pub(super) fn require_group(session: &Session) -> Result<(), WebError> {
    if session.scope.is_some() {
        return Err(WebError::Forbidden);
    }
    Ok(())
}

pub(super) async fn person_in_scope(
    tx: &mut Transaction<'_, Postgres>,
    scope: Option<Uuid>,
    person_id: Uuid,
) -> Result<bool, sqlx::Error> {
    let Some(scope) = scope else {
        return Ok(true);
    };
    sqlx::query_scalar(
        "WITH RECURSIVE subtree AS (
             SELECT id FROM organization WHERE id = $1
             UNION ALL SELECT o.id FROM organization o JOIN subtree s ON o.parent_id = s.id
         )
         SELECT EXISTS (SELECT FROM person p
                        WHERE p.id = $2 AND p.organization_id IN (SELECT id FROM subtree))",
    )
    .bind(scope)
    .bind(person_id)
    .fetch_one(&mut **tx)
    .await
}

pub(super) async fn organization_in_scope(
    tx: &mut Transaction<'_, Postgres>,
    scope: Option<Uuid>,
    organization_id: Uuid,
) -> Result<bool, sqlx::Error> {
    let Some(scope) = scope else {
        return Ok(true);
    };
    sqlx::query_scalar(
        "WITH RECURSIVE subtree AS (
             SELECT id FROM organization WHERE id = $1
             UNION ALL SELECT o.id FROM organization o JOIN subtree s ON o.parent_id = s.id
         )
         SELECT EXISTS (SELECT FROM subtree WHERE id = $2)",
    )
    .bind(scope)
    .bind(organization_id)
    .fetch_one(&mut **tx)
    .await
}

pub(super) async fn lock_installation(tx: &mut Transaction<'_, Postgres>) -> Result<i64, WebError> {
    Ok(
        sqlx::query_scalar("SELECT authorization_version FROM installation FOR UPDATE")
            .fetch_one(&mut **tx)
            .await?,
    )
}

pub(super) async fn bump_auth_version(tx: &mut Transaction<'_, Postgres>) -> Result<i64, WebError> {
    Ok(sqlx::query_scalar(
        "UPDATE installation SET authorization_version = authorization_version + 1 RETURNING authorization_version",
    )
    .fetch_one(&mut **tx)
    .await?)
}

impl Console {
    pub(super) fn verify_origin(&self, headers: &HeaderMap) -> Result<(), WebError> {
        if headers
            .get(header::ORIGIN)
            .and_then(|value| value.to_str().ok())
            != Some(self.origin.as_str())
        {
            return Err(WebError::Forbidden);
        }
        Ok(())
    }
}

fn random<const N: usize>() -> Result<[u8; N], WebError> {
    let mut bytes = [0; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| WebError::Unavailable)?;
    Ok(bytes)
}

pub(super) enum WebError {
    Forbidden,
    LoginRequired,
    InvalidLogin,
    InvalidSetup,
    Throttled,
    Unavailable,
    Input(StatusCode, &'static str),
    Message(StatusCode, String),
}

impl From<sqlx::Error> for WebError {
    fn from(error: sqlx::Error) -> Self {
        if let Some(db) = error.as_database_error() {
            eprintln!("console database request failed (SQLSTATE {:?})", db.code());
        }
        WebError::Unavailable
    }
}

impl IntoResponse for WebError {
    fn into_response(self) -> Response {
        if let Self::Message(status, description) = self {
            return (
                status,
                Html(view::error("请求未完成", &description, "/console")),
            )
                .into_response();
        }
        let (status, title, description, back) = match self {
            Self::LoginRequired => return Redirect::to("/console/login").into_response(),
            Self::Forbidden => (
                StatusCode::FORBIDDEN,
                "403",
                "此页面不在当前岗位的职责范围内。",
                "/console/workbench",
            ),
            Self::InvalidLogin => (
                StatusCode::UNAUTHORIZED,
                "登录未通过",
                "请检查人员标识、密码和所选岗位，多次失败后可稍后再试。",
                "/console/login",
            ),
            Self::InvalidSetup => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "请检查初始化资料",
                "严格模式需要三位不同的人员。两名恢复联系人须不同。密码需要 12–128 个字符，兼任者填写同一个密码。",
                "/console/setup",
            ),
            Self::Throttled => (
                StatusCode::TOO_MANY_REQUESTS,
                "请稍后重试",
                "正在处理其他认证请求。",
                "/console",
            ),
            Self::Unavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "管理服务暂不可用",
                "请稍后刷新。如仍无法访问，请联系部署负责人。",
                "/console",
            ),
            Self::Input(status, description) => (status, "请求未完成", description, "/console"),
            Self::Message(status, _) => (status, "请求未完成", "", "/console"),
        };
        (status, Html(view::error(title, description, back))).into_response()
    }
}
