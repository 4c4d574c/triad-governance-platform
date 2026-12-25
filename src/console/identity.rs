use axum::{
    Form,
    extract::{Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{hmac, pbkdf2};
use serde::Deserialize;
use serde_json::json;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::{Console, ITERATIONS, WebError, lock_installation, random, view};
use crate::store::{audit, check_slug, credential_digest, password_digest, password_length};

const COOKIE: &str = "__Host-triad_identity_session";
const CSRF_CONTEXT: &[u8] = b"triad-identity-form";
const SESSION_SECONDS: i64 = 8 * 60 * 60;

pub(super) struct IdentitySession {
    pub(super) person_id: Uuid,
    pub(super) username: String,
    pub(super) organization_id: Option<Uuid>,
    pub(super) must_change_password: bool,
    token: String,
}

impl IdentitySession {
    pub(super) fn csrf(&self) -> String {
        let key = hmac::Key::new(hmac::HMAC_SHA256, self.token.as_bytes());
        URL_SAFE_NO_PAD.encode(hmac::sign(&key, CSRF_CONTEXT))
    }

    pub(super) fn verify_csrf(&self, raw: &str) -> Result<(), WebError> {
        let tag = URL_SAFE_NO_PAD
            .decode(raw)
            .map_err(|_| WebError::Forbidden)?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, self.token.as_bytes());
        hmac::verify(&key, CSRF_CONTEXT, &tag).map_err(|_| WebError::Forbidden)
    }
}

fn identity_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            value.split(';').find_map(|entry| {
                let (key, value) = entry.trim().split_once('=')?;
                (key == COOKIE && value.len() == 43).then_some(value.to_owned())
            })
        })
}

pub(super) async fn current_identity_session(
    tx: &mut Transaction<'_, Postgres>,
    headers: &HeaderMap,
) -> Result<Option<IdentitySession>, WebError> {
    let Some(token) = identity_token(headers) else {
        return Ok(None);
    };
    let row = sqlx::query_as::<_, (Uuid, String, Option<Uuid>, bool)>(
        "SELECT p.id, p.username, p.organization_id, c.must_change_password
         FROM person_session s
         JOIN person p ON p.id = s.person_id
         JOIN console_account c ON c.person_id = p.id
         WHERE s.token_digest = $1 AND p.active AND s.expires_at > clock_timestamp()",
    )
    .bind(credential_digest(&token).as_ref())
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row.map(
        |(person_id, username, organization_id, must_change_password)| IdentitySession {
            person_id,
            username,
            organization_id,
            must_change_password,
            token,
        },
    ))
}

pub(super) fn safe_next(raw: &str) -> String {
    let value = raw.trim();
    if value.is_empty() {
        return "/account".to_owned();
    }
    if value.len() > 2048
        || !value.starts_with('/')
        || value.starts_with("//")
        || value.contains('\\')
        || value.chars().any(char::is_control)
        || !(value == "/account"
            || value.starts_with("/account?")
            || value.starts_with("/console/sso/authorize"))
    {
        return "/account".to_owned();
    }
    value.to_owned()
}

fn url_with_next(path: &str, next: &str) -> String {
    let mut url = reqwest::Url::parse(&format!("http://localhost{path}"))
        .expect("identity redirect base path is valid");
    url.query_pairs_mut().append_pair("next", next);
    let query = url
        .query()
        .map(|value| format!("?{value}"))
        .unwrap_or_default();
    format!("{}{query}", url.path())
}

pub(super) fn login_redirect(next: &str) -> String {
    url_with_next("/login", next)
}

pub(super) fn password_redirect(next: &str) -> String {
    let mut url = reqwest::Url::parse("http://localhost/account/password")
        .expect("identity password path is valid");
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("required", "1");
        pairs.append_pair("next", next);
    }
    let query = url
        .query()
        .map(|value| format!("?{value}"))
        .unwrap_or_default();
    format!("{}{query}", url.path())
}

fn page_response(
    next: &str,
    notice: Option<&str>,
    error: Option<&str>,
    status: StatusCode,
) -> Response {
    (status, Html(view::identity_login(next, notice, error))).into_response()
}

#[derive(Deserialize)]
pub(super) struct LoginQuery {
    next: Option<String>,
    notice: Option<String>,
}

pub(super) async fn login_page(
    State(state): State<Console>,
    headers: HeaderMap,
    Query(query): Query<LoginQuery>,
) -> Result<Response, WebError> {
    let next = safe_next(query.next.as_deref().unwrap_or(""));
    let mut tx = state.pool.begin().await?;
    let existing = current_identity_session(&mut tx, &headers).await?;
    tx.rollback().await?;
    if let Some(session) = existing {
        if session.must_change_password {
            return Ok(Redirect::to(&password_redirect(&next)).into_response());
        }
        return Ok(Redirect::to(&next).into_response());
    }
    let notice = match query.notice.as_deref() {
        Some("logged_out") => Some("已退出登录。"),
        _ => None,
    };
    Ok(page_response(&next, notice, None, StatusCode::OK))
}

#[derive(Deserialize)]
pub(super) struct LoginForm {
    username: String,
    password: String,
    #[serde(default)]
    totp: String,
    #[serde(default)]
    next: String,
}

pub(super) async fn login(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<LoginForm>,
) -> Result<Response, WebError> {
    state.verify_origin(&headers)?;
    let next = safe_next(&input.next);
    if check_slug(&input.username).is_err() || !password_length(&input.password) {
        return Ok(page_response(
            &next,
            None,
            Some("人员标识、口令或验证码不正确。"),
            StatusCode::UNAUTHORIZED,
        ));
    }
    let permit = match state.hash_slots.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            return Ok(page_response(
                &next,
                None,
                Some("正在处理其他登录请求，请稍后重试。"),
                StatusCode::TOO_MANY_REQUESTS,
            ));
        }
    };
    let account = sqlx::query_as::<
        _,
        (
            Uuid,
            Vec<u8>,
            Vec<u8>,
            i32,
            Option<Vec<u8>>,
            bool,
            bool,
        ),
    >(
        "UPDATE console_account c SET
             attempts = CASE WHEN c.attempt_minute = date_trunc('minute', now()) THEN least(c.attempts + 1, 11) ELSE 1 END,
             attempt_minute = date_trunc('minute', now()) FROM person p
         WHERE p.id = c.person_id AND p.username = $1 AND p.active
         RETURNING c.person_id, c.password_salt, c.password_hash, c.attempts,
                   c.totp_secret, c.totp_enabled, c.must_change_password",
    )
    .bind(input.username.trim())
    .fetch_optional(&state.pool)
    .await?;
    let account = account
        .map(|(id, salt, hash, attempts, secret, enabled, must_change)| {
            let secret = secret
                .map(|raw| {
                    crate::totp::open_secret(&raw, state.totp_key.as_deref())
                        .map_err(|_| WebError::Unavailable)
                })
                .transpose()?;
            Ok::<_, WebError>((id, salt, hash, attempts, secret, enabled, must_change))
        })
        .transpose()?;
    let totp_code = input.totp.clone();
    let verified = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let (id, salt, hash, attempts, secret, mfa_enabled, must_change) =
            account.unwrap_or((Uuid::nil(), vec![0; 16], vec![0; 32], 0, None, false, false));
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
            return Some((id, false, None, must_change));
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs();
        let step = crate::totp::verify_step(&secret?, &totp_code, now)?;
        Some((id, true, Some(step), must_change))
    })
    .await
    .map_err(|_| WebError::Unavailable)?;
    let Some((approved, mfa_verified, totp_step, must_change)) = verified else {
        return Ok(page_response(
            &next,
            None,
            Some("人员标识、口令或验证码不正确。"),
            StatusCode::UNAUTHORIZED,
        ));
    };
    let token = URL_SAFE_NO_PAD.encode(random::<32>()?);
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
            tx.rollback().await?;
            return Ok(page_response(
                &next,
                None,
                Some("该验证码已使用，请等待下一个验证码。"),
                StatusCode::CONFLICT,
            ));
        }
    }
    sqlx::query(
        "INSERT INTO person_session (token_digest, person_id, expires_at)
         VALUES ($1, $2, clock_timestamp() + interval '8 hours')",
    )
    .bind(credential_digest(&token).as_ref())
    .bind(approved)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM person_session WHERE expires_at <= clock_timestamp()")
        .execute(&mut *tx)
        .await?;
    audit(
        &mut tx,
        &format!("person:{approved}"),
        "identity.login",
        &approved.to_string(),
        version,
        json!({"method": "password", "mfa": mfa_verified}),
    )
    .await?;
    tx.commit().await?;
    let cookie = format!(
        "{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={SESSION_SECONDS}"
    );
    let target = if must_change {
        password_redirect(&next)
    } else {
        next
    };
    Ok(([(header::SET_COOKIE, cookie)], Redirect::to(&target)).into_response())
}

#[derive(Deserialize)]
pub(super) struct AccountQuery {
    notice: Option<String>,
}

pub(super) async fn account(
    State(state): State<Console>,
    headers: HeaderMap,
    Query(query): Query<AccountQuery>,
) -> Result<Response, WebError> {
    let mut tx = state.pool.begin().await?;
    let Some(session) = current_identity_session(&mut tx, &headers).await? else {
        tx.rollback().await?;
        return Ok(Redirect::to(&login_redirect("/account")).into_response());
    };
    if session.must_change_password {
        tx.rollback().await?;
        return Ok(Redirect::to(&password_redirect("/account")).into_response());
    }
    let organization = match session.organization_id {
        Some(id) => {
            sqlx::query_scalar::<_, String>("SELECT name FROM organization WHERE id = $1")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?
        }
        None => None,
    };
    tx.rollback().await?;
    let notice = match query.notice.as_deref() {
        Some("password_changed") => Some("登录口令已修改，其他登录会话已失效。"),
        _ => None,
    };
    Ok(Html(view::identity_account(
        &session,
        organization.as_deref(),
        notice,
    ))
    .into_response())
}

#[derive(Deserialize)]
pub(super) struct PasswordQuery {
    required: Option<String>,
    next: Option<String>,
}

pub(super) async fn password_page(
    State(state): State<Console>,
    headers: HeaderMap,
    Query(query): Query<PasswordQuery>,
) -> Result<Response, WebError> {
    let next = safe_next(query.next.as_deref().unwrap_or("/account"));
    let mut tx = state.pool.begin().await?;
    let Some(session) = current_identity_session(&mut tx, &headers).await? else {
        tx.rollback().await?;
        return Ok(Redirect::to(&login_redirect(&next)).into_response());
    };
    tx.rollback().await?;
    let required = query.required.as_deref() == Some("1") || session.must_change_password;
    Ok(Html(view::identity_password(&session, required, &next, None)).into_response())
}

#[derive(Deserialize)]
pub(super) struct PasswordForm {
    csrf: String,
    current_password: String,
    new_password: String,
    confirm_password: String,
    #[serde(default)]
    next: String,
}

pub(super) async fn password_change(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<PasswordForm>,
) -> Result<Response, WebError> {
    state.verify_origin(&headers)?;
    let next = safe_next(&input.next);
    let mut tx = state.pool.begin().await?;
    let Some(session) = current_identity_session(&mut tx, &headers).await? else {
        tx.rollback().await?;
        return Ok(Redirect::to(&login_redirect(&next)).into_response());
    };
    session.verify_csrf(&input.csrf)?;
    let required = session.must_change_password;
    let invalid = |message: &'static str| -> Response {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Html(view::identity_password(
                &session,
                required,
                &next,
                Some(message),
            )),
        )
            .into_response()
    };
    if !password_length(&input.new_password) {
        return Ok(invalid("新口令长度须为 12–128 个字符。"));
    }
    if input.new_password != input.confirm_password {
        return Ok(invalid("两次输入的新口令不一致。"));
    }
    if input.new_password == input.current_password {
        return Ok(invalid("新口令不能与当前口令相同。"));
    }
    let permit = match state.hash_slots.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            return Ok(invalid("正在处理其他认证请求，请稍后重试。"));
        }
    };
    let Some((salt, hash)) = sqlx::query_as::<_, (Vec<u8>, Vec<u8>)>(
        "SELECT password_salt, password_hash FROM console_account WHERE person_id = $1",
    )
    .bind(session.person_id)
    .fetch_optional(&mut *tx)
    .await?
    else {
        tx.rollback().await?;
        return Ok(Redirect::to(&login_redirect("/account")).into_response());
    };
    let current_password = input.current_password;
    let new_password = input.new_password;
    let digest = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let matches = pbkdf2::verify(
            pbkdf2::PBKDF2_HMAC_SHA256,
            ITERATIONS,
            &salt,
            current_password.as_bytes(),
            &hash,
        )
        .is_ok();
        if !matches {
            return Ok(None);
        }
        password_digest(&new_password)
            .map(Some)
            .ok_or(WebError::Unavailable)
    })
    .await
    .map_err(|_| WebError::Unavailable)?;
    let digest = match digest? {
        Some(digest) => digest,
        None => return Ok(invalid("当前口令不正确。")),
    };
    let version: i64 = sqlx::query_scalar("SELECT authorization_version FROM installation")
        .fetch_one(&mut *tx)
        .await?;
    sqlx::query(
        "UPDATE console_account
         SET password_salt = $2, password_hash = $3, must_change_password = false,
             attempts = 0, attempt_minute = NULL,
             mfa_failed_attempts = 0, mfa_locked_until = NULL
         WHERE person_id = $1",
    )
    .bind(session.person_id)
    .bind(&digest.salt[..])
    .bind(&digest.hash[..])
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM person_session WHERE person_id = $1 AND token_digest <> $2")
        .bind(session.person_id)
        .bind(credential_digest(&session.token).as_ref())
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM console_session WHERE person_id = $1")
        .bind(session.person_id)
        .execute(&mut *tx)
        .await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "identity.password_changed",
        &session.person_id.to_string(),
        version,
        json!({"forced": required}),
    )
    .await?;
    tx.commit().await?;
    let target = if next == "/account" {
        "/account?notice=password_changed".to_owned()
    } else {
        next
    };
    Ok(Redirect::to(&target).into_response())
}

pub(super) async fn logout(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<super::ProtectedForm>,
) -> Result<Response, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    if let Some(session) = current_identity_session(&mut tx, &headers).await? {
        session.verify_csrf(&input.csrf)?;
        sqlx::query("DELETE FROM person_session WHERE token_digest = $1")
            .bind(credential_digest(&session.token).as_ref())
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    let cookie = format!("{COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0");
    Ok((
        [(header::SET_COOKIE, cookie)],
        Redirect::to("/login?notice=logged_out"),
    )
        .into_response())
}
