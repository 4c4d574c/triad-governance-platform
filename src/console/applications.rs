use std::collections::HashMap;

use axum::{
    Form,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use super::{
    Console, ProtectedForm, Role, WebError, bump_auth_version, lock_installation, pager,
    require_confirm, require_group, session_as, view,
};
use crate::store::{
    DisableOutcome, audit, check_slug, check_text, decode_ed25519_public_key, disable_app_in_tx,
    register_app_in_tx, rotate_credential_in_tx,
};

#[derive(Deserialize)]
pub(super) struct AppsQuery {
    notice: Option<String>,
    page: Option<i64>,
}

pub(super) struct AppRow {
    pub id: String,
    pub issuer: String,
    pub active: bool,
    pub revocation_pending: bool,
    pub pending_operations: Vec<Uuid>,
    pub redirects: Vec<String>,
    pub service_actions: Vec<String>,
}

pub(super) struct BindingRow {
    pub application_id: String,
    pub subject: String,
    pub username: String,
    pub person_active: bool,
}

pub(super) async fn page(
    State(state): State<Console>,
    headers: HeaderMap,
    Query(query): Query<AppsQuery>,
) -> Result<Html<String>, WebError> {
    let mut tx = state.pool.begin().await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    let page = query.page.unwrap_or(1).max(1);
    let mut raw_apps = sqlx::query_as::<_, (String, String, bool, bool)>(
        "SELECT id, issuer, active, revocation_pending
         FROM application ORDER BY id LIMIT 201 OFFSET $1",
    )
    .bind((page - 1) * 200)
    .fetch_all(&mut *tx)
    .await?;
    let has_next = raw_apps.len() > 200;
    raw_apps.truncate(200);
    let pager = pager("/console/applications", page, has_next, &[]);
    let pending_ops = sqlx::query_as::<_, (String, Uuid)>(
        "SELECT application_id, operation_id FROM managed_operation
         WHERE status = 'executing' ORDER BY created_at, operation_id",
    )
    .fetch_all(&mut *tx)
    .await?;
    let mut ops_by_app: HashMap<String, Vec<Uuid>> = HashMap::new();
    for (app_id, op_id) in pending_ops {
        ops_by_app.entry(app_id).or_default().push(op_id);
    }
    let redirect_rows = sqlx::query_as::<_, (String, String)>(
        "SELECT application_id, uri FROM application_redirect ORDER BY application_id, uri",
    )
    .fetch_all(&mut *tx)
    .await?;
    let mut redirects_by_app: HashMap<String, Vec<String>> = HashMap::new();
    for (app_id, uri) in redirect_rows {
        redirects_by_app.entry(app_id).or_default().push(uri);
    }
    let service_rows = sqlx::query_as::<_, (String, String)>(
        "SELECT application_id, action FROM application_service_action
         ORDER BY application_id, action",
    )
    .fetch_all(&mut *tx)
    .await?;
    let mut service_by_app: HashMap<String, Vec<String>> = HashMap::new();
    for (app_id, action) in service_rows {
        service_by_app.entry(app_id).or_default().push(action);
    }
    let apps: Vec<AppRow> = raw_apps
        .into_iter()
        .map(|(id, issuer, active, revocation_pending)| AppRow {
            service_actions: service_by_app.remove(&id).unwrap_or_default(),
            redirects: redirects_by_app.remove(&id).unwrap_or_default(),
            pending_operations: ops_by_app.remove(&id).unwrap_or_default(),
            id,
            issuer,
            active,
            revocation_pending,
        })
        .collect();
    let bindings = sqlx::query_as::<_, (String, String, String, bool)>(
        "SELECT b.application_id, b.subject, p.username, p.active
         FROM identity_binding b JOIN person p ON p.id = b.person_id
         ORDER BY b.application_id, b.subject",
    )
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .map(
        |(application_id, subject, username, person_active)| BindingRow {
            application_id,
            subject,
            username,
            person_active,
        },
    )
    .collect();
    let people = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT id, username FROM person WHERE active ORDER BY username",
    )
    .fetch_all(&mut *tx)
    .await?;
    let notice = match query.notice.as_deref() {
        Some("app_disabled") => Some("应用已停用，新鉴权请求立即失效。"),
        Some("app_enabled") => Some("应用已启用，可重新接收鉴权请求。"),
        Some("key_rotated") => Some("签名公钥已轮换，旧公钥在 60 秒过渡期内仍可验证。"),
        Some("app_revocation_pending") => {
            Some("应用新访问已关闭，正在等待进行中的执行回执完成停用。")
        }
        Some("identity_bound") => Some("应用身份绑定已登记。"),
        _ => None,
    };
    Ok(Html(view::applications(
        &session, apps, bindings, people, notice, &pager,
    )))
}

#[derive(Deserialize)]
pub(super) struct RegisterAppForm {
    csrf: String,
    id: String,
    issuer: String,
    signing_public_key: String,
}

pub(super) async fn register(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<RegisterAppForm>,
) -> Result<Response, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    let id = input.id.trim();
    let issuer = input.issuer.trim();
    check_slug(id).map_err(|_| {
        WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "应用标识须使用小写英文字母、数字、点、连字符或下划线。",
        )
    })?;
    check_text(issuer, 250).map_err(|_| {
        WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "签发方（issuer）不能为空且不能超过 250 个字符。",
        )
    })?;
    let key = decode_ed25519_public_key(&input.signing_public_key).map_err(|_| {
        WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "签名公钥必须是 32 字节原始 Ed25519 公钥的无填充 base64url 编码。",
        )
    })?;
    let credential = register_app_in_tx(&mut tx, id, issuer, &key)
        .await
        .map_err(|error| {
            if error
                .downcast_ref::<sqlx::Error>()
                .and_then(sqlx::Error::as_database_error)
                .is_some_and(|db| db.is_unique_violation())
            {
                WebError::Input(StatusCode::CONFLICT, "该应用标识已存在。")
            } else {
                WebError::Unavailable
            }
        })?;
    let version = bump_auth_version(&mut tx).await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "application.registered",
        id,
        version,
        json!({
            "application_id": id,
            "issuer": issuer,
            "role": session.role.code()
        }),
    )
    .await?;
    tx.commit().await?;
    // Return the freshly generated credential exactly once on the POST response (Cache-Control: no-store);
    // the plaintext is never stored and cannot be retrieved again on reload or subsequent visits.
    Ok((
        StatusCode::CREATED,
        Html(view::application_credential(
            &session,
            id,
            issuer,
            &credential,
            version,
        )),
    )
        .into_response())
}

#[derive(Deserialize)]
pub(super) struct RedirectForm {
    csrf: String,
    application_id: String,
    uri: String,
}

pub(super) async fn add_redirect(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<RedirectForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let uri = input.uri.trim();
    check_text(uri, 250).map_err(|_| {
        WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "回调地址不能为空且不能超过 250 个字符。",
        )
    })?;
    let parsed = reqwest::Url::parse(uri).map_err(|_| {
        WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "回调地址必须是有效的绝对 URL。",
        )
    })?;
    let secure = parsed.scheme() == "https"
        || (parsed.scheme() == "http"
            && matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")));
    if !secure
        || parsed.fragment().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "回调地址必须使用 HTTPS（环回地址可用 HTTP），且不能包含用户信息或片段。",
        ));
    }
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    let app_id = input.application_id.trim();
    sqlx::query(
        "INSERT INTO application_redirect (application_id, uri) VALUES ($1, $2)
         ON CONFLICT DO NOTHING",
    )
    .bind(app_id)
    .bind(uri)
    .execute(&mut *tx)
    .await?;
    let version = bump_auth_version(&mut tx).await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "application.redirect_added",
        app_id,
        version,
        json!({"uri": uri, "role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/applications?notice=redirect"))
}

pub(super) async fn remove_redirect(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<RedirectForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    let app_id = input.application_id.trim();
    sqlx::query("DELETE FROM application_redirect WHERE application_id = $1 AND uri = $2")
        .bind(app_id)
        .bind(input.uri.trim())
        .execute(&mut *tx)
        .await?;
    let version = bump_auth_version(&mut tx).await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "application.redirect_removed",
        app_id,
        version,
        json!({"uri": input.uri.trim(), "role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/applications?notice=redirect"))
}

#[derive(Deserialize)]
pub(super) struct ServiceActionForm {
    csrf: String,
    application_id: String,
    action: String,
}

pub(super) async fn grant_service_action(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<ServiceActionForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let action = input.action.trim();
    check_text(action, 100).map_err(|_| {
        WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "动作标识不能为空且不能超过 100 个字符。",
        )
    })?;
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    sqlx::query(
        "INSERT INTO application_service_action (application_id, action) VALUES ($1, $2)
         ON CONFLICT DO NOTHING",
    )
    .bind(input.application_id.trim())
    .bind(action)
    .execute(&mut *tx)
    .await?;
    let version = bump_auth_version(&mut tx).await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "application.service_action_granted",
        input.application_id.trim(),
        version,
        json!({"action": action, "role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/applications?notice=service_action"))
}

pub(super) async fn revoke_service_action(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<ServiceActionForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    sqlx::query("DELETE FROM application_service_action WHERE application_id = $1 AND action = $2")
        .bind(input.application_id.trim())
        .bind(input.action.trim())
        .execute(&mut *tx)
        .await?;
    let version = bump_auth_version(&mut tx).await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "application.service_action_revoked",
        input.application_id.trim(),
        version,
        json!({"action": input.action.trim(), "role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/applications?notice=service_action"))
}

pub(super) async fn rotate(
    State(state): State<Console>,
    Path(app_id): Path<String>,
    headers: HeaderMap,
    Form(input): Form<ProtectedForm>,
) -> Result<Response, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    require_confirm(&input.confirm)?;
    let Some((issuer, active)) =
        sqlx::query_as::<_, (String, bool)>("SELECT issuer, active FROM application WHERE id = $1")
            .bind(&app_id)
            .fetch_optional(&mut *tx)
            .await?
    else {
        return Err(WebError::Input(
            StatusCode::NOT_FOUND,
            "未找到该应用，请刷新后重试。",
        ));
    };
    if !active {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该应用已停用，无法轮换凭据。",
        ));
    }
    let credential = rotate_credential_in_tx(&mut tx, &app_id).await?;
    let version = bump_auth_version(&mut tx).await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "application.credential_rotated",
        &app_id,
        version,
        json!({"application_id": app_id, "role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Html(view::application_credential(
            &session,
            &app_id,
            &issuer,
            &credential,
            version,
        )),
    )
        .into_response())
}

#[derive(Deserialize)]
pub(super) struct RotateKeyForm {
    csrf: String,
    application_id: String,
    issuer: String,
    signing_public_key: String,
    #[serde(default)]
    confirm: String,
}

pub(super) async fn rotate_key(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<RotateKeyForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let app_id = input.application_id.trim();
    check_slug(app_id)
        .map_err(|_| WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "请选择有效的应用。"))?;
    let issuer = input.issuer.trim();
    check_text(issuer, 250).map_err(|_| {
        WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "签发方不能为空且不能超过 250 个字符。",
        )
    })?;
    let key = decode_ed25519_public_key(&input.signing_public_key).map_err(|_| {
        WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "签名公钥必须是 32 字节原始 Ed25519 公钥的无填充 base64url 编码。",
        )
    })?;
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    require_confirm(&input.confirm)?;
    let active: Option<bool> = sqlx::query_scalar("SELECT active FROM application WHERE id = $1")
        .bind(app_id)
        .fetch_optional(&mut *tx)
        .await?;
    if active != Some(true) {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "应用不存在或已停用，无法轮换签名密钥。",
        ));
    }
    sqlx::query(
        "UPDATE application_signing_key
         SET retired_at = clock_timestamp() + interval '60 seconds'
         WHERE application_id = $1 AND retired_at IS NULL",
    )
    .bind(app_id)
    .execute(&mut *tx)
    .await?;
    let inserted = sqlx::query(
        "INSERT INTO application_signing_key (application_id, public_key, issuer)
         VALUES ($1, $2, $3) ON CONFLICT DO NOTHING RETURNING application_id",
    )
    .bind(app_id)
    .bind(&key)
    .bind(issuer)
    .fetch_optional(&mut *tx)
    .await?;
    if inserted.is_none() {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该签名公钥已登记，不能重复轮换。",
        ));
    }
    sqlx::query("UPDATE application SET signing_public_key = $2, issuer = $3 WHERE id = $1")
        .bind(app_id)
        .bind(&key)
        .bind(issuer)
        .execute(&mut *tx)
        .await?;
    let version = bump_auth_version(&mut tx).await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "application.signing_key_rotated",
        app_id,
        version,
        json!({"application_id": app_id, "issuer": issuer, "role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/applications?notice=key_rotated"))
}

pub(super) async fn disable(
    State(state): State<Console>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(input): Form<ProtectedForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    require_confirm(&input.confirm)?;
    let notice = match disable_app_in_tx(&mut tx, &id).await? {
        DisableOutcome::NotFound => {
            return Err(WebError::Input(StatusCode::NOT_FOUND, "未找到该应用。"));
        }
        DisableOutcome::AlreadyDisabled { pending } => {
            if pending {
                "app_revocation_pending"
            } else {
                "app_disabled"
            }
        }
        DisableOutcome::Changed { pending } => {
            let version = bump_auth_version(&mut tx).await?;
            audit(
                &mut tx,
                &format!("person:{}", session.person_id),
                if pending {
                    "application.revocation_pending"
                } else {
                    "application.disabled"
                },
                &id,
                version,
                json!({"application_id": id, "role": session.role.code()}),
            )
            .await?;
            tx.commit().await?;
            return Ok(Redirect::to(if pending {
                "/console/applications?notice=app_revocation_pending"
            } else {
                "/console/applications?notice=app_disabled"
            }));
        }
    };
    tx.rollback().await?;
    Ok(Redirect::to(&format!(
        "/console/applications?notice={notice}"
    )))
}

pub(super) async fn enable(
    State(state): State<Console>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(input): Form<ProtectedForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    let updated = sqlx::query(
        "UPDATE application SET active = true, revocation_pending = false
         WHERE id = $1 AND NOT active RETURNING id",
    )
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await?;
    if updated.is_none() {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "未找到该应用，或应用已处于启用状态。",
        ));
    }
    let version = bump_auth_version(&mut tx).await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "application.enabled",
        &id,
        version,
        json!({"application_id": id, "role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/applications?notice=app_enabled"))
}

#[derive(Deserialize)]
pub(super) struct BindIdentityForm {
    csrf: String,
    application_id: String,
    subject: String,
    person_id: String,
}

pub(super) async fn bind_identity(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<BindIdentityForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    let app_id = input.application_id.trim();
    let subject = input.subject.trim();
    check_slug(app_id)
        .map_err(|_| WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "请选择有效的应用。"))?;
    check_text(subject, 250).map_err(|_| {
        WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "外部主体标识不能为空且不能超过 250 个字符。",
        )
    })?;
    let person_id = Uuid::parse_str(input.person_id.trim())
        .map_err(|_| WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "请选择有效的人员。"))?;
    let app_active = sqlx::query_scalar::<_, bool>("SELECT active FROM application WHERE id = $1")
        .bind(app_id)
        .fetch_optional(&mut *tx)
        .await?;
    if app_active != Some(true) {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "应用不存在或已停用，无法新增身份绑定。",
        ));
    }
    let person_active = sqlx::query_scalar::<_, bool>("SELECT active FROM person WHERE id = $1")
        .bind(person_id)
        .fetch_optional(&mut *tx)
        .await?;
    if person_active != Some(true) {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "人员不存在或已停用，无法新增身份绑定。",
        ));
    }
    sqlx::query(
        "INSERT INTO identity_binding (application_id, subject, person_id) VALUES ($1, $2, $3)",
    )
    .bind(app_id)
    .bind(subject)
    .bind(person_id)
    .execute(&mut *tx)
    .await
    .map_err(|error| {
        if error
            .as_database_error()
            .is_some_and(|db| db.is_unique_violation())
        {
            WebError::Input(
                StatusCode::CONFLICT,
                "该应用下的外部主体标识已绑定到其他人员。",
            )
        } else {
            WebError::Unavailable
        }
    })?;
    let version = bump_auth_version(&mut tx).await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "identity.bound",
        &person_id.to_string(),
        version,
        json!({
            "application_id": app_id,
            "subject": subject,
            "role": session.role.code()
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/applications?notice=identity_bound"))
}
