use axum::{
    Form,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use super::{
    Console, ProtectedForm, Role, WebError, bump_auth_version, lock_installation, pager,
    require_confirm, require_group, session_as, session_in, view,
};
use crate::store::{
    DeactivateError, DisableOutcome, audit, check_slug, check_text, credential_digest,
    disable_person_in_tx,
};

pub(super) struct SourceRow {
    pub id: String,
    pub name: String,
    pub active: bool,
    pub identities: i64,
}

pub(super) struct ExternalBindingRow {
    pub source_id: String,
    pub subject: String,
    pub username: String,
}

#[derive(Deserialize)]
pub(super) struct SourcesQuery {
    notice: Option<String>,
    page: Option<i64>,
}

pub(super) async fn page(
    State(state): State<Console>,
    headers: HeaderMap,
    Query(query): Query<SourcesQuery>,
) -> Result<Html<String>, WebError> {
    let mut tx = state.pool.begin().await?;
    let session = session_in(&mut tx, &headers, &[Role::System, Role::Security]).await?;
    require_group(&session)?;
    let page = query.page.unwrap_or(1).max(1);
    let mut raw_sources = sqlx::query_as::<_, (String, String, bool, i64)>(
        "SELECT s.id, s.name, s.active,
                (SELECT count(*) FROM external_identity e WHERE e.source_id = s.id)
         FROM identity_source s ORDER BY s.id LIMIT 201 OFFSET $1",
    )
    .bind((page - 1) * 200)
    .fetch_all(&mut *tx)
    .await?;
    let has_next = raw_sources.len() > 200;
    raw_sources.truncate(200);
    let pager = pager("/console/identity-sources", page, has_next, &[]);
    let sources = raw_sources
        .into_iter()
        .map(|(id, name, active, identities)| SourceRow {
            id,
            name,
            active,
            identities,
        })
        .collect();
    let bindings = sqlx::query_as::<_, (String, String, String)>(
        "SELECT e.source_id, e.subject, p.username
         FROM external_identity e JOIN person p ON p.id = e.person_id
         ORDER BY e.source_id, e.subject",
    )
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .map(|(source_id, subject, username)| ExternalBindingRow {
        source_id,
        subject,
        username,
    })
    .collect();
    let people = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT id, username FROM person WHERE active ORDER BY username",
    )
    .fetch_all(&mut *tx)
    .await?;
    let notice = match query.notice.as_deref() {
        Some("disabled") => Some("身份源已停用，后续同步将被拒绝。"),
        Some("rebound") => Some("外部身份已重新绑定。"),
        Some("merged") => Some("人员已合并，原人员已停用。"),
        _ => None,
    };
    Ok(Html(view::identity_sources(
        &session, sources, bindings, people, notice, &pager,
    )))
}

#[derive(Deserialize)]
pub(super) struct SourceForm {
    csrf: String,
    id: String,
    name: String,
}

pub(super) async fn create(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<SourceForm>,
) -> Result<Response, WebError> {
    state.verify_origin(&headers)?;
    let source_id = input.id.trim();
    check_slug(source_id).map_err(|_| {
        WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "身份源标识须使用小写英文字母、数字、点、连字符或下划线。",
        )
    })?;
    let name = input.name.trim();
    check_text(name, 100).map_err(|_| {
        WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "身份源名称不能为空且不能超过 100 个字符。",
        )
    })?;
    let mut raw = [0u8; 32];
    SystemRandom::new()
        .fill(&mut raw)
        .map_err(|_| WebError::Unavailable)?;
    let token = URL_SAFE_NO_PAD.encode(raw);

    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    let inserted = sqlx::query(
        "INSERT INTO identity_source (id, name, token_digest) VALUES ($1, $2, $3)
         ON CONFLICT DO NOTHING",
    )
    .bind(source_id)
    .bind(name)
    .bind(credential_digest(&token).as_ref())
    .execute(&mut *tx)
    .await?;
    if inserted.rows_affected() == 0 {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该身份源标识已存在。",
        ));
    }
    let version = bump_auth_version(&mut tx).await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "identity_source.created",
        source_id,
        version,
        json!({"name": name, "role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Html(view::identity_source_token(
        &session,
        Some(source_id),
        &token,
        Some("身份源已创建，同步凭据仅显示这一次。"),
    ))
    .into_response())
}

pub(super) async fn rotate_token(
    State(state): State<Console>,
    Path(source_id): Path<String>,
    headers: HeaderMap,
    Form(input): Form<ProtectedForm>,
) -> Result<Response, WebError> {
    state.verify_origin(&headers)?;
    let mut raw = [0u8; 32];
    SystemRandom::new()
        .fill(&mut raw)
        .map_err(|_| WebError::Unavailable)?;
    let token = URL_SAFE_NO_PAD.encode(raw);
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    require_confirm(&input.confirm)?;
    let updated = sqlx::query(
        "UPDATE identity_source SET token_digest = $2
         WHERE id = $1 AND active RETURNING id",
    )
    .bind(&source_id)
    .bind(credential_digest(&token).as_ref())
    .fetch_optional(&mut *tx)
    .await?;
    if updated.is_none() {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "身份源不存在或已停用，无法轮换凭据。",
        ));
    }
    let version = bump_auth_version(&mut tx).await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "identity_source.token_rotated",
        &source_id,
        version,
        json!({"source_id": source_id, "role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Html(view::identity_source_token(
        &session,
        Some(&source_id),
        &token,
        Some("同步凭据已轮换，旧凭据立即失效。"),
    ))
    .into_response())
}

pub(super) async fn disable(
    State(state): State<Console>,
    Path(source_id): Path<String>,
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
    sqlx::query("UPDATE identity_source SET active = false WHERE id = $1")
        .bind(&source_id)
        .execute(&mut *tx)
        .await?;
    let version = bump_auth_version(&mut tx).await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "identity_source.disabled",
        &source_id,
        version,
        json!({"role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/identity-sources?notice=disabled"))
}

#[derive(Deserialize)]
pub(super) struct RebindForm {
    csrf: String,
    source_id: String,
    subject: String,
    person_id: String,
}

pub(super) async fn rebind(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<RebindForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let person_id = Uuid::parse_str(input.person_id.trim())
        .map_err(|_| WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "请选择有效的人员。"))?;
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    let updated = sqlx::query(
        "UPDATE external_identity SET person_id = $3 WHERE source_id = $1 AND subject = $2",
    )
    .bind(input.source_id.trim())
    .bind(input.subject.trim())
    .bind(person_id)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() == 0 {
        return Err(WebError::Input(
            StatusCode::NOT_FOUND,
            "未找到该外部身份绑定，请刷新后重试。",
        ));
    }
    let version = bump_auth_version(&mut tx).await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "identity.rebound",
        &format!("{}:{}", input.source_id.trim(), input.subject.trim()),
        version,
        json!({"source_id": input.source_id.trim(), "subject": input.subject.trim(),
               "person_id": person_id, "role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/identity-sources?notice=rebound"))
}

#[derive(Deserialize)]
pub(super) struct MergeForm {
    csrf: String,
    from_person_id: String,
    into_person_id: String,
    confirm: String,
}

pub(super) async fn merge(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<MergeForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let from = Uuid::parse_str(input.from_person_id.trim())
        .map_err(|_| WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "请选择有效的原人员。"))?;
    let into = Uuid::parse_str(input.into_person_id.trim())
        .map_err(|_| WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "请选择有效的目标人员。"))?;
    if from == into {
        return Err(WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "原人员与目标人员不能相同。",
        ));
    }
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM person WHERE id = $1)")
        .bind(into)
        .fetch_one(&mut *tx)
        .await?;
    if !exists {
        return Err(WebError::Input(
            StatusCode::NOT_FOUND,
            "目标人员不存在，请刷新后重试。",
        ));
    }
    let source: Option<(bool, String)> =
        sqlx::query_as("SELECT active, username FROM person WHERE id = $1")
            .bind(from)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((source_active, source_username)) = source else {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "原人员不存在或已停用，无法合并。",
        ));
    };
    if !source_active {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "原人员已停用，无法合并。",
        ));
    }
    if input.confirm.trim() != source_username {
        return Err(WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "请准确输入原人员标识以确认合并。",
        ));
    }
    let appointment_held: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM appointment WHERE person_id = $1)")
            .bind(from)
            .fetch_one(&mut *tx)
            .await?;
    if appointment_held {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "原人员仍担任三员岗位，请先办理任命变更或撤销后再合并。",
        ));
    }
    let pending_work: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM managed_operation
                        WHERE requester_id = $1 AND status IN ('pending', 'approved', 'executing'))
            OR EXISTS (SELECT FROM governance_approval
                       WHERE person_id = $1 AND status = 'pending')
            OR EXISTS (SELECT FROM role_grant_change
                       WHERE person_id = $1 AND status = 'pending')
            OR EXISTS (SELECT FROM appointment_change
                       WHERE status = 'pending'
                         AND (from_person_id = $1 OR to_person_id = $1))
            OR EXISTS (SELECT FROM recovery_request
                       WHERE status = 'pending'
                         AND (target_person_id = $1 OR created_by = $1))",
    )
    .bind(from)
    .fetch_one(&mut *tx)
    .await?;
    if pending_work {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "原人员仍有待处理或执行中的治理操作，请先完成或取消后再合并。",
        ));
    }
    let is_recovery_contact: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM recovery_contact WHERE person_id = $1)")
            .bind(from)
            .fetch_one(&mut *tx)
            .await?;
    if is_recovery_contact {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "原人员是恢复联系人，不能直接合并，请先更换恢复联系人。",
        ));
    }

    sqlx::query("UPDATE external_identity SET person_id = $2 WHERE person_id = $1")
        .bind(from)
        .bind(into)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "UPDATE identity_binding SET person_id = $2 WHERE person_id = $1
         AND NOT EXISTS (SELECT FROM identity_binding b
                         WHERE b.application_id = identity_binding.application_id
                           AND b.subject = identity_binding.subject AND b.person_id = $2)",
    )
    .bind(from)
    .bind(into)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM identity_binding WHERE person_id = $1")
        .bind(from)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "DELETE FROM action_grant r
         WHERE r.person_id = $1
           AND EXISTS (SELECT FROM action_grant x
                       WHERE x.person_id = $2 AND x.application_id = r.application_id
                         AND x.action = r.action AND x.effect = r.effect
                         AND x.scope = r.scope)",
    )
    .bind(from)
    .bind(into)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE action_grant SET person_id = $2 WHERE person_id = $1")
        .bind(from)
        .bind(into)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "DELETE FROM role_grant r
         WHERE r.person_id = $1 AND r.group_id IS NULL
           AND EXISTS (SELECT FROM role_grant x
                       WHERE x.person_id = $2 AND x.group_id IS NULL
                         AND x.application_id = r.application_id
                         AND x.role_id = r.role_id
                         AND x.organization_id IS NOT DISTINCT FROM r.organization_id)",
    )
    .bind(from)
    .bind(into)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE role_grant SET person_id = $2 WHERE person_id = $1")
        .bind(from)
        .bind(into)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO member_group_person (group_id, person_id)
         SELECT group_id, $2 FROM member_group_person WHERE person_id = $1
         ON CONFLICT DO NOTHING",
    )
    .bind(from)
    .bind(into)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM member_group_person WHERE person_id = $1")
        .bind(from)
        .execute(&mut *tx)
        .await?;
    match disable_person_in_tx(&mut tx, from)
        .await
        .map_err(|error| match error {
            DeactivateError::AppointmentHeld => WebError::Input(
                StatusCode::CONFLICT,
                "原人员仍担任三员岗位，请先办理任命变更或撤销后再合并。",
            ),
            DeactivateError::RecoveryContactHeld => WebError::Input(
                StatusCode::CONFLICT,
                "原人员是恢复联系人，不能直接合并，请先更换恢复联系人。",
            ),
            DeactivateError::Database(error) => WebError::from(error),
        })? {
        DisableOutcome::NotFound => {
            return Err(WebError::Input(
                StatusCode::NOT_FOUND,
                "原人员不存在，请刷新后重试。",
            ));
        }
        DisableOutcome::AlreadyDisabled { .. } | DisableOutcome::Changed { .. } => {}
    }
    let target_has_account: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM console_account WHERE person_id = $1)")
            .bind(into)
            .fetch_one(&mut *tx)
            .await?;
    if target_has_account {
        sqlx::query("DELETE FROM console_account WHERE person_id = $1")
            .bind(from)
            .execute(&mut *tx)
            .await?;
    } else {
        sqlx::query("UPDATE console_account SET person_id = $2 WHERE person_id = $1")
            .bind(from)
            .bind(into)
            .execute(&mut *tx)
            .await?;
    }
    let version = bump_auth_version(&mut tx).await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "person.merged",
        &from.to_string(),
        version,
        json!({"into_person_id": into, "role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/identity-sources?notice=merged"))
}
