use axum::{
    Form,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{Html, Redirect},
};
use serde::Deserialize;
use serde_json::json;

use super::{
    Console, Role, WebError, bump_auth_version, lock_installation, pager, require_group,
    session_as, session_in, view,
};
use crate::store::{audit, check_slug, check_text};

const GRANULARITIES: [&str; 3] = ["full", "denials", "summary"];

pub(super) struct AuditPolicyRow {
    pub application_id: String,
    pub action: String,
    pub granularity: String,
    pub updated_by: String,
    pub updated_at: String,
}

#[derive(Deserialize)]
pub(super) struct AuditPolicyQuery {
    notice: Option<String>,
    page: Option<i64>,
}

pub(super) async fn page(
    State(state): State<Console>,
    headers: HeaderMap,
    Query(query): Query<AuditPolicyQuery>,
) -> Result<Html<String>, WebError> {
    let page = query.page.unwrap_or(1).max(1);
    let mut tx = state.pool.begin().await?;
    let session = session_in(&mut tx, &headers, &[Role::System, Role::Audit]).await?;
    require_group(&session)?;
    let mut raw_policies = sqlx::query_as::<_, (String, String, String, String, String)>(
        r#"SELECT a.application_id, a.action, a.granularity, p.username,
                  to_char(a.updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')
           FROM audit_policy a JOIN person p ON p.id = a.updated_by
           ORDER BY a.application_id, a.action LIMIT 201 OFFSET $1"#,
    )
    .bind((page - 1) * 200)
    .fetch_all(&mut *tx)
    .await?;
    let has_next = raw_policies.len() > 200;
    raw_policies.truncate(200);
    let pager = pager("/console/audit-policy", page, has_next, &[]);
    let policies = raw_policies
        .into_iter()
        .map(
            |(application_id, action, granularity, updated_by, updated_at)| AuditPolicyRow {
                application_id,
                action,
                granularity,
                updated_by,
                updated_at,
            },
        )
        .collect();
    let applications = sqlx::query_scalar::<_, String>("SELECT id FROM application ORDER BY id")
        .fetch_all(&mut *tx)
        .await?;
    let retention_days: i32 = sqlx::query_scalar("SELECT audit_retention_days FROM installation")
        .fetch_one(&mut *tx)
        .await?;
    let notice = match query.notice.as_deref() {
        Some("saved") => Some("审计粒度已保存，后续判定按新粒度留痕。"),
        Some("removed") => Some("审计粒度已恢复为逐笔。"),
        Some("retention") => Some("审计留存期已更新，到期事件由管理命令 prune-audit 清理。"),
        _ => None,
    };
    Ok(Html(view::audit_policy(
        &session,
        policies,
        applications,
        retention_days,
        notice,
        &pager,
    )))
}

#[derive(Deserialize)]
pub(super) struct PolicyForm {
    csrf: String,
    application_id: String,
    action: String,
    granularity: String,
}

pub(super) async fn save(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<PolicyForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let application_id = input.application_id.trim();
    let action = input.action.trim();
    check_slug(application_id)
        .map_err(|_| WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "请选择有效的应用。"))?;
    check_text(action, 100).map_err(|_| {
        WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "动作标识不能为空且不能超过 100 个字符。",
        )
    })?;
    let granularity = GRANULARITIES
        .iter()
        .copied()
        .find(|value| *value == input.granularity)
        .ok_or(WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "请选择有效的审计粒度。",
        ))?;

    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    let app_exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM application WHERE id = $1)")
            .bind(application_id)
            .fetch_one(&mut *tx)
            .await?;
    if !app_exists {
        return Err(WebError::Input(
            StatusCode::NOT_FOUND,
            "所选应用不存在，请刷新后重试。",
        ));
    }
    sqlx::query(
        "INSERT INTO audit_policy (application_id, action, granularity, updated_by)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (application_id, action)
         DO UPDATE SET granularity = EXCLUDED.granularity, updated_by = EXCLUDED.updated_by,
                       updated_at = clock_timestamp()",
    )
    .bind(application_id)
    .bind(action)
    .bind(granularity)
    .bind(session.person_id)
    .execute(&mut *tx)
    .await?;
    let version = bump_auth_version(&mut tx).await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "audit_policy.updated",
        &format!("{application_id}:{action}"),
        version,
        json!({"application_id": application_id, "action": action, "granularity": granularity,
               "role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/audit-policy?notice=saved"))
}

#[derive(Deserialize)]
pub(super) struct DeleteForm {
    csrf: String,
    application_id: String,
    action: String,
}

#[derive(Deserialize)]
pub(super) struct RetentionForm {
    csrf: String,
    days: String,
}

pub(super) async fn set_retention(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<RetentionForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let days: i32 = input
        .days
        .trim()
        .parse()
        .ok()
        .filter(|value| (0..=36500).contains(value))
        .ok_or(WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "留存天数必须是 0 到 36500 之间的整数，0 表示不清理。",
        ))?;
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    sqlx::query("UPDATE installation SET audit_retention_days = $1")
        .bind(days)
        .execute(&mut *tx)
        .await?;
    let version = bump_auth_version(&mut tx).await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "audit_policy.retention_updated",
        "installation",
        version,
        json!({"audit_retention_days": days, "role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/audit-policy?notice=retention"))
}

pub(super) async fn delete(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<DeleteForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    sqlx::query("DELETE FROM audit_policy WHERE application_id = $1 AND action = $2")
        .bind(input.application_id.trim())
        .bind(input.action.trim())
        .execute(&mut *tx)
        .await?;
    let version = bump_auth_version(&mut tx).await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "audit_policy.removed",
        &format!("{}:{}", input.application_id.trim(), input.action.trim()),
        version,
        json!({"application_id": input.application_id.trim(), "action": input.action.trim(),
               "role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/audit-policy?notice=removed"))
}
