use axum::{
    Form,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{Html, Redirect},
};
use serde::Deserialize;
use serde_json::json;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::{
    Console, Role, WebError, governance::validate_decision_reason, lock_installation, pager,
    require_group, session_as, session_in, view,
};
use crate::store::audit;

const STATUSES: [&str; 8] = [
    "all",
    "pending",
    "approved",
    "executing",
    "applied",
    "failed",
    "rejected",
    "withdrawn",
];

pub(super) struct OperationRow {
    pub operation_id: Uuid,
    pub application_id: String,
    pub action: String,
    pub target: String,
    pub summary: String,
    pub requester: String,
    pub status: String,
    pub reason: String,
    pub decision_reason: String,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub receipt: Option<String>,
    pub execution_error: String,
}

#[derive(Deserialize)]
pub(super) struct OperationsQuery {
    status: Option<String>,
    notice: Option<String>,
    page: Option<i64>,
}

pub(super) async fn page(
    State(state): State<Console>,
    headers: HeaderMap,
    Query(query): Query<OperationsQuery>,
) -> Result<Html<String>, WebError> {
    let mut tx = state.pool.begin().await?;
    let session = session_in(
        &mut tx,
        &headers,
        &[Role::System, Role::Security, Role::Audit],
    )
    .await?;
    require_group(&session)?;
    let status = query.status.as_deref().unwrap_or("all");
    if !STATUSES.contains(&status) {
        return Err(WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "无效的受管操作状态筛选值。",
        ));
    }
    let page = query.page.unwrap_or(1).max(1);
    let counts = sqlx::query_as::<_, (String, i64)>(
        "SELECT status, count(*) FROM managed_operation GROUP BY status",
    )
    .fetch_all(&mut *tx)
    .await?;
    let mut rows = sqlx::query_as::<
        _,
        (
            Uuid,
            String,
            String,
            String,
            serde_json::Value,
            String,
            String,
            String,
            String,
            String,
            Option<String>,
            Option<serde_json::Value>,
            String,
        ),
    >(
        r#"SELECT o.operation_id, o.application_id, o.action, o.target, o.summary, p.username,
                  o.status, o.reason, o.decision_reason,
                  to_char(o.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS'),
                  to_char(o.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS'),
                  o.receipt, o.execution_error
           FROM managed_operation o JOIN person p ON p.id = o.requester_id
           WHERE ($1 = 'all' OR o.status = $1)
           ORDER BY o.created_at DESC, o.operation_id LIMIT 201 OFFSET $2"#,
    )
    .bind(status)
    .bind((page - 1) * 200)
    .fetch_all(&mut *tx)
    .await?;
    let has_next = rows.len() > 200;
    rows.truncate(200);
    let pager = pager("/console/operations", page, has_next, &[("status", status)]);
    let rows = rows
        .into_iter()
        .map(
            |(
                operation_id,
                application_id,
                action,
                target,
                summary,
                requester,
                status,
                reason,
                decision_reason,
                created_at,
                expires_at,
                receipt,
                execution_error,
            )| OperationRow {
                operation_id,
                application_id,
                action,
                target,
                summary: summary.to_string(),
                requester,
                status,
                reason,
                decision_reason,
                created_at,
                expires_at,
                receipt: receipt.map(|value| value.to_string()),
                execution_error,
            },
        )
        .collect();
    let notice = match query.notice.as_deref() {
        Some("approved") => Some("受管操作已批准，应用可在有效期内核销执行授权。"),
        Some("rejected") => Some("受管操作已拒绝。"),
        _ => None,
    };
    Ok(Html(view::operations(
        &session, status, &counts, rows, notice, &pager,
    )))
}

#[derive(Deserialize)]
pub(super) struct DecisionForm {
    csrf: String,
    #[serde(default)]
    decision_reason: String,
}

struct LockedOperation {
    application_id: String,
    action: String,
    requester_id: Uuid,
    status: String,
}

async fn lock_operation(
    tx: &mut Transaction<'_, Postgres>,
    operation_id: Uuid,
) -> Result<LockedOperation, WebError> {
    let Some((application_id, action, requester_id, status)) =
        sqlx::query_as::<_, (String, String, Uuid, String)>(
            "SELECT application_id, action, requester_id, status FROM managed_operation
             WHERE operation_id = $1 FOR UPDATE",
        )
        .bind(operation_id)
        .fetch_optional(&mut **tx)
        .await?
    else {
        return Err(WebError::Input(StatusCode::NOT_FOUND, "未找到该受管操作。"));
    };
    Ok(LockedOperation {
        application_id,
        action,
        requester_id,
        status,
    })
}

pub(super) async fn approve(
    State(state): State<Console>,
    Path(operation_id): Path<Uuid>,
    headers: HeaderMap,
    Form(input): Form<DecisionForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    let version = lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::Security).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    let reason = validate_decision_reason(&input.decision_reason)?;

    let row = lock_operation(&mut tx, operation_id).await?;
    if row.status != "pending" {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该操作状态已变化，无法重复裁决，请刷新查看最新状态。",
        ));
    }
    let same_person = row.requester_id == session.person_id;
    if same_person && session.mode == "strict" {
        return Err(WebError::Input(
            StatusCode::FORBIDDEN,
            "严格模式下不能复核本人发起的操作。",
        ));
    }
    sqlx::query(
        "UPDATE managed_operation
         SET status = 'approved', approver_id = $2, approver_role = $3, same_person_cross_role = $4,
             decision_reason = $5, decided_at = clock_timestamp(),
             expires_at = clock_timestamp() + interval '15 minutes'
         WHERE operation_id = $1 AND status = 'pending'",
    )
    .bind(operation_id)
    .bind(session.person_id)
    .bind(session.role.code())
    .bind(same_person)
    .bind(reason)
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "operation.approved",
        &operation_id.to_string(),
        version,
        json!({
            "operation_id": operation_id,
            "application_id": row.application_id,
            "action": row.action,
            "role": session.role.code(),
            "same_person_cross_role": same_person,
            "decision_reason": reason,
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/operations?notice=approved"))
}

pub(super) async fn reject(
    State(state): State<Console>,
    Path(operation_id): Path<Uuid>,
    headers: HeaderMap,
    Form(input): Form<DecisionForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    let version = lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::Security).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    let reason = validate_decision_reason(&input.decision_reason)?;

    let row = lock_operation(&mut tx, operation_id).await?;
    if row.status != "pending" {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该操作状态已变化，无法重复裁决，请刷新查看最新状态。",
        ));
    }
    let same_person = row.requester_id == session.person_id;
    if same_person && session.mode == "strict" {
        return Err(WebError::Input(
            StatusCode::FORBIDDEN,
            "严格模式下不能复核本人发起的操作。",
        ));
    }
    sqlx::query(
        "UPDATE managed_operation
         SET status = 'rejected', approver_id = $2, approver_role = $3, same_person_cross_role = $4,
             decision_reason = $5, decided_at = clock_timestamp()
         WHERE operation_id = $1 AND status = 'pending'",
    )
    .bind(operation_id)
    .bind(session.person_id)
    .bind(session.role.code())
    .bind(same_person)
    .bind(reason)
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "operation.rejected",
        &operation_id.to_string(),
        version,
        json!({
            "operation_id": operation_id,
            "application_id": row.application_id,
            "action": row.action,
            "role": session.role.code(),
            "same_person_cross_role": same_person,
            "decision_reason": reason,
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/operations?notice=rejected"))
}
