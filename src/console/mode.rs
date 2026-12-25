use axum::{
    Form,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::Redirect,
};
use serde::Deserialize;
use serde_json::json;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::{
    Console, ProtectedForm, Role, WebError, appointments::conflicts, bump_auth_version,
    governance::validate_decision_reason, lock_installation, require_group, session_as,
};
use crate::store::audit;

const MODES: [&str; 2] = ["strict", "relaxed"];

pub(super) struct ModeChangeRow {
    pub operation_id: Uuid,
    pub from_mode: String,
    pub to_mode: String,
    pub status: String,
    pub requester_id: Uuid,
    pub requester_username: String,
    pub approver_username: Option<String>,
    pub same_person_cross_role: bool,
    pub reason: String,
    pub decision_reason: String,
    pub created_at: String,
}

pub(super) async fn recent(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Vec<ModeChangeRow>, sqlx::Error> {
    let rows = sqlx::query_as::<
        _,
        (
            Uuid,
            String,
            String,
            String,
            Uuid,
            String,
            Option<String>,
            bool,
            String,
            String,
            String,
        ),
    >(
        r#"SELECT c.operation_id, c.from_mode, c.to_mode, c.status, c.requester_id, r.username,
                  ap.username, c.same_person_cross_role, c.reason, c.decision_reason,
                  to_char(c.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')
           FROM mode_change c
           JOIN person r ON r.id = c.requester_id
           LEFT JOIN person ap ON ap.id = c.approver_id
           ORDER BY c.created_at DESC, c.operation_id LIMIT 20"#,
    )
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(
                operation_id,
                from_mode,
                to_mode,
                status,
                requester_id,
                requester_username,
                approver_username,
                same_person_cross_role,
                reason,
                decision_reason,
                created_at,
            )| ModeChangeRow {
                operation_id,
                from_mode,
                to_mode,
                status,
                requester_id,
                requester_username,
                approver_username,
                same_person_cross_role,
                reason,
                decision_reason,
                created_at,
            },
        )
        .collect())
}

#[derive(Deserialize)]
pub(super) struct SubmitForm {
    csrf: String,
    mode: String,
    #[serde(default)]
    reason: String,
}

pub(super) async fn submit(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<SubmitForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let to_mode = parse_mode(&input.mode)?;
    let reason = validate_decision_reason(&input.reason)?.to_owned();
    let mut tx = state.pool.begin().await?;
    let version = lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;

    if session.mode == to_mode {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "当前已是该治理模式，无需变更。",
        ));
    }
    let pending: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM mode_change WHERE status = 'pending')")
            .fetch_one(&mut *tx)
            .await?;
    if pending {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "已有待复核的治理模式变更，请先完成或撤回。",
        ));
    }
    let current_conflicts = conflicts(&mut tx).await?;
    if to_mode == "strict" && !current_conflicts.is_empty() {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "存在兼任任命，无法切换到严格模式，请先解除冲突任命。",
        ));
    }

    let before_state = json!({
        "mode": session.mode,
        "conflicts": current_conflicts
            .iter()
            .map(|(role, username)| json!({"role": role, "username": username}))
            .collect::<Vec<_>>(),
    });
    let after_state = json!({"mode": to_mode});
    let operation_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO mode_change (
            operation_id, from_mode, to_mode, before_state, after_state, reason,
            requester_id, requester_role, submitted_auth_version, status
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'pending')",
    )
    .bind(operation_id)
    .bind(&session.mode)
    .bind(to_mode)
    .bind(&before_state)
    .bind(&after_state)
    .bind(&reason)
    .bind(session.person_id)
    .bind(session.role.code())
    .bind(version)
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "governance_mode.change_submitted",
        &operation_id.to_string(),
        version,
        json!({
            "operation_id": operation_id,
            "from_mode": session.mode,
            "to_mode": to_mode,
            "role": session.role.code(),
            "reason": reason,
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/appointments?notice=mode_submitted"))
}

#[derive(Deserialize)]
pub(super) struct DecisionForm {
    csrf: String,
    #[serde(default)]
    decision_reason: String,
}

struct LockedChange {
    from_mode: String,
    to_mode: String,
    requester_id: Uuid,
    status: String,
}

async fn lock_change(
    tx: &mut Transaction<'_, Postgres>,
    operation_id: Uuid,
) -> Result<LockedChange, WebError> {
    let Some((from_mode, to_mode, requester_id, status)) =
        sqlx::query_as::<_, (String, String, Uuid, String)>(
            "SELECT from_mode, to_mode, requester_id, status FROM mode_change
             WHERE operation_id = $1 FOR UPDATE",
        )
        .bind(operation_id)
        .fetch_optional(&mut **tx)
        .await?
    else {
        return Err(WebError::Input(
            StatusCode::NOT_FOUND,
            "未找到该治理模式变更申请。",
        ));
    };
    Ok(LockedChange {
        from_mode,
        to_mode,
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
    let current_version = lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::Security).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    let reason = validate_decision_reason(&input.decision_reason)?;

    let row = lock_change(&mut tx, operation_id).await?;
    if row.status != "pending" {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该申请状态已变化，无法重复裁决，请刷新查看最新状态。",
        ));
    }
    let same_person = row.requester_id == session.person_id;
    if same_person && session.mode == "strict" {
        return Err(WebError::Input(
            StatusCode::FORBIDDEN,
            "严格模式下不能复核本人发起的申请。",
        ));
    }
    if session.mode != row.from_mode {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "当前治理模式已变化，请撤回后重新提交。",
        ));
    }
    if row.to_mode == "strict" && !conflicts(&mut tx).await?.is_empty() {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "仍存在兼任任命，无法切换到严格模式，请先解除冲突任命。",
        ));
    }

    let updated =
        sqlx::query("UPDATE installation SET governance_mode = $1 WHERE governance_mode = $2")
            .bind(&row.to_mode)
            .bind(&row.from_mode)
            .execute(&mut *tx)
            .await?;
    if updated.rows_affected() != 1 {
        return Err(WebError::Unavailable);
    }
    let new_version = bump_auth_version(&mut tx).await?;
    sqlx::query(
        "UPDATE mode_change
         SET status = 'applied', approver_id = $2, approver_role = $3, same_person_cross_role = $4,
             decision_reason = $5, decided_at = clock_timestamp(), executed_at = clock_timestamp(),
             executed_auth_version = $6
         WHERE operation_id = $1",
    )
    .bind(operation_id)
    .bind(session.person_id)
    .bind(session.role.code())
    .bind(same_person)
    .bind(reason)
    .bind(new_version)
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "governance_mode.change_approved",
        &operation_id.to_string(),
        current_version,
        json!({
            "operation_id": operation_id,
            "from_mode": row.from_mode,
            "to_mode": row.to_mode,
            "role": session.role.code(),
            "same_person_cross_role": same_person,
            "decision_reason": reason,
        }),
    )
    .await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "installation.mode_changed",
        &operation_id.to_string(),
        new_version,
        json!({
            "operation_id": operation_id,
            "from_mode": row.from_mode,
            "to_mode": row.to_mode,
            "role": session.role.code(),
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/appointments?notice=mode_applied"))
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

    let row = lock_change(&mut tx, operation_id).await?;
    if row.status != "pending" {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该申请状态已变化，无法重复裁决，请刷新查看最新状态。",
        ));
    }
    let same_person = row.requester_id == session.person_id;
    if same_person && session.mode == "strict" {
        return Err(WebError::Input(
            StatusCode::FORBIDDEN,
            "严格模式下不能复核本人发起的申请。",
        ));
    }
    sqlx::query(
        "UPDATE mode_change
         SET status = 'rejected', approver_id = $2, approver_role = $3, same_person_cross_role = $4,
             decision_reason = $5, decided_at = clock_timestamp()
         WHERE operation_id = $1",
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
        "governance_mode.change_rejected",
        &operation_id.to_string(),
        version,
        json!({
            "operation_id": operation_id,
            "from_mode": row.from_mode,
            "to_mode": row.to_mode,
            "role": session.role.code(),
            "same_person_cross_role": same_person,
            "decision_reason": reason,
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/appointments?notice=mode_rejected"))
}

pub(super) async fn withdraw(
    State(state): State<Console>,
    Path(operation_id): Path<Uuid>,
    headers: HeaderMap,
    Form(input): Form<ProtectedForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    let version = lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;

    let row = lock_change(&mut tx, operation_id).await?;
    if row.requester_id != session.person_id {
        return Err(WebError::Forbidden);
    }
    if row.status != "pending" {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该申请当前不处于待复核状态，无法撤回。",
        ));
    }
    sqlx::query(
        "UPDATE mode_change SET status = 'withdrawn', decided_at = clock_timestamp()
         WHERE operation_id = $1",
    )
    .bind(operation_id)
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "governance_mode.change_withdrawn",
        &operation_id.to_string(),
        version,
        json!({
            "operation_id": operation_id,
            "from_mode": row.from_mode,
            "to_mode": row.to_mode,
            "role": session.role.code(),
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/appointments?notice=mode_withdrawn"))
}

fn parse_mode(raw: &str) -> Result<&'static str, WebError> {
    MODES
        .iter()
        .copied()
        .find(|mode| *mode == raw)
        .ok_or(WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "请选择有效的治理模式。",
        ))
}
