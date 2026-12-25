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
    Console, ProtectedForm, Role, WebError, bump_auth_version,
    governance::validate_decision_reason, lock_installation, require_group, session_as,
};
use crate::store::{application_manifest, audit, check_slug, check_text};

const EFFECTS: [&str; 2] = ["allow", "deny"];
const LEVELS: [&str; 3] = ["standard", "high_risk", "core"];
const DEFAULT_LEVEL: &str = "high_risk";

pub(super) struct LevelPolicyRow {
    pub application_id: String,
    pub action: String,
    pub effect: String,
    pub level: String,
    pub operation_id: Uuid,
    pub updated_at: String,
}

pub(super) struct LevelChangeRow {
    pub operation_id: Uuid,
    pub application_id: String,
    pub action: String,
    pub effect: String,
    pub level: String,
    pub requester_id: Uuid,
    pub requester_username: String,
    pub reason: String,
}

pub(super) async fn policies(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Vec<LevelPolicyRow>, sqlx::Error> {
    let rows = sqlx::query_as::<_, (String, String, String, String, Uuid, String)>(
        r#"SELECT application_id, action, effect, level, operation_id,
                  to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')
           FROM authorization_level_policy
           ORDER BY application_id, action, effect"#,
    )
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(application_id, action, effect, level, operation_id, updated_at)| LevelPolicyRow {
                application_id,
                action,
                effect,
                level,
                operation_id,
                updated_at,
            },
        )
        .collect())
}

pub(super) async fn pending_change(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Option<LevelChangeRow>, sqlx::Error> {
    let row = sqlx::query_as::<_, (Uuid, String, String, String, String, Uuid, String, String)>(
        r#"SELECT c.operation_id, c.application_id, c.action, c.effect, c.level,
                  c.requester_id, r.username, c.reason
           FROM authorization_level_change c
           JOIN person r ON r.id = c.requester_id
           WHERE c.status = 'pending'"#,
    )
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row.map(
        |(
            operation_id,
            application_id,
            action,
            effect,
            level,
            requester_id,
            requester_username,
            reason,
        )| LevelChangeRow {
            operation_id,
            application_id,
            action,
            effect,
            level,
            requester_id,
            requester_username,
            reason,
        },
    ))
}

/// The level a new grant of this shape is routed by; unconfigured shapes stay high risk.
pub(super) async fn resolve(
    tx: &mut Transaction<'_, Postgres>,
    application_id: &str,
    action: &str,
    effect: &str,
) -> Result<&'static str, sqlx::Error> {
    let level = sqlx::query_scalar::<_, String>(
        "SELECT level FROM authorization_level_policy
         WHERE application_id = $1 AND action = $2 AND effect = $3",
    )
    .bind(application_id)
    .bind(action)
    .bind(effect)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(level
        .and_then(|level| LEVELS.iter().copied().find(|known| *known == level))
        .unwrap_or(DEFAULT_LEVEL))
}

#[derive(Deserialize)]
pub(super) struct SubmitForm {
    csrf: String,
    application_id: String,
    #[serde(default)]
    action: String,
    effect: String,
    level: String,
    #[serde(default)]
    reason: String,
}

pub(super) async fn submit(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<SubmitForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let app_id = input.application_id.trim();
    check_slug(app_id)
        .map_err(|_| WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "请选择有效的应用。"))?;
    let effect = pick(&EFFECTS, &input.effect, "请选择有效的授权效果。")?;
    let action = input.action.trim();
    if action.is_empty() {
        return Err(WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "请选择要变更级别的动作。",
        ));
    }
    check_text(action, 100)
        .map_err(|_| WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "动作标识无效。"))?;
    let level = pick(&LEVELS, &input.level, "请选择有效的授权级别。")?;
    let reason = validate_decision_reason(&input.reason)?.to_owned();

    let mut tx = state.pool.begin().await?;
    let version = lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;

    let manifest = application_manifest(&mut tx, app_id)
        .await?
        .ok_or(WebError::Input(
            StatusCode::CONFLICT,
            "该应用尚未发布能力清单，无法变更授权级别。",
        ))?;
    if manifest.action(action).is_none() {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该应用的能力清单未登记此动作。",
        ));
    }
    let pending: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM authorization_level_change WHERE status = 'pending')",
    )
    .fetch_one(&mut *tx)
    .await?;
    if pending {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "已有待复核的授权级别变更，请先完成或撤回。",
        ));
    }
    let current = resolve(&mut tx, app_id, action, effect).await?;
    if current == level {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该组合当前已是此授权级别，无需变更。",
        ));
    }

    let operation_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO authorization_level_change (
            operation_id, application_id, action, effect, level, before_state, after_state,
            reason, requester_id, requester_role, submitted_auth_version, status
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'pending')",
    )
    .bind(operation_id)
    .bind(app_id)
    .bind(action)
    .bind(effect)
    .bind(level)
    .bind(json!({"level": current}))
    .bind(json!({"level": level}))
    .bind(&reason)
    .bind(session.person_id)
    .bind(session.role.code())
    .bind(version)
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "authorization_level.change_submitted",
        &operation_id.to_string(),
        version,
        json!({
            "operation_id": operation_id,
            "application_id": app_id,
            "action": action,
            "effect": effect,
            "from_level": current,
            "to_level": level,
            "role": session.role.code(),
            "reason": reason,
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(
        "/console/authorizations?notice=level_submitted",
    ))
}

#[derive(Deserialize)]
pub(super) struct DecisionForm {
    csrf: String,
    #[serde(default)]
    decision_reason: String,
}

struct LockedChange {
    application_id: String,
    action: String,
    effect: String,
    level: String,
    requester_id: Uuid,
    status: String,
}

async fn lock_change(
    tx: &mut Transaction<'_, Postgres>,
    operation_id: Uuid,
) -> Result<LockedChange, WebError> {
    let Some((application_id, action, effect, level, requester_id, status)) =
        sqlx::query_as::<_, (String, String, String, String, Uuid, String)>(
            "SELECT application_id, action, effect, level, requester_id, status
             FROM authorization_level_change WHERE operation_id = $1 FOR UPDATE",
        )
        .bind(operation_id)
        .fetch_optional(&mut **tx)
        .await?
    else {
        return Err(WebError::Input(
            StatusCode::NOT_FOUND,
            "未找到该授权级别变更申请。",
        ));
    };
    Ok(LockedChange {
        application_id,
        action,
        effect,
        level,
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
    let previous = resolve(&mut tx, &row.application_id, &row.action, &row.effect).await?;

    sqlx::query(
        "INSERT INTO authorization_level_policy (application_id, action, effect, level, operation_id)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (application_id, action, effect)
         DO UPDATE SET level = EXCLUDED.level, operation_id = EXCLUDED.operation_id, updated_at = clock_timestamp()",
    )
    .bind(&row.application_id)
    .bind(&row.action)
    .bind(&row.effect)
    .bind(&row.level)
    .bind(operation_id)
    .execute(&mut *tx)
    .await?;
    let new_version = bump_auth_version(&mut tx).await?;
    sqlx::query(
        "UPDATE authorization_level_change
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
        "authorization_level.change_approved",
        &operation_id.to_string(),
        current_version,
        json!({
            "operation_id": operation_id,
            "application_id": row.application_id,
            "role": session.role.code(),
            "same_person_cross_role": same_person,
            "decision_reason": reason,
        }),
    )
    .await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "authorization_level.changed",
        &operation_id.to_string(),
        new_version,
        json!({
            "operation_id": operation_id,
            "application_id": row.application_id,
            "action": row.action,
            "effect": row.effect,
            "from_level": previous,
            "to_level": row.level,
            "role": session.role.code(),
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/authorizations?notice=level_applied"))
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
        "UPDATE authorization_level_change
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
        "authorization_level.change_rejected",
        &operation_id.to_string(),
        version,
        json!({
            "operation_id": operation_id,
            "application_id": row.application_id,
            "role": session.role.code(),
            "same_person_cross_role": same_person,
            "decision_reason": reason,
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(
        "/console/authorizations?notice=level_rejected",
    ))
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
        "UPDATE authorization_level_change SET status = 'withdrawn', decided_at = clock_timestamp()
         WHERE operation_id = $1",
    )
    .bind(operation_id)
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "authorization_level.change_withdrawn",
        &operation_id.to_string(),
        version,
        json!({
            "operation_id": operation_id,
            "application_id": row.application_id,
            "role": session.role.code(),
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(
        "/console/authorizations?notice=level_withdrawn",
    ))
}

fn pick(
    allowed: &[&'static str],
    raw: &str,
    message: &'static str,
) -> Result<&'static str, WebError> {
    allowed
        .iter()
        .copied()
        .find(|value| *value == raw)
        .ok_or(WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, message))
}
