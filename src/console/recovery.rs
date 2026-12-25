use axum::{
    Form,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::pbkdf2;
use serde::Deserialize;
use serde_json::json;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::{
    Console, ProtectedForm, Role, WebError, bump_auth_version, lock_installation, random,
    require_group, session_as, session_in, view,
};
use crate::store::{
    PasswordDigest, audit, check_slug, credential_digest, issue_recovery_credential_in_tx,
};

const ROLES: [&str; 3] = ["system_admin", "security_admin", "audit_admin"];

#[derive(Deserialize)]
pub(super) struct RequestForm {
    contact: String,
    credential: String,
    kind: String,
    target: String,
    #[serde(default)]
    role: String,
    #[serde(default)]
    reason: String,
}

#[derive(Deserialize)]
pub(super) struct ConfirmForm {
    contact: String,
    credential: String,
    request_id: String,
}

async fn authenticate_contact(
    tx: &mut Transaction<'_, Postgres>,
    username: &str,
    credential: &str,
) -> Result<Uuid, WebError> {
    if check_slug(username).is_err() || credential.len() != 43 {
        return Err(WebError::Input(
            StatusCode::UNAUTHORIZED,
            "恢复联系人或恢复凭据不正确。",
        ));
    }
    sqlx::query_scalar::<_, Uuid>(
        "SELECT c.person_id FROM recovery_credential c
         JOIN recovery_contact r ON r.person_id = c.person_id
         JOIN person p ON p.id = c.person_id
         WHERE p.username = $1 AND c.digest = $2 AND c.used_at IS NULL",
    )
    .bind(username)
    .bind(credential_digest(credential).as_ref())
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(WebError::Input(
        StatusCode::UNAUTHORIZED,
        "恢复联系人或恢复凭据不正确，或凭据已使用。",
    ))
}

pub(super) async fn page(State(state): State<Console>) -> Result<Html<String>, WebError> {
    if !super::initialized(&state.pool).await? {
        return Err(WebError::Input(
            StatusCode::SERVICE_UNAVAILABLE,
            "平台尚未初始化。",
        ));
    }
    Ok(Html(view::recovery()))
}

pub(super) async fn create_request(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<RequestForm>,
) -> Result<Response, WebError> {
    state.verify_origin(&headers)?;
    let kind = match input.kind.as_str() {
        "reset_login" => "reset_login",
        "appoint_role" => "appoint_role",
        _ => {
            return Err(WebError::Input(
                StatusCode::UNPROCESSABLE_ENTITY,
                "请选择有效的恢复类型。",
            ));
        }
    };
    let role = if kind == "appoint_role" {
        ROLES
            .iter()
            .copied()
            .find(|value| *value == input.role)
            .ok_or(WebError::Input(
                StatusCode::UNPROCESSABLE_ENTITY,
                "补任岗位时必须选择三员岗位。",
            ))?
    } else {
        ""
    };
    let reason = input.reason.trim();
    if reason.chars().count() > 500 || reason.chars().any(char::is_control) {
        return Err(WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "恢复原因不能包含控制字符且不能超过 500 个字符。",
        ));
    }

    let mut tx = state.pool.begin().await?;
    let version = lock_installation(&mut tx).await?;
    let contact_id = authenticate_contact(&mut tx, input.contact.trim(), &input.credential).await?;
    let Some(target_id) =
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM person WHERE username = $1")
            .bind(input.target.trim())
            .fetch_optional(&mut *tx)
            .await?
    else {
        return Err(WebError::Input(
            StatusCode::NOT_FOUND,
            "未找到目标人员，请核对人员标识。",
        ));
    };
    let pending: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM recovery_request
         WHERE status = 'pending' AND expires_at > clock_timestamp())",
    )
    .fetch_one(&mut *tx)
    .await?;
    if pending {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "已有待确认的恢复请求，请先完成或等待其过期。",
        ));
    }
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO recovery_request (id, kind, target_person_id, target_role, reason,
             created_by, expires_at, status)
         VALUES ($1, $2, $3, $4, $5, $6, clock_timestamp() + interval '1 hour', 'pending')",
    )
    .bind(id)
    .bind(kind)
    .bind(target_id)
    .bind(if role.is_empty() { None } else { Some(role) })
    .bind(reason)
    .bind(contact_id)
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        &format!("recovery_contact:{contact_id}"),
        "recovery.requested",
        &id.to_string(),
        version,
        json!({"kind": kind, "target_person_id": target_id, "target_role": role, "reason": reason}),
    )
    .await?;
    tx.commit().await?;
    Ok(Html(view::recovery_request_created(&id.to_string())).into_response())
}

pub(super) async fn confirm(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<ConfirmForm>,
) -> Result<Response, WebError> {
    state.verify_origin(&headers)?;
    let request_id = Uuid::parse_str(input.request_id.trim())
        .map_err(|_| WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "恢复请求标识无效。"))?;
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let contact_id = authenticate_contact(&mut tx, input.contact.trim(), &input.credential).await?;
    let Some((kind, target_id, target_role, created_by)) =
        sqlx::query_as::<_, (String, Uuid, Option<String>, Uuid)>(
            "SELECT kind, target_person_id, target_role, created_by FROM recovery_request
         WHERE id = $1 AND status = 'pending' AND expires_at > clock_timestamp() FOR UPDATE",
        )
        .bind(request_id)
        .fetch_optional(&mut *tx)
        .await?
    else {
        return Err(WebError::Input(
            StatusCode::NOT_FOUND,
            "未找到待确认的恢复请求，或请求已过期。",
        ));
    };
    if created_by == contact_id {
        return Err(WebError::Input(
            StatusCode::FORBIDDEN,
            "恢复请求必须由两名不同的恢复联系人确认。",
        ));
    }

    let (result, display) = match kind.as_str() {
        "reset_login" => {
            let password = URL_SAFE_NO_PAD.encode(random::<18>()?);
            let digest = hash_password(&state, password.clone()).await?;
            sqlx::query(
                "INSERT INTO console_account (
                     person_id, password_salt, password_hash,
                     totp_secret, totp_enabled, attempt_minute, attempts,
                     mfa_failed_attempts, mfa_locked_until, totp_last_step,
                     must_change_password
                 )
                 VALUES ($1, $2, $3, NULL, false, NULL, 0, 0, NULL, NULL, true)
                 ON CONFLICT (person_id) DO UPDATE
                 SET password_salt = EXCLUDED.password_salt, password_hash = EXCLUDED.password_hash,
                     totp_secret = NULL, totp_enabled = false,
                     attempts = 0, attempt_minute = NULL,
                     mfa_failed_attempts = 0, mfa_locked_until = NULL, totp_last_step = NULL,
                     must_change_password = true",
            )
            .bind(target_id)
            .bind(&digest.salt[..])
            .bind(&digest.hash[..])
            .execute(&mut *tx)
            .await?;
            sqlx::query("DELETE FROM console_session WHERE person_id = $1")
                .bind(target_id)
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM person_session WHERE person_id = $1")
                .bind(target_id)
                .execute(&mut *tx)
                .await?;
            (
                "口令与多因素认证已重置".to_owned(),
                format!("新口令（仅显示一次）：{password}"),
            )
        }
        "appoint_role" => {
            let role = target_role.clone().unwrap_or_default();
            let holder_active: Option<bool> = sqlx::query_scalar(
                "SELECT p.active FROM appointment a JOIN person p ON p.id = a.person_id
                 WHERE a.role = $1 AND a.organization_id IS NULL",
            )
            .bind(&role)
            .fetch_optional(&mut *tx)
            .await?;
            if holder_active == Some(true) {
                return Err(WebError::Input(
                    StatusCode::CONFLICT,
                    "该岗位已有可用的任职人，恢复只能补任缺失或已停用的岗位。",
                ));
            }
            let (target_active, has_account): (bool, bool) = sqlx::query_as(
                "SELECT p.active, EXISTS (SELECT FROM console_account c WHERE c.person_id = p.id)
                 FROM person p WHERE p.id = $1",
            )
            .bind(target_id)
            .fetch_one(&mut *tx)
            .await?;
            if !target_active {
                return Err(WebError::Input(
                    StatusCode::CONFLICT,
                    "目标人员已停用，无法补任岗位。",
                ));
            }
            if !has_account {
                return Err(WebError::Input(
                    StatusCode::CONFLICT,
                    "目标人员没有控制台账号，请先执行恢复登录能力重置口令。",
                ));
            }
            let updated = sqlx::query(
                "UPDATE appointment SET person_id = $2
                 WHERE role = $1 AND organization_id IS NULL",
            )
            .bind(&role)
            .bind(target_id)
            .execute(&mut *tx)
            .await?;
            if updated.rows_affected() != 1 {
                return Err(WebError::Input(
                    StatusCode::CONFLICT,
                    "该岗位的集团任命不存在，无法补任。",
                ));
            }
            sqlx::query(
                "DELETE FROM console_session WHERE appointment_id = (
                     SELECT id FROM appointment WHERE role = $1 AND organization_id IS NULL)",
            )
            .bind(&role)
            .execute(&mut *tx)
            .await?;
            let message = format!("已补任岗位 {role}");
            (message.clone(), message)
        }
        _ => return Err(WebError::Unavailable),
    };

    sqlx::query(
        "UPDATE recovery_request SET status = 'applied', confirmed_by = $2,
             confirmed_at = clock_timestamp(), executed_at = clock_timestamp(), result = $3
         WHERE id = $1",
    )
    .bind(request_id)
    .bind(contact_id)
    .bind(&result)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE recovery_credential SET used_at = clock_timestamp()
         WHERE person_id IN ($1, $2) AND used_at IS NULL",
    )
    .bind(created_by)
    .bind(contact_id)
    .execute(&mut *tx)
    .await?;
    let new_version = bump_auth_version(&mut tx).await?;
    audit(
        &mut tx,
        &format!("recovery_contact:{contact_id}"),
        "recovery.applied",
        &request_id.to_string(),
        new_version,
        json!({"kind": kind, "target_person_id": target_id, "target_role": target_role,
               "requested_by": created_by, "confirmed_by": contact_id}),
    )
    .await?;
    tx.commit().await?;
    Ok(Html(view::recovery_applied(&display)).into_response())
}

pub(super) async fn rotate(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<ProtectedForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    let version = lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    let pending: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM recovery_credential_rotation WHERE status = 'pending')",
    )
    .fetch_one(&mut *tx)
    .await?;
    if pending {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "已有待复核的恢复凭据轮换申请。",
        ));
    }
    let operation_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO recovery_credential_rotation
             (operation_id, requester_id, requester_role, status)
         VALUES ($1, $2, 'system_admin', 'pending')",
    )
    .bind(operation_id)
    .bind(session.person_id)
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "recovery.rotation_requested",
        &operation_id.to_string(),
        version,
        json!({"operation_id": operation_id, "role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/recovery-rotation?notice=submitted"))
}

pub(super) struct RecoveryRotationRow {
    pub operation_id: Uuid,
    pub requester: String,
    pub decision_reason: String,
    pub created_at: String,
    pub status: String,
    pub approver: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct RotationQuery {
    notice: Option<String>,
}

pub(super) async fn rotation_page(
    State(state): State<Console>,
    headers: HeaderMap,
    Query(query): Query<RotationQuery>,
) -> Result<Html<String>, WebError> {
    let mut tx = state.pool.begin().await?;
    let session = session_in(&mut tx, &headers, &[Role::System, Role::Security]).await?;
    require_group(&session)?;
    let contacts = sqlx::query_scalar::<_, String>(
        "SELECT p.username FROM recovery_contact r JOIN person p ON p.id = r.person_id
         ORDER BY p.username",
    )
    .fetch_all(&mut *tx)
    .await?;
    let pending = sqlx::query_as::<_, (Uuid, String, String, String, String, Option<String>)>(
        r#"SELECT c.operation_id, r.username, c.decision_reason,
                  to_char(c.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS'),
                  c.status, ap.username
           FROM recovery_credential_rotation c
           JOIN person r ON r.id = c.requester_id
           LEFT JOIN person ap ON ap.id = c.approver_id
           WHERE c.status = 'pending'"#,
    )
    .fetch_optional(&mut *tx)
    .await?
    .map(
        |(operation_id, requester, decision_reason, created_at, status, approver)| {
            RecoveryRotationRow {
                operation_id,
                requester,
                decision_reason,
                created_at,
                status,
                approver,
            }
        },
    );
    let history = sqlx::query_as::<_, (Uuid, String, String, String, String, Option<String>)>(
        r#"SELECT c.operation_id, r.username, c.decision_reason,
                  to_char(c.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS'),
                  c.status, ap.username
           FROM recovery_credential_rotation c
           JOIN person r ON r.id = c.requester_id
           LEFT JOIN person ap ON ap.id = c.approver_id
           WHERE c.status <> 'pending'
           ORDER BY c.created_at DESC, c.operation_id LIMIT 20"#,
    )
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .map(
        |(operation_id, requester, decision_reason, created_at, status, approver)| {
            RecoveryRotationRow {
                operation_id,
                requester,
                decision_reason,
                created_at,
                status,
                approver,
            }
        },
    )
    .collect::<Vec<_>>();
    let notice = match query.notice.as_deref() {
        Some("submitted") => Some("轮换申请已提交，等待安全管理员复核。"),
        Some("approved") => Some("轮换已批准，凭据已签发。"),
        Some("rejected") => Some("轮换申请已拒绝。"),
        Some("withdrawn") => Some("轮换申请已撤回。"),
        _ => None,
    };
    tx.commit().await?;
    Ok(Html(view::recovery_rotation(
        &session, contacts, pending, &history, notice,
    )))
}

#[derive(Deserialize)]
pub(super) struct RotationDecisionForm {
    csrf: String,
    #[serde(default)]
    decision_reason: String,
}

pub(super) async fn approve_rotation(
    State(state): State<Console>,
    Path(operation_id): Path<Uuid>,
    headers: HeaderMap,
    Form(input): Form<RotationDecisionForm>,
) -> Result<Response, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::Security).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    let reason = super::governance::validate_decision_reason(&input.decision_reason)?;
    let status: Option<String> = sqlx::query_scalar(
        "SELECT status FROM recovery_credential_rotation
         WHERE operation_id = $1 FOR UPDATE",
    )
    .bind(operation_id)
    .fetch_optional(&mut *tx)
    .await?;
    if status.as_deref() != Some("pending") {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该轮换申请状态已变化。",
        ));
    }
    let contacts = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT p.id, p.username FROM recovery_contact r JOIN person p ON p.id = r.person_id
         ORDER BY p.username",
    )
    .fetch_all(&mut *tx)
    .await?;
    if contacts.len() != 2 {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "恢复联系人配置不完整，无法轮换。",
        ));
    }
    let mut issued = Vec::new();
    for (person_id, username) in contacts {
        let credential = issue_recovery_credential_in_tx(&mut tx, person_id).await?;
        issued.push((username, credential));
    }
    sqlx::query("DELETE FROM recovery_request WHERE status = 'pending'")
        .execute(&mut *tx)
        .await?;
    let new_version = bump_auth_version(&mut tx).await?;
    sqlx::query(
        "UPDATE recovery_credential_rotation
         SET status = 'applied', approver_id = $2, approver_role = $3,
             decision_reason = $4, decided_at = clock_timestamp(),
             executed_at = clock_timestamp(), executed_auth_version = $5
         WHERE operation_id = $1",
    )
    .bind(operation_id)
    .bind(session.person_id)
    .bind(session.role.code())
    .bind(reason)
    .bind(new_version)
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "recovery.rotation_applied",
        &operation_id.to_string(),
        new_version,
        json!({"operation_id": operation_id, "role": session.role.code(),
               "decision_reason": reason}),
    )
    .await?;
    tx.commit().await?;
    Ok(Html(view::recovery_credentials_authenticated(
        &session,
        &issued,
        "恢复凭据已轮换",
    ))
    .into_response())
}

pub(super) async fn reject_rotation(
    State(state): State<Console>,
    Path(operation_id): Path<Uuid>,
    headers: HeaderMap,
    Form(input): Form<RotationDecisionForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    let version = lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::Security).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    let reason = super::governance::validate_decision_reason(&input.decision_reason)?;
    let updated = sqlx::query(
        "UPDATE recovery_credential_rotation
         SET status = 'rejected', approver_id = $2, approver_role = $3,
             decision_reason = $4, decided_at = clock_timestamp()
         WHERE operation_id = $1 AND status = 'pending'",
    )
    .bind(operation_id)
    .bind(session.person_id)
    .bind(session.role.code())
    .bind(reason)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() == 0 {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该轮换申请状态已变化。",
        ));
    }
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "recovery.rotation_rejected",
        &operation_id.to_string(),
        version,
        json!({"operation_id": operation_id, "role": session.role.code(),
               "decision_reason": reason}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/recovery-rotation?notice=rejected"))
}

pub(super) async fn withdraw_rotation(
    State(state): State<Console>,
    Path(operation_id): Path<Uuid>,
    headers: HeaderMap,
    Form(input): Form<ProtectedForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    let version = lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    session.verify_csrf(&input.csrf)?;
    let updated = sqlx::query(
        "UPDATE recovery_credential_rotation
         SET status = 'withdrawn', decided_at = clock_timestamp()
         WHERE operation_id = $1 AND requester_id = $2 AND status = 'pending'",
    )
    .bind(operation_id)
    .bind(session.person_id)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() == 0 {
        return Err(WebError::Forbidden);
    }
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "recovery.rotation_withdrawn",
        &operation_id.to_string(),
        version,
        json!({"operation_id": operation_id, "role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/recovery-rotation?notice=withdrawn"))
}

async fn hash_password(state: &Console, password: String) -> Result<PasswordDigest, WebError> {
    let permit = state
        .hash_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| WebError::Throttled)?;
    tokio::task::spawn_blocking(move || -> Result<PasswordDigest, WebError> {
        let _permit = permit;
        let salt = random::<16>()?;
        let mut hash = [0; 32];
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            super::ITERATIONS,
            &salt,
            password.as_bytes(),
            &mut hash,
        );
        Ok(PasswordDigest { salt, hash })
    })
    .await
    .map_err(|_| WebError::Unavailable)?
}
