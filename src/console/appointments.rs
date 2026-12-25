use axum::{
    Form,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{Html, Redirect},
};
use ring::pbkdf2;
use serde::Deserialize;
use serde_json::json;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::{
    Console, ProtectedForm, Role, WebError, bump_auth_version,
    governance::validate_decision_reason, lock_installation, mode, pager, password_length, random,
    require_group, session_as, session_in, view,
};
use crate::store::{PasswordDigest, audit};

const ROLES: [&str; 3] = ["system_admin", "security_admin", "audit_admin"];

pub(super) struct AppointmentRow {
    pub id: Uuid,
    pub role: String,
    pub username: String,
    pub active: bool,
    pub scope_label: String,
    pub scoped: bool,
    pub concurrent: bool,
}

pub(super) struct AppointmentChangeRow {
    pub operation_id: Uuid,
    pub kind: String,
    pub role: String,
    pub scope_label: String,
    pub from_username: Option<String>,
    pub to_username: Option<String>,
    pub status: String,
    pub requester_id: Uuid,
    pub requester_username: String,
    pub approver_username: Option<String>,
    pub same_person_cross_role: bool,
    pub reason: String,
    pub decision_reason: String,
    pub created_at: String,
}

#[derive(Deserialize)]
pub(super) struct AppointmentsQuery {
    notice: Option<String>,
    page: Option<i64>,
}

/// Appointments of one person whose management scope overlaps `scope`; a group
/// scope overlaps every other appointment.
pub(super) async fn overlapping(
    tx: &mut Transaction<'_, Postgres>,
    person_id: Uuid,
    scope: Option<Uuid>,
    exclude: Option<Uuid>,
) -> Result<Vec<(String, Option<Uuid>)>, sqlx::Error> {
    sqlx::query_as::<_, (String, Option<Uuid>)>(
        "SELECT a.role, a.organization_id FROM appointment a
         WHERE a.person_id = $1 AND ($2::uuid IS NULL OR a.id <> $2)
           AND ($3::uuid IS NULL OR a.organization_id IS NULL OR a.organization_id = $3
                OR EXISTS (WITH RECURSIVE up AS (
                        SELECT id, parent_id FROM organization WHERE id = a.organization_id
                        UNION ALL SELECT o.id, o.parent_id FROM organization o JOIN up ON o.id = up.parent_id)
                    SELECT FROM up WHERE id = $3)
                OR EXISTS (WITH RECURSIVE up AS (
                        SELECT id, parent_id FROM organization WHERE id = $3
                        UNION ALL SELECT o.id, o.parent_id FROM organization o JOIN up ON o.id = up.parent_id)
                    SELECT FROM up WHERE id = a.organization_id))
         ORDER BY a.role, a.organization_id",
    )
    .bind(person_id)
    .bind(exclude)
    .bind(scope)
    .fetch_all(&mut **tx)
    .await
}

/// Roles held by people whose appointments overlap each other, as (role, username).
pub(super) async fn conflicts(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Vec<(String, String)>, sqlx::Error> {
    sqlx::query_as::<_, (String, String)>(
        "SELECT DISTINCT a.role, p.username
         FROM appointment a
         JOIN appointment b ON b.person_id = a.person_id AND b.id <> a.id
         JOIN person p ON p.id = a.person_id
         WHERE a.organization_id IS NULL OR b.organization_id IS NULL
            OR a.organization_id = b.organization_id
            OR EXISTS (WITH RECURSIVE up AS (
                    SELECT id, parent_id FROM organization WHERE id = a.organization_id
                    UNION ALL SELECT o.id, o.parent_id FROM organization o JOIN up ON o.id = up.parent_id)
                SELECT FROM up WHERE id = b.organization_id)
            OR EXISTS (WITH RECURSIVE up AS (
                    SELECT id, parent_id FROM organization WHERE id = b.organization_id
                    UNION ALL SELECT o.id, o.parent_id FROM organization o JOIN up ON o.id = up.parent_id)
                SELECT FROM up WHERE id = a.organization_id)
         ORDER BY p.username, a.role",
    )
    .fetch_all(&mut **tx)
    .await
}

pub(super) async fn page(
    State(state): State<Console>,
    headers: HeaderMap,
    Query(query): Query<AppointmentsQuery>,
) -> Result<Html<String>, WebError> {
    let page = query.page.unwrap_or(1).max(1);
    let mut tx = state.pool.begin().await?;
    let session = session_in(&mut tx, &headers, &[Role::System, Role::Security]).await?;
    require_group(&session)?;
    let holders = sqlx::query_as::<_, (Uuid, String, Uuid, String, bool, Option<String>)>(
        "SELECT a.id, a.role, p.id, p.username, p.active, o.name
         FROM appointment a JOIN person p ON p.id = a.person_id
         LEFT JOIN organization o ON o.id = a.organization_id
         ORDER BY CASE a.role WHEN 'system_admin' THEN 1 WHEN 'security_admin' THEN 2 ELSE 3 END,
                  o.name NULLS FIRST",
    )
    .fetch_all(&mut *tx)
    .await?;
    let overlapping_holders = conflicts(&mut tx).await?;
    let rows = holders
        .iter()
        .map(
            |(id, role, person_id, username, active, organization)| AppointmentRow {
                id: *id,
                role: role.clone(),
                username: username.clone(),
                active: *active,
                scope_label: organization.clone().unwrap_or_else(|| "集团".to_owned()),
                scoped: organization.is_some(),
                concurrent: overlapping_holders.iter().any(|(_, name)| name == username)
                    && holders
                        .iter()
                        .filter(|(_, _, other_id, _, _, _)| other_id == person_id)
                        .count()
                        > 1,
            },
        )
        .collect();
    let mut changes = sqlx::query_as::<
        _,
        (
            Uuid,
            String,
            String,
            Option<String>,
            Option<String>,
            Option<String>,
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
        r#"SELECT c.operation_id, c.kind, c.role, o.name, f.username, t.username, c.status,
                  c.requester_id, r.username, ap.username, c.same_person_cross_role, c.reason,
                  c.decision_reason, to_char(c.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')
           FROM appointment_change c
           LEFT JOIN organization o ON o.id = c.organization_id
           LEFT JOIN person f ON f.id = c.from_person_id
           LEFT JOIN person t ON t.id = c.to_person_id
           JOIN person r ON r.id = c.requester_id
           LEFT JOIN person ap ON ap.id = c.approver_id
           ORDER BY c.created_at DESC, c.operation_id LIMIT 51 OFFSET $1"#,
    )
    .bind((page - 1) * 50)
    .fetch_all(&mut *tx)
    .await?;
    let has_next = changes.len() > 50;
    changes.truncate(50);
    let pager = pager("/console/appointments", page, has_next, &[]);
    let changes = changes
        .into_iter()
        .map(
            |(
                operation_id,
                kind,
                role,
                organization,
                from_username,
                to_username,
                status,
                requester_id,
                requester_username,
                approver_username,
                same_person_cross_role,
                reason,
                decision_reason,
                created_at,
            )| AppointmentChangeRow {
                operation_id,
                kind,
                role,
                scope_label: organization.unwrap_or_else(|| "集团".to_owned()),
                from_username,
                to_username,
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
        .collect();
    let people = if session.role == Role::System {
        sqlx::query_as::<_, (Uuid, String, bool)>(
            "SELECT p.id, p.username, EXISTS (SELECT FROM console_account c WHERE c.person_id = p.id)
             FROM person p WHERE p.active ORDER BY p.username",
        )
        .fetch_all(&mut *tx)
        .await?
    } else {
        Vec::new()
    };
    let organizations = if session.role == Role::System {
        sqlx::query_as::<_, (Uuid, String)>("SELECT id, name FROM organization ORDER BY name, id")
            .fetch_all(&mut *tx)
            .await?
    } else {
        Vec::new()
    };
    let notice = match query.notice.as_deref() {
        Some("submitted") => Some("任命变更申请已提交，等待安全管理员复核。"),
        Some("applied") => Some("任命已变更，原持有人的该岗位会话已同时失效。"),
        Some("rejected") => Some("任命变更申请已拒绝。"),
        Some("withdrawn") => Some("任命变更申请已撤回。"),
        Some("mode_submitted") => Some("治理模式变更申请已提交，等待安全管理员复核。"),
        Some("mode_applied") => Some("治理模式已变更，后续复核按新模式校验。"),
        Some("mode_rejected") => Some("治理模式变更申请已拒绝。"),
        Some("mode_withdrawn") => Some("治理模式变更申请已撤回。"),
        _ => None,
    };
    let mode_changes = mode::recent(&mut tx).await?;
    Ok(Html(view::appointments(
        &session,
        rows,
        changes,
        people,
        organizations,
        mode_changes,
        overlapping_holders,
        notice,
        &pager,
    )))
}

#[derive(Deserialize)]
pub(super) struct SubmitForm {
    csrf: String,
    role: String,
    person_id: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    reason: String,
}

pub(super) async fn submit(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<SubmitForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let role = parse_role(&input.role)?;
    let target_id = parse_person(&input.person_id)?;
    let reason = validate_decision_reason(&input.reason)?.to_owned();

    let mut tx = state.pool.begin().await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    let has_account = account_exists(&mut tx, target_id).await?;
    drop(tx);

    let digest = initial_password(&state, has_account, input.password).await?;

    let mut tx = state.pool.begin().await?;
    let version = lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;

    let Some((appointment_id, from_id, from_username)) = sqlx::query_as::<_, (Uuid, Uuid, String)>(
        "SELECT a.id, p.id, p.username FROM appointment a JOIN person p ON p.id = a.person_id
         WHERE a.role = $1 AND a.organization_id IS NULL",
    )
    .bind(role)
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Err(WebError::Input(
            StatusCode::NOT_FOUND,
            "未找到该岗位的集团任命。",
        ));
    };
    if from_id == target_id {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该人员已担任此岗位，无需变更。",
        ));
    }
    let (target_username, target_active) = target_person(&mut tx, target_id).await?;
    if !target_active {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "所选人员已停用，不能任命。",
        ));
    }
    ensure_no_pending(&mut tx, role, None).await?;
    let held = overlapping(&mut tx, target_id, None, None).await?;
    if session.mode == "strict" && !held.is_empty() {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "严格模式下同一人在重叠范围内只能担任一个三员岗位，请先解除其现有任命。",
        ));
    }
    let account_created = provision_account(&mut tx, target_id, digest).await?;

    let mut after_roles: Vec<String> = held.into_iter().map(|(role, _)| role).collect();
    after_roles.push(role.to_owned());
    after_roles.sort();
    let before_state = json!({
        "kind": "group_replace",
        "role": role,
        "appointment_id": appointment_id,
        "person_id": from_id,
        "username": from_username,
    });
    let after_state = json!({
        "kind": "group_replace",
        "role": role,
        "person_id": target_id,
        "username": target_username,
        "roles_held": after_roles,
        "console_account_created": account_created,
    });
    insert_change(
        &mut tx,
        "group_replace",
        role,
        None,
        Some(from_id),
        Some(target_id),
        &before_state,
        &after_state,
        &reason,
        &session,
        version,
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/appointments?notice=submitted"))
}

#[derive(Deserialize)]
pub(super) struct ScopedSubmitForm {
    csrf: String,
    role: String,
    organization_id: String,
    person_id: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    reason: String,
}

pub(super) async fn submit_scoped(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<ScopedSubmitForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let role = parse_role(&input.role)?;
    let target_id = parse_person(&input.person_id)?;
    let organization_id = Uuid::parse_str(input.organization_id.trim())
        .map_err(|_| WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "请选择有效的机构。"))?;
    let reason = validate_decision_reason(&input.reason)?.to_owned();

    let mut tx = state.pool.begin().await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    let has_account = account_exists(&mut tx, target_id).await?;
    drop(tx);

    let digest = initial_password(&state, has_account, input.password).await?;

    let mut tx = state.pool.begin().await?;
    let version = lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;

    let Some(organization_name) =
        sqlx::query_scalar::<_, String>("SELECT name FROM organization WHERE id = $1")
            .bind(organization_id)
            .fetch_optional(&mut *tx)
            .await?
    else {
        return Err(WebError::Input(
            StatusCode::NOT_FOUND,
            "所选机构不存在，请刷新后重试。",
        ));
    };
    let occupied: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM appointment WHERE role = $1 AND organization_id = $2)",
    )
    .bind(role)
    .bind(organization_id)
    .fetch_one(&mut *tx)
    .await?;
    if occupied {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该机构已有此岗位的任命，请先撤销或变更。",
        ));
    }
    let (target_username, target_active) = target_person(&mut tx, target_id).await?;
    if !target_active {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "所选人员已停用，不能任命。",
        ));
    }
    ensure_no_pending(&mut tx, role, Some(organization_id)).await?;
    let held = overlapping(&mut tx, target_id, Some(organization_id), None).await?;
    if session.mode == "strict" && !held.is_empty() {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "严格模式下同一人在重叠范围内只能担任一个三员岗位，请先解除其现有任命。",
        ));
    }
    let account_created = provision_account(&mut tx, target_id, digest).await?;

    let mut after_roles: Vec<String> = held.into_iter().map(|(role, _)| role).collect();
    after_roles.push(role.to_owned());
    after_roles.sort();
    let before_state = json!({
        "kind": "org_appoint",
        "role": role,
        "organization_id": organization_id,
        "organization": organization_name,
        "appointment": null,
    });
    let after_state = json!({
        "kind": "org_appoint",
        "role": role,
        "organization_id": organization_id,
        "organization": organization_name,
        "person_id": target_id,
        "username": target_username,
        "roles_held": after_roles,
        "console_account_created": account_created,
    });
    insert_change(
        &mut tx,
        "org_appoint",
        role,
        Some(organization_id),
        None,
        Some(target_id),
        &before_state,
        &after_state,
        &reason,
        &session,
        version,
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/appointments?notice=submitted"))
}

pub(super) async fn submit_revoke(
    State(state): State<Console>,
    Path(appointment_id): Path<Uuid>,
    headers: HeaderMap,
    Form(input): Form<ProtectedForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    let version = lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;

    let Some((role, organization_id, from_id, from_username, organization_name)) =
        sqlx::query_as::<_, (String, Option<Uuid>, Uuid, String, Option<String>)>(
            "SELECT a.role, a.organization_id, p.id, p.username, o.name
             FROM appointment a JOIN person p ON p.id = a.person_id
             LEFT JOIN organization o ON o.id = a.organization_id
             WHERE a.id = $1",
        )
        .bind(appointment_id)
        .fetch_optional(&mut *tx)
        .await?
    else {
        return Err(WebError::Input(
            StatusCode::NOT_FOUND,
            "未找到该任命，可能已被撤销。",
        ));
    };
    let Some(organization_id) = organization_id else {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "集团任命不能撤销，请改用任命变更替换持有人。",
        ));
    };
    ensure_no_pending(&mut tx, &role, Some(organization_id)).await?;

    let before_state = json!({
        "kind": "org_revoke",
        "role": role,
        "organization_id": organization_id,
        "organization": organization_name,
        "appointment_id": appointment_id,
        "person_id": from_id,
        "username": from_username,
    });
    let after_state = json!({
        "kind": "org_revoke",
        "role": role,
        "organization_id": organization_id,
        "organization": organization_name,
        "appointment": null,
    });
    insert_change(
        &mut tx,
        "org_revoke",
        &role,
        Some(organization_id),
        Some(from_id),
        None,
        &before_state,
        &after_state,
        "",
        &session,
        version,
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/appointments?notice=submitted"))
}

#[derive(Deserialize)]
pub(super) struct DecisionForm {
    csrf: String,
    #[serde(default)]
    decision_reason: String,
}

struct LockedChange {
    kind: String,
    role: String,
    organization_id: Option<Uuid>,
    from_person_id: Option<Uuid>,
    to_person_id: Option<Uuid>,
    requester_id: Uuid,
    status: String,
}

async fn lock_change(
    tx: &mut Transaction<'_, Postgres>,
    operation_id: Uuid,
) -> Result<LockedChange, WebError> {
    let Some((kind, role, organization_id, from_person_id, to_person_id, requester_id, status)) =
        sqlx::query_as::<
            _,
            (
                String,
                String,
                Option<Uuid>,
                Option<Uuid>,
                Option<Uuid>,
                Uuid,
                String,
            ),
        >(
            "SELECT kind, role, organization_id, from_person_id, to_person_id, requester_id, status
             FROM appointment_change WHERE operation_id = $1 FOR UPDATE",
        )
        .bind(operation_id)
        .fetch_optional(&mut **tx)
        .await?
    else {
        return Err(WebError::Input(
            StatusCode::NOT_FOUND,
            "未找到该任命变更申请。",
        ));
    };
    Ok(LockedChange {
        kind,
        role,
        organization_id,
        from_person_id,
        to_person_id,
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
    let requester_active: bool = sqlx::query_scalar("SELECT active FROM person WHERE id = $1")
        .bind(row.requester_id)
        .fetch_one(&mut *tx)
        .await?;
    if !requester_active {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "发起人账号已停用，无法执行任命变更。",
        ));
    }

    let effect = match row.kind.as_str() {
        "group_replace" => {
            let from_id = row.from_person_id.expect("group replace keeps a holder");
            let to_id = row.to_person_id.expect("group replace names a successor");
            let Some(appointment_id) = sqlx::query_scalar::<_, Uuid>(
                "SELECT id FROM appointment WHERE role = $1 AND organization_id IS NULL AND person_id = $2",
            )
            .bind(&row.role)
            .bind(from_id)
            .fetch_optional(&mut *tx)
            .await?
            else {
                return Err(WebError::Input(
                    StatusCode::CONFLICT,
                    "该岗位的集团任命已变化，请撤回后重新提交。",
                ));
            };
            let (_, target_active) = target_person(&mut tx, to_id).await?;
            if !target_active {
                return Err(WebError::Input(
                    StatusCode::CONFLICT,
                    "被任命人已停用，无法执行任命变更。",
                ));
            }
            if !account_exists(&mut tx, to_id).await? {
                return Err(WebError::Input(
                    StatusCode::CONFLICT,
                    "被任命人没有控制台账号，无法执行任命变更。",
                ));
            }
            let held = overlapping(&mut tx, to_id, None, None).await?;
            if session.mode == "strict" && !held.is_empty() {
                return Err(WebError::Input(
                    StatusCode::CONFLICT,
                    "严格模式下同一人在重叠范围内只能担任一个三员岗位，请先解除其现有任命。",
                ));
            }
            let updated = sqlx::query(
                "UPDATE appointment SET person_id = $2 WHERE id = $1 AND person_id = $3",
            )
            .bind(appointment_id)
            .bind(to_id)
            .bind(from_id)
            .execute(&mut *tx)
            .await?;
            if updated.rows_affected() != 1 {
                return Err(WebError::Unavailable);
            }
            sqlx::query("DELETE FROM console_session WHERE appointment_id = $1")
                .bind(appointment_id)
                .execute(&mut *tx)
                .await?;
            json!({"kind": "group_replace", "role": row.role, "from_person_id": from_id, "to_person_id": to_id, "concurrent": !held.is_empty()})
        }
        "org_appoint" => {
            let organization_id = row
                .organization_id
                .expect("org appoint names an organization");
            let to_id = row.to_person_id.expect("org appoint names a holder");
            let occupied: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT FROM appointment WHERE role = $1 AND organization_id = $2)",
            )
            .bind(&row.role)
            .bind(organization_id)
            .fetch_one(&mut *tx)
            .await?;
            if occupied {
                return Err(WebError::Input(
                    StatusCode::CONFLICT,
                    "该机构已有此岗位的任命，请撤回后重新提交。",
                ));
            }
            let (_, target_active) = target_person(&mut tx, to_id).await?;
            if !target_active {
                return Err(WebError::Input(
                    StatusCode::CONFLICT,
                    "被任命人已停用，无法执行任命变更。",
                ));
            }
            if !account_exists(&mut tx, to_id).await? {
                return Err(WebError::Input(
                    StatusCode::CONFLICT,
                    "被任命人没有控制台账号，无法执行任命变更。",
                ));
            }
            let held = overlapping(&mut tx, to_id, Some(organization_id), None).await?;
            if session.mode == "strict" && !held.is_empty() {
                return Err(WebError::Input(
                    StatusCode::CONFLICT,
                    "严格模式下同一人在重叠范围内只能担任一个三员岗位，请先解除其现有任命。",
                ));
            }
            sqlx::query("INSERT INTO appointment (id, role, person_id, organization_id) VALUES ($1, $2, $3, $4)")
                .bind(Uuid::new_v4())
                .bind(&row.role)
                .bind(to_id)
                .bind(organization_id)
                .execute(&mut *tx)
                .await?;
            json!({"kind": "org_appoint", "role": row.role, "organization_id": organization_id, "to_person_id": to_id, "concurrent": !held.is_empty()})
        }
        "org_revoke" => {
            let organization_id = row
                .organization_id
                .expect("org revoke names an organization");
            let from_id = row.from_person_id.expect("org revoke names a holder");
            let Some(appointment_id) = sqlx::query_scalar::<_, Uuid>(
                "SELECT id FROM appointment WHERE role = $1 AND organization_id = $2 AND person_id = $3",
            )
            .bind(&row.role)
            .bind(organization_id)
            .bind(from_id)
            .fetch_optional(&mut *tx)
            .await?
            else {
                return Err(WebError::Input(
                    StatusCode::CONFLICT,
                    "该机构任命已变化，请撤回后重新提交。",
                ));
            };
            sqlx::query("DELETE FROM console_session WHERE appointment_id = $1")
                .bind(appointment_id)
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM appointment WHERE id = $1")
                .bind(appointment_id)
                .execute(&mut *tx)
                .await?;
            json!({"kind": "org_revoke", "role": row.role, "organization_id": organization_id, "from_person_id": from_id})
        }
        _ => return Err(WebError::Unavailable),
    };

    let new_version = bump_auth_version(&mut tx).await?;
    sqlx::query(
        "UPDATE appointment_change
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
        "appointment.change_approved",
        &operation_id.to_string(),
        current_version,
        json!({
            "operation_id": operation_id,
            "appointment_role": row.role,
            "kind": row.kind,
            "role": session.role.code(),
            "same_person_cross_role": same_person,
            "decision_reason": reason,
        }),
    )
    .await?;
    let mut details = effect;
    details["operation_id"] = json!(operation_id);
    details["actor_role"] = json!(session.role.code());
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "appointment.changed",
        &operation_id.to_string(),
        new_version,
        details,
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/appointments?notice=applied"))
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
        "UPDATE appointment_change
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
        "appointment.change_rejected",
        &operation_id.to_string(),
        version,
        json!({
            "operation_id": operation_id,
            "appointment_role": row.role,
            "kind": row.kind,
            "role": session.role.code(),
            "same_person_cross_role": same_person,
            "decision_reason": reason,
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/appointments?notice=rejected"))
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
        "UPDATE appointment_change SET status = 'withdrawn', decided_at = clock_timestamp()
         WHERE operation_id = $1",
    )
    .bind(operation_id)
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "appointment.change_withdrawn",
        &operation_id.to_string(),
        version,
        json!({
            "operation_id": operation_id,
            "appointment_role": row.role,
            "kind": row.kind,
            "role": session.role.code(),
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/appointments?notice=withdrawn"))
}

#[allow(clippy::too_many_arguments)]
async fn insert_change(
    tx: &mut Transaction<'_, Postgres>,
    kind: &str,
    role: &str,
    organization_id: Option<Uuid>,
    from_person_id: Option<Uuid>,
    to_person_id: Option<Uuid>,
    before_state: &serde_json::Value,
    after_state: &serde_json::Value,
    reason: &str,
    session: &super::Session,
    version: i64,
) -> Result<(), WebError> {
    let operation_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO appointment_change (
            operation_id, kind, role, organization_id, from_person_id, to_person_id,
            before_state, after_state, reason, requester_id, requester_role,
            submitted_auth_version, status
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'pending')",
    )
    .bind(operation_id)
    .bind(kind)
    .bind(role)
    .bind(organization_id)
    .bind(from_person_id)
    .bind(to_person_id)
    .bind(before_state)
    .bind(after_state)
    .bind(reason)
    .bind(session.person_id)
    .bind(session.role.code())
    .bind(version)
    .execute(&mut **tx)
    .await?;
    audit(
        tx,
        &format!("person:{}", session.person_id),
        "appointment.change_submitted",
        &operation_id.to_string(),
        version,
        json!({
            "operation_id": operation_id,
            "appointment_role": role,
            "kind": kind,
            "organization_id": organization_id,
            "from_person_id": from_person_id,
            "to_person_id": to_person_id,
            "role": session.role.code(),
            "reason": reason,
        }),
    )
    .await?;
    Ok(())
}

fn parse_role(raw: &str) -> Result<&'static str, WebError> {
    ROLES
        .iter()
        .copied()
        .find(|role| *role == raw)
        .ok_or(WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "请选择有效的三员岗位。",
        ))
}

fn parse_person(raw: &str) -> Result<Uuid, WebError> {
    Uuid::parse_str(raw.trim())
        .map_err(|_| WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "请选择有效的人员。"))
}

async fn target_person(
    tx: &mut Transaction<'_, Postgres>,
    person_id: Uuid,
) -> Result<(String, bool), WebError> {
    sqlx::query_as::<_, (String, bool)>("SELECT username, active FROM person WHERE id = $1")
        .bind(person_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(WebError::Input(
            StatusCode::NOT_FOUND,
            "所选人员不存在，请刷新后重试。",
        ))
}

async fn ensure_no_pending(
    tx: &mut Transaction<'_, Postgres>,
    role: &str,
    organization_id: Option<Uuid>,
) -> Result<(), WebError> {
    let pending: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM appointment_change
         WHERE role = $1 AND status = 'pending'
           AND organization_id IS NOT DISTINCT FROM $2)",
    )
    .bind(role)
    .bind(organization_id)
    .fetch_one(&mut **tx)
    .await?;
    if pending {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该岗位在此范围已有待复核的任命变更，请先完成或撤回。",
        ));
    }
    Ok(())
}

async fn account_exists(
    tx: &mut Transaction<'_, Postgres>,
    person_id: Uuid,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT FROM console_account WHERE person_id = $1)")
        .bind(person_id)
        .fetch_one(&mut **tx)
        .await
}

async fn initial_password(
    state: &Console,
    has_account: bool,
    password: String,
) -> Result<Option<PasswordDigest>, WebError> {
    if has_account {
        if !password.is_empty() {
            return Err(WebError::Input(
                StatusCode::UNPROCESSABLE_ENTITY,
                "该人员已有控制台账号，请勿在此设置口令。",
            ));
        }
        return Ok(None);
    }
    if !password_length(&password) {
        return Err(WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "被任命人尚无控制台账号，初始口令须为 12–128 个字符。",
        ));
    }
    let permit = state
        .hash_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| WebError::Throttled)?;
    let digest = tokio::task::spawn_blocking(move || -> Result<PasswordDigest, WebError> {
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
    .map_err(|_| WebError::Unavailable)??;
    Ok(Some(digest))
}

async fn provision_account(
    tx: &mut Transaction<'_, Postgres>,
    person_id: Uuid,
    digest: Option<PasswordDigest>,
) -> Result<bool, WebError> {
    let Some(digest) = digest else {
        return Ok(false);
    };
    if account_exists(tx, person_id).await? {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该人员的控制台账号状态已变化，请刷新后重试。",
        ));
    }
    sqlx::query(
        "INSERT INTO console_account (person_id, password_salt, password_hash) VALUES ($1, $2, $3)",
    )
    .bind(person_id)
    .bind(&digest.salt[..])
    .bind(&digest.hash[..])
    .execute(&mut **tx)
    .await?;
    Ok(true)
}
