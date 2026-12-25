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
    Console, ProtectedForm, Role, WebError, bump_auth_version,
    governance::validate_decision_reason, lock_installation, organization_in_scope, pager,
    person_in_scope, require_confirm, require_group, session_as, session_in, view,
};
use crate::{
    condition::Condition,
    store::{action_resource, application_manifest, audit, check_slug, check_text, is_iso_date},
};

pub(super) struct GroupRow {
    pub id: Uuid,
    pub name: String,
    pub members: Vec<String>,
}

pub(super) struct RoleRow {
    pub application_id: String,
    pub id: String,
    pub name: String,
    pub rules: Vec<(Uuid, String, String, String)>,
    pub scopes: Vec<String>,
}

pub(super) struct GrantRow {
    pub id: Uuid,
    pub application_id: String,
    pub role_id: String,
    pub subject: String,
    pub scope: String,
    pub expires_on: Option<String>,
}

pub(super) struct GrantChangeRow {
    pub operation_id: Uuid,
    pub application_id: String,
    pub role_id: String,
    pub subject: String,
    pub reason: String,
    pub requester_id: Uuid,
    pub requester: String,
}

#[derive(Deserialize)]
pub(super) struct RolesQuery {
    notice: Option<String>,
    page: Option<i64>,
}

pub(super) async fn page(
    State(state): State<Console>,
    headers: HeaderMap,
    Query(query): Query<RolesQuery>,
) -> Result<Html<String>, WebError> {
    let page = query.page.unwrap_or(1).max(1);
    let mut tx = state.pool.begin().await?;
    let session = session_in(&mut tx, &headers, &[Role::System, Role::Security]).await?;
    if session.role == Role::Security && session.scope.is_some() {
        return Err(WebError::Forbidden);
    }
    let mut group_rows = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT g.id, g.name FROM member_group g
         WHERE ($1::uuid IS NULL OR EXISTS (
             SELECT FROM member_group_person m JOIN person p ON p.id = m.person_id
             WHERE m.group_id = g.id AND p.organization_id IN (
                 WITH RECURSIVE subtree AS (
                     SELECT id FROM organization WHERE id = $1
                     UNION ALL SELECT o.id FROM organization o JOIN subtree s ON o.parent_id = s.id)
                 SELECT id FROM subtree)))
         ORDER BY g.name, g.id LIMIT 101 OFFSET $2",
    )
    .bind(session.scope)
    .bind((page - 1) * 100)
    .fetch_all(&mut *tx)
    .await?;
    let mut has_next = group_rows.len() > 100;
    group_rows.truncate(100);
    let mut groups = Vec::new();
    for (id, name) in group_rows {
        let members = sqlx::query_scalar::<_, String>(
            "SELECT p.username FROM member_group_person m JOIN person p ON p.id = m.person_id
             WHERE m.group_id = $1 ORDER BY p.username",
        )
        .bind(id)
        .fetch_all(&mut *tx)
        .await?;
        groups.push(GroupRow { id, name, members });
    }
    let mut role_rows = sqlx::query_as::<_, (String, String, String)>(
        "SELECT application_id, id, name FROM business_role
         WHERE ($1::uuid IS NULL OR EXISTS (
             SELECT FROM business_role_scope s
             WHERE s.application_id = business_role.application_id
               AND s.role_id = business_role.id AND s.organization_id IN (
                   WITH RECURSIVE subtree AS (
                       SELECT id FROM organization WHERE id = $1
                       UNION ALL SELECT o.id FROM organization o JOIN subtree st ON o.parent_id = st.id)
                   SELECT id FROM subtree)))
         ORDER BY application_id, id LIMIT 101 OFFSET $2",
    )
    .bind(session.scope)
    .bind((page - 1) * 100)
    .fetch_all(&mut *tx)
    .await?;
    has_next |= role_rows.len() > 100;
    role_rows.truncate(100);
    let mut roles = Vec::new();
    for (application_id, id, name) in role_rows {
        let rules = sqlx::query_as::<_, (Uuid, String, String, String)>(
            "SELECT id, action, effect, scope::text FROM business_role_rule
             WHERE application_id = $1 AND role_id = $2 ORDER BY action, id",
        )
        .bind(&application_id)
        .bind(&id)
        .fetch_all(&mut *tx)
        .await?;
        let scopes = sqlx::query_scalar::<_, String>(
            "SELECT o.name FROM business_role_scope s JOIN organization o ON o.id = s.organization_id
             WHERE s.application_id = $1 AND s.role_id = $2 ORDER BY o.name",
        )
        .bind(&application_id)
        .bind(&id)
        .fetch_all(&mut *tx)
        .await?;
        roles.push(RoleRow {
            application_id,
            id,
            name,
            rules,
            scopes,
        });
    }
    let mut grants = sqlx::query_as::<_, (Uuid, String, String, String, String, Option<String>)>(
        r#"SELECT g.id, g.application_id, g.role_id,
                  coalesce(p.username, mg.name),
                  coalesce(o.name, '集团'),
                  to_char(g.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD')
           FROM role_grant g
           LEFT JOIN person p ON p.id = g.person_id
           LEFT JOIN member_group mg ON mg.id = g.group_id
           LEFT JOIN organization o ON o.id = g.organization_id
           WHERE ($1::uuid IS NULL OR g.organization_id IN (
               WITH RECURSIVE subtree AS (
                   SELECT id FROM organization WHERE id = $1
                   UNION ALL SELECT o2.id FROM organization o2 JOIN subtree s ON o2.parent_id = s.id)
               SELECT id FROM subtree))
           ORDER BY g.application_id, g.role_id, g.id LIMIT 201 OFFSET $2"#,
    )
    .bind(session.scope)
    .bind((page - 1) * 200)
    .fetch_all(&mut *tx)
    .await?;
    has_next |= grants.len() > 200;
    grants.truncate(200);
    let pager = pager("/console/roles", page, has_next, &[]);
    let grants = grants
        .into_iter()
        .map(
            |(id, application_id, role_id, subject, scope, expires_on)| GrantRow {
                id,
                application_id,
                role_id,
                subject,
                scope,
                expires_on,
            },
        )
        .collect();
    let pending = sqlx::query_as::<_, (Uuid, String, String, String, String, Uuid, String)>(
        r#"SELECT c.operation_id, c.application_id, c.role_id,
                  coalesce(p.username, mg.name), c.reason, c.requester_id, r.username
           FROM role_grant_change c
           LEFT JOIN person p ON p.id = c.person_id
           LEFT JOIN member_group mg ON mg.id = c.group_id
           JOIN person r ON r.id = c.requester_id
           WHERE c.status = 'pending'
             AND ($1::uuid IS NULL OR c.organization_id IN (
                 WITH RECURSIVE subtree AS (
                     SELECT id FROM organization WHERE id = $1
                     UNION ALL SELECT o.id FROM organization o JOIN subtree s ON o.parent_id = s.id)
                 SELECT id FROM subtree))"#,
    )
    .bind(session.scope)
    .fetch_optional(&mut *tx)
    .await?
    .map(
        |(operation_id, application_id, role_id, subject, reason, requester_id, requester)| {
            GrantChangeRow {
                operation_id,
                application_id,
                role_id,
                subject,
                reason,
                requester_id,
                requester,
            }
        },
    );
    let applications = sqlx::query_scalar::<_, String>("SELECT id FROM application ORDER BY id")
        .fetch_all(&mut *tx)
        .await?;
    let people = sqlx::query_scalar::<_, String>(
        "SELECT username FROM person WHERE active ORDER BY username",
    )
    .fetch_all(&mut *tx)
    .await?;
    let organizations = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT id, name FROM organization
         WHERE ($1::uuid IS NULL OR id IN (
             WITH RECURSIVE subtree AS (
                 SELECT id FROM organization WHERE id = $1
                 UNION ALL SELECT o.id FROM organization o JOIN subtree s ON o.parent_id = s.id)
             SELECT id FROM subtree))
         ORDER BY name, id",
    )
    .bind(session.scope)
    .fetch_all(&mut *tx)
    .await?;
    let notice = match query.notice.as_deref() {
        Some("group") => Some("群组已创建。"),
        Some("member") => Some("群组成员已更新。"),
        Some("role") => Some("角色已创建。"),
        Some("rule") => Some("角色规则已更新。"),
        Some("submitted") => Some("角色授予申请已提交，等待安全管理员复核。"),
        Some("applied") => Some("角色授予已生效。"),
        Some("rejected") => Some("角色授予申请已拒绝。"),
        Some("withdrawn") => Some("角色授予申请已撤回。"),
        Some("revoked") => Some("角色授予已撤销，后续判定立即失效。"),
        Some("scope") => Some("角色的可分配机构范围已更新。"),
        _ => None,
    };
    Ok(Html(view::roles(
        &session,
        groups,
        roles,
        grants,
        pending,
        applications,
        people,
        organizations,
        notice,
        &pager,
    )))
}

#[derive(Deserialize)]
pub(super) struct GroupForm {
    csrf: String,
    name: String,
}

pub(super) async fn create_group(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<GroupForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let name = input.name.trim();
    check_text(name, 100).map_err(|_| {
        WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "群组名称不能为空且不能超过 100 个字符。",
        )
    })?;
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO member_group (id, name) VALUES ($1, $2)")
        .bind(id)
        .bind(name)
        .execute(&mut *tx)
        .await?;
    let version = bump_auth_version(&mut tx).await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "group.created",
        &id.to_string(),
        version,
        json!({"name": name, "role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/roles?notice=group"))
}

#[derive(Deserialize)]
pub(super) struct MemberForm {
    csrf: String,
    group_id: String,
    username: String,
}

pub(super) async fn add_member(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<MemberForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let group_id = Uuid::parse_str(input.group_id.trim())
        .map_err(|_| WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "请选择有效的群组。"))?;
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    let Some(person_id) =
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM person WHERE username = $1 AND active")
            .bind(input.username.trim())
            .fetch_optional(&mut *tx)
            .await?
    else {
        return Err(WebError::Input(
            StatusCode::NOT_FOUND,
            "未找到该有效人员，请刷新后重试。",
        ));
    };
    sqlx::query(
        "INSERT INTO member_group_person (group_id, person_id) VALUES ($1, $2)
         ON CONFLICT DO NOTHING",
    )
    .bind(group_id)
    .bind(person_id)
    .execute(&mut *tx)
    .await?;
    let version = bump_auth_version(&mut tx).await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "group.member_added",
        &group_id.to_string(),
        version,
        json!({"person_id": person_id, "role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/roles?notice=member"))
}

pub(super) async fn remove_member(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<MemberForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let group_id = Uuid::parse_str(input.group_id.trim())
        .map_err(|_| WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "请选择有效的群组。"))?;
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    let removed = sqlx::query(
        "DELETE FROM member_group_person WHERE group_id = $1
         AND person_id = (SELECT id FROM person WHERE username = $2)",
    )
    .bind(group_id)
    .bind(input.username.trim())
    .execute(&mut *tx)
    .await?;
    if removed.rows_affected() == 0 {
        return Err(WebError::Input(
            StatusCode::NOT_FOUND,
            "该人员不在此群组中，请刷新后重试。",
        ));
    }
    let version = bump_auth_version(&mut tx).await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "group.member_removed",
        &group_id.to_string(),
        version,
        json!({"username": input.username.trim(), "role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/roles?notice=member"))
}

#[derive(Deserialize)]
pub(super) struct RoleForm {
    csrf: String,
    application_id: String,
    id: String,
    name: String,
}

pub(super) async fn create_role(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<RoleForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let application_id = input.application_id.trim();
    let role_id = input.id.trim();
    check_slug(application_id)
        .map_err(|_| WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "请选择有效的应用。"))?;
    check_slug(role_id).map_err(|_| {
        WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "角色标识须使用小写英文字母、数字、点、连字符或下划线。",
        )
    })?;
    let name = input.name.trim();
    check_text(name, 100).map_err(|_| {
        WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "角色名称不能为空且不能超过 100 个字符。",
        )
    })?;
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    let inserted = sqlx::query(
        "INSERT INTO business_role (application_id, id, name) VALUES ($1, $2, $3)
         ON CONFLICT DO NOTHING",
    )
    .bind(application_id)
    .bind(role_id)
    .bind(name)
    .execute(&mut *tx)
    .await?;
    if inserted.rows_affected() == 0 {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该应用下已存在此角色标识。",
        ));
    }
    let version = bump_auth_version(&mut tx).await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "role.created",
        &format!("{application_id}:{role_id}"),
        version,
        json!({"application_id": application_id, "role_id": role_id, "name": name,
               "role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/roles?notice=role"))
}

#[derive(Deserialize)]
pub(super) struct RoleRuleForm {
    csrf: String,
    application_id: String,
    role_id: String,
    action: String,
    effect: String,
    #[serde(default)]
    condition: String,
}

pub(super) async fn add_rule(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<RoleRuleForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let application_id = input.application_id.trim();
    let role_id = input.role_id.trim();
    let action = input.action.trim();
    let effect = match input.effect.as_str() {
        "allow" | "deny" => input.effect.as_str(),
        _ => {
            return Err(WebError::Input(
                StatusCode::UNPROCESSABLE_ENTITY,
                "请选择有效的规则效果。",
            ));
        }
    };
    let condition: Condition = serde_json::from_str(input.condition.trim()).map_err(|_| {
        WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "角色规则条件不是有效的 JSON，或字段不符合约定。",
        )
    })?;
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    let manifest = application_manifest(&mut tx, application_id)
        .await?
        .ok_or(WebError::Input(
            StatusCode::CONFLICT,
            "该应用尚未发布能力清单，无法添加角色规则。",
        ))?;
    let Some(resource) = action_resource(&manifest, action) else {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该应用的能力清单未登记此动作。",
        ));
    };
    condition.validate(resource).map_err(|message| {
        WebError::Message(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("角色规则条件校验未通过：{message}。"),
        )
    })?;
    let scope = serde_json::to_value(&condition).map_err(|_| WebError::Unavailable)?;
    let inserted = sqlx::query(
        "INSERT INTO business_role_rule (id, application_id, role_id, action, effect, scope)
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
    )
    .bind(Uuid::new_v4())
    .bind(application_id)
    .bind(role_id)
    .bind(action)
    .bind(effect)
    .bind(&scope)
    .execute(&mut *tx)
    .await?;
    if inserted.rows_affected() == 0 {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该角色已包含相同的规则。",
        ));
    }
    let version = bump_auth_version(&mut tx).await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "role.rule_added",
        &format!("{application_id}:{role_id}"),
        version,
        json!({"application_id": application_id, "role_id": role_id, "action": action,
               "effect": effect, "scope": scope, "role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/roles?notice=rule"))
}

#[derive(Deserialize)]
pub(super) struct ScopeForm {
    csrf: String,
    application_id: String,
    role_id: String,
    organization_id: String,
}

pub(super) async fn open_scope(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<ScopeForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let organization_id = Uuid::parse_str(input.organization_id.trim())
        .map_err(|_| WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "请选择有效的机构。"))?;
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    sqlx::query(
        "INSERT INTO business_role_scope (application_id, role_id, organization_id)
         VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
    )
    .bind(input.application_id.trim())
    .bind(input.role_id.trim())
    .bind(organization_id)
    .execute(&mut *tx)
    .await?;
    let version = bump_auth_version(&mut tx).await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "role.scope_opened",
        &format!("{}:{}", input.application_id.trim(), input.role_id.trim()),
        version,
        json!({"organization_id": organization_id, "role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/roles?notice=scope"))
}

pub(super) async fn close_scope(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<ScopeForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let organization_id = Uuid::parse_str(input.organization_id.trim())
        .map_err(|_| WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "请选择有效的机构。"))?;
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    sqlx::query(
        "DELETE FROM business_role_scope
         WHERE application_id = $1 AND role_id = $2 AND organization_id = $3",
    )
    .bind(input.application_id.trim())
    .bind(input.role_id.trim())
    .bind(organization_id)
    .execute(&mut *tx)
    .await?;
    let version = bump_auth_version(&mut tx).await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "role.scope_closed",
        &format!("{}:{}", input.application_id.trim(), input.role_id.trim()),
        version,
        json!({"organization_id": organization_id, "role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/roles?notice=scope"))
}

pub(super) async fn delete_rule(
    State(state): State<Console>,
    Path(rule_id): Path<Uuid>,
    headers: HeaderMap,
    Form(input): Form<ProtectedForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    let removed = sqlx::query("DELETE FROM business_role_rule WHERE id = $1")
        .bind(rule_id)
        .execute(&mut *tx)
        .await?;
    if removed.rows_affected() == 0 {
        return Err(WebError::Input(
            StatusCode::NOT_FOUND,
            "未找到该角色规则，请刷新后重试。",
        ));
    }
    let version = bump_auth_version(&mut tx).await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "role.rule_removed",
        &rule_id.to_string(),
        version,
        json!({"role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/roles?notice=rule"))
}

#[derive(Deserialize)]
pub(super) struct GrantForm {
    csrf: String,
    application_id: String,
    role_id: String,
    subject_kind: String,
    #[serde(default)]
    person_id: String,
    #[serde(default)]
    group_id: String,
    #[serde(default)]
    organization_id: String,
    #[serde(default)]
    expires_on: String,
    #[serde(default)]
    reason: String,
}

pub(super) async fn submit_grant(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<GrantForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let application_id = input.application_id.trim().to_owned();
    let role_id = input.role_id.trim().to_owned();
    let reason = validate_decision_reason(&input.reason)?.to_owned();
    let (subject_kind, person_id, group_id) = match input.subject_kind.as_str() {
        "person" => (
            "person",
            Some(Uuid::parse_str(input.person_id.trim()).map_err(|_| {
                WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "请选择有效的人员。")
            })?),
            None,
        ),
        "group" => (
            "group",
            None,
            Some(Uuid::parse_str(input.group_id.trim()).map_err(|_| {
                WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "请选择有效的群组。")
            })?),
        ),
        _ => {
            return Err(WebError::Input(
                StatusCode::UNPROCESSABLE_ENTITY,
                "请选择授予对象类型。",
            ));
        }
    };
    let mut organization_id = match input.organization_id.trim() {
        "" => None,
        raw => Some(Uuid::parse_str(raw).map_err(|_| {
            WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "请选择有效的机构。")
        })?),
    };
    let expires_on = match input.expires_on.trim() {
        "" => None,
        raw if is_iso_date(raw) => Some(raw.to_owned()),
        _ => {
            return Err(WebError::Input(
                StatusCode::UNPROCESSABLE_ENTITY,
                "有效期必须是 YYYY-MM-DD 形式的日期。",
            ));
        }
    };

    let mut tx = state.pool.begin().await?;
    let version = lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    session.verify_csrf(&input.csrf)?;
    let role_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM business_role WHERE application_id = $1 AND id = $2)",
    )
    .bind(&application_id)
    .bind(&role_id)
    .fetch_one(&mut *tx)
    .await?;
    if !role_exists {
        return Err(WebError::Input(
            StatusCode::NOT_FOUND,
            "未找到该角色，请刷新后重试。",
        ));
    }
    if let Some(scope) = session.scope {
        let open: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT FROM business_role_scope
             WHERE application_id = $1 AND role_id = $2 AND organization_id = $3)",
        )
        .bind(&application_id)
        .bind(&role_id)
        .bind(scope)
        .fetch_one(&mut *tx)
        .await?;
        if !open {
            return Err(WebError::Input(
                StatusCode::FORBIDDEN,
                "该角色未对本机构开放分配。",
            ));
        }
        let target_organization = organization_id.unwrap_or(scope);
        organization_id = Some(target_organization);
        if !organization_in_scope(&mut tx, Some(scope), target_organization).await? {
            return Err(WebError::Input(
                StatusCode::FORBIDDEN,
                "授予范围不在当前管理范围内。",
            ));
        }
        if let Some(person_id) = person_id
            && !person_in_scope(&mut tx, Some(scope), person_id).await?
        {
            return Err(WebError::Input(
                StatusCode::FORBIDDEN,
                "目标人员不在当前管理范围内。",
            ));
        }
        if let Some(group_id) = group_id {
            let outside: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT FROM member_group_person m JOIN person p ON p.id = m.person_id
                 WHERE m.group_id = $1 AND (p.organization_id IS NULL OR NOT EXISTS (
                     WITH RECURSIVE subtree AS (
                         SELECT id FROM organization WHERE id = $2
                         UNION ALL SELECT o.id FROM organization o JOIN subtree s ON o.parent_id = s.id)
                     SELECT FROM subtree WHERE id = p.organization_id)))",
            )
            .bind(group_id)
            .bind(scope)
            .fetch_one(&mut *tx)
            .await?;
            if outside {
                return Err(WebError::Input(
                    StatusCode::FORBIDDEN,
                    "群组中有成员不在当前管理范围内。",
                ));
            }
        }
    }
    let duplicate: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM role_grant
         WHERE application_id = $1 AND role_id = $2 AND subject_kind = $3
           AND person_id IS NOT DISTINCT FROM $4
           AND group_id IS NOT DISTINCT FROM $5
           AND organization_id IS NOT DISTINCT FROM $6)",
    )
    .bind(&application_id)
    .bind(&role_id)
    .bind(subject_kind)
    .bind(person_id)
    .bind(group_id)
    .bind(organization_id)
    .fetch_one(&mut *tx)
    .await?;
    if duplicate {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "相同的角色授予已存在，无需重复提交。",
        ));
    }
    let pending: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM role_grant_change
         WHERE status = 'pending' AND application_id = $1 AND role_id = $2
           AND organization_id IS NOT DISTINCT FROM $3)",
    )
    .bind(&application_id)
    .bind(&role_id)
    .bind(organization_id)
    .fetch_one(&mut *tx)
    .await?;
    if pending {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该应用角色在此范围已有待复核的授予申请，请先完成或撤回。",
        ));
    }
    if let Some(organization_id) = organization_id {
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT FROM organization WHERE id = $1)")
                .bind(organization_id)
                .fetch_one(&mut *tx)
                .await?;
        if !exists {
            return Err(WebError::Input(
                StatusCode::NOT_FOUND,
                "所选机构不存在，请刷新后重试。",
            ));
        }
        // Every group member must belong to the granted scope.
        if let Some(group_id) = group_id {
            let outside: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT FROM member_group_person m JOIN person p ON p.id = m.person_id
                 WHERE m.group_id = $1 AND NOT EXISTS (
                     WITH RECURSIVE subtree AS (
                         SELECT id FROM organization WHERE id = $2
                         UNION ALL SELECT o.id FROM organization o JOIN subtree s ON o.parent_id = s.id)
                     SELECT FROM subtree WHERE id = p.organization_id))",
            )
            .bind(group_id)
            .bind(organization_id)
            .fetch_one(&mut *tx)
            .await?;
            if outside {
                return Err(WebError::Input(
                    StatusCode::CONFLICT,
                    "群组中有成员不在授予的机构范围内，请调整群组或范围。",
                ));
            }
        }
    }

    let before_state = json!({"grant": null});
    let after_state = json!({
        "application_id": application_id,
        "role_id": role_id,
        "subject_kind": subject_kind,
        "person_id": person_id,
        "group_id": group_id,
        "organization_id": organization_id,
        "expires_on": expires_on,
    });
    let operation_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO role_grant_change (
            operation_id, application_id, role_id, subject_kind, person_id, group_id,
            organization_id, expires_on, before_state, after_state, reason,
            requester_id, requester_role, submitted_auth_version, status
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, 'pending')",
    )
    .bind(operation_id)
    .bind(&application_id)
    .bind(&role_id)
    .bind(subject_kind)
    .bind(person_id)
    .bind(group_id)
    .bind(organization_id)
    .bind(&expires_on)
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
        "role_grant.submitted",
        &operation_id.to_string(),
        version,
        json!({"operation_id": operation_id, "application_id": application_id, "role_id": role_id,
               "subject_kind": subject_kind, "role": session.role.code(), "reason": reason}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/roles?notice=submitted"))
}

struct LockedChange {
    application_id: String,
    role_id: String,
    subject_kind: String,
    person_id: Option<Uuid>,
    group_id: Option<Uuid>,
    organization_id: Option<Uuid>,
    expires_on: Option<String>,
    requester_id: Uuid,
    status: String,
}

async fn lock_change(
    tx: &mut Transaction<'_, Postgres>,
    operation_id: Uuid,
) -> Result<LockedChange, WebError> {
    let Some((
        application_id,
        role_id,
        subject_kind,
        person_id,
        group_id,
        organization_id,
        expires_on,
        requester_id,
        status,
    )) = sqlx::query_as::<
        _,
        (
            String,
            String,
            String,
            Option<Uuid>,
            Option<Uuid>,
            Option<Uuid>,
            Option<String>,
            Uuid,
            String,
        ),
    >(
        "SELECT application_id, role_id, subject_kind, person_id, group_id, organization_id,
                expires_on, requester_id, status
         FROM role_grant_change WHERE operation_id = $1 FOR UPDATE",
    )
    .bind(operation_id)
    .fetch_optional(&mut **tx)
    .await?
    else {
        return Err(WebError::Input(
            StatusCode::NOT_FOUND,
            "未找到该角色授予申请。",
        ));
    };
    Ok(LockedChange {
        application_id,
        role_id,
        subject_kind,
        person_id,
        group_id,
        organization_id,
        expires_on,
        requester_id,
        status,
    })
}

pub(super) async fn approve_grant(
    State(state): State<Console>,
    Path(operation_id): Path<Uuid>,
    headers: HeaderMap,
    Form(input): Form<DecisionForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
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
    let candidate = Uuid::new_v4();
    let inserted = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO role_grant (id, application_id, role_id, subject_kind, person_id, group_id,
             organization_id, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7,
             CASE WHEN $8::text IS NULL THEN NULL ELSE ($8 || 'T23:59:59Z')::timestamptz END)
         ON CONFLICT DO NOTHING
         RETURNING id",
    )
    .bind(candidate)
    .bind(&row.application_id)
    .bind(&row.role_id)
    .bind(&row.subject_kind)
    .bind(row.person_id)
    .bind(row.group_id)
    .bind(row.organization_id)
    .bind(&row.expires_on)
    .fetch_optional(&mut *tx)
    .await?;
    let grant_id = match inserted {
        Some(id) => id,
        None => {
            sqlx::query_scalar::<_, Uuid>(
                "SELECT id FROM role_grant
             WHERE application_id = $1 AND role_id = $2 AND subject_kind = $3
               AND person_id IS NOT DISTINCT FROM $4
               AND group_id IS NOT DISTINCT FROM $5
               AND organization_id IS NOT DISTINCT FROM $6",
            )
            .bind(&row.application_id)
            .bind(&row.role_id)
            .bind(&row.subject_kind)
            .bind(row.person_id)
            .bind(row.group_id)
            .bind(row.organization_id)
            .fetch_one(&mut *tx)
            .await?
        }
    };
    let new_version = bump_auth_version(&mut tx).await?;
    sqlx::query(
        "UPDATE role_grant_change
         SET status = 'applied', approver_id = $2, approver_role = $3, same_person_cross_role = $4,
             decision_reason = $5, decided_at = clock_timestamp(), executed_at = clock_timestamp(),
             executed_auth_version = $6, grant_id = $7
         WHERE operation_id = $1",
    )
    .bind(operation_id)
    .bind(session.person_id)
    .bind(session.role.code())
    .bind(same_person)
    .bind(reason)
    .bind(new_version)
    .bind(grant_id)
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "role_grant.applied",
        &operation_id.to_string(),
        new_version,
        json!({"operation_id": operation_id, "application_id": row.application_id,
               "role_id": row.role_id, "grant_id": grant_id, "role": session.role.code(),
               "same_person_cross_role": same_person, "decision_reason": reason}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/roles?notice=applied"))
}

#[derive(Deserialize)]
pub(super) struct DecisionForm {
    csrf: String,
    #[serde(default)]
    decision_reason: String,
}

pub(super) async fn reject_grant(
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
        "UPDATE role_grant_change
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
        "role_grant.rejected",
        &operation_id.to_string(),
        version,
        json!({"operation_id": operation_id, "application_id": row.application_id,
               "role_id": row.role_id, "role": session.role.code(),
               "same_person_cross_role": same_person, "decision_reason": reason}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/roles?notice=rejected"))
}

pub(super) async fn withdraw_grant(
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
        "UPDATE role_grant_change SET status = 'withdrawn', decided_at = clock_timestamp()
         WHERE operation_id = $1",
    )
    .bind(operation_id)
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "role_grant.withdrawn",
        &operation_id.to_string(),
        version,
        json!({"operation_id": operation_id, "role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/roles?notice=withdrawn"))
}

pub(super) async fn revoke_grant(
    State(state): State<Console>,
    Path(grant_id): Path<Uuid>,
    headers: HeaderMap,
    Form(input): Form<ProtectedForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_in(&mut tx, &headers, &[Role::System, Role::Security]).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    require_confirm(&input.confirm)?;
    let removed = sqlx::query_as::<_, (String, String)>(
        "DELETE FROM role_grant WHERE id = $1 RETURNING application_id, role_id",
    )
    .bind(grant_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((application_id, role_id)) = removed else {
        return Err(WebError::Input(
            StatusCode::NOT_FOUND,
            "未找到该角色授予，可能已撤销。",
        ));
    };
    let version = bump_auth_version(&mut tx).await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "role_grant.revoked",
        &grant_id.to_string(),
        version,
        json!({"application_id": application_id, "role_id": role_id, "role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/roles?notice=revoked"))
}
