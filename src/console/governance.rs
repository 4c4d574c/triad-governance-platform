use std::fmt::Write as _;

use axum::{
    Form,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction, types::Json as PgJson};
use uuid::Uuid;

use super::{
    Console, ProtectedForm, Role, WebError, bump_auth_version, level, lock_installation,
    organization_in_scope, pager, person_in_scope, require_confirm, require_group, session_as,
    session_in, view,
};
use crate::{
    condition::{Condition, Predicate},
    store::{
        RuleError, action_resource, application_manifest, audit, check_slug, check_text,
        create_grant_in_tx, revoke_grant_in_tx,
    },
};

#[derive(Deserialize)]
pub(super) struct AuthorizationsQuery {
    notice: Option<String>,
    page: Option<i64>,
}

pub(super) struct ActiveRuleRow {
    pub id: Uuid,
    pub application_id: String,
    pub action: String,
    pub expires_on: Option<String>,
    pub person_username: String,
    pub person_active: bool,
    pub effect: String,
    pub scope: Condition,
    pub operation_id: Option<Uuid>,
}

pub(super) async fn authorizations_page(
    State(state): State<Console>,
    headers: HeaderMap,
    Query(query): Query<AuthorizationsQuery>,
) -> Result<Html<String>, WebError> {
    let page = query.page.unwrap_or(1).max(1);
    let mut tx = state.pool.begin().await?;
    let session = session_in(&mut tx, &headers, &[Role::System, Role::Security]).await?;
    let mut raw_rules = sqlx::query_as::<
        _,
        (
            Uuid,
            String,
            String,
            Option<String>,
            String,
            bool,
            String,
            PgJson<Condition>,
            Option<Uuid>,
        ),
    >(
        "SELECT r.id, r.application_id, r.action,
                to_char(r.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD'),
                p.username, p.active, r.effect, r.scope, g.operation_id
         FROM action_grant r
         JOIN person p ON p.id = r.person_id
         LEFT JOIN governance_approval g ON g.rule_id = r.id AND g.status = 'applied'
         WHERE ($1::uuid IS NULL OR p.organization_id IN (
             WITH RECURSIVE subtree AS (
                 SELECT id FROM organization WHERE id = $1
                 UNION ALL SELECT c.id FROM organization c JOIN subtree s ON c.parent_id = s.id)
             SELECT id FROM subtree))
         ORDER BY r.application_id, p.username, r.id LIMIT 201 OFFSET $2",
    )
    .bind(session.scope)
    .bind((page - 1) * 200)
    .fetch_all(&mut *tx)
    .await?;
    let has_next = raw_rules.len() > 200;
    raw_rules.truncate(200);
    let pager = pager("/console/authorizations", page, has_next, &[]);
    let organizations = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT id, name FROM organization
         WHERE ($1::uuid IS NULL OR id IN (
             WITH RECURSIVE subtree AS (
                 SELECT id FROM organization WHERE id = $1
                 UNION ALL SELECT c.id FROM organization c JOIN subtree s ON c.parent_id = s.id)
             SELECT id FROM subtree))
         ORDER BY name, id",
    )
    .bind(session.scope)
    .fetch_all(&mut *tx)
    .await?;
    let rules = raw_rules
        .into_iter()
        .map(
            |(
                id,
                application_id,
                action,
                expires_on,
                person_username,
                person_active,
                effect,
                PgJson(scope),
                operation_id,
            )| ActiveRuleRow {
                id,
                application_id,
                action,
                expires_on,
                person_username,
                person_active,
                effect,
                scope,
                operation_id,
            },
        )
        .collect();
    let apps = if session.role == Role::System {
        let app_ids: Vec<String> =
            sqlx::query_scalar("SELECT id FROM application WHERE active ORDER BY id")
                .fetch_all(&mut *tx)
                .await?;
        let mut apps = Vec::with_capacity(app_ids.len());
        for app_id in app_ids {
            let actions = application_manifest(&mut tx, &app_id)
                .await?
                .map(|manifest| {
                    manifest
                        .actions
                        .into_iter()
                        .map(|action| action.id)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            apps.push((app_id, actions));
        }
        apps
    } else {
        Vec::new()
    };
    let people = if session.role == Role::System {
        sqlx::query_as::<_, (Uuid, String, Option<String>)>(
            "SELECT p.id, p.username, o.name FROM person p
             LEFT JOIN organization o ON o.id = p.organization_id
             WHERE p.active AND ($1::uuid IS NULL OR p.organization_id IN (
                 WITH RECURSIVE subtree AS (
                     SELECT id FROM organization WHERE id = $1
                     UNION ALL SELECT c.id FROM organization c JOIN subtree s ON c.parent_id = s.id)
                 SELECT id FROM subtree))
             ORDER BY p.username",
        )
        .bind(session.scope)
        .fetch_all(&mut *tx)
        .await?
    } else {
        Vec::new()
    };
    let notice = match query.notice.as_deref() {
        Some("revoked") => Some("授权规则已撤销，最新鉴权请求已立即生效。"),
        Some("applied_directly") => Some("该授权级别无需复核，授权已直接生效。"),
        Some("level_submitted") => Some("授权级别变更申请已提交，等待安全管理员复核。"),
        Some("level_applied") => Some("授权级别已变更，后续同类授权按新级别路由。"),
        Some("level_rejected") => Some("授权级别变更申请已拒绝。"),
        Some("level_withdrawn") => Some("授权级别变更申请已撤回。"),
        _ => None,
    };
    let level_policies = level::policies(&mut tx).await?;
    let level_change = level::pending_change(&mut tx).await?;
    Ok(Html(view::authorizations(
        &session,
        rules,
        apps,
        people,
        organizations,
        level_policies,
        level_change,
        notice,
        &pager,
    )))
}

#[derive(Deserialize)]
pub(super) struct SubmitAuthorizationForm {
    csrf: String,
    application_id: String,
    person_id: String,
    #[serde(default)]
    action: String,
    effect: String,
    #[serde(default)]
    condition_attribute: String,
    #[serde(default)]
    condition_op: String,
    #[serde(default)]
    condition_value: String,
    #[serde(default)]
    condition: String,
    #[serde(default)]
    expires_on: String,
    #[serde(default)]
    reason: String,
}

pub(super) async fn submit_authorization(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<SubmitAuthorizationForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    let version = lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    session.verify_csrf(&input.csrf)?;

    let app_id = input.application_id.trim();
    check_slug(app_id)
        .map_err(|_| WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "请选择有效的应用。"))?;
    let person_id = Uuid::parse_str(input.person_id.trim())
        .map_err(|_| WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "请选择有效的人员。"))?;
    let effect = match input.effect.as_str() {
        "allow" | "deny" => input.effect.as_str(),
        _ => {
            return Err(WebError::Input(
                StatusCode::UNPROCESSABLE_ENTITY,
                "请选择有效的授权效果（允许或明确禁止）。",
            ));
        }
    };
    let reason = input.reason.trim();
    if reason.chars().count() > 500 || reason.chars().any(char::is_control) {
        return Err(WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "申请理由不能包含控制字符且不能超过 500 个字符。",
        ));
    }
    let Some(app_active) =
        sqlx::query_scalar::<_, bool>("SELECT active FROM application WHERE id = $1")
            .bind(app_id)
            .fetch_optional(&mut *tx)
            .await?
    else {
        return Err(WebError::Input(
            StatusCode::NOT_FOUND,
            "所选应用不存在，请刷新后重试。",
        ));
    };
    if !app_active {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "目标应用已停用，无法发起新授权。",
        ));
    }
    let Some((person_username, person_active)) =
        sqlx::query_as::<_, (String, bool)>("SELECT username, active FROM person WHERE id = $1")
            .bind(person_id)
            .fetch_optional(&mut *tx)
            .await?
    else {
        return Err(WebError::Input(
            StatusCode::NOT_FOUND,
            "所选人员不存在，请刷新后重试。",
        ));
    };
    if !person_active {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "目标人员已停用，无法发起新授权。",
        ));
    }
    if !person_in_scope(&mut tx, session.scope, person_id).await? {
        return Err(WebError::Input(
            StatusCode::FORBIDDEN,
            "目标人员不在当前管理范围内，无法发起授权。",
        ));
    }

    let manifest = application_manifest(&mut tx, app_id)
        .await?
        .ok_or(WebError::Input(
            StatusCode::CONFLICT,
            "该应用尚未发布能力清单，无法发起授权。",
        ))?;
    let action = input.action.trim();
    if action.is_empty() {
        return Err(WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "请选择要授权的动作。",
        ));
    }
    check_text(action, 100)
        .map_err(|_| WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "动作标识无效。"))?;
    let Some(resource) = action_resource(&manifest, action) else {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该应用的能力清单未登记此动作，无法发起授权。",
        ));
    };
    let scope = if input.condition.trim().is_empty() {
        let attribute = input.condition_attribute.trim();
        if attribute.is_empty() {
            return Err(WebError::Input(
                StatusCode::UNPROCESSABLE_ENTITY,
                "请填写条件属性，或使用高级条件 JSON。",
            ));
        }
        Condition::from_fields(
            resource,
            attribute,
            input.condition_op.trim(),
            input.condition_value.trim(),
        )
        .map_err(|message| WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, message))?
    } else {
        serde_json::from_str::<Condition>(input.condition.trim()).map_err(|_| {
            WebError::Input(
                StatusCode::UNPROCESSABLE_ENTITY,
                "自定义条件不是有效的 JSON，或字段不符合约定。",
            )
        })?
    };
    scope.validate(resource).map_err(|message| {
        WebError::Message(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("授权条件校验未通过：{message}。"),
        )
    })?;
    if session.scope.is_some() {
        for predicate in &scope.all {
            if predicate.attribute() != "organization_id" {
                continue;
            }
            let values: Vec<&str> = match predicate {
                Predicate::Eq { value, .. } => value.as_str().into_iter().collect(),
                Predicate::In { values, .. } => values.iter().filter_map(Value::as_str).collect(),
                Predicate::EqSubject { .. } => Vec::new(),
            };
            for raw in values {
                let organization_id = Uuid::parse_str(raw).map_err(|_| {
                    WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "组织条件取值无效。")
                })?;
                if !organization_in_scope(&mut tx, session.scope, organization_id).await? {
                    return Err(WebError::Input(
                        StatusCode::FORBIDDEN,
                        "所选组织不在当前管理范围内，无法作为授权条件。",
                    ));
                }
            }
        }
    }

    let expires_on = match input.expires_on.trim() {
        "" => None,
        raw if crate::store::is_iso_date(raw) => Some(raw.to_owned()),
        _ => {
            return Err(WebError::Input(
                StatusCode::UNPROCESSABLE_ENTITY,
                "有效期必须是 YYYY-MM-DD 形式的日期。",
            ));
        }
    };

    let scope_json = serde_json::to_value(&scope).map_err(|_| WebError::Unavailable)?;
    let existing_rules = sqlx::query_as::<_, (String, Value)>(
        "SELECT effect, scope FROM action_grant
         WHERE application_id = $1 AND person_id = $2 AND action = $3 ORDER BY id LIMIT 20",
    )
    .bind(app_id)
    .bind(person_id)
    .bind(action)
    .fetch_all(&mut *tx)
    .await?;
    let existing_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM action_grant
         WHERE application_id = $1 AND person_id = $2 AND action = $3",
    )
    .bind(app_id)
    .bind(person_id)
    .bind(action)
    .fetch_one(&mut *tx)
    .await?;
    let identical_exists = existing_rules
        .iter()
        .any(|(existing_effect, existing_scope)| {
            existing_effect == effect && existing_scope == &scope_json
        });
    let before_state = json!({
        "existing_rule_count": existing_count,
        "identical_rule_exists": identical_exists,
        "existing_rules": existing_rules.into_iter().map(|(e, s)| json!({"effect": e, "scope": s})).collect::<Vec<_>>(),
    });
    let after_state = json!({
        "application_id": app_id,
        "person_id": person_id,
        "person_username": person_username,
        "action": action,
        "effect": effect,
        "scope": scope_json,
    });

    let operation_id = Uuid::new_v4();
    let level = level::resolve(&mut tx, app_id, action, effect).await?;
    if level == "core" && session.scope.is_some() {
        return Err(WebError::Input(
            StatusCode::FORBIDDEN,
            "核心级别授权仅限集团范围的管理员办理。",
        ));
    }
    if level != "high_risk" {
        let rule_id = match create_grant_in_tx(
            &mut tx,
            app_id,
            person_id,
            action,
            effect,
            &scope,
            expires_on.as_deref(),
            true,
        )
        .await
        {
            Ok(rule_id) => rule_id,
            Err(err) => {
                return Err(WebError::Input(
                    StatusCode::CONFLICT,
                    rule_error_message(err)?,
                ));
            }
        };
        let decision_reason = if level == "core" {
            "核心授权由集团直接办理"
        } else {
            "普通授权校验后直接生效"
        };
        let new_version = bump_auth_version(&mut tx).await?;
        sqlx::query(
            "INSERT INTO governance_approval (
                operation_id, action, application_id, person_id, effect, scope,
                before_state, after_state, reason, requester_id, requester_role,
                submitted_auth_version, status, approver_id, approver_role, decision_reason,
                decided_at, rule_id, executed_at, executed_auth_version, grant_action, grant_expires_on
             ) VALUES ($1, 'grant.create', $2, $3, $4, $5, $6, $7, $8, $9, $10, $11,
                       'applied', $9, $10, $14, clock_timestamp(), $12, clock_timestamp(), $13, $15, $16)",
        )
        .bind(operation_id)
        .bind(app_id)
        .bind(person_id)
        .bind(effect)
        .bind(&scope_json)
        .bind(&before_state)
        .bind(&after_state)
        .bind(reason)
        .bind(session.person_id)
        .bind(session.role.code())
        .bind(version)
        .bind(rule_id)
        .bind(new_version)
        .bind(decision_reason)
        .bind(action)
        .bind(&expires_on)
        .execute(&mut *tx)
        .await?;
        audit(
            &mut tx,
            &format!("person:{}", session.person_id),
            "authorization.applied_directly",
            &operation_id.to_string(),
            new_version,
            json!({
                "operation_id": operation_id,
                "application_id": app_id,
                "person_id": person_id,
                "effect": effect,
                "scope": scope_json,
                "level": level,
                "rule_id": rule_id,
                "role": session.role.code(),
            }),
        )
        .await?;
        tx.commit().await?;
        return Ok(Redirect::to(
            "/console/authorizations?notice=applied_directly",
        ));
    }

    sqlx::query(
        "INSERT INTO governance_approval (
            operation_id, action, application_id, person_id, effect, scope,
            before_state, after_state, reason, requester_id, requester_role,
            submitted_auth_version, status, grant_action, grant_expires_on
         ) VALUES ($1, 'grant.create', $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'pending', $12, $13)",
    )
    .bind(operation_id)
    .bind(app_id)
    .bind(person_id)
    .bind(effect)
    .bind(&scope_json)
    .bind(&before_state)
    .bind(&after_state)
    .bind(reason)
    .bind(session.person_id)
    .bind(session.role.code())
    .bind(version)
    .bind(action)
    .bind(&expires_on)
    .execute(&mut *tx)
    .await?;

    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "governance.request_submitted",
        &operation_id.to_string(),
        version,
        json!({
            "operation_id": operation_id,
            "application_id": app_id,
            "person_id": person_id,
            "action": "grant.create",
            "effect": effect,
            "scope": scope_json,
            "role": session.role.code(),
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!(
        "/console/approvals?id={operation_id}&notice=submitted"
    )))
}

#[derive(Deserialize)]
pub(super) struct RevokeForm {
    csrf: String,
    #[serde(default)]
    return_to: String,
    #[serde(default)]
    confirm: String,
}

pub(super) async fn revoke_authorization(
    State(state): State<Console>,
    Path(rule_id): Path<Uuid>,
    headers: HeaderMap,
    Form(input): Form<RevokeForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    lock_installation(&mut tx).await?;
    let session = session_in(&mut tx, &headers, &[Role::System, Role::Security]).await?;
    session.verify_csrf(&input.csrf)?;
    require_confirm(&input.confirm)?;

    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM action_grant WHERE id = $1)")
        .bind(rule_id)
        .fetch_one(&mut *tx)
        .await?;
    if !exists {
        return Err(WebError::Input(
            StatusCode::NOT_FOUND,
            "该授权规则不存在或已被撤销。",
        ));
    }
    if session.scope.is_some() {
        let owned: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT FROM governance_approval g
             JOIN action_grant r ON r.id = g.rule_id
             WHERE r.id = $1 AND g.status = 'applied' AND g.requester_id = $2)",
        )
        .bind(rule_id)
        .bind(session.person_id)
        .fetch_one(&mut *tx)
        .await?;
        if !owned {
            return Err(WebError::Input(
                StatusCode::FORBIDDEN,
                "机构范围的管理员只能撤销自己发出的授权。",
            ));
        }
    }
    let version = bump_auth_version(&mut tx).await?;
    let revoked = revoke_grant_in_tx(
        &mut tx,
        rule_id,
        version,
        Some((session.person_id, session.role.code())),
    )
    .await?
    .ok_or(WebError::Input(
        StatusCode::NOT_FOUND,
        "该授权规则不存在或已被撤销。",
    ))?;
    let mut details = json!({
        "application_id": revoked.application_id,
        "person_id": revoked.person_id,
        "effect": revoked.effect,
        "scope": revoked.scope,
        "role": session.role.code(),
    });
    if let Some(op_id) = revoked.operation_id {
        details["operation_id"] = json!(op_id);
    }
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "grant.revoked",
        &rule_id.to_string(),
        version,
        details,
    )
    .await?;
    tx.commit().await?;
    if input.return_to == "approval"
        && let Some(op_id) = revoked.operation_id
    {
        return Ok(Redirect::to(&format!(
            "/console/approvals?id={op_id}&notice=revoked"
        )));
    }
    Ok(Redirect::to("/console/authorizations?notice=revoked"))
}

#[derive(Deserialize)]
pub(super) struct ApprovalsQuery {
    status: Option<String>,
    id: Option<String>,
    notice: Option<String>,
    page: Option<i64>,
}

#[derive(sqlx::FromRow)]
pub(super) struct ApprovalSummaryRow {
    pub operation_id: Uuid,
    pub application_id: String,
    pub target_username: String,
    pub requester_username: String,
    pub effect: String,
    pub scope: PgJson<Condition>,
    pub status: String,
    pub same_person_cross_role: bool,
    pub created_at: String,
}

#[derive(sqlx::FromRow)]
pub(super) struct ApprovalDetailRow {
    pub operation_id: Uuid,
    pub action: String,
    pub application_id: String,
    pub target_username: String,
    pub target_active: bool,
    pub app_active: bool,
    pub effect: String,
    pub scope: PgJson<Condition>,
    pub before_state: Value,
    pub reason: String,
    pub requester_id: Uuid,
    pub requester_username: String,
    pub requester_role: String,
    pub submitted_auth_version: i64,
    pub created_at: String,
    pub status: String,
    pub approver_username: Option<String>,
    pub approver_role: Option<String>,
    pub same_person_cross_role: bool,
    pub decision_reason: String,
    pub decided_at: Option<String>,
    pub rule_id: Option<Uuid>,
    pub rule_currently_active: bool,
    pub executed_at: Option<String>,
    pub executed_auth_version: Option<i64>,
    pub execution_error: String,
    pub retry_count: i32,
    pub revoked_at: Option<String>,
    pub revoked_by_username: Option<String>,
    pub revoked_role: Option<String>,
    pub revoked_auth_version: Option<i64>,
}

pub(super) struct ApprovalAuditRow {
    pub occurred_at: String,
    pub event_type: String,
    pub actor: String,
    pub authorization_version: i64,
    pub details: Value,
}

const VALID_APPROVAL_STATUSES: [&str; 7] = [
    "all",
    "pending",
    "applied",
    "failed",
    "rejected",
    "withdrawn",
    "revoked",
];

pub(super) async fn approvals_page(
    State(state): State<Console>,
    headers: HeaderMap,
    Query(query): Query<ApprovalsQuery>,
) -> Result<Html<String>, WebError> {
    let mut tx = state.pool.begin().await?;
    let session = session_in(
        &mut tx,
        &headers,
        &[Role::System, Role::Security, Role::Audit],
    )
    .await?;
    let status = query.status.as_deref().unwrap_or("all");
    if !VALID_APPROVAL_STATUSES.contains(&status) {
        return Err(WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "无效的审批状态筛选值。",
        ));
    }
    let page = query.page.unwrap_or(1).max(1);
    let see_all = session.role != Role::System && session.scope.is_none();
    let counts = sqlx::query_as::<_, (String, i64)>(
        "SELECT status, count(*) FROM governance_approval
         WHERE ($1 OR requester_id = $2) GROUP BY status",
    )
    .bind(see_all)
    .bind(session.person_id)
    .fetch_all(&mut *tx)
    .await?;
    let mut items = sqlx::query_as::<_, ApprovalSummaryRow>(
        r#"SELECT g.operation_id, g.application_id, tp.username AS target_username,
                  rp.username AS requester_username, g.effect, g.scope, g.status,
                  g.same_person_cross_role,
                  to_char(g.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS created_at
           FROM governance_approval g
           JOIN person tp ON tp.id = g.person_id
           JOIN person rp ON rp.id = g.requester_id
           WHERE ($1 OR g.requester_id = $2)
             AND ($3 = 'all' OR g.status = $3)
           ORDER BY g.created_at DESC, g.operation_id LIMIT 201 OFFSET $4"#,
    )
    .bind(see_all)
    .bind(session.person_id)
    .bind(status)
    .bind((page - 1) * 200)
    .fetch_all(&mut *tx)
    .await?;
    let has_next = items.len() > 200;
    items.truncate(200);
    let pager = pager("/console/approvals", page, has_next, &[("status", status)]);

    let explicit_id =
        match query
            .id
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            Some(raw) => Some(Uuid::parse_str(raw).map_err(|_| {
                WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "无效的操作 ID。")
            })?),
            None => None,
        };
    let selected_id = explicit_id.or_else(|| items.first().map(|item| item.operation_id));
    let detail = if let Some(op_id) = selected_id {
        let row = sqlx::query_as::<_, ApprovalDetailRow>(
            r#"SELECT g.operation_id, g.action, g.application_id,
                      tp.username AS target_username, tp.active AS target_active,
                      a.active AS app_active, g.effect, g.scope, g.before_state,
                      g.reason, g.requester_id, rp.username AS requester_username,
                      g.requester_role, g.submitted_auth_version,
                      to_char(g.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS created_at,
                      g.status, ap.username AS approver_username, g.approver_role,
                      g.same_person_cross_role, g.decision_reason,
                      to_char(g.decided_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS decided_at,
                      g.rule_id,
                      EXISTS (SELECT FROM action_grant r WHERE r.id = g.rule_id) AS rule_currently_active,
                      to_char(g.executed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS executed_at,
                      g.executed_auth_version, g.execution_error, g.retry_count,
                      to_char(g.revoked_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS revoked_at,
                      rvp.username AS revoked_by_username, g.revoked_role, g.revoked_auth_version
               FROM governance_approval g
               JOIN application a ON a.id = g.application_id
               JOIN person tp ON tp.id = g.person_id
               JOIN person rp ON rp.id = g.requester_id
               LEFT JOIN person ap ON ap.id = g.approver_id
               LEFT JOIN person rvp ON rvp.id = g.revoked_by
               WHERE g.operation_id = $1 AND ($2 OR g.requester_id = $3)"#,
        )
        .bind(op_id)
        .bind(see_all)
        .bind(session.person_id)
        .fetch_optional(&mut *tx)
        .await?;
        if explicit_id.is_some() && row.is_none() {
            return Err(WebError::Input(
                StatusCode::NOT_FOUND,
                "未找到对应的审批申请，或当前岗位无权查阅。",
            ));
        }
        row
    } else {
        None
    };

    let detail_audits = if let Some(row) = &detail {
        let op_str = row.operation_id.to_string();
        let rule_str = row.rule_id.map(|id| id.to_string());
        sqlx::query_as::<_, (String, String, String, i64, Value)>(
            r#"SELECT to_char(e.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS'),
                      e.event_type,
                      coalesce(p.username,
                               CASE WHEN e.actor = 'system:authz' THEN '系统'
                                    WHEN e.actor LIKE 'person:%' THEN '人员'
                                    ELSE e.actor END),
                      e.authorization_version, e.details
               FROM audit_event e
               LEFT JOIN person p ON e.actor = 'person:' || p.id::text
               WHERE e.target = $1 OR e.details->>'operation_id' = $1
                  OR ($2::text IS NOT NULL AND e.target = $2)
               ORDER BY e.occurred_at ASC, e.id ASC LIMIT 50"#,
        )
        .bind(&op_str)
        .bind(rule_str.as_deref())
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .map(
            |(occurred_at, event_type, actor, authorization_version, details)| ApprovalAuditRow {
                occurred_at,
                event_type,
                actor,
                authorization_version,
                details,
            },
        )
        .collect()
    } else {
        Vec::new()
    };

    let organizations = sqlx::query_as::<_, (Uuid, String)>("SELECT id, name FROM organization")
        .fetch_all(&mut *tx)
        .await?;

    let notice = match query.notice.as_deref() {
        Some("submitted") => Some("授权申请已提交，等待安全管理员在审批收件箱复核。"),
        Some("applied") => Some("审批已通过且授权规则已实时生效。"),
        Some("retried_applied") => Some("重试执行成功，授权规则已实时生效。"),
        Some("failed") => Some("复核已记录，但规则启用未成功；请查看执行阶段的真实失败原因。"),
        Some("rejected") => Some("该申请已拒绝，未产生授权变更。"),
        Some("withdrawn") => Some("该申请已撤回。"),
        Some("revoked") => Some("已生效的授权规则已撤销，新鉴权请求立即失效。"),
        _ => None,
    };
    Ok(Html(view::approvals(
        &session,
        status,
        &counts,
        items,
        detail.as_ref(),
        &detail_audits,
        &organizations,
        explicit_id.is_some(),
        notice,
        &pager,
    )))
}

#[derive(Deserialize)]
pub(super) struct DecisionForm {
    csrf: String,
    #[serde(default)]
    decision_reason: String,
}

pub(super) fn validate_decision_reason(raw: &str) -> Result<&str, WebError> {
    let reason = raw.trim();
    if reason.chars().count() > 500 || reason.chars().any(char::is_control) {
        return Err(WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "意见不能包含控制字符且不能超过 500 个字符。",
        ));
    }
    Ok(reason)
}

fn rule_error_message(error: RuleError) -> Result<&'static str, WebError> {
    match error {
        RuleError::InvalidScope => Ok("规则条件无效，无法启用授权。"),
        RuleError::ApplicationNotFound => Ok("目标应用不存在，无法启用授权。"),
        RuleError::ApplicationInactive => Ok("目标应用已停用，无法启用授权。"),
        RuleError::PersonNotFound => Ok("目标人员不存在，无法启用授权。"),
        RuleError::PersonInactive => Ok("目标人员已停用，无法启用授权。"),
        RuleError::ActionNotRegistered => Ok("该应用的能力清单未登记此动作，无法启用授权。"),
        RuleError::InvalidExpiry => Ok("授权有效期格式无效，无法启用授权。"),
        RuleError::LimitReached => Ok("该人员在该应用的规则数已达上限（256 条）。"),
        RuleError::AlreadyExists => Ok("相同的授权规则已存在，无需重复创建。"),
        RuleError::Database(db) => Err(db.into()),
    }
}

struct LockedApproval {
    application_id: String,
    person_id: Uuid,
    action: String,
    expires_on: Option<String>,
    effect: String,
    scope: Condition,
    requester_id: Uuid,
    approver_id: Option<Uuid>,
    status: String,
    retry_count: i32,
}

async fn lock_approval(
    tx: &mut Transaction<'_, Postgres>,
    operation_id: Uuid,
) -> Result<LockedApproval, WebError> {
    let Some((
        application_id,
        person_id,
        action,
        expires_on,
        effect,
        PgJson(scope),
        requester_id,
        approver_id,
        status,
        retry_count,
    )) = sqlx::query_as::<
        _,
        (
            String,
            Uuid,
            String,
            Option<String>,
            String,
            PgJson<Condition>,
            Uuid,
            Option<Uuid>,
            String,
            i32,
        ),
    >(
        "SELECT application_id, person_id, grant_action, grant_expires_on, effect, scope, requester_id, approver_id, status, retry_count
         FROM governance_approval WHERE operation_id = $1 FOR UPDATE",
    )
    .bind(operation_id)
    .fetch_optional(&mut **tx)
    .await?
    else {
        return Err(WebError::Input(
            StatusCode::NOT_FOUND,
            "未找到该审批申请。",
        ));
    };
    Ok(LockedApproval {
        application_id,
        person_id,
        action,
        expires_on,
        effect,
        scope,
        requester_id,
        approver_id,
        status,
        retry_count,
    })
}

pub(super) async fn approve_request(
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

    let row = lock_approval(&mut tx, operation_id).await?;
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

    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "governance.request_approved",
        &operation_id.to_string(),
        current_version,
        json!({
            "operation_id": operation_id,
            "application_id": row.application_id,
            "person_id": row.person_id,
            "role": session.role.code(),
            "same_person_cross_role": same_person,
            "decision_reason": reason,
        }),
    )
    .await?;

    let requester_active: bool = sqlx::query_scalar("SELECT active FROM person WHERE id = $1")
        .bind(row.requester_id)
        .fetch_one(&mut *tx)
        .await?;

    let execution = if !requester_active {
        Err("发起人账号已停用，无法启用该授权。".to_owned())
    } else {
        match create_grant_in_tx(
            &mut tx,
            &row.application_id,
            row.person_id,
            &row.action,
            &row.effect,
            &row.scope,
            row.expires_on.as_deref(),
            true,
        )
        .await
        {
            Ok(rule_id) => Ok(rule_id),
            Err(err) => Err(rule_error_message(err)?.to_owned()),
        }
    };

    let notice = match execution {
        Ok(rule_id) => {
            let new_version = bump_auth_version(&mut tx).await?;
            sqlx::query(
                "UPDATE governance_approval
                 SET status = 'applied', approver_id = $2, approver_role = $3,
                     same_person_cross_role = $4, decision_reason = $5, decided_at = clock_timestamp(),
                     rule_id = $6, executed_at = clock_timestamp(), executed_auth_version = $7,
                     execution_error = ''
                 WHERE operation_id = $1",
            )
            .bind(operation_id)
            .bind(session.person_id)
            .bind(session.role.code())
            .bind(same_person)
            .bind(reason)
            .bind(rule_id)
            .bind(new_version)
            .execute(&mut *tx)
            .await?;
            audit(
                &mut tx,
                &format!("person:{}", session.person_id),
                "governance.request_applied",
                &operation_id.to_string(),
                new_version,
                json!({
                    "operation_id": operation_id,
                    "application_id": row.application_id,
                    "person_id": row.person_id,
                    "rule_id": rule_id,
                    "effect": row.effect,
                    "scope": row.scope,
                    "role": session.role.code(),
                    "retried": false,
                }),
            )
            .await?;
            "applied"
        }
        Err(message) => {
            sqlx::query(
                "UPDATE governance_approval
                 SET status = 'failed', approver_id = $2, approver_role = $3,
                     same_person_cross_role = $4, decision_reason = $5, decided_at = clock_timestamp(),
                     executed_at = clock_timestamp(), execution_error = $6
                 WHERE operation_id = $1",
            )
            .bind(operation_id)
            .bind(session.person_id)
            .bind(session.role.code())
            .bind(same_person)
            .bind(reason)
            .bind(&message)
            .execute(&mut *tx)
            .await?;
            audit(
                &mut tx,
                &format!("person:{}", session.person_id),
                "governance.request_failed",
                &operation_id.to_string(),
                current_version,
                json!({
                    "operation_id": operation_id,
                    "application_id": row.application_id,
                    "person_id": row.person_id,
                    "error": message,
                    "role": session.role.code(),
                    "retried": false,
                }),
            )
            .await?;
            "failed"
        }
    };
    tx.commit().await?;
    Ok(Redirect::to(&format!(
        "/console/approvals?id={operation_id}&notice={notice}"
    )))
}

pub(super) async fn reject_request(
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

    let row = lock_approval(&mut tx, operation_id).await?;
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
        "UPDATE governance_approval
         SET status = 'rejected', approver_id = $2, approver_role = $3,
             same_person_cross_role = $4, decision_reason = $5, decided_at = clock_timestamp()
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
        "governance.request_rejected",
        &operation_id.to_string(),
        version,
        json!({
            "operation_id": operation_id,
            "application_id": row.application_id,
            "person_id": row.person_id,
            "role": session.role.code(),
            "same_person_cross_role": same_person,
            "decision_reason": reason,
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!(
        "/console/approvals?id={operation_id}&notice=rejected"
    )))
}

pub(super) async fn withdraw_request(
    State(state): State<Console>,
    Path(operation_id): Path<Uuid>,
    headers: HeaderMap,
    Form(input): Form<DecisionForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    let version = lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    session.verify_csrf(&input.csrf)?;
    let reason = validate_decision_reason(&input.decision_reason)?;

    let row = lock_approval(&mut tx, operation_id).await?;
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
        "UPDATE governance_approval
         SET status = 'withdrawn', decision_reason = $2, decided_at = clock_timestamp()
         WHERE operation_id = $1",
    )
    .bind(operation_id)
    .bind(reason)
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "governance.request_withdrawn",
        &operation_id.to_string(),
        version,
        json!({
            "operation_id": operation_id,
            "application_id": row.application_id,
            "person_id": row.person_id,
            "role": session.role.code(),
            "decision_reason": reason,
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!(
        "/console/approvals?id={operation_id}&notice=withdrawn"
    )))
}

pub(super) async fn retry_request(
    State(state): State<Console>,
    Path(operation_id): Path<Uuid>,
    headers: HeaderMap,
    Form(input): Form<ProtectedForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    let current_version = lock_installation(&mut tx).await?;
    let session = session_in(&mut tx, &headers, &[Role::System, Role::Security]).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;

    let row = lock_approval(&mut tx, operation_id).await?;
    if session.role == Role::System && row.requester_id != session.person_id {
        return Err(WebError::Forbidden);
    }
    if row.status != "failed" {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "只有生效失败的已批准申请才能重试执行。",
        ));
    }
    let next_retry = row.retry_count + 1;
    let approver_valid = match row.approver_id {
        Some(approver_id) => sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT FROM appointment a JOIN person p ON p.id = a.person_id
             WHERE a.person_id = $1 AND a.role = 'security_admin' AND a.organization_id IS NULL AND p.active)",
        )
        .bind(approver_id)
        .fetch_one(&mut *tx)
        .await?,
        None => false,
    };
    let requester_active: bool = sqlx::query_scalar("SELECT active FROM person WHERE id = $1")
        .bind(row.requester_id)
        .fetch_one(&mut *tx)
        .await?;

    let execution = if !approver_valid {
        Err("原复核安全管理员已停用或失去任命，无法重试执行。".to_owned())
    } else if !requester_active {
        Err("发起人账号已停用，无法重试执行。".to_owned())
    } else {
        match create_grant_in_tx(
            &mut tx,
            &row.application_id,
            row.person_id,
            &row.action,
            &row.effect,
            &row.scope,
            row.expires_on.as_deref(),
            true,
        )
        .await
        {
            Ok(rule_id) => Ok(rule_id),
            Err(err) => Err(rule_error_message(err)?.to_owned()),
        }
    };

    let notice = match execution {
        Ok(rule_id) => {
            let new_version = bump_auth_version(&mut tx).await?;
            sqlx::query(
                "UPDATE governance_approval
                 SET status = 'applied', rule_id = $2, executed_at = clock_timestamp(),
                     executed_auth_version = $3, execution_error = '', retry_count = $4
                 WHERE operation_id = $1",
            )
            .bind(operation_id)
            .bind(rule_id)
            .bind(new_version)
            .bind(next_retry)
            .execute(&mut *tx)
            .await?;
            audit(
                &mut tx,
                &format!("person:{}", session.person_id),
                "governance.request_applied",
                &operation_id.to_string(),
                new_version,
                json!({
                    "operation_id": operation_id,
                    "application_id": row.application_id,
                    "person_id": row.person_id,
                    "rule_id": rule_id,
                    "effect": row.effect,
                    "scope": row.scope,
                    "role": session.role.code(),
                    "retried": true,
                    "retry_count": next_retry,
                }),
            )
            .await?;
            "retried_applied"
        }
        Err(message) => {
            sqlx::query(
                "UPDATE governance_approval
                 SET executed_at = clock_timestamp(), execution_error = $2, retry_count = $3
                 WHERE operation_id = $1",
            )
            .bind(operation_id)
            .bind(&message)
            .bind(next_retry)
            .execute(&mut *tx)
            .await?;
            audit(
                &mut tx,
                &format!("person:{}", session.person_id),
                "governance.request_failed",
                &operation_id.to_string(),
                current_version,
                json!({
                    "operation_id": operation_id,
                    "application_id": row.application_id,
                    "person_id": row.person_id,
                    "error": message,
                    "role": session.role.code(),
                    "retried": true,
                    "retry_count": next_retry,
                }),
            )
            .await?;
            "failed"
        }
    };
    tx.commit().await?;
    Ok(Redirect::to(&format!(
        "/console/approvals?id={operation_id}&notice={notice}"
    )))
}

#[derive(Deserialize)]
pub(super) struct AuditQuery {
    event: Option<String>,
    application_id: Option<String>,
    operation_id: Option<String>,
    actor: Option<String>,
    from: Option<String>,
    to: Option<String>,
    format: Option<String>,
    page: Option<i64>,
}

pub(super) struct AuditFilter {
    pub event: Option<String>,
    pub application_id: Option<String>,
    pub operation_id: Option<String>,
    pub actor: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
}

impl AuditFilter {
    fn parse(query: AuditQuery) -> Result<(Self, Option<String>), WebError> {
        let clean = |opt: Option<String>,
                     max: usize,
                     msg: &'static str|
         -> Result<Option<String>, WebError> {
            let trimmed = opt.as_deref().map(str::trim).filter(|v| !v.is_empty());
            if let Some(value) = trimmed {
                if check_text(value, max).is_err() {
                    return Err(WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, msg));
                }
                return Ok(Some(value.to_owned()));
            }
            Ok(None)
        };
        let event = clean(query.event, 128, "事件类型格式无效。")?;
        let application_id = clean(query.application_id, 100, "应用标识格式无效。")?;
        let operation_id = clean(query.operation_id, 128, "操作 ID 格式无效。")?;
        let actor = clean(query.actor, 128, "操作人格式无效。")?;
        let from = clean(query.from, 10, "起始日期格式应为 YYYY-MM-DD。")?;
        let to = clean(query.to, 10, "结束日期格式应为 YYYY-MM-DD。")?;
        if let Some(ref date) = from
            && !is_valid_iso_date(date)
        {
            return Err(WebError::Input(
                StatusCode::UNPROCESSABLE_ENTITY,
                "起始日期格式应为有效的 YYYY-MM-DD。",
            ));
        }
        if let Some(ref date) = to
            && !is_valid_iso_date(date)
        {
            return Err(WebError::Input(
                StatusCode::UNPROCESSABLE_ENTITY,
                "结束日期格式应为有效的 YYYY-MM-DD。",
            ));
        }
        if let (Some(f), Some(t)) = (&from, &to)
            && f > t
        {
            return Err(WebError::Input(
                StatusCode::UNPROCESSABLE_ENTITY,
                "起始日期不能晚于结束日期。",
            ));
        }
        Ok((
            Self {
                event,
                application_id,
                operation_id,
                actor,
                from,
                to,
            },
            query.format,
        ))
    }

    fn as_json(&self) -> Value {
        json!({
            "event_type": self.event,
            "application_id": self.application_id,
            "operation_id": self.operation_id,
            "actor": self.actor,
            "from": self.from,
            "to": self.to,
        })
    }
}

fn is_valid_iso_date(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let Ok(year) = value[0..4].parse::<u32>() else {
        return false;
    };
    let Ok(month) = value[5..7].parse::<u32>() else {
        return false;
    };
    let Ok(day) = value[8..10].parse::<u32>() else {
        return false;
    };
    let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => return false,
    };
    (1970..=9999).contains(&year) && (1..=max_day).contains(&day)
}

pub(super) struct AuditEventRow {
    pub id: Uuid,
    pub occurred_at: String,
    pub event_type: String,
    pub actor: String,
    pub target: String,
    pub authorization_version: i64,
    pub details: Value,
}

async fn query_audit_events(
    tx: &mut Transaction<'_, Postgres>,
    filter: &AuditFilter,
    limit: i64,
    offset: i64,
) -> Result<Vec<AuditEventRow>, sqlx::Error> {
    let rows = sqlx::query_as::<_, (Uuid, String, String, String, String, i64, Value)>(
        r#"SELECT e.id,
                  to_char(e.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS'),
                  e.event_type,
                  coalesce(p.username,
                           CASE WHEN e.actor = 'system:authz' THEN '系统'
                                WHEN e.actor LIKE 'person:%' THEN '人员'
                                ELSE e.actor END),
                  e.target, e.authorization_version, e.details
           FROM audit_event e
           LEFT JOIN person p ON e.actor = 'person:' || p.id::text
           WHERE ($1::text IS NULL OR e.event_type = $1)
             AND ($2::text IS NULL OR e.details->>'application_id' = $2
                  OR (e.event_type LIKE 'application.%' AND e.target = $2))
             AND ($3::text IS NULL OR e.target = $3 OR e.details->>'operation_id' = $3)
             AND ($4::text IS NULL OR e.actor = $4
                  OR e.actor IN (SELECT 'person:' || id::text FROM person WHERE username = $4))
             AND ($5::text IS NULL OR e.occurred_at >= ($5 || 'T00:00:00Z')::timestamptz)
             AND ($6::text IS NULL OR e.occurred_at < (($6::date + 1)::text || 'T00:00:00Z')::timestamptz)
           ORDER BY e.occurred_at DESC, e.id DESC LIMIT $7 OFFSET $8"#,
    )
    .bind(filter.event.as_deref())
    .bind(filter.application_id.as_deref())
    .bind(filter.operation_id.as_deref())
    .bind(filter.actor.as_deref())
    .bind(filter.from.as_deref())
    .bind(filter.to.as_deref())
    .bind(limit)
    .bind(offset)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(id, occurred_at, event_type, actor, target, authorization_version, details)| {
                AuditEventRow {
                    id,
                    occurred_at,
                    event_type,
                    actor,
                    target,
                    authorization_version,
                    details,
                }
            },
        )
        .collect())
}

pub(super) async fn audit_page(
    State(state): State<Console>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Result<Html<String>, WebError> {
    let page = query.page.unwrap_or(1).max(1);
    let (filter, _) = AuditFilter::parse(query)?;
    let mut tx = state.pool.begin().await?;
    let session = session_as(&mut tx, &headers, Role::Audit).await?;
    require_group(&session)?;
    let mut rows = query_audit_events(&mut tx, &filter, 201, (page - 1) * 200).await?;
    let has_next = rows.len() > 200;
    rows.truncate(200);
    let applications = sqlx::query_scalar::<_, String>("SELECT id FROM application ORDER BY id")
        .fetch_all(&mut *tx)
        .await?;
    let version = sqlx::query_scalar::<_, i64>("SELECT authorization_version FROM installation")
        .fetch_one(&mut *tx)
        .await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "console.audit_viewed",
        "audit_event",
        version,
        json!({
            "role": session.role.code(),
            "filters": filter.as_json(),
            "rows": rows.len(),
        }),
    )
    .await?;
    tx.commit().await?;
    let filter_values = [
        ("event", filter.event.as_deref().unwrap_or("")),
        (
            "application_id",
            filter.application_id.as_deref().unwrap_or(""),
        ),
        ("operation_id", filter.operation_id.as_deref().unwrap_or("")),
        ("actor", filter.actor.as_deref().unwrap_or("")),
        ("from", filter.from.as_deref().unwrap_or("")),
        ("to", filter.to.as_deref().unwrap_or("")),
    ];
    let pager = pager("/console/audit", page, has_next, &filter_values);
    Ok(Html(view::audit(
        &session,
        &filter,
        &applications,
        rows,
        &pager,
    )))
}

pub(super) async fn audit_export(
    State(state): State<Console>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Result<Response, WebError> {
    let (filter, raw_format) = AuditFilter::parse(query)?;
    let format = match raw_format.as_deref().unwrap_or("csv") {
        "csv" => "csv",
        "jsonl" => "jsonl",
        _ => {
            return Err(WebError::Input(
                StatusCode::UNPROCESSABLE_ENTITY,
                "导出格式仅支持 csv 或 jsonl。",
            ));
        }
    };
    let mut tx = state.pool.begin().await?;
    let session = session_as(&mut tx, &headers, Role::Audit).await?;
    require_group(&session)?;
    const EXPORT_LIMIT: i64 = 5000;
    let mut rows = query_audit_events(&mut tx, &filter, EXPORT_LIMIT + 1, 0).await?;
    let truncated = rows.len() as i64 > EXPORT_LIMIT;
    if truncated {
        rows.truncate(EXPORT_LIMIT as usize);
    }
    let version = sqlx::query_scalar::<_, i64>("SELECT authorization_version FROM installation")
        .fetch_one(&mut *tx)
        .await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "console.audit_exported",
        "audit_event",
        version,
        json!({
            "role": session.role.code(),
            "format": format,
            "filters": filter.as_json(),
            "rows": rows.len(),
            "truncated": truncated,
        }),
    )
    .await?;
    tx.commit().await?;

    let (content_type, filename, body) = if format == "jsonl" {
        let mut out = String::new();
        for row in rows {
            let line = json!({
                "id": row.id,
                "occurred_at_utc": row.occurred_at,
                "event_type": row.event_type,
                "actor": row.actor,
                "target": row.target,
                "authorization_version": row.authorization_version,
                "details": row.details,
            });
            let _ = writeln!(out, "{line}");
        }
        (
            "application/x-ndjson; charset=utf-8",
            "attachment; filename=\"triad-audit-export.jsonl\"",
            out,
        )
    } else {
        let mut out = String::from(
            "id,occurred_at_utc,event_type,actor,target,authorization_version,details\r\n",
        );
        for row in rows {
            let details = row.details.to_string();
            let _ = write!(
                out,
                "{},{},{},{},{},{},{}\r\n",
                csv_cell(&row.id.to_string()),
                csv_cell(&row.occurred_at),
                csv_cell(&row.event_type),
                csv_cell(&row.actor),
                csv_cell(&row.target),
                row.authorization_version,
                csv_cell(&details),
            );
        }
        (
            "text/csv; charset=utf-8",
            "attachment; filename=\"triad-audit-export.csv\"",
            out,
        )
    };
    let export_digest = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        ring::digest::digest(&ring::digest::SHA256, body.as_bytes()).as_ref(),
    );
    let mut response = (
        [
            (header::CONTENT_TYPE, content_type.to_owned()),
            (header::CONTENT_DISPOSITION, filename.to_owned()),
            (
                header::HeaderName::from_static("x-triad-export-digest"),
                export_digest.clone(),
            ),
        ],
        body,
    )
        .into_response();
    if truncated {
        response
            .headers_mut()
            .insert("x-triad-export-truncated", HeaderValue::from_static("true"));
    }
    Ok(response)
}

fn csv_cell(raw: &str) -> String {
    let neutralized = matches!(
        raw.as_bytes().first(),
        Some(b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r')
    );
    let mut out = String::with_capacity(raw.len() + 4);
    out.push('"');
    if neutralized {
        out.push('\'');
    }
    for ch in raw.chars() {
        if ch == '"' {
            out.push_str("\"\"");
        } else {
            out.push(ch);
        }
    }
    out.push('"');
    out
}
