use std::collections::HashMap;

use axum::{
    Form,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{Html, Redirect},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction, types::Json as PgJson};
use uuid::Uuid;

use super::{
    Console, ProtectedForm, Role, WebError, bump_auth_version,
    governance::validate_decision_reason, lock_installation, require_confirm, require_group,
    session_as, session_in, view,
};
use crate::{
    condition::Condition,
    store::{action_resource, application_manifest, audit, check_slug, check_text},
};

const SUBJECTS: [&str; 3] = ["all", "organization", "service"];

pub(super) struct PolicyRuleRow {
    pub id: String,
    pub action: String,
    pub effect: String,
    pub scope: Condition,
    pub subject_kind: String,
    pub organization_id: Option<Uuid>,
    pub organization_name: Option<String>,
}

pub(super) struct PolicyDiffRow {
    pub change: &'static str,
    pub id: String,
    pub summary: String,
}

pub(super) struct PolicyChangeRow {
    pub operation_id: Uuid,
    pub application_id: String,
    pub requester_id: Uuid,
    pub requester_username: String,
    pub reason: String,
}

#[derive(Deserialize)]
pub(super) struct PoliciesQuery {
    application_id: Option<String>,
    notice: Option<String>,
}

async fn rules(
    tx: &mut Transaction<'_, Postgres>,
    application_id: &str,
    state: &str,
) -> Result<Vec<PolicyRuleRow>, sqlx::Error> {
    let rows = sqlx::query_as::<
        _,
        (
            String,
            String,
            String,
            PgJson<Condition>,
            String,
            Option<Uuid>,
            Option<String>,
        ),
    >(
        "SELECT r.id, r.action, r.effect, r.scope, r.subject_kind, r.organization_id, o.name
         FROM policy_rule r LEFT JOIN organization o ON o.id = r.organization_id
         WHERE r.application_id = $1 AND r.state = $2
         ORDER BY r.action, r.id",
    )
    .bind(application_id)
    .bind(state)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(
                id,
                action,
                effect,
                PgJson(scope),
                subject_kind,
                organization_id,
                organization_name,
            )| {
                PolicyRuleRow {
                    id,
                    action,
                    effect,
                    scope,
                    subject_kind,
                    organization_id,
                    organization_name,
                }
            },
        )
        .collect())
}

fn describe(row: &PolicyRuleRow) -> String {
    let subject = match (&row.subject_kind[..], &row.organization_name) {
        ("organization", Some(name)) => format!("机构 {name}"),
        ("organization", None) => "机构".to_owned(),
        _ => "全部人员".to_owned(),
    };
    format!(
        "动作 {} · {} · {} · 条件 {}",
        row.action,
        if row.effect == "allow" {
            "允许"
        } else {
            "明确禁止"
        },
        subject,
        serde_json::to_string(&row.scope).unwrap_or_default()
    )
}

fn snapshot(rows: &[PolicyRuleRow]) -> Value {
    Value::Array(
        rows.iter()
            .map(|row| {
                json!({
                    "id": row.id,
                    "action": row.action,
                    "effect": row.effect,
                    "scope": row.scope,
                    "subject_kind": row.subject_kind,
                    "organization_id": row.organization_id,
                })
            })
            .collect(),
    )
}

fn diff(published: &[PolicyRuleRow], draft: &[PolicyRuleRow]) -> Vec<PolicyDiffRow> {
    let before: HashMap<(&str, &str), &PolicyRuleRow> = published
        .iter()
        .map(|row| ((row.action.as_str(), row.id.as_str()), row))
        .collect();
    let after: HashMap<(&str, &str), &PolicyRuleRow> = draft
        .iter()
        .map(|row| ((row.action.as_str(), row.id.as_str()), row))
        .collect();
    let mut rows = Vec::new();
    for row in draft {
        match before.get(&(row.action.as_str(), row.id.as_str())) {
            None => rows.push(PolicyDiffRow {
                change: "新增",
                id: row.id.clone(),
                summary: describe(row),
            }),
            Some(previous) if describe(previous) != describe(row) => rows.push(PolicyDiffRow {
                change: "修改",
                id: row.id.clone(),
                summary: format!("原：{}；现：{}", describe(previous), describe(row)),
            }),
            Some(_) => {}
        }
    }
    for row in published {
        if !after.contains_key(&(row.action.as_str(), row.id.as_str())) {
            rows.push(PolicyDiffRow {
                change: "删除",
                id: row.id.clone(),
                summary: format!("原：{}", describe(row)),
            });
        }
    }
    rows
}

pub(super) async fn page(
    State(state): State<Console>,
    headers: HeaderMap,
    Query(query): Query<PoliciesQuery>,
) -> Result<Html<String>, WebError> {
    let mut tx = state.pool.begin().await?;
    let session = session_in(&mut tx, &headers, &[Role::System, Role::Security]).await?;
    require_group(&session)?;
    let applications = sqlx::query_scalar::<_, String>("SELECT id FROM application ORDER BY id")
        .fetch_all(&mut *tx)
        .await?;
    let selected = query
        .application_id
        .as_deref()
        .map(str::trim)
        .filter(|value| applications.iter().any(|app| app == value))
        .or_else(|| applications.first().map(String::as_str))
        .map(str::to_owned);
    let (published, draft, version) = match &selected {
        Some(application_id) => {
            let published = rules(&mut tx, application_id, "published").await?;
            let draft = rules(&mut tx, application_id, "draft").await?;
            let version = sqlx::query_scalar::<_, i64>(
                "SELECT coalesce((SELECT version FROM policy_publication WHERE application_id = $1), 0)",
            )
            .bind(application_id)
            .fetch_one(&mut *tx)
            .await?;
            (published, draft, version)
        }
        None => (Vec::new(), Vec::new(), 0),
    };
    let actions = match &selected {
        Some(application_id) => application_manifest(&mut tx, application_id)
            .await?
            .map(|manifest| {
                manifest
                    .actions
                    .into_iter()
                    .map(|action| action.id)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default(),
        None => Vec::new(),
    };
    let diffs = diff(&published, &draft);
    let pending = pending_change(&mut tx).await?;
    let organizations = if session.role == Role::System {
        sqlx::query_as::<_, (Uuid, String)>("SELECT id, name FROM organization ORDER BY name, id")
            .fetch_all(&mut *tx)
            .await?
    } else {
        Vec::new()
    };
    let notice = match query.notice.as_deref() {
        Some("saved") => Some("策略草稿已保存，发布前需提交复核。"),
        Some("deleted") => Some("策略草稿规则已删除。"),
        Some("submitted") => Some("策略发布申请已提交，等待安全管理员复核。"),
        Some("applied") => Some("策略已发布，后续鉴权按新版本判定。"),
        Some("rejected") => Some("策略发布申请已拒绝。"),
        Some("withdrawn") => Some("策略发布申请已撤回。"),
        _ => None,
    };
    Ok(Html(view::policies(
        &session,
        applications,
        selected,
        published,
        draft,
        diffs,
        pending,
        version,
        organizations,
        actions,
        notice,
    )))
}

#[derive(Deserialize)]
pub(super) struct RuleForm {
    csrf: String,
    application_id: String,
    id: String,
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
    subject_kind: String,
    #[serde(default)]
    organization_id: String,
}

pub(super) async fn save_rule(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<RuleForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let application_id = input.application_id.trim();
    let rule_id = input.id.trim();
    check_slug(application_id)
        .map_err(|_| WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "请选择有效的应用。"))?;
    check_slug(rule_id).map_err(|_| {
        WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "规则标识须使用小写英文字母、数字、点、连字符或下划线。",
        )
    })?;
    let effect = match input.effect.as_str() {
        "allow" | "deny" => input.effect.as_str(),
        _ => {
            return Err(WebError::Input(
                StatusCode::UNPROCESSABLE_ENTITY,
                "请选择有效的规则效果（允许或明确禁止）。",
            ));
        }
    };
    let subject_kind = SUBJECTS
        .iter()
        .copied()
        .find(|value| *value == input.subject_kind)
        .ok_or(WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "请选择有效的主体范围。",
        ))?;
    let subject_organization = match (subject_kind, input.organization_id.trim()) {
        ("service", raw) if !raw.is_empty() => {
            return Err(WebError::Input(
                StatusCode::UNPROCESSABLE_ENTITY,
                "主体范围选择服务身份时不能指定机构。",
            ));
        }
        ("organization", "") => {
            return Err(WebError::Input(
                StatusCode::UNPROCESSABLE_ENTITY,
                "主体范围选择机构时必须指定机构。",
            ));
        }
        ("organization", raw) => Some(Uuid::parse_str(raw).map_err(|_| {
            WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "请选择有效的机构。")
        })?),
        _ => None,
    };

    let mut tx = state.pool.begin().await?;
    let version = lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;

    let manifest = application_manifest(&mut tx, application_id)
        .await?
        .ok_or(WebError::Input(
            StatusCode::CONFLICT,
            "该应用尚未发布能力清单，无法保存策略规则。",
        ))?;
    let action = input.action.trim();
    if action.is_empty() {
        return Err(WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "请选择策略规则要作用到的动作。",
        ));
    }
    check_text(action, 100)
        .map_err(|_| WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "动作标识无效。"))?;
    let Some(resource) = action_resource(&manifest, action) else {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该应用的能力清单未登记此动作，无法保存策略规则。",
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
            format!("策略条件校验未通过：{message}。"),
        )
    })?;
    if let Some(organization_id) = subject_organization {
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
    }
    let pending: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM policy_change WHERE status = 'pending')")
            .fetch_one(&mut *tx)
            .await?;
    if pending {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "已有待复核的策略发布申请，请先完成或撤回后再编辑草稿。",
        ));
    }
    seed_draft(&mut tx, application_id).await?;

    let scope_json = serde_json::to_value(&scope).map_err(|_| WebError::Unavailable)?;
    sqlx::query(
        "INSERT INTO policy_rule (application_id, action, id, state, effect, scope, subject_kind, organization_id)
         VALUES ($1, $2, $3, 'draft', $4, $5, $6, $7)
         ON CONFLICT (application_id, action, id, state)
         DO UPDATE SET effect = EXCLUDED.effect, scope = EXCLUDED.scope,
                       subject_kind = EXCLUDED.subject_kind, organization_id = EXCLUDED.organization_id,
                       updated_at = clock_timestamp()",
    )
    .bind(application_id)
    .bind(action)
    .bind(rule_id)
    .bind(effect)
    .bind(&scope_json)
    .bind(subject_kind)
    .bind(subject_organization)
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "policy.draft_saved",
        rule_id,
        version,
        json!({
            "application_id": application_id,
            "policy_rule_id": rule_id,
            "action": action,
            "effect": effect,
            "scope": scope_json,
            "subject_kind": subject_kind,
            "organization_id": subject_organization,
            "role": session.role.code(),
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!(
        "/console/policies?application_id={application_id}&notice=saved"
    )))
}

#[derive(Deserialize)]
pub(super) struct DeleteForm {
    csrf: String,
    application_id: String,
    id: String,
    #[serde(default)]
    confirm: String,
}

pub(super) async fn delete_rule(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<DeleteForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let application_id = input.application_id.trim();
    let rule_id = input.id.trim();
    let mut tx = state.pool.begin().await?;
    let version = lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    require_confirm(&input.confirm)?;

    let pending: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM policy_change WHERE status = 'pending')")
            .fetch_one(&mut *tx)
            .await?;
    if pending {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "已有待复核的策略发布申请，请先完成或撤回后再编辑草稿。",
        ));
    }
    seed_draft(&mut tx, application_id).await?;
    let removed = sqlx::query(
        "DELETE FROM policy_rule WHERE application_id = $1 AND id = $2 AND state = 'draft'",
    )
    .bind(application_id)
    .bind(rule_id)
    .execute(&mut *tx)
    .await?;
    if removed.rows_affected() == 0 {
        return Err(WebError::Input(
            StatusCode::NOT_FOUND,
            "未找到该草稿规则，请刷新后重试。",
        ));
    }
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "policy.draft_deleted",
        rule_id,
        version,
        json!({
            "application_id": application_id,
            "policy_rule_id": rule_id,
            "role": session.role.code(),
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!(
        "/console/policies?application_id={application_id}&notice=deleted"
    )))
}

#[derive(Deserialize)]
pub(super) struct PublishForm {
    csrf: String,
    application_id: String,
    #[serde(default)]
    reason: String,
}

pub(super) async fn submit_publish(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<PublishForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let application_id = input.application_id.trim();
    let reason = validate_decision_reason(&input.reason)?.to_owned();
    let mut tx = state.pool.begin().await?;
    let version = lock_installation(&mut tx).await?;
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
    let pending: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM policy_change WHERE status = 'pending')")
            .fetch_one(&mut *tx)
            .await?;
    if pending {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "已有待复核的策略发布申请，请先完成或撤回。",
        ));
    }
    let initialized: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM policy_draft_state WHERE application_id = $1)",
    )
    .bind(application_id)
    .fetch_one(&mut *tx)
    .await?;
    if !initialized {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该应用的策略草稿尚未编辑，没有可发布的内容。",
        ));
    }
    let published = rules(&mut tx, application_id, "published").await?;
    let draft = rules(&mut tx, application_id, "draft").await?;
    if diff(&published, &draft).is_empty() {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "草稿与当前生效策略一致，无需发布。",
        ));
    }

    let operation_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO policy_change (
            operation_id, application_id, before_state, after_state, reason,
            requester_id, requester_role, submitted_auth_version, status
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'pending')",
    )
    .bind(operation_id)
    .bind(application_id)
    .bind(snapshot(&published))
    .bind(snapshot(&draft))
    .bind(&reason)
    .bind(session.person_id)
    .bind(session.role.code())
    .bind(version)
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "policy.publish_submitted",
        &operation_id.to_string(),
        version,
        json!({
            "operation_id": operation_id,
            "application_id": application_id,
            "role": session.role.code(),
            "reason": reason,
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!(
        "/console/policies?application_id={application_id}&notice=submitted"
    )))
}

#[derive(Deserialize)]
pub(super) struct DecisionForm {
    csrf: String,
    #[serde(default)]
    decision_reason: String,
}

struct LockedChange {
    application_id: String,
    requester_id: Uuid,
    status: String,
}

async fn lock_change(
    tx: &mut Transaction<'_, Postgres>,
    operation_id: Uuid,
) -> Result<LockedChange, WebError> {
    let Some((application_id, requester_id, status)) = sqlx::query_as::<_, (String, Uuid, String)>(
        "SELECT application_id, requester_id, status FROM policy_change
             WHERE operation_id = $1 FOR UPDATE",
    )
    .bind(operation_id)
    .fetch_optional(&mut **tx)
    .await?
    else {
        return Err(WebError::Input(
            StatusCode::NOT_FOUND,
            "未找到该策略发布申请。",
        ));
    };
    Ok(LockedChange {
        application_id,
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
    let draft = rules(&mut tx, &row.application_id, "draft").await?;

    sqlx::query("DELETE FROM policy_rule WHERE application_id = $1 AND state = 'published'")
        .bind(&row.application_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO policy_rule (application_id, action, id, state, effect, scope, subject_kind, organization_id)
         SELECT application_id, action, id, 'published', effect, scope, subject_kind, organization_id
         FROM policy_rule WHERE application_id = $1 AND state = 'draft'",
    )
    .bind(&row.application_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO policy_publication (application_id, version, operation_id, published_at)
         VALUES ($1, 1, $2, clock_timestamp())
         ON CONFLICT (application_id) DO UPDATE
         SET version = policy_publication.version + 1, operation_id = EXCLUDED.operation_id,
             published_at = clock_timestamp()",
    )
    .bind(&row.application_id)
    .bind(operation_id)
    .execute(&mut *tx)
    .await?;
    let policy_version: i64 =
        sqlx::query_scalar("SELECT version FROM policy_publication WHERE application_id = $1")
            .bind(&row.application_id)
            .fetch_one(&mut *tx)
            .await?;
    let new_version = bump_auth_version(&mut tx).await?;
    sqlx::query(
        "UPDATE policy_change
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
        "policy.publish_approved",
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
        "policy.published",
        &operation_id.to_string(),
        new_version,
        json!({
            "operation_id": operation_id,
            "application_id": row.application_id,
            "policy_version": policy_version,
            "rule_count": draft.len(),
            "role": session.role.code(),
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!(
        "/console/policies?application_id={}&notice=applied",
        row.application_id
    )))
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
        "UPDATE policy_change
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
        "policy.publish_rejected",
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
    Ok(Redirect::to(&format!(
        "/console/policies?application_id={}&notice=rejected",
        row.application_id
    )))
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
        "UPDATE policy_change SET status = 'withdrawn', decided_at = clock_timestamp()
         WHERE operation_id = $1",
    )
    .bind(operation_id)
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "policy.publish_withdrawn",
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
    Ok(Redirect::to(&format!(
        "/console/policies?application_id={}&notice=withdrawn",
        row.application_id
    )))
}

async fn pending_change(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Option<PolicyChangeRow>, sqlx::Error> {
    let row = sqlx::query_as::<_, (Uuid, String, Uuid, String, String)>(
        r#"SELECT c.operation_id, c.application_id, c.requester_id, r.username, c.reason
           FROM policy_change c
           JOIN person r ON r.id = c.requester_id
           WHERE c.status = 'pending'"#,
    )
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row.map(
        |(operation_id, application_id, requester_id, requester_username, reason)| {
            PolicyChangeRow {
                operation_id,
                application_id,
                requester_id,
                requester_username,
                reason,
            }
        },
    ))
}

/// The draft starts as a copy of the published rules so edits never touch what
/// decisions already use. The marker keeps an emptied draft from being re-seeded.
async fn seed_draft(
    tx: &mut Transaction<'_, Postgres>,
    application_id: &str,
) -> Result<(), sqlx::Error> {
    let initialized: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM policy_draft_state WHERE application_id = $1)",
    )
    .bind(application_id)
    .fetch_one(&mut **tx)
    .await?;
    if initialized {
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO policy_rule (application_id, action, id, state, effect, scope, subject_kind, organization_id)
         SELECT application_id, action, id, 'draft', effect, scope, subject_kind, organization_id
         FROM policy_rule WHERE application_id = $1 AND state = 'published'",
    )
    .bind(application_id)
    .execute(&mut **tx)
    .await?;
    sqlx::query("INSERT INTO policy_draft_state (application_id) VALUES ($1)")
        .bind(application_id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}
