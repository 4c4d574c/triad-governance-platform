use std::collections::HashMap;

use axum::{
    Form,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{Html, Redirect},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::{
    Console, ProtectedForm, Role, WebError, bump_auth_version,
    governance::validate_decision_reason, lock_installation, require_confirm, require_group,
    session_as, session_in, view,
};
use crate::store::{application_manifest, audit, check_slug, check_text};

const VISIBILITY: [&str; 2] = ["all", "organization"];

pub(super) struct MenuItemRow {
    pub id: String,
    pub parent_id: Option<String>,
    pub label: String,
    pub position: i32,
    pub page: String,
    pub visible_to: String,
    pub organization_id: Option<Uuid>,
    pub organization_name: Option<String>,
}

pub(super) struct MenuDiffRow {
    pub change: &'static str,
    pub id: String,
    pub summary: String,
}

pub(super) struct MenuChangeRow {
    pub operation_id: Uuid,
    pub application_id: String,
    pub requester_id: Uuid,
    pub requester_username: String,
    pub reason: String,
}

#[derive(Deserialize)]
pub(super) struct MenusQuery {
    application_id: Option<String>,
    notice: Option<String>,
}

async fn items(
    tx: &mut Transaction<'_, Postgres>,
    application_id: &str,
    state: &str,
) -> Result<Vec<MenuItemRow>, sqlx::Error> {
    let rows = sqlx::query_as::<
        _,
        (
            String,
            Option<String>,
            String,
            i32,
            String,
            String,
            Option<Uuid>,
            Option<String>,
        ),
    >(
        "SELECT m.id, m.parent_id, m.label, m.position, m.page, m.visible_to, m.organization_id, o.name
         FROM menu_item m LEFT JOIN organization o ON o.id = m.organization_id
         WHERE m.application_id = $1 AND m.state = $2
         ORDER BY m.position, m.id",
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
                parent_id,
                label,
                position,
                page,
                visible_to,
                organization_id,
                organization_name,
            )| {
                MenuItemRow {
                    id,
                    parent_id,
                    label,
                    position,
                    page,
                    visible_to,
                    organization_id,
                    organization_name,
                }
            },
        )
        .collect())
}

fn snapshot(rows: &[MenuItemRow]) -> Value {
    Value::Array(
        rows.iter()
            .map(|row| {
                json!({
                    "id": row.id,
                    "parent_id": row.parent_id,
                    "label": row.label,
                    "position": row.position,
                    "page": row.page,
                    "visible_to": row.visible_to,
                    "organization_id": row.organization_id,
                })
            })
            .collect(),
    )
}

fn describe(row: &MenuItemRow) -> String {
    format!(
        "上级 {} · 名称 {} · 顺序 {} · 页面 {} · 可见范围 {}",
        row.parent_id.as_deref().unwrap_or("（顶层）"),
        row.label,
        row.position,
        row.page,
        match (&row.visible_to[..], &row.organization_name) {
            ("organization", Some(name)) => format!("机构 {name}"),
            ("organization", None) => "机构".to_owned(),
            _ => "全部人员".to_owned(),
        }
    )
}

fn diff(published: &[MenuItemRow], draft: &[MenuItemRow]) -> Vec<MenuDiffRow> {
    let before: HashMap<&str, &MenuItemRow> =
        published.iter().map(|row| (row.id.as_str(), row)).collect();
    let after: HashMap<&str, &MenuItemRow> =
        draft.iter().map(|row| (row.id.as_str(), row)).collect();
    let mut rows = Vec::new();
    for row in draft {
        match before.get(row.id.as_str()) {
            None => rows.push(MenuDiffRow {
                change: "新增",
                id: row.id.clone(),
                summary: describe(row),
            }),
            Some(previous) if describe(previous) != describe(row) => rows.push(MenuDiffRow {
                change: "修改",
                id: row.id.clone(),
                summary: format!("原：{}；现：{}", describe(previous), describe(row)),
            }),
            Some(_) => {}
        }
    }
    for row in published {
        if !after.contains_key(row.id.as_str()) {
            rows.push(MenuDiffRow {
                change: "删除",
                id: row.id.clone(),
                summary: format!("原：{}", describe(row)),
            });
        }
    }
    rows
}

fn has_cycle(rows: &[MenuItemRow]) -> bool {
    let parents: HashMap<&str, Option<&str>> = rows
        .iter()
        .map(|row| (row.id.as_str(), row.parent_id.as_deref()))
        .collect();
    rows.iter().any(|row| {
        let mut seen = vec![row.id.as_str()];
        let mut current = row.parent_id.as_deref();
        while let Some(parent) = current {
            if seen.contains(&parent) {
                return true;
            }
            seen.push(parent);
            current = parents.get(parent).copied().flatten();
        }
        false
    })
}

pub(super) async fn page(
    State(state): State<Console>,
    headers: HeaderMap,
    Query(query): Query<MenusQuery>,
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
    let mut app_items = Vec::new();
    let (published, draft, version) = match &selected {
        Some(application_id) => {
            app_items = application_manifest(&mut tx, application_id)
                .await?
                .map(|manifest| manifest.menu_items)
                .unwrap_or_default();
            let published = items(&mut tx, application_id, "published").await?;
            let draft = items(&mut tx, application_id, "draft").await?;
            let version = sqlx::query_scalar::<_, i64>(
                "SELECT coalesce((SELECT version FROM menu_publication WHERE application_id = $1), 0)",
            )
            .bind(application_id)
            .fetch_one(&mut *tx)
            .await?;
            (published, draft, version)
        }
        None => (Vec::new(), Vec::new(), 0),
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
        Some("saved") => Some("草稿已保存，发布前需提交复核。"),
        Some("deleted") => Some("草稿菜单项已删除。"),
        Some("submitted") => Some("菜单发布申请已提交，等待安全管理员复核。"),
        Some("applied") => Some("菜单已发布，应用侧下一次读取即可获得新版本。"),
        Some("rejected") => Some("菜单发布申请已拒绝。"),
        Some("withdrawn") => Some("菜单发布申请已撤回。"),
        _ => None,
    };
    Ok(Html(view::menus(
        &session,
        applications,
        selected,
        published,
        draft,
        diffs,
        pending,
        version,
        organizations,
        app_items,
        notice,
    )))
}

#[derive(Deserialize)]
pub(super) struct ItemForm {
    csrf: String,
    application_id: String,
    id: String,
    #[serde(default)]
    parent_id: String,
    label: String,
    position: String,
    page: String,
    visible_to: String,
    #[serde(default)]
    organization_id: String,
}

pub(super) async fn save_item(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<ItemForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let application_id = input.application_id.trim();
    let item_id = input.id.trim();
    let label = input.label.trim();
    let page = input.page.trim();
    check_slug(application_id)
        .map_err(|_| WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "请选择有效的应用。"))?;
    check_slug(item_id).map_err(|_| {
        WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "菜单项标识须使用小写英文字母、数字、点、连字符或下划线。",
        )
    })?;
    check_text(label, 100).map_err(|_| {
        WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "菜单名称不能为空且不能超过 100 个字符。",
        )
    })?;
    check_text(page, 250).map_err(|_| {
        WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "页面目标不能为空且不能超过 250 个字符。",
        )
    })?;
    let position: i32 = input
        .position
        .trim()
        .parse()
        .ok()
        .filter(|value| *value >= 0)
        .ok_or(WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "顺序必须是不小于 0 的整数。",
        ))?;
    let visible_to = VISIBILITY
        .iter()
        .copied()
        .find(|value| *value == input.visible_to)
        .ok_or(WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "请选择有效的可见范围。",
        ))?;
    let organization_id = match (visible_to, input.organization_id.trim()) {
        ("organization", "") => {
            return Err(WebError::Input(
                StatusCode::UNPROCESSABLE_ENTITY,
                "可见范围选择机构时必须指定机构。",
            ));
        }
        ("organization", raw) => Some(Uuid::parse_str(raw).map_err(|_| {
            WebError::Input(StatusCode::UNPROCESSABLE_ENTITY, "请选择有效的机构。")
        })?),
        _ => None,
    };
    let parent_id = match input.parent_id.trim() {
        "" => None,
        raw => Some(raw.to_owned()),
    };
    if parent_id.as_deref() == Some(item_id) {
        return Err(WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "菜单项不能以自身作为上级。",
        ));
    }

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
    }
    let pending: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM menu_change WHERE status = 'pending')")
            .fetch_one(&mut *tx)
            .await?;
    if pending {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "已有待复核的菜单发布申请，请先完成或撤回后再编辑草稿。",
        ));
    }
    if let Some(manifest) = application_manifest(&mut tx, application_id).await?
        && manifest.menu_items.iter().any(|item| item.id == item_id)
    {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该标识已被应用登记的菜单项占用，请换一个标识。",
        ));
    }
    seed_draft(&mut tx, application_id).await?;
    if let Some(parent_id) = &parent_id {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT FROM menu_item
             WHERE application_id = $1 AND id = $2 AND state = 'draft')",
        )
        .bind(application_id)
        .bind(parent_id)
        .fetch_one(&mut *tx)
        .await?;
        if !exists {
            return Err(WebError::Input(
                StatusCode::NOT_FOUND,
                "所选上级菜单项不在草稿中，请刷新后重试。",
            ));
        }
    }

    sqlx::query(
        "INSERT INTO menu_item (application_id, id, state, parent_id, label, position, page, visible_to, organization_id)
         VALUES ($1, $2, 'draft', $3, $4, $5, $6, $7, $8)
         ON CONFLICT (application_id, id, state)
         DO UPDATE SET parent_id = EXCLUDED.parent_id, label = EXCLUDED.label, position = EXCLUDED.position,
                       page = EXCLUDED.page, visible_to = EXCLUDED.visible_to,
                       organization_id = EXCLUDED.organization_id, updated_at = clock_timestamp()",
    )
    .bind(application_id)
    .bind(item_id)
    .bind(&parent_id)
    .bind(label)
    .bind(position)
    .bind(page)
    .bind(visible_to)
    .bind(organization_id)
    .execute(&mut *tx)
    .await?;

    let draft = items(&mut tx, application_id, "draft").await?;
    if has_cycle(&draft) {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该上级会形成菜单循环，请调整层级。",
        ));
    }
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "menu.draft_saved",
        item_id,
        version,
        json!({
            "application_id": application_id,
            "menu_item_id": item_id,
            "parent_id": parent_id,
            "label": label,
            "position": position,
            "page": page,
            "visible_to": visible_to,
            "organization_id": organization_id,
            "role": session.role.code(),
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!(
        "/console/menus?application_id={application_id}&notice=saved"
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

pub(super) async fn delete_item(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<DeleteForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let application_id = input.application_id.trim();
    let item_id = input.id.trim();
    let mut tx = state.pool.begin().await?;
    let version = lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    require_confirm(&input.confirm)?;

    let pending: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM menu_change WHERE status = 'pending')")
            .fetch_one(&mut *tx)
            .await?;
    if pending {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "已有待复核的菜单发布申请，请先完成或撤回后再编辑草稿。",
        ));
    }
    seed_draft(&mut tx, application_id).await?;
    let removed = sqlx::query(
        "DELETE FROM menu_item WHERE application_id = $1 AND id = $2 AND state = 'draft'",
    )
    .bind(application_id)
    .bind(item_id)
    .execute(&mut *tx)
    .await?;
    if removed.rows_affected() == 0 {
        return Err(WebError::Input(
            StatusCode::NOT_FOUND,
            "未找到该草稿菜单项，请刷新后重试。",
        ));
    }
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "menu.draft_deleted",
        item_id,
        version,
        json!({
            "application_id": application_id,
            "menu_item_id": item_id,
            "role": session.role.code(),
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!(
        "/console/menus?application_id={application_id}&notice=deleted"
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
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM menu_change WHERE status = 'pending')")
            .fetch_one(&mut *tx)
            .await?;
    if pending {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "已有待复核的菜单发布申请，请先完成或撤回。",
        ));
    }
    let published = items(&mut tx, application_id, "published").await?;
    let draft = items(&mut tx, application_id, "draft").await?;
    if let Some(manifest) = application_manifest(&mut tx, application_id).await?
        && let Some(conflict) = draft_items_conflicting(&manifest, &draft)
    {
        return Err(WebError::Message(
            StatusCode::CONFLICT,
            format!("草稿菜单项 {conflict} 与应用登记的菜单项标识冲突，无法发布。"),
        ));
    }
    let initialized: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM menu_draft_state WHERE application_id = $1)",
    )
    .bind(application_id)
    .fetch_one(&mut *tx)
    .await?;
    if !initialized {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该应用的菜单草稿尚未编辑，没有可发布的内容。",
        ));
    }
    if has_cycle(&draft) {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "草稿菜单存在循环层级，无法发布。",
        ));
    }
    if diff(&published, &draft).is_empty() {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "草稿与当前生效菜单一致，无需发布。",
        ));
    }

    let operation_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO menu_change (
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
        "menu.publish_submitted",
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
        "/console/menus?application_id={application_id}&notice=submitted"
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
        "SELECT application_id, requester_id, status FROM menu_change
             WHERE operation_id = $1 FOR UPDATE",
    )
    .bind(operation_id)
    .fetch_optional(&mut **tx)
    .await?
    else {
        return Err(WebError::Input(
            StatusCode::NOT_FOUND,
            "未找到该菜单发布申请。",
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
    let draft = items(&mut tx, &row.application_id, "draft").await?;
    if has_cycle(&draft) {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "草稿菜单存在循环层级，无法发布。",
        ));
    }
    if let Some(manifest) = application_manifest(&mut tx, &row.application_id).await?
        && let Some(conflict) = draft_items_conflicting(&manifest, &draft)
    {
        return Err(WebError::Message(
            StatusCode::CONFLICT,
            format!("草稿菜单项 {conflict} 与应用当前登记的能力清单标识冲突，无法发布。"),
        ));
    }

    sqlx::query("DELETE FROM menu_item WHERE application_id = $1 AND state = 'published'")
        .bind(&row.application_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO menu_item (application_id, id, state, parent_id, label, position, page, visible_to, organization_id)
         SELECT application_id, id, 'published', parent_id, label, position, page, visible_to, organization_id
         FROM menu_item WHERE application_id = $1 AND state = 'draft'",
    )
    .bind(&row.application_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO menu_publication (application_id, version, operation_id, published_at)
         VALUES ($1, 1, $2, clock_timestamp())
         ON CONFLICT (application_id) DO UPDATE
         SET version = menu_publication.version + 1, operation_id = EXCLUDED.operation_id,
             published_at = clock_timestamp()",
    )
    .bind(&row.application_id)
    .bind(operation_id)
    .execute(&mut *tx)
    .await?;
    let menu_version: i64 =
        sqlx::query_scalar("SELECT version FROM menu_publication WHERE application_id = $1")
            .bind(&row.application_id)
            .fetch_one(&mut *tx)
            .await?;
    let new_version = bump_auth_version(&mut tx).await?;
    sqlx::query(
        "UPDATE menu_change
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
        "menu.publish_approved",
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
        "menu.published",
        &operation_id.to_string(),
        new_version,
        json!({
            "operation_id": operation_id,
            "application_id": row.application_id,
            "menu_version": menu_version,
            "item_count": draft.len(),
            "role": session.role.code(),
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!(
        "/console/menus?application_id={}&notice=applied",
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
        "UPDATE menu_change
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
        "menu.publish_rejected",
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
        "/console/menus?application_id={}&notice=rejected",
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
        "UPDATE menu_change SET status = 'withdrawn', decided_at = clock_timestamp()
         WHERE operation_id = $1",
    )
    .bind(operation_id)
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "menu.publish_withdrawn",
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
        "/console/menus?application_id={}&notice=withdrawn",
        row.application_id
    )))
}

async fn pending_change(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Option<MenuChangeRow>, sqlx::Error> {
    let row = sqlx::query_as::<_, (Uuid, String, Uuid, String, String)>(
        r#"SELECT c.operation_id, c.application_id, c.requester_id, r.username, c.reason
           FROM menu_change c
           JOIN person r ON r.id = c.requester_id
           WHERE c.status = 'pending'"#,
    )
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row.map(
        |(operation_id, application_id, requester_id, requester_username, reason)| MenuChangeRow {
            operation_id,
            application_id,
            requester_id,
            requester_username,
            reason,
        },
    ))
}

fn draft_items_conflicting(
    manifest: &crate::capability::Manifest,
    draft: &[MenuItemRow],
) -> Option<String> {
    draft
        .iter()
        .find(|item| {
            manifest
                .menu_items
                .iter()
                .any(|declared| declared.id == item.id)
        })
        .map(|item| item.id.clone())
}

/// The draft starts as a copy of the published tree so edits never touch what
/// applications already read. The marker keeps an emptied draft from being
/// re-seeded on the next edit.
async fn seed_draft(
    tx: &mut Transaction<'_, Postgres>,
    application_id: &str,
) -> Result<(), sqlx::Error> {
    let initialized: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM menu_draft_state WHERE application_id = $1)",
    )
    .bind(application_id)
    .fetch_one(&mut **tx)
    .await?;
    if initialized {
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO menu_item (application_id, id, state, parent_id, label, position, page, visible_to, organization_id)
         SELECT application_id, id, 'draft', parent_id, label, position, page, visible_to, organization_id
         FROM menu_item WHERE application_id = $1 AND state = 'published'",
    )
    .bind(application_id)
    .execute(&mut **tx)
    .await?;
    sqlx::query("INSERT INTO menu_draft_state (application_id) VALUES ($1)")
        .bind(application_id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}
