use axum::{
    Form,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
};
use serde::Deserialize;
use serde_json::json;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::{
    Console, Role, Session, WebError, bump_auth_version, governance::validate_decision_reason,
    lock_installation, require_group, session_as, session_in, view,
};
use crate::{
    capability::Manifest,
    store::{audit, validate_app_rules},
};

pub(super) struct CapabilityVersionRow {
    pub version: i64,
    pub published_by: String,
    pub published_at: String,
}

pub(super) struct CapabilityViewData {
    pub applications: Vec<String>,
    pub selected: Option<String>,
    pub version: i64,
    pub manifest: Manifest,
    pub published_at: String,
    pub warnings: Vec<String>,
    pub history: Vec<CapabilityVersionRow>,
    pub organizations: Vec<(Uuid, String)>,
    pub initial_manifest: String,
    pub initial_mode: String,
    pub editor_error: Option<String>,
    pub reason: String,
    pub notice: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct CapabilityQuery {
    application_id: Option<String>,
    notice: Option<String>,
}

struct PublishedData {
    applications: Vec<String>,
    selected: Option<String>,
    version: i64,
    manifest: Manifest,
    published_at: String,
    warnings: Vec<String>,
    history: Vec<CapabilityVersionRow>,
    organizations: Vec<(Uuid, String)>,
}

async fn latest(
    tx: &mut Transaction<'_, Postgres>,
    application_id: &str,
) -> Result<Option<(i64, Manifest, String, String)>, sqlx::Error> {
    let row = sqlx::query_as::<_, (i64, serde_json::Value, String, String)>(
        r#"SELECT c.version, c.manifest, p.username,
                  to_char(c.published_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')
           FROM application_capability c JOIN person p ON p.id = c.published_by
           WHERE c.application_id = $1 ORDER BY c.version DESC LIMIT 1"#,
    )
    .bind(application_id)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(
        row.and_then(|(version, manifest, published_by, published_at)| {
            serde_json::from_value(manifest)
                .ok()
                .map(|manifest| (version, manifest, published_by, published_at))
        }),
    )
}

fn pretty_manifest(manifest: &Manifest) -> String {
    serde_json::to_string_pretty(manifest).unwrap_or_else(|_| "{}".to_owned())
}

async fn load_published(
    tx: &mut Transaction<'_, Postgres>,
    requested: Option<&str>,
) -> Result<PublishedData, sqlx::Error> {
    let applications = sqlx::query_scalar::<_, String>("SELECT id FROM application ORDER BY id")
        .fetch_all(&mut **tx)
        .await?;
    let selected = requested
        .map(str::trim)
        .filter(|value| applications.iter().any(|app| app == value))
        .or_else(|| applications.first().map(String::as_str))
        .map(str::to_owned);

    let mut version = 0;
    let mut manifest = Manifest::default();
    let mut published_at = String::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut history = Vec::new();
    if let Some(application_id) = &selected {
        if let Some((current, current_manifest, _by, at)) = latest(tx, application_id).await? {
            version = current;
            manifest = current_manifest;
            published_at = at;
        } else {
            warnings.push(
                "该应用尚未发布能力清单；发布前无法进行判定、规则配置与菜单登记。".to_owned(),
            );
        }
        let declared_pages: Vec<&str> = manifest
            .menu_targets
            .iter()
            .map(|target| target.page.as_str())
            .collect();
        let menu_pages = sqlx::query_scalar::<_, String>(
            "SELECT DISTINCT page FROM menu_item
             WHERE application_id = $1 AND state = 'published' ORDER BY page",
        )
        .bind(application_id)
        .fetch_all(&mut **tx)
        .await?;
        for page in menu_pages {
            if !declared_pages.contains(&page.as_str()) {
                warnings.push(format!(
                    "已发布菜单指向页面 {page}，但能力清单未登记该页面目标。"
                ));
            }
        }
        history = sqlx::query_as::<_, (i64, String, String)>(
            r#"SELECT c.version, p.username,
                      to_char(c.published_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')
               FROM application_capability c JOIN person p ON p.id = c.published_by
               WHERE c.application_id = $1 ORDER BY c.version DESC LIMIT 20"#,
        )
        .bind(application_id)
        .fetch_all(&mut **tx)
        .await?
        .into_iter()
        .map(
            |(version, published_by, published_at)| CapabilityVersionRow {
                version,
                published_by,
                published_at,
            },
        )
        .collect();
    }
    let organizations =
        sqlx::query_as::<_, (Uuid, String)>("SELECT id, name FROM organization ORDER BY name, id")
            .fetch_all(&mut **tx)
            .await?;
    Ok(PublishedData {
        applications,
        selected,
        version,
        manifest,
        published_at,
        warnings,
        history,
        organizations,
    })
}

fn view_data(
    published: PublishedData,
    initial_manifest: String,
    initial_mode: String,
    editor_error: Option<String>,
    reason: String,
    notice: Option<String>,
) -> CapabilityViewData {
    CapabilityViewData {
        applications: published.applications,
        selected: published.selected,
        version: published.version,
        manifest: published.manifest,
        published_at: published.published_at,
        warnings: published.warnings,
        history: published.history,
        organizations: published.organizations,
        initial_manifest,
        initial_mode,
        editor_error,
        reason,
        notice,
    }
}

pub(super) async fn page(
    State(state): State<Console>,
    headers: HeaderMap,
    Query(query): Query<CapabilityQuery>,
) -> Result<Html<String>, WebError> {
    let mut tx = state.pool.begin().await?;
    let session = session_in(&mut tx, &headers, &[Role::System, Role::Security]).await?;
    require_group(&session)?;
    let published = load_published(&mut tx, query.application_id.as_deref()).await?;
    let initial_manifest = pretty_manifest(&published.manifest);
    let notice = match query.notice.as_deref() {
        Some("published") => {
            Some("能力清单已发布，后续判定按新清单校验动作与资源事实。".to_owned())
        }
        _ => None,
    };
    let data = view_data(
        published,
        initial_manifest,
        "form".to_owned(),
        None,
        String::new(),
        notice,
    );
    Ok(Html(view::capabilities(&session, &data)))
}

#[derive(Deserialize)]
pub(super) struct PublishForm {
    csrf: String,
    application_id: String,
    manifest: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    editor_mode: String,
}

async fn publish_error(
    tx: &mut Transaction<'_, Postgres>,
    session: &Session,
    application_id: &str,
    manifest_raw: String,
    initial_mode: String,
    reason: String,
    status: StatusCode,
    message: String,
) -> Result<Response, WebError> {
    let published = load_published(tx, Some(application_id)).await?;
    let data = view_data(
        published,
        manifest_raw,
        initial_mode,
        Some(message),
        reason,
        None,
    );
    Ok((status, Html(view::capabilities(session, &data))).into_response())
}

pub(super) async fn publish(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<PublishForm>,
) -> Result<Response, WebError> {
    state.verify_origin(&headers)?;
    let application_id = input.application_id.trim().to_owned();
    let mode = if input.editor_mode == "json" {
        "json".to_owned()
    } else {
        "form".to_owned()
    };
    let manifest_raw = input.manifest;
    let reason_raw = input.reason;
    let mut tx = state.pool.begin().await?;
    let auth_version = lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;

    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM application WHERE id = $1)")
        .bind(&application_id)
        .fetch_one(&mut *tx)
        .await?;
    if !exists {
        return Err(WebError::Input(StatusCode::NOT_FOUND, "所选应用不存在。"));
    }

    let reason = match validate_decision_reason(&reason_raw) {
        Ok(value) => value.to_owned(),
        Err(WebError::Input(status, description)) => {
            return publish_error(
                &mut tx,
                &session,
                &application_id,
                manifest_raw,
                mode,
                reason_raw,
                status,
                description.to_owned(),
            )
            .await;
        }
        Err(other) => return Err(other),
    };
    let manifest: Manifest = match serde_json::from_str(&manifest_raw) {
        Ok(manifest) => manifest,
        Err(_) => {
            return publish_error(
                &mut tx,
                &session,
                &application_id,
                manifest_raw,
                mode,
                reason_raw,
                StatusCode::UNPROCESSABLE_ENTITY,
                "能力清单不是有效的 JSON，或字段不符合约定。".to_owned(),
            )
            .await;
        }
    };
    if let Err(message) = manifest.validate() {
        return publish_error(
            &mut tx,
            &session,
            &application_id,
            manifest_raw,
            mode,
            reason_raw,
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("能力清单校验未通过：{message}。"),
        )
        .await;
    }
    let conflicts = validate_app_rules(&mut tx, &application_id, &manifest).await?;
    if !conflicts.is_empty() {
        let detail = conflicts
            .iter()
            .take(10)
            .map(|conflict| {
                format!(
                    "{} {:?} ({})：{}",
                    conflict.source, conflict.id, conflict.action, conflict.message
                )
            })
            .collect::<Vec<_>>()
            .join("；");
        return publish_error(
            &mut tx,
            &session,
            &application_id,
            manifest_raw,
            mode,
            reason_raw,
            StatusCode::CONFLICT,
            format!(
                "能力清单与现有规则冲突，请先调整规则再发布。冲突：{detail}{}",
                if conflicts.len() > 10 { "…" } else { "" }
            ),
        )
        .await;
    }
    let declared_items: Vec<String> = manifest
        .menu_items
        .iter()
        .map(|item| item.id.clone())
        .collect();
    if !declared_items.is_empty()
        && let Some(existing) = sqlx::query_scalar::<_, String>(
            "SELECT id FROM menu_item
             WHERE application_id = $1 AND state IN ('draft', 'published')
               AND id = ANY($2) LIMIT 1",
        )
        .bind(&application_id)
        .bind(&declared_items)
        .fetch_optional(&mut *tx)
        .await?
    {
        return publish_error(
            &mut tx,
            &session,
            &application_id,
            manifest_raw,
            mode,
            reason_raw,
            StatusCode::CONFLICT,
            format!("应用登记的菜单项 {existing} 与草稿或已发布的集团菜单项标识冲突。"),
        )
        .await;
    }
    let version: i64 = sqlx::query_scalar(
        "SELECT coalesce((SELECT max(version) FROM application_capability WHERE application_id = $1), 0) + 1",
    )
    .bind(&application_id)
    .fetch_one(&mut *tx)
    .await?;
    let manifest_json = serde_json::to_value(&manifest).map_err(|_| WebError::Unavailable)?;
    sqlx::query(
        "INSERT INTO application_capability (application_id, version, manifest, published_by)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&application_id)
    .bind(version)
    .bind(&manifest_json)
    .bind(session.person_id)
    .execute(&mut *tx)
    .await?;
    let new_version = bump_auth_version(&mut tx).await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "application.capability_published",
        &application_id,
        new_version,
        json!({
            "application_id": application_id,
            "capability_version": version,
            "actions": manifest.actions.iter().map(|action| action.id.clone()).collect::<Vec<_>>(),
            "role": session.role.code(),
            "reason": reason,
            "submitted_auth_version": auth_version,
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!(
        "/console/capabilities?application_id={application_id}&notice=published"
    ))
    .into_response())
}
