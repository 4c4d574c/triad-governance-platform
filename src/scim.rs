use std::collections::HashMap;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::{
    api::no_store,
    store::{
        DeactivateError, DisableOutcome, PasswordDigest, audit, check_slug, check_text,
        create_account_if_missing, credential_digest, disable_person_in_tx, insert_person,
        password_digest, password_length, person_is_protected, set_account_password,
    },
};

const USER_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:User";
const GROUP_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Group";
const LIST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";

pub fn router(pool: PgPool) -> Router {
    Router::new()
        .route("/scim/v2/Users", get(list_users).post(create_user))
        .route(
            "/scim/v2/Users/{id}",
            get(read_user).put(replace_user).delete(delete_user),
        )
        .route("/scim/v2/Groups", get(list_groups).post(create_group))
        .route(
            "/scim/v2/Groups/{id}",
            get(read_group).put(replace_group).delete(delete_group),
        )
        .layer(DefaultBodyLimit::max(65536))
        .layer(middleware::map_response(no_store))
        .with_state(pool)
}

struct ScimError {
    status: StatusCode,
    detail: String,
}

impl ScimError {
    fn new(status: StatusCode, detail: impl Into<String>) -> Self {
        Self {
            status,
            detail: detail.into(),
        }
    }
}

impl From<sqlx::Error> for ScimError {
    fn from(error: sqlx::Error) -> Self {
        if let Some(database) = error.as_database_error() {
            eprintln!("scim request failed (SQLSTATE {:?})", database.code());
        }
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "scim_unavailable")
    }
}

fn deactivation_error(error: DeactivateError) -> ScimError {
    match error {
        DeactivateError::AppointmentHeld => ScimError::new(
            StatusCode::CONFLICT,
            "user holds a three-admin appointment; change the appointment first",
        ),
        DeactivateError::RecoveryContactHeld => ScimError::new(
            StatusCode::CONFLICT,
            "user is a recovery contact and cannot be deactivated",
        ),
        DeactivateError::Database(error) => error.into(),
    }
}

impl IntoResponse for ScimError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(json!({
                "schemas": [ERROR_SCHEMA],
                "status": self.status.as_u16().to_string(),
                "detail": self.detail
            })),
        )
            .into_response()
    }
}

async fn source(
    tx: &mut Transaction<'_, Postgres>,
    headers: &HeaderMap,
) -> Result<String, ScimError> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|value| value.len() == 43)
        .ok_or_else(|| ScimError::new(StatusCode::UNAUTHORIZED, "source_unauthorized"))?;
    sqlx::query_scalar::<_, String>(
        "SELECT id FROM identity_source WHERE active AND token_digest = $1",
    )
    .bind(credential_digest(token).as_ref())
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| ScimError::new(StatusCode::UNAUTHORIZED, "source_unauthorized"))
}

#[derive(Deserialize)]
struct ListQuery {
    #[serde(default)]
    start_index: Option<i64>,
    #[serde(default)]
    count: Option<i64>,
}

#[derive(Deserialize)]
struct UserInput {
    #[serde(rename = "userName")]
    user_name: String,
    #[serde(rename = "externalId", default)]
    external_id: Option<String>,
    #[serde(default)]
    active: Option<bool>,
    #[serde(default)]
    password: Option<String>,
}

async fn scim_password(raw: Option<&str>) -> Result<Option<PasswordDigest>, ScimError> {
    let Some(password) = raw.filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    if !password_length(password) {
        return Err(ScimError::new(
            StatusCode::BAD_REQUEST,
            "password must be 12-128 characters",
        ));
    }
    let password = password.to_owned();
    tokio::task::spawn_blocking(move || password_digest(&password))
        .await
        .map_err(|_| ScimError::new(StatusCode::INTERNAL_SERVER_ERROR, "scim_unavailable"))?
        .map(Some)
        .ok_or_else(|| ScimError::new(StatusCode::INTERNAL_SERVER_ERROR, "scim_unavailable"))
}

#[derive(Deserialize)]
struct GroupInput {
    #[serde(rename = "displayName")]
    display_name: String,
    #[serde(default)]
    members: Vec<MemberInput>,
}

#[derive(Deserialize)]
struct MemberInput {
    value: String,
}

fn user_resource(subject: &str, username: &str, active: bool) -> Value {
    json!({
        "schemas": [USER_SCHEMA],
        "id": subject,
        "userName": username,
        "active": active,
        "meta": {"resourceType": "User", "location": format!("/scim/v2/Users/{subject}")}
    })
}

fn group_resource(id: Uuid, name: &str, members: Vec<String>) -> Value {
    json!({
        "schemas": [GROUP_SCHEMA],
        "id": id.to_string(),
        "displayName": name,
        "members": members.into_iter().map(|value| json!({"value": value})).collect::<Vec<_>>(),
        "meta": {"resourceType": "Group", "location": format!("/scim/v2/Groups/{id}")}
    })
}

async fn list_users(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Query(query): Query<ListQuery>,
) -> Result<Json<Value>, ScimError> {
    let mut tx = pool.begin().await?;
    let source_id = source(&mut tx, &headers).await?;
    let start = query.start_index.unwrap_or(1).max(1);
    let count = query.count.unwrap_or(50).clamp(1, 200);
    let total: i64 =
        sqlx::query_scalar("SELECT count(*) FROM external_identity WHERE source_id = $1")
            .bind(&source_id)
            .fetch_one(&mut *tx)
            .await?;
    let rows = sqlx::query_as::<_, (String, String, bool)>(
        "SELECT e.subject, p.username, p.active
         FROM external_identity e JOIN person p ON p.id = e.person_id
         WHERE e.source_id = $1 ORDER BY p.username LIMIT $2 OFFSET $3",
    )
    .bind(&source_id)
    .bind(count)
    .bind(start - 1)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(json!({
        "schemas": [LIST_SCHEMA],
        "totalResults": total,
        "startIndex": start,
        "itemsPerPage": rows.len(),
        "Resources": rows
            .into_iter()
            .map(|(subject, username, active)| user_resource(&subject, &username, active))
            .collect::<Vec<_>>()
    })))
}

async fn create_user(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Json(input): Json<UserInput>,
) -> Result<(StatusCode, Json<Value>), ScimError> {
    check_slug(&input.user_name)
        .map_err(|_| ScimError::new(StatusCode::BAD_REQUEST, "invalid userName"))?;
    let subject = match &input.external_id {
        Some(value) => {
            check_text(value, 250)
                .map_err(|_| ScimError::new(StatusCode::BAD_REQUEST, "invalid externalId"))?;
            value.clone()
        }
        None => Uuid::new_v4().to_string(),
    };
    let mut tx = pool.begin().await?;
    let source_id = source(&mut tx, &headers).await?;
    if sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT FROM external_identity WHERE source_id = $1 AND subject = $2)",
    )
    .bind(&source_id)
    .bind(&subject)
    .fetch_one(&mut *tx)
    .await?
    {
        return Err(ScimError::new(StatusCode::CONFLICT, "user already exists"));
    }
    if sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT FROM person WHERE username = $1)")
        .bind(&input.user_name)
        .fetch_one(&mut *tx)
        .await?
    {
        return Err(ScimError::new(
            StatusCode::CONFLICT,
            "userName is already used by another person",
        ));
    }
    let digest = scim_password(input.password.as_deref()).await?;
    let person_id = insert_person(&mut tx, &input.user_name, None).await?;
    if input.active == Some(false) {
        sqlx::query("UPDATE person SET active = false WHERE id = $1")
            .bind(person_id)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query(
        "INSERT INTO external_identity (source_id, subject, person_id) VALUES ($1, $2, $3)",
    )
    .bind(&source_id)
    .bind(&subject)
    .bind(person_id)
    .execute(&mut *tx)
    .await?;
    let account_created = match &digest {
        Some(digest) => create_account_if_missing(&mut tx, person_id, digest).await?,
        None => false,
    };
    let version = bump(&mut tx).await?;
    audit(
        &mut tx,
        &format!("identity_source:{source_id}"),
        "identity.synced",
        &source_id,
        version,
        json!({"subject": subject, "person_id": person_id, "protocol": "scim",
               "account_created": account_created}),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(user_resource(
            &subject,
            &input.user_name,
            input.active.unwrap_or(true),
        )),
    ))
}

async fn read_user(
    State(pool): State<PgPool>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ScimError> {
    let mut tx = pool.begin().await?;
    let source_id = source(&mut tx, &headers).await?;
    let row = sqlx::query_as::<_, (String, bool)>(
        "SELECT p.username, p.active FROM external_identity e JOIN person p ON p.id = e.person_id
         WHERE e.source_id = $1 AND e.subject = $2",
    )
    .bind(&source_id)
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ScimError::new(StatusCode::NOT_FOUND, "user not found"))?;
    tx.commit().await?;
    Ok(Json(user_resource(&id, &row.0, row.1)))
}

async fn replace_user(
    State(pool): State<PgPool>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(input): Json<UserInput>,
) -> Result<Json<Value>, ScimError> {
    let mut tx = pool.begin().await?;
    let source_id = source(&mut tx, &headers).await?;
    let Some(person_id) = sqlx::query_scalar::<_, Uuid>(
        "SELECT person_id FROM external_identity WHERE source_id = $1 AND subject = $2",
    )
    .bind(&source_id)
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Err(ScimError::new(StatusCode::NOT_FOUND, "user not found"));
    };
    check_slug(&input.user_name)
        .map_err(|_| ScimError::new(StatusCode::BAD_REQUEST, "invalid userName"))?;
    let active = input.active.unwrap_or(true);
    let taken: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM person WHERE username = $1 AND id <> $2)")
            .bind(&input.user_name)
            .bind(person_id)
            .fetch_one(&mut *tx)
            .await?;
    if taken {
        return Err(ScimError::new(
            StatusCode::CONFLICT,
            "userName is already used by another person",
        ));
    }
    let digest = scim_password(input.password.as_deref()).await?;
    if active {
        sqlx::query("UPDATE person SET active = true, username = $2 WHERE id = $1")
            .bind(person_id)
            .bind(&input.user_name)
            .execute(&mut *tx)
            .await?;
    } else {
        match disable_person_in_tx(&mut tx, person_id)
            .await
            .map_err(deactivation_error)?
        {
            DisableOutcome::NotFound => {
                return Err(ScimError::new(StatusCode::NOT_FOUND, "user not found"));
            }
            DisableOutcome::AlreadyDisabled { .. } | DisableOutcome::Changed { .. } => {}
        }
        sqlx::query("UPDATE person SET username = $2 WHERE id = $1")
            .bind(person_id)
            .bind(&input.user_name)
            .execute(&mut *tx)
            .await?;
    }
    let mut account_updated = false;
    if let Some(digest) = &digest {
        if person_is_protected(&mut tx, person_id).await? {
            return Err(ScimError::new(
                StatusCode::CONFLICT,
                "protected account password cannot be changed through SCIM",
            ));
        }
        set_account_password(&mut tx, person_id, digest).await?;
        sqlx::query("DELETE FROM person_session WHERE person_id = $1")
            .bind(person_id)
            .execute(&mut *tx)
            .await?;
        account_updated = true;
    }
    let version = bump(&mut tx).await?;
    audit(
        &mut tx,
        &format!("identity_source:{source_id}"),
        "identity.updated",
        &source_id,
        version,
        json!({"subject": id, "person_id": person_id, "active": active, "protocol": "scim",
               "account_updated": account_updated}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(user_resource(&id, &input.user_name, active)))
}

async fn delete_user(
    State(pool): State<PgPool>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ScimError> {
    let mut tx = pool.begin().await?;
    let source_id = source(&mut tx, &headers).await?;
    let Some(person_id) = sqlx::query_scalar::<_, Uuid>(
        "SELECT person_id FROM external_identity WHERE source_id = $1 AND subject = $2",
    )
    .bind(&source_id)
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Err(ScimError::new(StatusCode::NOT_FOUND, "user not found"));
    };
    match disable_person_in_tx(&mut tx, person_id)
        .await
        .map_err(deactivation_error)?
    {
        DisableOutcome::NotFound => {
            return Err(ScimError::new(StatusCode::NOT_FOUND, "user not found"));
        }
        DisableOutcome::AlreadyDisabled { .. } | DisableOutcome::Changed { .. } => {}
    }
    let version = bump(&mut tx).await?;
    audit(
        &mut tx,
        &format!("identity_source:{source_id}"),
        "identity.deactivated",
        &source_id,
        version,
        json!({"subject": id, "person_id": person_id, "protocol": "scim"}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_groups(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Query(query): Query<ListQuery>,
) -> Result<Json<Value>, ScimError> {
    let mut tx = pool.begin().await?;
    let source_id = source(&mut tx, &headers).await?;
    let start = query.start_index.unwrap_or(1).max(1);
    let count = query.count.unwrap_or(50).clamp(1, 200);
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM member_group WHERE source_id = $1")
        .bind(&source_id)
        .fetch_one(&mut *tx)
        .await?;
    let rows = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT id, name FROM member_group WHERE source_id = $1 ORDER BY name LIMIT $2 OFFSET $3",
    )
    .bind(&source_id)
    .bind(count)
    .bind(start - 1)
    .fetch_all(&mut *tx)
    .await?;
    let ids: Vec<Uuid> = rows.iter().map(|(id, _)| *id).collect();
    let member_rows = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT m.group_id, e.subject FROM member_group_person m
         JOIN external_identity e ON e.person_id = m.person_id
         WHERE m.group_id = ANY($1) ORDER BY m.group_id, e.subject",
    )
    .bind(&ids)
    .fetch_all(&mut *tx)
    .await?;
    let mut members_by_group: std::collections::HashMap<Uuid, Vec<String>> = HashMap::new();
    for (group_id, subject) in member_rows {
        members_by_group.entry(group_id).or_default().push(subject);
    }
    let mut resources = Vec::new();
    for (id, name) in rows {
        let members = members_by_group.remove(&id).unwrap_or_default();
        resources.push(group_resource(id, &name, members));
    }
    tx.commit().await?;
    Ok(Json(json!({
        "schemas": [LIST_SCHEMA],
        "totalResults": total,
        "startIndex": start,
        "itemsPerPage": resources.len(),
        "Resources": resources
    })))
}

async fn group_members(
    tx: &mut Transaction<'_, Postgres>,
    group_id: Uuid,
) -> Result<Vec<String>, ScimError> {
    Ok(sqlx::query_scalar::<_, String>(
        "SELECT e.subject FROM member_group_person m
         JOIN external_identity e ON e.person_id = m.person_id
         WHERE m.group_id = $1 ORDER BY e.subject",
    )
    .bind(group_id)
    .fetch_all(&mut **tx)
    .await?)
}

async fn create_group(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Json(input): Json<GroupInput>,
) -> Result<(StatusCode, Json<Value>), ScimError> {
    check_text(&input.display_name, 100)
        .map_err(|_| ScimError::new(StatusCode::BAD_REQUEST, "invalid displayName"))?;
    let mut tx = pool.begin().await?;
    let source_id = source(&mut tx, &headers).await?;
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO member_group (id, name, source_id) VALUES ($1, $2, $3)")
        .bind(id)
        .bind(&input.display_name)
        .bind(&source_id)
        .execute(&mut *tx)
        .await?;
    let members = resolve_members(&mut tx, &source_id, &input.members).await?;
    for person_id in &members {
        sqlx::query(
            "INSERT INTO member_group_person (group_id, person_id) VALUES ($1, $2)
             ON CONFLICT DO NOTHING",
        )
        .bind(id)
        .bind(person_id)
        .execute(&mut *tx)
        .await?;
    }
    let version = bump(&mut tx).await?;
    audit(
        &mut tx,
        &format!("identity_source:{source_id}"),
        "group.synced",
        &source_id,
        version,
        json!({"group_id": id, "name": input.display_name, "protocol": "scim"}),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(group_resource(
            id,
            &input.display_name,
            input
                .members
                .iter()
                .map(|member| member.value.clone())
                .collect(),
        )),
    ))
}

async fn resolve_members(
    tx: &mut Transaction<'_, Postgres>,
    source_id: &str,
    members: &[MemberInput],
) -> Result<Vec<Uuid>, ScimError> {
    let mut ids = Vec::new();
    for member in members {
        let person_id = sqlx::query_scalar::<_, Uuid>(
            "SELECT person_id FROM external_identity WHERE source_id = $1 AND subject = $2",
        )
        .bind(source_id)
        .bind(&member.value)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(|| {
            ScimError::new(
                StatusCode::BAD_REQUEST,
                format!("unknown member {}", member.value),
            )
        })?;
        ids.push(person_id);
    }
    Ok(ids)
}

async fn read_group(
    State(pool): State<PgPool>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Json<Value>, ScimError> {
    let mut tx = pool.begin().await?;
    let source_id = source(&mut tx, &headers).await?;
    let name = sqlx::query_scalar::<_, String>(
        "SELECT name FROM member_group WHERE id = $1 AND source_id = $2",
    )
    .bind(id)
    .bind(&source_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ScimError::new(StatusCode::NOT_FOUND, "group not found"))?;
    let members = group_members(&mut tx, id).await?;
    tx.commit().await?;
    Ok(Json(group_resource(id, &name, members)))
}

async fn replace_group(
    State(pool): State<PgPool>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(input): Json<GroupInput>,
) -> Result<Json<Value>, ScimError> {
    check_text(&input.display_name, 100)
        .map_err(|_| ScimError::new(StatusCode::BAD_REQUEST, "invalid displayName"))?;
    let mut tx = pool.begin().await?;
    let source_id = source(&mut tx, &headers).await?;
    let updated = sqlx::query("UPDATE member_group SET name = $2 WHERE id = $1 AND source_id = $3")
        .bind(id)
        .bind(&input.display_name)
        .bind(&source_id)
        .execute(&mut *tx)
        .await?;
    if updated.rows_affected() == 0 {
        return Err(ScimError::new(StatusCode::NOT_FOUND, "group not found"));
    }
    let members = resolve_members(&mut tx, &source_id, &input.members).await?;
    sqlx::query("DELETE FROM member_group_person WHERE group_id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    for person_id in &members {
        sqlx::query(
            "INSERT INTO member_group_person (group_id, person_id) VALUES ($1, $2)
             ON CONFLICT DO NOTHING",
        )
        .bind(id)
        .bind(person_id)
        .execute(&mut *tx)
        .await?;
    }
    let version = bump(&mut tx).await?;
    audit(
        &mut tx,
        &format!("identity_source:{source_id}"),
        "group.updated",
        &source_id,
        version,
        json!({"group_id": id, "members": members.len(), "protocol": "scim"}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(group_resource(
        id,
        &input.display_name,
        input
            .members
            .iter()
            .map(|member| member.value.clone())
            .collect(),
    )))
}

async fn delete_group(
    State(pool): State<PgPool>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<StatusCode, ScimError> {
    let mut tx = pool.begin().await?;
    let source_id = source(&mut tx, &headers).await?;
    let referenced: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM role_grant WHERE group_id = $1)
            OR EXISTS (SELECT FROM role_grant_change WHERE group_id = $1 AND status = 'pending')",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    if referenced {
        return Err(ScimError::new(
            StatusCode::CONFLICT,
            "group is referenced by a role grant; revoke it first",
        ));
    }
    let removed = sqlx::query("DELETE FROM member_group WHERE id = $1 AND source_id = $2")
        .bind(id)
        .bind(&source_id)
        .execute(&mut *tx)
        .await?;
    if removed.rows_affected() == 0 {
        return Err(ScimError::new(StatusCode::NOT_FOUND, "group not found"));
    }
    let version = bump(&mut tx).await?;
    audit(
        &mut tx,
        &format!("identity_source:{source_id}"),
        "group.deleted",
        &source_id,
        version,
        json!({"group_id": id, "protocol": "scim"}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn bump(tx: &mut Transaction<'_, Postgres>) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "UPDATE installation SET authorization_version = authorization_version + 1
         RETURNING authorization_version",
    )
    .fetch_one(&mut **tx)
    .await
}
