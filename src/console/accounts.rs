use std::collections::HashSet;

use axum::{
    Form,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use super::{
    Console, Role, Session, WebError, lock_installation, person_in_scope, random, require_group,
    session_as, view,
};
use crate::store::{
    PasswordDigest, audit, check_slug, create_account_if_missing, insert_person, password_digest,
    password_length, person_is_protected, set_account_password,
};

const IMPORT_LIMIT: usize = 500;
const IMPORT_BYTES: usize = 200_000;

pub(super) struct ImportedAccount {
    pub username: String,
    pub password: String,
    pub organization: Option<String>,
    pub generated: bool,
    pub created_person: bool,
}

#[derive(Deserialize)]
pub(super) struct SetLoginPasswordForm {
    csrf: String,
    password: String,
}

async fn hash_password_with_slot(
    state: &Console,
    password: String,
) -> Result<PasswordDigest, WebError> {
    let permit = state
        .hash_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| WebError::Throttled)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        password_digest(&password).ok_or(WebError::Unavailable)
    })
    .await
    .map_err(|_| WebError::Unavailable)?
}

pub(super) async fn set_login_password(
    State(state): State<Console>,
    Path(person_id): Path<Uuid>,
    headers: HeaderMap,
    Form(input): Form<SetLoginPasswordForm>,
) -> Result<Redirect, WebError> {
    state.verify_origin(&headers)?;
    let mut tx = state.pool.begin().await?;
    let version = lock_installation(&mut tx).await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    session.verify_csrf(&input.csrf)?;
    if !password_length(&input.password) {
        return Err(WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "登录口令长度须为 12–128 个字符。",
        ));
    }
    if !person_in_scope(&mut tx, session.scope, person_id).await? {
        return Err(WebError::Input(
            StatusCode::FORBIDDEN,
            "该人员不在当前管理范围内，无法设置登录口令。",
        ));
    }
    let Some(active) =
        sqlx::query_scalar::<_, bool>("SELECT active FROM person WHERE id = $1 FOR UPDATE")
            .bind(person_id)
            .fetch_optional(&mut *tx)
            .await?
    else {
        return Err(WebError::Input(StatusCode::NOT_FOUND, "未找到该人员。"));
    };
    if !active {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "人员已停用，无法设置登录口令。",
        ));
    }
    if person_is_protected(&mut tx, person_id).await? {
        return Err(WebError::Input(
            StatusCode::CONFLICT,
            "该人员是三员任命或恢复联系人，受系统保护，只能通过离线恢复重置口令。",
        ));
    }
    let digest = hash_password_with_slot(&state, input.password).await?;
    let created = set_account_password(&mut tx, person_id, &digest).await?;
    sqlx::query("DELETE FROM person_session WHERE person_id = $1")
        .bind(person_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM console_session WHERE person_id = $1")
        .bind(person_id)
        .execute(&mut *tx)
        .await?;
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "person.login_password_set",
        &person_id.to_string(),
        version,
        json!({"account_created": created, "role": session.role.code()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/console/people?notice=login_password_set"))
}

#[derive(Deserialize)]
pub(super) struct ImportForm {
    csrf: String,
    #[serde(default)]
    csv: String,
}

struct ImportPlan {
    username: String,
    password: String,
    generated: bool,
    organization_id: Option<Uuid>,
    organization_name: Option<String>,
    existing_person: Option<Uuid>,
}

fn parse_csv_line(line: &str) -> Result<Vec<String>, &'static str> {
    let mut fields = Vec::new();
    let mut field = String::new();
    let mut chars = line.chars().peekable();
    let mut in_quotes = false;
    let mut started = false;
    let mut after_quote = false;
    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    field.push('"');
                    chars.next();
                } else {
                    in_quotes = false;
                    after_quote = true;
                }
            } else {
                field.push(ch);
            }
        } else if ch == ',' {
            fields.push(std::mem::take(&mut field));
            started = false;
            after_quote = false;
        } else if ch == '"' && !started && field.is_empty() {
            in_quotes = true;
            started = true;
        } else if after_quote {
            if !matches!(ch, ' ' | '\t') {
                return Err("CSV 引号格式不正确");
            }
        } else {
            field.push(ch);
            started = true;
        }
    }
    if in_quotes {
        return Err("CSV 引号未闭合");
    }
    fields.push(field);
    Ok(fields)
}

fn resolve_organization(
    raw: &str,
    organizations: &[(Uuid, String)],
) -> Result<Option<(Uuid, String)>, String> {
    let value = raw.trim();
    if value.is_empty() {
        return Ok(None);
    }
    if let Ok(id) = Uuid::parse_str(value) {
        return organizations
            .iter()
            .find(|(candidate, _)| *candidate == id)
            .cloned()
            .map(Some)
            .ok_or_else(|| "所属组织不存在".to_owned());
    }
    let matches: Vec<_> = organizations
        .iter()
        .filter(|(_, name)| name == value)
        .cloned()
        .collect();
    match matches.len() {
        0 => Err("所属组织不存在".to_owned()),
        1 => Ok(matches.into_iter().next()),
        _ => Err("组织名称不唯一，请改填组织 UUID".to_owned()),
    }
}

fn import_failure(session: &Session, errors: &[String]) -> Response {
    (
        StatusCode::UNPROCESSABLE_ENTITY,
        Html(view::people_import_failed(session, errors)),
    )
        .into_response()
}

fn import_conflict() -> WebError {
    WebError::Input(
        StatusCode::CONFLICT,
        "批量导入期间人员数据发生变化，请重新校验导入。",
    )
}

pub(super) async fn import_accounts(
    State(state): State<Console>,
    headers: HeaderMap,
    Form(input): Form<ImportForm>,
) -> Result<Response, WebError> {
    state.verify_origin(&headers)?;
    if input.csv.len() > IMPORT_BYTES {
        return Err(WebError::Input(
            StatusCode::UNPROCESSABLE_ENTITY,
            "CSV 内容过大，请拆分为每次不超过 500 行后重新导入。",
        ));
    }
    let mut tx = state.pool.begin().await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    let organizations =
        sqlx::query_as::<_, (Uuid, String)>("SELECT id, name FROM organization ORDER BY name, id")
            .fetch_all(&mut *tx)
            .await?;
    let csv = input.csv.strip_prefix('\u{feff}').unwrap_or(&input.csv);
    let mut errors = Vec::new();
    let mut plans = Vec::new();
    let mut seen = HashSet::new();
    let mut is_first_row = true;
    let mut data_rows = 0usize;
    for (index, raw_line) in csv.lines().enumerate() {
        let line_no = index + 1;
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let fields = match parse_csv_line(line) {
            Ok(fields) => fields,
            Err(message) => {
                errors.push(format!("第 {line_no} 行：{message}"));
                continue;
            }
        };
        if is_first_row {
            is_first_row = false;
            let first = fields.first().map(|value| value.trim()).unwrap_or("");
            if first.eq_ignore_ascii_case("username") || first == "人员标识" {
                continue;
            }
        }
        data_rows += 1;
        if data_rows > IMPORT_LIMIT {
            errors.push(format!("单次最多导入 {IMPORT_LIMIT} 行，请拆分后重试。"));
            break;
        }
        if fields.len() > 3 {
            errors.push(format!("第 {line_no} 行：列数超过 3 列"));
            continue;
        }
        let username = fields.first().map(|value| value.trim()).unwrap_or("");
        if username.is_empty() {
            errors.push(format!("第 {line_no} 行：缺少人员标识"));
            continue;
        }
        if check_slug(username).is_err() {
            errors.push(format!(
                "第 {line_no} 行：人员标识须使用小写英文字母、数字、点、连字符或下划线，且不超过 100 个字符"
            ));
            continue;
        }
        if !seen.insert(username.to_owned()) {
            errors.push(format!("第 {line_no} 行：人员标识在文件中重复"));
            continue;
        }
        let password_field = fields.get(1).map(String::as_str).unwrap_or("");
        let (password, generated) = if password_field.is_empty() {
            (URL_SAFE_NO_PAD.encode(random::<12>()?), true)
        } else {
            if !password_length(password_field) {
                errors.push(format!("第 {line_no} 行：初始口令长度须为 12–128 个字符"));
                continue;
            }
            (password_field.to_owned(), false)
        };
        let existing = sqlx::query_as::<_, (Uuid, bool, bool, bool)>(
            "SELECT p.id, p.active,
                    EXISTS (SELECT FROM console_account c WHERE c.person_id = p.id),
                    EXISTS (SELECT FROM appointment a WHERE a.person_id = p.id)
                        OR EXISTS (SELECT FROM recovery_contact r WHERE r.person_id = p.id)
             FROM person p WHERE p.username = $1",
        )
        .bind(username)
        .fetch_optional(&mut *tx)
        .await?;
        let (existing_person, organization_id, organization_name) = match existing {
            Some((person_id, active, has_account, protected)) => {
                if protected {
                    errors.push(format!(
                        "第 {line_no} 行：该人员是三员任命或恢复联系人，受系统保护，不能批量设置登录口令"
                    ));
                    continue;
                }
                if !active {
                    errors.push(format!("第 {line_no} 行：人员已停用"));
                    continue;
                }
                if has_account {
                    errors.push(format!(
                        "第 {line_no} 行：该人员已有登录账号，请使用「重置登录口令」单独修改"
                    ));
                    continue;
                }
                (Some(person_id), None, None)
            }
            None => {
                let org = match fields.get(2) {
                    Some(raw) => match resolve_organization(raw, &organizations) {
                        Ok(org) => org,
                        Err(message) => {
                            errors.push(format!("第 {line_no} 行：{message}"));
                            continue;
                        }
                    },
                    None => None,
                };
                let (organization_id, organization_name) = match org {
                    Some((id, name)) => (Some(id), Some(name)),
                    None => (None, None),
                };
                (None, organization_id, organization_name)
            }
        };
        plans.push(ImportPlan {
            username: username.to_owned(),
            password,
            generated,
            organization_id,
            organization_name,
            existing_person,
        });
    }
    if csv.trim().is_empty() {
        errors.push("CSV 内容为空。".to_owned());
    }
    if plans.is_empty() && errors.is_empty() {
        errors.push("CSV 中没有可导入的登录账号。".to_owned());
    }
    if !errors.is_empty() {
        tx.rollback().await?;
        return Ok(import_failure(&session, &errors));
    }
    tx.rollback().await?;

    let concurrency = std::thread::available_parallelism()
        .map(|value| value.get())
        .unwrap_or(2)
        .clamp(1, 8);
    let passwords: Vec<String> = plans.iter().map(|plan| plan.password.clone()).collect();
    let mut digests = Vec::with_capacity(plans.len());
    let mut hashes = futures_util::stream::iter(passwords.into_iter().map(|password| async move {
        tokio::task::spawn_blocking(move || password_digest(&password))
            .await
            .map_err(|_| WebError::Unavailable)?
            .ok_or(WebError::Unavailable)
    }))
    .buffered(concurrency);
    while let Some(result) = hashes.next().await {
        digests.push(result?);
    }
    drop(hashes);

    let mut tx = state.pool.begin().await?;
    let session = session_as(&mut tx, &headers, Role::System).await?;
    require_group(&session)?;
    session.verify_csrf(&input.csrf)?;
    let version = super::bump_auth_version(&mut tx).await?;
    let mut imported = Vec::with_capacity(plans.len());
    let mut created_people = 0usize;
    let mut created_accounts = 0usize;
    for (plan, digest) in plans.into_iter().zip(digests.iter()) {
        let person_id = match plan.existing_person {
            Some(person_id) => person_id,
            None => {
                let created = insert_person(&mut tx, &plan.username, plan.organization_id)
                    .await
                    .map_err(|error| import_conflict_for(error))?;
                created_people += 1;
                created
            }
        };
        let created = create_account_if_missing(&mut tx, person_id, digest)
            .await
            .map_err(|error| import_conflict_for(error))?;
        if !created {
            return Err(import_conflict());
        }
        created_accounts += 1;
        imported.push(ImportedAccount {
            username: plan.username,
            password: plan.password,
            organization: plan.organization_name,
            generated: plan.generated,
            created_person: plan.existing_person.is_none(),
        });
    }
    audit(
        &mut tx,
        &format!("person:{}", session.person_id),
        "person.accounts_imported",
        &session.person_id.to_string(),
        version,
        json!({
            "created_people": created_people,
            "created_accounts": created_accounts,
            "generated_passwords": imported.iter().filter(|row| row.generated).count(),
            "role": session.role.code()
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Html(view::people_import_result(&session, &imported)).into_response())
}

fn import_conflict_for(error: sqlx::Error) -> WebError {
    if error
        .as_database_error()
        .is_some_and(|db| db.is_unique_violation())
    {
        import_conflict()
    } else {
        WebError::from(error)
    }
}
