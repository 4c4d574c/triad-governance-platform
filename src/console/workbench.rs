use axum::{extract::State, http::HeaderMap, response::Html};
use sqlx::types::Json as PgJson;
use uuid::Uuid;

use super::{Console, WebError, current_session, view};
use crate::condition::Condition;

pub(super) struct WorkbenchQueueRow {
    pub operation_id: Uuid,
    pub application_id: String,
    pub target_username: String,
    pub requester_username: String,
    pub effect: String,
    pub scope: Condition,
    pub created_at: String,
    pub same_person_cross_role: bool,
}

pub(super) struct WorkbenchActivityRow {
    pub occurred_at: String,
    pub event_type: String,
    pub actor: String,
    pub target: String,
}

pub(super) struct WorkbenchAppointment {
    pub role: String,
    pub username: String,
    pub scope_label: String,
    pub active: bool,
    pub scoped: bool,
}

pub(super) struct WorkbenchData {
    pub active_people: i64,
    pub total_people: i64,
    pub org_count: i64,
    pub pending_approvals: i64,
    pub overdue_approvals: i64,
    pub week_grants: i64,
    pub week_allow: i64,
    pub week_deny: i64,
    pub week_delta: i64,
    pub risk_events: i64,
    pub draft_changes: i64,
    pub pending_rotations: i64,
    pub queue: Vec<WorkbenchQueueRow>,
    pub activity: Vec<WorkbenchActivityRow>,
    pub appointments: Vec<WorkbenchAppointment>,
    pub organizations: Vec<(Uuid, String)>,
}

const ORG_SUBTREE: &str = "WITH RECURSIVE subtree AS (
        SELECT id FROM organization WHERE id = $1
        UNION ALL
        SELECT child.id FROM organization child JOIN subtree s ON child.parent_id = s.id
    ) SELECT id FROM subtree";

pub(super) async fn page(
    State(state): State<Console>,
    headers: HeaderMap,
) -> Result<Html<String>, WebError> {
    let mut tx = state.pool.begin().await?;
    let session = current_session(&mut tx, &headers).await?;
    let scope = session.scope;

    let people_sql = format!(
        "SELECT count(*) FILTER (WHERE p.active), count(*)
         FROM person p
         WHERE ($1::uuid IS NULL OR p.organization_id IN ({ORG_SUBTREE}))"
    );
    let (active_people, total_people): (i64, i64) = sqlx::query_as(&people_sql)
        .bind(scope)
        .fetch_one(&mut *tx)
        .await?;

    let org_sql = format!(
        "SELECT count(*) FROM organization o
         WHERE ($1::uuid IS NULL OR o.id IN ({ORG_SUBTREE}))"
    );
    let org_count: i64 = sqlx::query_scalar(&org_sql)
        .bind(scope)
        .fetch_one(&mut *tx)
        .await?;

    let (pending_approvals, overdue_approvals): (i64, i64) = sqlx::query_as(
        "SELECT count(*),
                count(*) FILTER (WHERE g.created_at < clock_timestamp() - interval '24 hours')
         FROM governance_approval g
         WHERE g.status = 'pending' AND $1::uuid IS NULL",
    )
    .bind(scope)
    .fetch_one(&mut *tx)
    .await?;

    let (week_grants, week_allow, week_deny): (i64, i64, i64) = sqlx::query_as(
        "SELECT count(*),
                count(*) FILTER (WHERE g.effect = 'allow'),
                count(*) FILTER (WHERE g.effect = 'deny')
         FROM governance_approval g
         WHERE g.status = 'applied'
           AND g.executed_at >= clock_timestamp() - interval '7 days'
           AND $1::uuid IS NULL",
    )
    .bind(scope)
    .fetch_one(&mut *tx)
    .await?;
    let previous_week: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM governance_approval g
         WHERE g.status = 'applied'
           AND g.executed_at >= clock_timestamp() - interval '14 days'
           AND g.executed_at < clock_timestamp() - interval '7 days'
           AND $1::uuid IS NULL",
    )
    .bind(scope)
    .fetch_one(&mut *tx)
    .await?;

    let risk_events: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM governance_approval
                 WHERE status = 'failed'
                   AND created_at >= clock_timestamp() - interval '7 days'
                   AND $1::uuid IS NULL)
              + (SELECT count(*) FROM managed_operation
                 WHERE status = 'failed'
                   AND created_at >= clock_timestamp() - interval '7 days'
                   AND $1::uuid IS NULL)",
    )
    .bind(scope)
    .fetch_one(&mut *tx)
    .await?;

    let draft_changes: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM menu_change
                 WHERE status = 'pending' AND $1::uuid IS NULL)
              + (SELECT count(*) FROM policy_change
                 WHERE status = 'pending' AND $1::uuid IS NULL)",
    )
    .bind(scope)
    .fetch_one(&mut *tx)
    .await?;

    let pending_rotations: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM recovery_credential_rotation
         WHERE status = 'pending' AND $1::uuid IS NULL",
    )
    .bind(scope)
    .fetch_one(&mut *tx)
    .await?;

    let queue_rows = sqlx::query_as::<
        _,
        (
            Uuid,
            String,
            String,
            String,
            String,
            PgJson<Condition>,
            String,
            bool,
        ),
    >(
        "SELECT g.operation_id, g.application_id, tp.username, rp.username, g.effect, g.scope,
                to_char(g.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS'),
                g.same_person_cross_role
         FROM governance_approval g
         JOIN person tp ON tp.id = g.person_id
         JOIN person rp ON rp.id = g.requester_id
         WHERE g.status = 'pending' AND $1::uuid IS NULL
         ORDER BY g.created_at DESC, g.operation_id LIMIT 3",
    )
    .bind(scope)
    .fetch_all(&mut *tx)
    .await?;
    let queue = queue_rows
        .into_iter()
        .map(
            |(
                operation_id,
                application_id,
                target_username,
                requester_username,
                effect,
                scope,
                created_at,
                same_person_cross_role,
            )| WorkbenchQueueRow {
                operation_id,
                application_id,
                target_username,
                requester_username,
                effect,
                scope: scope.0,
                created_at,
                same_person_cross_role,
            },
        )
        .collect();

    let activity_rows = sqlx::query_as::<_, (String, String, String, String)>(
        "SELECT to_char(e.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS'),
                e.event_type,
                coalesce(
                    p.username,
                    CASE
                        WHEN e.actor = 'system:authz' THEN '系统'
                        WHEN e.actor LIKE 'person:%' THEN '人员'
                        ELSE e.actor
                    END
                ),
                e.target
         FROM audit_event e
         LEFT JOIN person p ON e.actor = 'person:' || p.id::text
         WHERE $1::uuid IS NULL
         ORDER BY e.occurred_at DESC, e.id DESC LIMIT 6",
    )
    .bind(scope)
    .fetch_all(&mut *tx)
    .await?;
    let activity = activity_rows
        .into_iter()
        .map(
            |(occurred_at, event_type, actor, target)| WorkbenchActivityRow {
                occurred_at,
                event_type,
                actor,
                target,
            },
        )
        .collect();

    let appt_sql = format!(
        "SELECT a.role, p.username, p.active, coalesce(o.name, '集团范围'),
                a.organization_id IS NOT NULL
         FROM appointment a
         JOIN person p ON p.id = a.person_id
         LEFT JOIN organization o ON o.id = a.organization_id
         WHERE ($1::uuid IS NULL
                OR a.organization_id IS NULL
                OR a.organization_id IN ({ORG_SUBTREE}))
         ORDER BY (a.organization_id IS NOT NULL), p.username"
    );
    let appointment_rows = sqlx::query_as::<_, (String, String, bool, String, bool)>(&appt_sql)
        .bind(scope)
        .fetch_all(&mut *tx)
        .await?;
    let appointments = appointment_rows
        .into_iter()
        .map(
            |(role, username, active, scope_label, scoped)| WorkbenchAppointment {
                role,
                username,
                scope_label,
                active,
                scoped,
            },
        )
        .collect();

    let organizations =
        sqlx::query_as::<_, (Uuid, String)>("SELECT id, name FROM organization ORDER BY name, id")
            .fetch_all(&mut *tx)
            .await?;

    tx.commit().await?;
    let data = WorkbenchData {
        active_people,
        total_people,
        org_count,
        pending_approvals,
        overdue_approvals,
        week_grants,
        week_allow,
        week_deny,
        week_delta: week_grants - previous_week,
        risk_events,
        draft_changes,
        pending_rotations,
        queue,
        activity,
        appointments,
        organizations,
    };
    Ok(Html(view::workbench(&session, &data)))
}
