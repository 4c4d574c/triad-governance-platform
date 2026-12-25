#!/bin/sh
# Acceptance run for the standalone console (plan section 10.2): empty database,
# initialisation, three separate logins, registration, grant with review,
# revocation, audit query and export, and role isolation. Prints PASS/FAIL per
# item and exits non-zero on the first failure.
#
# Usage: ORIGIN=http://127.0.0.1:18763 SETUP_TOKEN=<token> scripts/acceptance-standalone.sh
set -eu

ORIGIN="${ORIGIN:?set ORIGIN}"
SETUP_TOKEN="${SETUP_TOKEN:?set SETUP_TOKEN}"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

pass() { printf 'PASS  %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1" >&2; exit 1; }

# get <path> <cookie-jar> -> status, body in $work/body
get() {
    curl -sS -o "${work}/body" -w '%{http_code}' -b "$2" "${ORIGIN}$1"
}

# post <path> <cookie-jar> <field=value>...
post() {
    path="$1"
    jar="$2"
    shift 2
    set -- "$@" "Origin=${ORIGIN}"
    args=""
    for field in "$@"; do
        args="${args} --data-urlencode ${field}"
    done
    # shellcheck disable=SC2086
    curl -sS -o "${work}/body" -w '%{http_code}' -b "${jar}" -c "${jar}" \
        -H "Origin: ${ORIGIN}" ${args} "${ORIGIN}${path}"
}

csrf() {
    sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' "${work}/body" | head -1
}

status="$(curl -sS -o /dev/null -w '%{http_code} %{redirect_url}' "${ORIGIN}/console")"
case "${status}" in
    303*"/console/setup") pass "空库访问 /console 跳转到初始化" ;;
    *) fail "空库访问 /console 应跳转到初始化，实际 ${status}" ;;
esac

status="$(curl -sS -o "${work}/body" -w '%{http_code}' -H "Origin: ${ORIGIN}" \
    --data-urlencode "setup_token=${SETUP_TOKEN}" \
    --data-urlencode "name=验收集团" \
    --data-urlencode "mode=strict" \
    --data-urlencode "system_admin=manager" \
    --data-urlencode "system_password=manager-pass-1234" \
    --data-urlencode "security_admin=security" \
    --data-urlencode "security_password=security-pass-1234" \
    --data-urlencode "audit_admin=auditor" \
    --data-urlencode "audit_password=auditor-pass-1234" \
    --data-urlencode "recovery_first=recovery-a" \
    --data-urlencode "recovery_second=recovery-b" \
    "${ORIGIN}/console/setup")"
[ "${status}" = "200" ] || fail "初始化应成功并显示恢复凭据，实际 ${status}"
grep -q "恢复凭据" "${work}/body" || fail "初始化响应应包含恢复凭据页"
pass "初始化成功并一次性显示恢复凭据"

login() {
    jar="$1"
    user="$2"
    password="$3"
    role="$4"
    status="$(curl -sS -o /dev/null -w '%{http_code}' -c "${jar}" -H "Origin: ${ORIGIN}" \
        --data-urlencode "username=${user}" \
        --data-urlencode "password=${password}" \
        --data-urlencode "role=${role}" \
        "${ORIGIN}/console/login")"
    [ "${status}" = "303" ] || fail "${user} 以 ${role} 登录失败（${status}）"
}

login "${work}/sys.jar" manager manager-pass-1234 system_admin
login "${work}/sec.jar" security security-pass-1234 security_admin
login "${work}/aud.jar" auditor auditor-pass-1234 audit_admin
pass "三员分别登录"

status="$(get /console/audit "${work}/sys.jar")"
[ "${status}" = "403" ] || fail "系统管理员访问审计页应被拒绝（${status}）"
status="$(get /console/people "${work}/sec.jar")"
[ "${status}" = "403" ] || fail "安全管理员访问人员页应被拒绝（${status}）"
status="$(get /console/appointments "${work}/aud.jar")"
[ "${status}" = "403" ] || fail "审计管理员访问任命页应被拒绝（${status}）"
pass "跨岗位深链接与接口被拒绝"

get /console/people "${work}/sys.jar" >/dev/null
token="$(csrf)"
status="$(post /console/organizations "${work}/sys.jar" "csrf=${token}" "name=华东分公司" "parent_id=")"
[ "${status}" = "303" ] || fail "创建组织失败（${status}）"
get /console/people "${work}/sys.jar" >/dev/null
token="$(csrf)"
status="$(post /console/people "${work}/sys.jar" "csrf=${token}" "username=alice" "organization=")"
[ "${status}" = "303" ] || fail "登记人员失败（${status}）"
pass "登记组织与人员"

get /console/applications "${work}/sys.jar" >/dev/null
token="$(csrf)"
status="$(post /console/applications "${work}/sys.jar" "csrf=${token}" "id=acceptance-app" \
    "issuer=acceptance-issuer" \
    "signing_public_key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")"
[ "${status}" = "201" ] || fail "登记应用失败（${status}）"
grep -q 'id="issued-credential"' "${work}/body" || fail "登记应用应一次性显示凭据"
pass "登记应用并一次性展示凭据"

manifest='{"actions":[{"id":"workspace.read","resource_type":"workspace","pushdown":{"attributes":["id","active_member"],"ops":["eq"]}}],"resource_types":[{"id":"workspace","attributes":[{"name":"id","type":"string","source":"state"},{"name":"organization_id","type":"uuid","source":"state","nullable":true},{"name":"owner_subject","type":"string","source":"state"},{"name":"active_member","type":"boolean","source":"state"},{"name":"active","type":"boolean","source":"state"}]}]}'
get "/console/capabilities?application_id=acceptance-app" "${work}/sys.jar" >/dev/null
token="$(csrf)"
status="$(post /console/capabilities/publish "${work}/sys.jar" "csrf=${token}" \
    "application_id=acceptance-app" "manifest=${manifest}" "reason=验收能力清单")"
[ "${status}" = "303" ] || fail "发布能力清单失败（${status}）"
pass "发布能力清单"

get /console/authorizations "${work}/sys.jar" >/dev/null
token="$(csrf)"
person_id="$(curl -sS -b "${work}/sys.jar" "${ORIGIN}/console/authorizations" \
    | sed -n 's/.*<option value="\([0-9a-f-]\{36\}\)">alice.*/\1/p' | head -1)"
[ -n "${person_id}" ] || fail "未能在授权页找到人员选项"
status="$(post /console/authorizations "${work}/sys.jar" "csrf=${token}" \
    "application_id=acceptance-app" "action=workspace.read" "person_id=${person_id}" \
    "effect=allow" "condition_attribute=id" "condition_op=eq" "condition_value=ws-acceptance" \
    "condition=" "expires_on=" "reason=验收授权")"
[ "${status}" = "303" ] || fail "发起授权失败（${status}）"
location="$(curl -sS -o /dev/null -w '%{redirect_url}' -b "${work}/sys.jar" -H "Origin: ${ORIGIN}" \
    --data-urlencode "csrf=${token}" --data-urlencode "application_id=acceptance-app" \
    --data-urlencode "action=workspace.read" --data-urlencode "person_id=${person_id}" \
    --data-urlencode "effect=allow" --data-urlencode "condition_attribute=id" \
    --data-urlencode "condition_op=eq" --data-urlencode "condition_value=ws-acceptance-2" \
    --data-urlencode "condition=" --data-urlencode "expires_on=" --data-urlencode "reason=验收授权" \
    "${ORIGIN}/console/authorizations")"
pass "发起授权申请"

operation_id="$(printf '%s' "${location}" | sed -n 's/.*id=\([0-9a-f-]\{36\}\).*/\1/p')"
[ -n "${operation_id}" ] || fail "未能取得操作 ID"
get "/console/approvals?id=${operation_id}" "${work}/sec.jar" >/dev/null
token="$(csrf)"
status="$(post "/console/approvals/${operation_id}/approve" "${work}/sec.jar" \
    "csrf=${token}" "decision_reason=验收通过")"
[ "${status}" = "303" ] || fail "复核批准失败（${status}）"
pass "安全管理员复核并生效"

get /console/authorizations "${work}/sys.jar" >/dev/null
token="$(csrf)"
rule_id="$(curl -sS -b "${work}/sys.jar" "${ORIGIN}/console/authorizations" \
    | sed -n 's/.*action="\/console\/authorizations\/\([0-9a-f-]\{36\}\)\/revoke".*/\1/p' | head -1)"
[ -n "${rule_id}" ] || fail "未能找到生效规则"
status="$(post "/console/authorizations/${rule_id}/revoke" "${work}/sys.jar" "csrf=${token}" "return_to=" "confirm=yes")"
[ "${status}" = "303" ] || fail "撤销授权失败（${status}）"
pass "撤销授权"

status="$(get /console/audit "${work}/aud.jar")"
[ "${status}" = "200" ] || fail "审计员访问审计页失败（${status}）"
status="$(curl -sS -o "${work}/export.csv" -w '%{http_code}' -b "${work}/aud.jar" \
    "${ORIGIN}/console/audit/export?format=csv")"
[ "${status}" = "200" ] || fail "审计导出失败（${status}）"
head -1 "${work}/export.csv" | grep -q 'id' || fail "导出内容应包含表头"
pass "审计查询与导出"

printf '\n全部验收项通过\n'
