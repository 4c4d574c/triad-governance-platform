"""Browser acceptance for a disposable, migrated console database."""

import base64
import json
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from playwright.sync_api import expect, sync_playwright

ORIGIN = os.environ["TRIAD_CONSOLE_ORIGIN"]
SETUP_TOKEN = os.environ["TRIAD_CONSOLE_SETUP_TOKEN"]


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


class Ed25519Signer:
    """Minimal Ed25519 keypair + raw signer backed by the system openssl CLI."""

    def __init__(self, tmpdir: Path):
        self.key_path = tmpdir / "app_ed25519.pem"
        self.tmpdir = tmpdir
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(self.key_path)],
            check=True,
            capture_output=True,
        )
        der = subprocess.run(
            ["openssl", "pkey", "-in", str(self.key_path), "-pubout", "-outform", "DER"],
            check=True,
            capture_output=True,
        ).stdout
        self.public_key_b64 = b64url(der[-32:])

    def assertion(self, issuer: str, app_id: str, subject: str) -> str:
        now = int(time.time())
        payload_bytes = json.dumps(
            {"iss": issuer, "aud": app_id, "sub": subject, "iat": now, "exp": now + 60},
            separators=(",", ":"),
        ).encode("utf-8")
        encoded = b64url(payload_bytes)
        msg_path = self.tmpdir / "payload.bin"
        msg_path.write_bytes(encoded.encode("ascii"))
        sig = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-inkey",
                str(self.key_path),
                "-rawin",
                "-in",
                str(msg_path),
            ],
            check=True,
            capture_output=True,
        ).stdout
        return f"{encoded}.{b64url(sig)}"


def screenshot(page, name):
    if directory := os.environ.get("TRIAD_TEST_SCREENSHOTS"):
        Path(directory).mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(Path(directory) / name), full_page=True)


def open_modal(page, form_id):
    page.locator(f'a[href="#{form_id}"]').first.click()


def session_cookie(page):
    cookie = next(
        cookie for cookie in page.context.cookies() if cookie["name"] == "__Host-triad_session"
    )
    assert cookie["httpOnly"] and cookie["secure"] and cookie["sameSite"] == "Strict"
    return f"{cookie['name']}={cookie['value']}"


def login(page, username, password, role):
    page.goto(f"{ORIGIN}/console/login", wait_until="networkidle")
    page.get_by_label("人员标识").fill(username)
    page.get_by_label("密码", exact=True).fill(password)
    page.get_by_label("本次登录岗位").select_option(role)
    page.get_by_role("button", name="登录", exact=True).click()


def check_decision(request_ctx, credential: str, signer: Ed25519Signer, ws_id: str, member: bool):
    resp = request_ctx.post(
        f"{ORIGIN}/v1/decisions/check",
        headers={
            "Authorization": f"Bearer {credential}",
            "X-Triad-Identity": signer.assertion("demo-backend", "demo-app", "usr-liming"),
        },
        data={
            "action": "workspace.read",
            "resource": {
                "id": ws_id,
                "organization_id": None,
                "owner_subject": "owner-sub",
                "active_member": member,
                "active": True,
            },
        },
    )
    assert resp.status == 200, resp.text()
    return resp.json()


def main():
    with tempfile.TemporaryDirectory() as tmp:
        signer = Ed25519Signer(Path(tmp))
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            try:
                system = browser.new_page(viewport={"width": 1440, "height": 900})
                external = []
                system.on(
                    "request",
                    lambda request: (
                        external.append(request.url)
                        if not request.url.startswith(f"{ORIGIN}/")
                        else None
                    ),
                )
                system.goto(f"{ORIGIN}/console", wait_until="networkidle")
                expect(system.get_by_role("heading", name="初始化平台")).to_be_visible()
                setup = {
                    "集团名称": "独立部署验收集团",
                    "一次性初始化凭据": SETUP_TOKEN,
                    "系统管理员标识": "manager",
                    "系统管理员密码": "manager-pass-1234",
                    "安全管理员标识": "security",
                    "安全管理员密码": "security-pass-1234",
                    "审计管理员标识": "auditor",
                    "审计管理员密码": "auditor-pass-1234",
                    "第一位联系人标识": "recovery-one",
                    "第二位联系人标识": "recovery-two",
                }
                for label, value in setup.items():
                    system.get_by_label(label, exact=True).fill(value)
                system.get_by_role("button", name="完成初始化").click()
                expect(system.get_by_role("heading", name="恢复凭据")).to_be_visible()
                system.get_by_role("link", name="前往登录").click()
                expect(system.get_by_role("heading", name="登录控制台")).to_be_visible()
                assert (
                    system.request.post(
                        f"{ORIGIN}/console/setup",
                        headers={"Origin": ORIGIN},
                        form={
                            "name": "Duplicate",
                            "mode": "strict",
                            "setup_token": SETUP_TOKEN,
                            "system_admin": "manager",
                            "system_password": "manager-pass-1234",
                            "security_admin": "security",
                            "security_password": "security-pass-1234",
                            "audit_admin": "auditor",
                            "audit_password": "auditor-pass-1234",
                            "recovery_first": "recovery-one",
                            "recovery_second": "recovery-two",
                        },
                    ).status
                    == 409
                )

                # System admin login, role isolation, CSRF/Origin checks, org + person registration
                login(system, "manager", "manager-pass-1234", "audit_admin")
                expect(system.get_by_role("heading", name="登录未通过")).to_be_visible()
                login(system, "manager", "manager-pass-1234", "system_admin")
                expect(system.get_by_role("heading", name="人员与组织")).to_be_visible()
                assert system.goto(f"{ORIGIN}/console/audit").status == 403
                assert system.goto(f"{ORIGIN}/console/appointments").status == 200
                system.goto(f"{ORIGIN}/console/people", wait_until="networkidle")
                cookie_header = session_cookie(system)
                token = system.locator(
                    'form[action="/console/people"] input[name="csrf"]'
                ).input_value()
                for origin, csrf in [("https://foreign.invalid", token), (ORIGIN, "invalid")]:
                    response = system.request.post(
                        f"{ORIGIN}/console/people",
                        headers={"Origin": origin, "Cookie": cookie_header},
                        form={"username": "denied", "organization": "", "csrf": csrf},
                    )
                    assert response.status == 403

                open_modal(system, "create-org")
                system.get_by_label("组织名称", exact=True).fill("华东分公司")
                system.get_by_role("button", name="创建组织", exact=True).click()
                expect(system.get_by_role("status")).to_have_text("组织已创建。")
                expect(system.get_by_role("rowheader", name="华东分公司")).to_be_visible()

                open_modal(system, "register-person")
                system.get_by_label("人员标识", exact=True).fill("li-ming")
                system.get_by_label("所属组织").select_option(label="华东分公司")
                system.get_by_role("button", name="登记", exact=True).click()
                expect(system.get_by_role("status")).to_have_text("人员已登记。")
                expect(system.get_by_role("rowheader", name="li-ming")).to_be_visible()
                screenshot(system, "people-desktop.png")

                # Application onboarding + one-time credential + identity binding
                system.get_by_role("link", name="应用接入").click()
                expect(system.get_by_role("heading", name="应用接入")).to_be_visible()
                open_modal(system, "register-app")
                system.get_by_label("应用标识", exact=True).fill("demo-app")
                system.get_by_label("签发方（Issuer）", exact=True).fill("demo-backend")
                system.get_by_label("Ed25519 签名公钥", exact=True).fill(signer.public_key_b64)
                system.get_by_role("button", name="登记并签发凭据").click()
                expect(system.get_by_role("heading", name="应用凭据已签发")).to_be_visible()
                credential = system.locator("#issued-credential").inner_text().strip()
                assert len(credential) == 43
                screenshot(system, "credential-desktop.png")

                system.get_by_role("link", name="我已妥善保存，返回应用列表").click()
                expect(system.get_by_role("heading", name="应用接入")).to_be_visible()
                assert credential not in system.content()
                open_modal(system, "bind-identity")
                binding = system.locator('form[action="/console/identities"]')
                binding.get_by_label("所属应用").select_option("demo-app")
                binding.get_by_label("外部主体标识（Subject）", exact=True).fill("usr-liming")
                binding.get_by_label("对应平台人员").select_option(label="li-ming")
                binding.get_by_role("button", name="绑定身份").click()
                expect(system.get_by_role("status")).to_have_text("应用身份绑定已登记。")
                screenshot(system, "applications-desktop.png")

                # Publish the capability manifest through the structured form; without it decisions and grants are unavailable.
                system.get_by_role("link", name="接入能力").click()
                expect(system.get_by_role("heading", name="接入能力")).to_be_visible()
                system.locator('[data-cap-add="resource_type"]').click()
                system.locator("#cap-rt-0-id").fill("workspace")
                attributes = [
                    ("id", "string", False),
                    ("organization_id", "uuid", True),
                    ("owner_subject", "string", False),
                    ("active_member", "boolean", False),
                    ("active", "boolean", False),
                ]
                for index, (name, kind, nullable) in enumerate(attributes):
                    if index > 0:
                        system.locator('[data-cap-add="attribute"]').first.click()
                    system.locator(f"#cap-rt-0-at-{index}-name").fill(name)
                    system.locator(f"#cap-rt-0-at-{index}-type").select_option(kind)
                    if nullable:
                        system.locator(
                            f'[data-cap-path="resource_types.0.attributes.{index}.nullable"]'
                        ).check()
                system.locator('[data-cap-add="action"]').click()
                system.locator("#cap-act-0-id").fill("workspace.read")
                system.locator("#cap-act-0-rt").select_option("workspace")
                system.locator('[data-path="actions.0"] summary').click()
                system.locator('[data-cap-pushdown-enable="0"]').check()
                for attribute in ("id", "owner_subject", "active_member", "active"):
                    system.locator(
                        f'[data-cap-pushdown-attr="{attribute}"][data-cap-action="0"]'
                    ).check()
                for op in ("eq", "in", "eq_subject"):
                    system.locator(f'[data-cap-pushdown-op="{op}"][data-cap-action="0"]').check()
                expect(system.locator("#cap-status")).to_contain_text("校验通过")
                # Form and JSON stay in sync; a referenced resource type cannot be deleted.
                system.locator('[data-cap-delete="resource_types.0"]').click()
                expect(system.locator("#cap-banner")).to_contain_text("无法删除资源类型 workspace")
                system.locator("#cap-banner [data-cap-banner-close]").click()
                system.locator('[data-cap-mode="json"]').click()
                expect(system.locator('textarea[name="manifest"]')).to_have_value(
                    re.compile(r'"workspace\.read"')
                )
                system.locator('[data-cap-mode="form"]').click()
                expect(system.locator("#cap-act-0-id")).to_have_value("workspace.read")
                system.locator('input[name="reason"]').fill("登记工作区读取动作")
                system.get_by_role("button", name="发布新版本").click()
                system.wait_for_url(re.compile(r"notice=published"))

                # Submit two authorization requests (allow ws-alpha, deny ws-gamma)
                system.get_by_role("link", name="授权管理").click()
                expect(system.get_by_role("heading", name="授权管理")).to_be_visible()
                open_modal(system, "grant-form")
                grant_form = system.locator('form[action="/console/authorizations"]')
                grant_form.get_by_label("目标应用").select_option("demo-app")
                grant_form.get_by_label("动作").select_option("workspace.read")
                grant_form.get_by_label("授权人员").select_option(label="li-ming · 华东分公司")
                grant_form.get_by_label("授权效果").select_option("allow")
                grant_form.get_by_label("条件属性").fill("id")
                grant_form.get_by_label("比较方式").select_option("eq")
                grant_form.get_by_label("比较值").fill("ws-alpha")
                grant_form.get_by_label("申请理由", exact=True).fill("项目协作只读授权")
                grant_form.get_by_role("button", name="提交复核").click()
                expect(system.get_by_role("heading", name="审批收件箱")).to_be_visible()
                expect(system.get_by_role("status")).to_contain_text("等待安全管理员")
                op_alpha = parse_qs(urlparse(system.url).query)["id"][0]

                system.get_by_role("link", name="授权管理").click()
                open_modal(system, "grant-form")
                grant_form = system.locator('form[action="/console/authorizations"]')
                grant_form.get_by_label("目标应用").select_option("demo-app")
                grant_form.get_by_label("动作").select_option("workspace.read")
                grant_form.get_by_label("授权人员").select_option(label="li-ming · 华东分公司")
                grant_form.get_by_label("授权效果").select_option("deny")
                grant_form.get_by_label("条件属性").fill("id")
                grant_form.get_by_label("比较方式").select_option("eq")
                grant_form.get_by_label("比较值").fill("ws-gamma")
                grant_form.get_by_label("申请理由", exact=True).fill("显式禁止访问敏感工作区")
                grant_form.get_by_role("button", name="提交复核").click()
                op_gamma = parse_qs(urlparse(system.url).query)["id"][0]

                # Before approval, runtime check must deny ws-alpha
                pre = check_decision(system.request, credential, signer, "ws-alpha", False)
                assert pre["allowed"] is False and pre["reason"] == "no_matching_allow"

                # Security admin: verify mobile layout first, then review & approve on desktop
                security_mobile = browser.new_page(viewport={"width": 390, "height": 844})
                login(security_mobile, "security", "security-pass-1234", "security_admin")
                expect(security_mobile.get_by_role("heading", name="审批收件箱")).to_be_visible()
                assert security_mobile.evaluate("document.documentElement.scrollWidth <= innerWidth")
                screenshot(security_mobile, "approvals-mobile-list.png")
                security_mobile.goto(f"{ORIGIN}/console/approvals?id={op_alpha}", wait_until="networkidle")
                assert security_mobile.evaluate("document.documentElement.scrollWidth <= innerWidth")
                screenshot(security_mobile, "approvals-mobile-detail.png")
                security_mobile.goto(f"{ORIGIN}/console/appointments", wait_until="networkidle")
                expect(security_mobile.get_by_role("heading", name="三员任命")).to_be_visible()
                assert security_mobile.get_by_role("rowheader").count() == 3
                assert security_mobile.evaluate("document.documentElement.scrollWidth <= innerWidth")
                screenshot(security_mobile, "appointments-mobile.png")
                assert security_mobile.goto(f"{ORIGIN}/console/people").status == 403

                security = browser.new_page(viewport={"width": 1440, "height": 900})
                login(security, "security", "security-pass-1234", "security_admin")
                security.goto(f"{ORIGIN}/console/approvals?id={op_alpha}", wait_until="networkidle")
                expect(security.get_by_text("变更前")).to_be_visible()
                expect(security.get_by_text("拟变更后")).to_be_visible()
                screenshot(security, "approvals-desktop-pending.png")

                security.get_by_label("批准意见", exact=True).fill("已核对应用与范围，批准生效")
                security.get_by_role("button", name="批准并生效").click()
                expect(security.get_by_role("status")).to_have_text("审批已通过且授权规则已实时生效。")
                screenshot(security, "approvals-desktop-applied.png")

                security.goto(f"{ORIGIN}/console/approvals?id={op_gamma}", wait_until="networkidle")
                security.get_by_label("批准意见", exact=True).fill("确认显式拒绝规则")
                security.get_by_role("button", name="批准并生效").click()
                expect(security.get_by_role("status")).to_have_text("审批已通过且授权规则已实时生效。")

                # After approval, verify runtime check & filter match immediately
                post_alpha = check_decision(system.request, credential, signer, "ws-alpha", False)
                post_gamma = check_decision(system.request, credential, signer, "ws-gamma", True)
                assert post_alpha["allowed"] is True
                assert post_gamma["allowed"] is False and post_gamma["reason"] == "explicit_deny"

                # Duplicate submission -> real failure -> revoke original -> retry succeeds!
                system.goto(f"{ORIGIN}/console/authorizations", wait_until="networkidle")
                open_modal(system, "grant-form")
                screenshot(system, "authorizations-desktop.png")
                grant_form = system.locator('form[action="/console/authorizations"]')
                grant_form.get_by_label("目标应用").select_option("demo-app")
                grant_form.get_by_label("动作").select_option("workspace.read")
                grant_form.get_by_label("授权人员").select_option(label="li-ming · 华东分公司")
                grant_form.get_by_label("授权效果").select_option("allow")
                grant_form.get_by_label("条件属性").fill("id")
                grant_form.get_by_label("比较方式").select_option("eq")
                grant_form.get_by_label("比较值").fill("ws-alpha")
                grant_form.get_by_label("申请理由", exact=True).fill("重复授权测试失败与重试")
                grant_form.get_by_role("button", name="提交复核").click()
                op_dup = parse_qs(urlparse(system.url).query)["id"][0]

                security.goto(f"{ORIGIN}/console/approvals?id={op_dup}", wait_until="networkidle")
                security.get_by_label("批准意见", exact=True).fill("验证重复规则冲突")
                security.get_by_role("button", name="批准并生效").click()
                expect(security.get_by_role("alert")).to_contain_text("相同的授权规则已存在")
                expect(security.get_by_role("button", name="重试执行")).to_be_visible()

                # Revoke active ws-alpha rule from op_alpha detail page
                system.goto(f"{ORIGIN}/console/approvals?id={op_alpha}", wait_until="networkidle")
                system.get_by_role("button", name="撤销此授权").click()
                expect(system.get_by_role("status")).to_contain_text("已撤销")
                after_revoke = check_decision(system.request, credential, signer, "ws-alpha", False)
                assert after_revoke["allowed"] is False

                # Retry op_dup -> succeeds and re-enables ws-alpha
                security.goto(f"{ORIGIN}/console/approvals?id={op_dup}", wait_until="networkidle")
                security.get_by_role("button", name="重试执行").click()
                expect(security.get_by_role("status")).to_contain_text("重试执行成功")
                after_retry = check_decision(system.request, credential, signer, "ws-alpha", False)
                assert after_retry["allowed"] is True

                # Audit admin: inspect same operation_id across inbox & audit, export CSV, logout
                auditor = browser.new_page(viewport={"width": 1440, "height": 900})
                login(auditor, "auditor", "auditor-pass-1234", "audit_admin")
                expect(auditor.get_by_role("heading", name="审计记录")).to_be_visible()
                assert auditor.goto(f"{ORIGIN}/console/people").status == 403
                assert auditor.goto(f"{ORIGIN}/console/applications").status == 403

                auditor.goto(f"{ORIGIN}/console/approvals?id={op_alpha}", wait_until="networkidle")
                auditor.get_by_role("link", name="在审计页按此操作 ID 查证 →").click()
                expect(auditor.get_by_role("rowheader", name="governance.request_submitted")).to_be_visible()
                expect(auditor.get_by_role("rowheader", name="governance.request_approved")).to_be_visible()
                expect(auditor.get_by_role("rowheader", name="governance.request_applied")).to_be_visible()
                expect(auditor.get_by_role("rowheader", name="grant.revoked")).to_be_visible()

                auditor.goto(f"{ORIGIN}/console/audit", wait_until="networkidle")
                auditor.get_by_label("应用标识").select_option("demo-app")
                auditor.get_by_role("button", name="筛选", exact=True).click()
                expect(auditor.get_by_role("rowheader", name="application.registered")).to_be_visible()
                screenshot(auditor, "audit-desktop.png")

                aud_cookie = session_cookie(auditor)
                export = auditor.request.get(
                    f"{ORIGIN}/console/audit/export?application_id=demo-app&format=csv",
                    headers={"Cookie": aud_cookie},
                )
                assert export.status == 200
                csv_text = export.text()
                assert "application.registered" in csv_text
                assert "decision.checked" in csv_text
                assert credential not in csv_text
                assert "manager-pass-1234" not in csv_text

                auditor.get_by_role("button", name="退出").click()
                expect(auditor.get_by_role("heading", name="登录控制台")).to_be_visible()
                assert (
                    auditor.request.get(
                        f"{ORIGIN}/console/audit",
                        headers={"Cookie": aud_cookie},
                        max_redirects=0,
                    ).status
                    == 303
                )

                # Unified identity entry: set an initial password, log in as the person, force password change,
                # and exchange the SSO code for the auto-bound sso:<person_id> subject.
                system.goto(f"{ORIGIN}/console/people", wait_until="networkidle")
                person_row = system.get_by_role("row").filter(has_text="li-ming")
                person_row.locator('a[href^="#person-password-"]').click()
                password_dialog = system.locator("dialog[open]")
                password_dialog.get_by_label("登录口令", exact=True).fill("browser-initial-pass-1234")
                password_dialog.get_by_role("button", name="设置登录口令").click()
                expect(system.get_by_role("status")).to_contain_text("登录口令已设置")

                system.goto(f"{ORIGIN}/console/applications", wait_until="networkidle")
                open_modal(system, "sso-redirect")
                redirect_form = system.locator('form[action="/console/applications/redirects"]')
                redirect_form.get_by_label("所属应用").select_option("demo-app")
                redirect_form.get_by_label("回调地址").fill(f"{ORIGIN}/recovery")
                redirect_form.get_by_role("button", name="登记回调地址").click()
                system.wait_for_url(re.compile(r"notice=redirect"))

                person_context = browser.new_context(viewport={"width": 1440, "height": 900})
                person = person_context.new_page()
                redirect_uri = f"{ORIGIN}/recovery"
                authorize = (
                    f"{ORIGIN}/console/sso/authorize?application_id=demo-app"
                    f"&redirect_uri={redirect_uri}&state=browser-state"
                )
                person.goto(authorize, wait_until="networkidle")
                expect(person.get_by_role("heading", name="登录统一身份")).to_be_visible()
                assert "/login?next=" in person.url
                screenshot(person, "unified-login.png")
                person.get_by_label("人员标识", exact=True).fill("li-ming")
                person.get_by_label("口令", exact=True).fill("browser-initial-pass-1234")
                person.get_by_role("button", name="登录并继续").click()
                expect(person.get_by_role("heading", name="修改登录口令")).to_be_visible()
                screenshot(person, "unified-password-change.png")
                person.get_by_label("当前口令", exact=True).fill("browser-initial-pass-1234")
                person.get_by_label("新口令", exact=True).fill("browser-new-pass-1234")
                person.get_by_label("确认新口令", exact=True).fill("browser-new-pass-1234")
                person.get_by_role("button", name="保存新口令").click()
                person.wait_for_url(re.compile(r"/recovery\?.*code="))
                code = parse_qs(urlparse(person.url).query)["code"][0]
                identity_response = system.request.post(
                    f"{ORIGIN}/v1/apps/demo-app/sso/exchange",
                    headers={
                        "Authorization": f"Bearer {credential}",
                        "Content-Type": "application/json",
                    },
                    data=json.dumps({"code": code, "redirect_uri": redirect_uri}),
                )
                assert identity_response.status == 200, identity_response.text()
                exchanged = identity_response.json()
                assert exchanged["username"] == "li-ming"
                assert exchanged["subject"] == f"sso:{exchanged['person_id']}"
                person.goto(f"{ORIGIN}/account", wait_until="networkidle")
                expect(person.get_by_role("heading", name="已登录统一身份")).to_be_visible()
                expect(person.get_by_text("li-ming").first).to_be_visible()
                screenshot(person, "unified-account.png")
                person.goto(f"{ORIGIN}/console/people", wait_until="networkidle")
                assert "/console/login" in person.url
                person_context.close()

                assert external == [], external
            finally:
                browser.close()

    print(
        "Standalone console full closed loop: setup, org/person/app onboarding, approval/failure/retry/revoke, live decisions and audit export passed"
    )


if __name__ == "__main__":
    main()
