# 独立三员权限管理平台

当前包含 Rust HTTP 服务、PostgreSQL 迁移、离线 CLI、独立控制台、人员与组织登记、应用身份绑定、授权与策略、菜单、应用能力清单、受管操作协议，以及决策审计。开发阶段不对接任何具体应用；应用通过控制台配置接入，首个验收对象为 steward（原 Courtier）。首版必须交付客户可独立使用的 Web 管理端。页面与岗位流程见 [独立管理端首版设计](2026-12-03-standalone-governance-platform-rust-plan.md#74-独立管理端首版设计)。

## 独立 Web 管理端开发验收

控制台已提供空库浏览器初始化、三员独立登录、组织与人员管理（创建组织、登记/停用人员，以及为普通人员开通统一登录账号：登记时设置初始口令、人员页设置/重置登录口令、CSV 批量导入、身份源同步与 SCIM 携带口令开通）、应用接入（登记应用并一次性展示凭据、轮换凭据（旧凭据立即失效）、停用应用、身份绑定）、工作区授权发起与实时撤销、分栏审批收件箱（申请、复核、执行、审计四段记录，含严格/宽松模式校验、失败重试与撤回）、三员任命管理（集团任命变更、新增与撤销机构范围任命，均由系统管理员发起、安全管理员复核生效，原持有人的该岗位会话同时失效；严格模式禁止重叠范围内兼任，宽松模式允许并标记同人跨岗位复核）、治理模式变更（切到严格模式前必须先消除重叠范围的兼任任命，生效后复核规则立即按新模式执行）、授权级别配置与分级路由（集团按应用、效果和条件范围配置普通、高风险或核心；普通校验后直接生效，高风险需集团安全管理员复核，核心仅集团范围可发起；未配置的组合按高风险处理，级别变更本身需复核），菜单管理（按应用编辑草稿菜单项、比较草稿与生效版本、提交发布申请并由安全管理员复核发布；草稿不影响应用已读取的菜单）、策略管理（按应用编辑规则草稿、比较差异、审议发布；规则按“全部人员”或“指定机构及下级”作用于主体，与个人授权共同判定且明确禁止优先）、接入能力（按应用发布能力清单：动作、资源类型与属性、可选下推能力、菜单目标页面与菜单项，保留发布版本；发布前判定、授权与菜单读取均不可用，页面提示已发布菜单指向但清单未登记的页面）、受管操作（应用提交受管变更、集团安全管理员批准、应用核销执行授权并幂等回传回执）、角色与群组（群组成员管理、业务角色及其规则、角色授予需复核、可限定机构范围与有效期、撤销立即失效）、多因素认证（控制台账号登记 TOTP，启用后登录必须输入 6 位验证码，可凭当前验证码停用；启用后敏感写入要求 15 分钟内验证过，逾期需重新输入验证码）、身份源（登记外部身份源并一次性签发同步凭据、重新绑定外部身份、合并人员），离线恢复（初始化时为两名恢复联系人一次性签发恢复凭据并只显示一次；`/recovery` 由两人分别确认同一请求，恢复登录能力或补任缺失岗位，执行后两份凭据作废，集团可重新签发），审计多条件筛选与 CSV/JSONL 留痕导出（导出带 `x-triad-export-digest` 摘要头），以及安装级审计留存期配置。平台统一身份入口：普通人员在 `/login` 使用人员标识与口令登录，首次登录必须修改初始口令，账号页 `/account` 可修改口令与退出；未登录访问 `/console/sso/authorize` 时保留授权地址并回跳登录，登录后回跳应用并由 `sso/exchange` 自动建立 `sso:<person_id>` 身份绑定；普通人员会话与三员控制台会话隔离，不能进入 `/console/*` 管理页面。初始化与首批本地登录账号在同一事务落盘。适用任命、会话有效期和人员停用状态由服务端实时校验。登录时选择本次操作的管理范围（集团范围或具体机构）；机构范围的会话只能看到本机构及下级机构的人员与授权，只能撤销自己发出的授权，不能复核、不能访问应用接入、任命、模式、授权级别与审计页面。开发阶段使用本地口令登录，可按账号启用多因素认证；双人离线恢复等仍在后续迭代中推进。

准备空的数据库并设置 `TRIAD_DATABASE_URL`，迁移后从浏览器走初始化。`TRIAD_CONSOLE_ORIGIN` 使用浏览器看到的实际来源，内网 HTTPS 终止后仍以浏览器地址为准。开发可使用环回 HTTP。

```sh
cargo build --locked
target/debug/triad-governance migrate
export TRIAD_HTTP_ADDR=127.0.0.1:18763
export TRIAD_CONSOLE_ORIGIN=http://127.0.0.1:18763
export TRIAD_CONSOLE_SETUP_TOKEN="$(openssl rand -hex 32)"
export TRIAD_TOTP_KEY="$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')"
target/debug/triad-governance serve
```

访问 `http://127.0.0.1:18763/console`，由部署负责人使用当前一次性凭据创建首批账号；初始化成功后页面会一次性显示两名恢复联系人的恢复凭据，请离线保管。验证脚本 `tests/console_browser.py` 使用 Python Playwright、Chromium 与本地 `openssl`，读取相同的 `TRIAD_CONSOLE_ORIGIN` 与 `TRIAD_CONSOLE_SETUP_TOKEN`，需要专用的空测试库。它验证空库初始化、重复初始化被拒、三员独立登录与跨岗位访问限制、表单来源和防伪标记、组织与人员登记、应用登记与一次性凭据不可复看、身份绑定、普通人员统一登录与首次强制改口令、SSO 换取 `sso:<person_id>` 自动绑定、审批发起/复核生效/重复冲突失败/撤权/重试执行，同步调用 `/v1/decisions/check` 核对运行时鉴权结果、审计按操作 ID 追溯与 CSV 导出、窄屏布局无横向溢出，以及退出后的会话失效。可设置 `TRIAD_TEST_SCREENSHOTS` 指定截图目录。

## 本地运行

准备一个独立的 PostgreSQL 数据库，设置 `TRIAD_DATABASE_URL`。迁移和初始化分别执行。服务默认监听 `127.0.0.1:8080`，可通过 `TRIAD_HTTP_ADDR` 调整。

```sh
cargo build --locked
target/debug/triad-governance migrate
target/debug/triad-governance bootstrap <<'JSON'
{"name":"示例集团","mode":"strict","system_admin":"sys-admin","security_admin":"sec-admin","audit_admin":"audit-admin","recovery_contacts":["recovery-a","recovery-b"]}
JSON
target/debug/triad-governance serve
```

首次初始化会事务性创建首批人员、三员任命、两个恢复联系人和审计事件。严格模式需要三个不同的任命人。重复或并发初始化只有一次可以成功。`/livez` 检查进程，`/readyz` 检查初始化状态和数据库访问权限。

从 `0010` 之前的版本升级时，迁移 `0011_appointment_scope.sql` 会清空现有控制台会话，升级后需要重新登录；机构范围任命只能通过控制台办理，离线 CLI 不提供任命命令。

`triad-governance prune-audit` 按安装级留存期清理到期审计事件（留存期为 0 时不清理），`triad-governance audit-digest` 输出审计事件数与摘要用于恢复后核对。

`triad-governance apply` 从标准输入读一条 JSON 命令。引用字段使用命令返回的 ID。注册应用的凭据随该命令响应交付一次，数据库只保存摘要。

| 命令 | JSON 字段 |
| --- | --- |
| `create_organization` | `name`、可选 `parent_id` |
| `create_person` | `username`、可选 `organization_id` |
| `disable_person` | `person_id` |
| `register_app` | `id`、`issuer`、`signing_public_key` |
| `disable_app` | `id` |
| `bind_identity` | `application_id`、`subject`、`person_id` |
| `create_grant` | `application_id`、`person_id`、`action`（须已在能力清单登记）、`effect`（`allow` 或 `deny`）、`scope`、可选 `expires_on`（`YYYY-MM-DD`，到期当天 23:59:59 UTC 后失效） |
| `revoke_grant` | `rule_id` |

服务连接可以使用独立数据库账号，但必须覆盖判定、控制台、统一登录、SCIM 和身份同步实际使用的全部表权限：`installation`、`application`、`identity_binding`、`person`、`organization`、`action_grant`、`policy_rule`/`policy_publication`/`policy_draft_state`/`policy_change`、`business_role`/`business_role_rule`/`business_role_scope`/`role_grant`/`role_grant_change`、`member_group`/`member_group_person`、`menu_item`/`menu_publication`/`menu_draft_state`/`menu_change`、`application_capability`、`managed_operation`、`audit_event`/`audit_summary`/`audit_policy`、`appointment`/`appointment_change`、`mode_change`、`authorization_level_policy`/`authorization_level_change`、`governance_approval`、`console_account`/`console_session`/`person_session`、`recovery_contact`/`recovery_credential`/`recovery_request`、`identity_source`/`external_identity`、`application_redirect`、`application_service_action`、`sso_code` 的 `SELECT`，以及各写路径所需的 `INSERT`/`UPDATE`/`DELETE`。`/readyz` 会逐表检查该矩阵，缺少任一权限即返回非 2xx；具体清单以 `src/api.rs` 中的 `RUNTIME_PRIVILEGES` 和迁移为准。生产部署建议把控制台与判定 API 拆成两个数据库账号。离线迁移和管理命令使用另外的数据库账号。

## 首批鉴权接口

接口见 [OpenAPI](openapi.yaml)。可信应用后端通过 `Authorization: Bearer <credential>` 提交应用凭据。`X-Triad-Identity` 是后端对已认证用户签发的短时断言，格式为 `payload.signature`。

- `payload` 是 `iss`、`aud`、`sub`、`iat`、`exp` JSON 对象的无填充 base64url 编码。`iss` 对应已登记签发方，`aud` 对应该应用 ID，`sub` 对应该应用的人员绑定，时间戳使用 Unix 秒，最长有效期 60 秒。
- 应用用 Ed25519 签名密钥对编码后的 `payload` ASCII 字节签名。`signature` 是签名的无填充 base64url 编码。`signing_public_key` 是应用原始 32 字节 Ed25519 公钥的无填充 base64url 编码。应用服务应通过受信内网 TLS 调用并保护私钥和凭据。
- `check` 的资源事实由受信应用后端读取，必须恰好包含能力清单为该动作声明的资源类型属性，类型必须匹配；不同动作可以有不同的资源类型与属性。资源事实含布尔属性 `active` 且为 `false` 时按停用资源拒绝。
- `filter` 返回当前主体在该动作上的 `filter`（`subject`、`allow`、`deny`）与 `execution`：`mode` 为 `pushdown` 时应用可直接用完整条件在查询中过滤；`partial` 时 `execution.pushdown` 给出可安全下推的候选收窄条件（`allow` 为 `null` 表示无法按允许条件收窄，`deny` 仅含可完整下推的明确禁止），其余条件由应用对候选资源调用 `batch` 判定；`candidate` 时全部条件通过候选判定。无论哪种模式，命中任一 `allow` 且未命中任何 `deny` 才允许，授权过滤必须在分页与计数前完成；无法判定时关闭访问。
- 应用必须先发布能力清单。下推能力（`pushdown`）只是可选性能提示，不影响规则或授权的保存；规则保存只校验动作、资源类型、属性与取值类型。判定或读取清单时尚未发布返回 `capability_not_published`。
- 授权与策略的条件是属性判断的合取（`{"all": [{"op": "eq", "attribute": ..., "value": ...}]}`，支持 `eq`、`in` 与当前主体比较的 `eq_subject`），只能引用清单为该动作登记的资源属性，取值类型必须与登记一致；`filter` 返回的 `allow`/`deny` 即这些条件。
- `GET /v1/apps/{app_id}/capability` 返回应用当前生效的能力清单与发布版本；尚未发布返回 `409 capability_not_published`。
- 平台统一登录：应用把用户跳转到 `/console/sso/authorize?application_id=…&redirect_uri=…&state=…`（回调地址需先在应用接入页登记）；未登录用户跳转到 `/login` 使用平台人员账号登录，首次登录必须修改初始口令，随后原路返回授权页，平台回跳带一次性授权码；应用后端用凭据调用 `POST /v1/apps/{app_id}/sso/exchange` 换取人员身份（主体为 `sso:<person_id>`，平台自动建立身份绑定），后续断言使用返回的 subject 调用判定接口。授权码 60 秒内有效且只能使用一次。旧的 `usr_...` 主体仍可在应用接入页手工绑定。
- 服务身份：无人员主体的调用走 `POST /v1/decisions/service-check`，动作必须先在应用接入页授予服务身份；判定只适用主体为“服务身份”或“全部人员”的策略规则，个人授权与角色授予不适用。
- 委托身份：`check`/`batch`/`filter` 可带 `delegation`（任务 ID、代理执行者、代为执行的主体），平台记录关联并要求代为执行的主体就是断言主体，防止跨人员冒用。
- 外部身份源除了通用推送接口，还提供 SCIM 2.0 适配（`/scim/v2/Users` 与 `/scim/v2/Groups`，用身份源同步凭据认证）：创建、读取、替换、停用用户与群组；SCIM 群组归属该身份源，成员必须是同一身份源推送的用户。创建或替换用户时可携带 `password`（12–128 个字符），为尚无登录账号的人员开通统一登录，或重置已有账号口令并强制下次登录修改。
- 外部身份源用同步凭据调用 `POST /v1/identity-sources/{id}/sync` 推送人员（单次上限 200 条）：主体未绑定时按用户名复用已有人员或新建人员并绑定，已绑定的主体不会重复创建；主体绑定冲突需在控制台“身份源”页重新绑定。每条身份可携带可选 `password`（12–128 个字符），人员尚无登录账号时开通统一登录并标记首次登录必须修改口令；已有账号不会被覆盖。
- 受管操作协议：应用用 `POST /v1/operations` 提交受管变更（应用范围内幂等键，动作须已在清单登记）；集团安全管理员在控制台“受管操作”页批准或拒绝，批准后 15 分钟内有效；应用用 `POST /v1/operations/{id}/claim` 核销执行授权（仅获准执行人、未过期），在自己的业务事务中提交后用 `POST /v1/operations/{id}/receipt` 幂等回传结果；`GET /v1/operations/{id}` 查询状态与回执，发起人可在执行前撤回。发起人或应用被停用时，在途操作立即关闭新鉴权并标记 `cancel_requested`，应用在查询或再次核销时看到该标记后放弃未提交的事务并回传结果；平台在该主体没有在途操作后自动完成停用。
- 动作、资源类型与属性、菜单目标页面由应用的能力清单登记（控制台“接入能力”页发布，保留版本）。动作可选声明 `pushdown` 下推能力（列表查询原生可执行的属性与比较方式），它只影响 `filter` 的执行方式，不影响规则保存或授权。判定按清单校验：动作未登记返回 `unsupported_action`，资源事实与登记的资源类型不符返回 `invalid_resource_facts`；应用尚未发布清单返回 `capability_not_published`；动作已登记但没有授权或策略规则时按无匹配允许拒绝。授权、策略与授权级别都按动作配置，条件只能引用该动作登记的资源属性。
- 个人授权可设有效期，到期后立即不再参与判定，列表过滤条件也随之减少。
- 业务访问审计粒度按应用和动作配置（控制台“审计粒度”页）：逐笔记录每个判定、仅拒绝只记录被拒绝的判定、汇总不写逐笔事件而按小时累计计数；未配置时逐笔。要求逐笔持久化的粒度在事件落库前不会返回成功判定。
- 判定同时使用个人授权、该应用已发布的策略规则，以及授予给本人或本人所在群组的业务角色规则；角色授予可限定机构范围与有效期，判定时按人员所属机构及其上级重新校验。响应中的 `policy_release` 是该应用的策略发布版本（未发布过为 0），`policy_version` 仍是判定模型版本。策略发布后，后续鉴权立即按新版本执行。
- `GET /v1/apps/{app_id}/menu` 返回当前人员在该应用下可见的菜单树、`menu_version`（集团发布版本）和 `capability_version`（应用登记菜单项所用的清单版本）。树中同时包含集团新建的菜单项与应用在能力清单里登记的菜单项。可见范围为“全部人员”或“指定机构”：机构范围按人员所属机构及其上级机构判定，且上级不可见的菜单项其下级也不下发。停用人员返回空树。每次读取写入一条 `decision.menu` 审计事件。
- `batch` 在一次请求内对同一动作的多个资源做判定，上限 100 项且不能为空。列表授权采用候选判定时，应用使用该接口评估候选资源事实。整批在同一个可重复读事务内加载规则，因此同批结果使用同一策略与授权版本；响应按请求顺序返回每项的 `allowed`、`reason` 和独立 `decision_id`，顶层 `decision_id` 是批次 ID。每项各写一条 `decision.checked` 审计事件，`details.operation_id` 为批次 ID，可在审计页按该 ID 查出整批。超过上限返回 `batch_too_large`。

## 独立管理端验收

`scripts/acceptance-standalone.sh` 对照计划第 10.2 节"客户独立使用管理端"逐项检查并打印 PASS/FAIL：空库跳转初始化、初始化并一次性显示恢复凭据、三员分别登录、跨岗位深链接与接口被拒绝、登记组织与人员、登记应用并一次性展示凭据、发布能力清单、发起授权、安全管理员复核生效、撤销授权、审计查询与导出。

```sh
# 准备一个空库（无需 psql）
DATABASE_URL="$TRIAD_TEST_DATABASE_URL" target/release/triad-prepare create triad_acceptance
TRIAD_DATABASE_URL="<打印出的连接串>" target/release/triad-governance migrate
TRIAD_DATABASE_URL="<连接串>" TRIAD_HTTP_ADDR=127.0.0.1:18770 \
  TRIAD_CONSOLE_ORIGIN=http://127.0.0.1:18770 \
  TRIAD_CONSOLE_SETUP_TOKEN="$(openssl rand -hex 32)" \
  TRIAD_TOTP_KEY="$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')" \
  target/release/triad-governance serve &
ORIGIN=http://127.0.0.1:18770 SETUP_TOKEN="<同一 token>" sh scripts/acceptance-standalone.sh
```

2026-12-10 在空库上实测 10 项全部通过。浏览器验收脚本 `tests/console_browser.py` 尚未运行，用 uv 管理的环境可直接执行：

```sh
uv run --with playwright playwright install chromium   # 缓存版本不匹配时才需要
TRIAD_CONSOLE_ORIGIN=http://127.0.0.1:18771 TRIAD_CONSOLE_SETUP_TOKEN="$TOKEN" \
  TRIAD_TEST_SCREENSHOTS=/tmp/triad-shots \
  uv run --with playwright python tests/console_browser.py
```

## 压测与故障演练

`triad-bench` 自建临时数据库、初始化、启动一个或多个服务实例，并以固定到达率驱动 `/v1/decisions/check`；`--kill-after` 会在运行中终止一个实例以测量切换窗口，最后停止全部实例验证受保护访问关闭。

```sh
cargo build --release --locked
DATABASE_URL="$TRIAD_TEST_DATABASE_URL" target/release/triad-bench \
  --rate 200 --duration 20 --steps 2 --instances 2 --kill-after 10
```

首轮实测（2026-12-10，本机环回、release 构建、PostgreSQL 16、每请求写入一条审计事件）：

| 场景 | 目标 | 实测吞吐 | P50 | P95 | P99 | 失败 |
| --- | --- | --- | --- | --- | --- | --- |
| 单实例阶梯一 | 100 次/秒 | 96.4 次/秒 | 7 ms | 15 ms | 13 ms | 0 |
| 单实例阶梯二 | 200 次/秒 | 182.8 次/秒 | 8 ms | 13 ms | 15 ms | 0 |
| 双实例、终止一个实例后 | 200 次/秒 | 90.9 次/秒（半数请求落到存活实例） | 8 ms | 12 ms | 14 ms | 0（920 次经重试切换成功） |
| 全部实例停止 | — | 0 | — | — | — | 全部拒绝（受保护访问关闭） |

计划首轮目标（200 次实时鉴权/秒、P95 ≤ 50 ms）在该环境下达标；双实例故障切换中在途请求通过重试切换到存活实例，没有出现错误判定。客户容量指标仍需在真实部署规格上复测。

## 离线交付与备份恢复

`deploy/` 下是参考部署：`nginx.conf`（两实例上游、被动健康检查、失败重试一次）、`triad-governance.service`（systemd 单元）、`triad.env.example`（环境变量模板）与 `deploy/README.md`（拓扑、健康检查、升级回滚、故障演练）。从零开始的单机部署步骤见 [DEPLOY.md](DEPLOY.md)，其中包含 Docker Compose 部署章节；仓库提供 `Dockerfile`、`docker-compose.yml` 与 `.env.example`。

- `scripts/package.sh` 构建 release 产物并生成 `dist/triad-governance-<版本>/`（二进制、迁移、契约、说明、`MANIFEST.txt` 与 `SHA256SUMS`），可用 `sha256sum -c` 校验。
- `scripts/backup.sh` 调用 `triad-governance backup <dir>`：在 REPEATABLE READ 事务中导出快照，`pg_dump --snapshot` 与审计摘要使用同一快照，避免备份与摘要不一致；`scripts/restore.sh` 恢复后用 `triad-governance audit-digest` 核对摘要，不一致即失败。
- 两个脚本依赖 `pg_dump`/`pg_restore`，本机未安装；`backup` 命令仅用替身 pg_dump 验证过编排，真实备份恢复未在本机演练。

## 验证

使用可创建临时数据库的测试账号。SQLx 测试通过 `DATABASE_URL` 创建和迁移测试库。迁移在编译期嵌入，新增迁移文件后需要重新编译。

```sh
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
DATABASE_URL="$TRIAD_TEST_DATABASE_URL" cargo test --locked -- --include-ignored
```

独立 PostgreSQL 测试（`tests/workspace_access.rs`、`tests/console_governance.rs`）覆盖应用断言校验、唯一初始化、直接授权非成员、成员允许、显式拒绝、分页前过滤、撤权后下一次访问失效、审计不可写时关闭鉴权、批量判定的同批快照与逐项留痕及上限拒绝，以及控制台严格模式与宽松模式（同人跨岗位复核标记）的完整授权审批、失败重试、停用生效和审计留痕导出链路。任命变更覆盖严格模式禁止兼任、缺少初始口令被拒、同一岗位重复申请被拒、复核生效后原持有人会话失效与新任人员登录、发起人撤回，以及宽松模式兼任与同人跨岗位复核标记。治理模式变更覆盖存在兼任时拒绝切到严格、消除冲突后复核生效、重复申请被拒、生效后立即按严格模式拒绝兼任，以及发起人撤回。授权级别覆盖未配置组合仍走复核、级别变更复核生效后同类授权直接生效并留痕、其他组合仍需复核、待复核期间不影响路由，以及发起人撤回。离线恢复覆盖第一人发起请求、同一联系人不能确认自己的请求、第二人确认后重置口令并可登录、凭据用后作废。统一登录覆盖未登记回调被拒、一次性码换取身份、授权码不可复用、换取后可正常判定，以及普通人员首次登录强制改口令、会话隔离、`sso:<person_id>` 自动绑定、登录页保留 `next` 回跳；账号开通覆盖人员页初始口令与重置、CSV 批量导入与一次性口令展示、身份源同步与 SCIM 携带口令创建账号。服务身份覆盖未授予动作被拒、授予并发布服务主体策略规则后放行，以及委托信息留痕与跨主体冒用被拒。多因素覆盖登记与确认、无验证码或错误验证码被拒、正确验证码登录并记录验证时间、停用后恢复口令登录，以及敏感写入在未近期验证时被拦下、验证后放行。凭据轮换覆盖旧凭据立即失效、新凭据可用。身份源覆盖错误凭据被拒、首次同步创建并绑定人员、重复同步不变、控制台重新绑定、合并人员后绑定迁移且原人员停用。角色与群组覆盖群组成员通过角色授予获得授权、非成员被拒绝、撤销授予后立即失效。审计留存覆盖默认 365 天、控制台修改留存期、清理到期事件、摘要稳定且随内容变化、留存期为 0 时不清理。SCIM 覆盖错误凭据被拒、创建用户与重复创建冲突、列表、创建带成员的群组、停用用户与删除群组。审计粒度覆盖默认逐笔、仅拒绝时放过允许判定、汇总时只累计计数。授权有效期覆盖已过期授权不再判定、仍在有效期内的授权正常生效、列表过滤只下发未过期条件，以及非法日期被拒。通用条件覆盖引用未登记属性被拒、集合条件与主体比较条件生效、缺少已登记属性的事实被拒。受管操作覆盖未登记动作被拒、幂等键复用与参数冲突、未批准不能核销、批准后核销并回传、重复回执幂等与不一致冲突、查询回执、发起人撤回，以及停用发起人后在途操作被请求取消、回执后自动完成停用。下推提示覆盖未声明下推的属性与比较方式仍可保存规则并生效、filter 返回 pushdown/partial/candidate 执行方式，以及能力页展示各动作的下推能力。能力清单覆盖未发布时判定、授权与菜单读取返回 capability_not_published、清单校验失败与旧查询能力字段被拒、发布后按登记的资源类型校验事实、已登记但无规则的动作被拒绝，以及通过控制台为新动作配置授权后即可判定。策略发布覆盖未发布时无允许条件、发布后有效成员可读而其他人员仍拒绝、明确禁止优先于策略允许、机构范围规则只覆盖本机构人员，以及发布版本递增与留痕。应用登记菜单覆盖两类菜单项进入同一菜单树、应用菜单项的父子层级、集团菜单项不得占用应用登记的标识。菜单发布覆盖草稿编辑、待复核期间草稿冻结、复核发布后版本递增、按人员机构过滤菜单树、无变化时拒绝发布，以及应用侧读取留痕。机构范围任命覆盖机构范围登录、只见本机构及下级人员、登记人员与授权条件的越范围拒绝、核心级别仅集团可发起、普通级别由机构直接生效、机构范围安全管理员不能复核、机构只能撤销自己发出的授权，以及撤销机构任命后会话立即失效。

## 早期联调遗留（Courtier，现名 steward）

本节记录开发早期与 Courtier 的联调方式，仅作现状说明。接入方式已改为平台完成后通过控制台配置，判定条件已改为通用属性条件；设置审批的专用通道已删除，受管变更统一走受管操作协议（`/v1/operations`）。

### 工作区读取联调

基线提交为 `5378cbef052f5dbdfccaf5d74093f9103abb6a7a`。试点使用独立 checkout 的 App 和 State，在隔离开发环境开启工作区功能。旧工作区接口在未配置试点时按原权限运行。试点启用时继续使用现有的三员业务隔离约束。

App 进程使用以下试点配置。`COURTIER_TRIAD_WORKSPACE_SIGNING_KEY` 是原始 32 字节 Ed25519 私钥的无填充 base64url 编码，平台 `register_app` 接收对应公钥。`bind_identity` 的 `subject` 使用 Courtier 的 `usr_…` ID。内部鉴权入口使用 HTTPS，环回联调支持 HTTP。

- `COURTIER_TRIAD_WORKSPACE_ENDPOINT`
- `COURTIER_TRIAD_WORKSPACE_APP_ID`
- `COURTIER_TRIAD_WORKSPACE_ISSUER`
- `COURTIER_TRIAD_WORKSPACE_CREDENTIAL`
- `COURTIER_TRIAD_WORKSPACE_SIGNING_KEY`

联调用例 `tests/integration/test_triad_workspace_read.py` 位于 Courtier checkout。设置 `TRIAD_TEST_BIN` 指向此项目编译的二进制，`TRIAD_TEST_DATABASE_URL` 和 `TRIAD_TEST_COURTIER_DATABASE_URL` 分别指向两个空的测试 PostgreSQL 数据库，后者使用 `postgresql+asyncpg` URL。用例通过实际 App 路由、State ASGI HTTP 路由和 Rust TCP HTTP 服务，验证非成员授权、显式拒绝、空页总数、撤权和服务断连。

| 首批验证 | 基线入口 |
| --- | --- |
| 工作区列表及详情 | 已接入 `courtier/agent/api/routes/workspaces.py` 中的 `list_workspaces`、`get_workspace`，State 使用 `list_workspace_reads`、`get_workspace_read_facts` |
| 后台工作区访问 | `courtier/platform/state_sandbox_jobs.py` 的 `claim_next` 和 `_workspace_claim_authorized` |
