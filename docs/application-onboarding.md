# 应用接入操作手册（以 Steward 为例）

> **这份文档写给谁看？**
> 写给负责在平台上办理接入的管理员（系统管理员、安全管理员、审计管理员），以及需要配合的应用负责人。**不需要写代码、不需要懂接口**，按“谁来做 → 在哪里点 → 填什么 → 看到什么”照着操作即可。
>
> 文中以文档审计场景的 **Steward（`/home/lmwl/Documents/docaudit/agent`，原 Courtier）** 为例。截图来自最新控制台界面（表单以弹窗方式打开）。示例中的企业名称、账号、口令、公钥、凭据都是演示值，正式环境请替换成自己的内容。

---

## 一、先看全景：接入要做哪些事

整个接入分成 10 步，**系统管理员负责录入和提交，安全管理员负责复核批准，审计管理员负责最后查证**：

| 步骤 | 做什么 | 谁来做 | 在哪一页 |
|---|---|---|---|
| 1 | 初始化平台、保存恢复凭据 | 部署负责人 | 首次打开控制台时的初始化页 |
| 2 | 建组织、登记人员、为应用用户开通统一登录口令 | 系统管理员 | 人员与组织 |
| 3 | 准备应用材料（公钥、用户对应关系、能力清单等） | 应用技术负责人 → 交给系统管理员 | 线下/技术侧（见附录 A） |
| 4 | 登记应用、保存一次性凭据 | 系统管理员 | 应用接入 |
| 5 | 登记统一登录回调、配置用户登录（旧应用再手工绑定）、授予后台动作 | 系统管理员 | 应用接入 |
| 6 | 发布“能力清单” | 系统管理员 | 接入能力 |
| 7 | 配置菜单并发布 | 系统管理员起草 → 安全管理员批准 | 菜单管理 |
| 8 | 配置策略规则并发布 | 系统管理员起草 → 安全管理员批准 | 策略管理 |
| 9 | 给具体人员开权限 | 系统管理员发起 → 安全管理员批准 | 授权管理 / 审批收件箱 |
| 10 | 应用联调、查审计、日常维护 | 应用技术负责人 + 审计管理员/管理员 | 审计记录 等 |

**三个管理员岗位必须分清楚**（登录时选择的“本次登录岗位”决定权限）：

- **系统管理员**：录入组织人员、登记应用、发布能力清单、起草菜单/策略/授权。
- **安全管理员**：复核并批准系统管理员提交的菜单发布、策略发布、个人授权、受管操作。
- **审计管理员**：只能查看和导出审计记录，不能修改任何配置。

> 本手册默认平台使用“严格模式”：**发起人不能自己批准自己的申请**，必须由另一位实际人员复核。登录页面“管理范围”选择“集团范围”即可完成本手册全部操作。

---

## 二、开始前请准备好

1. 平台已经部署好，浏览器可以打开控制台地址（本手册示例为 `http://127.0.0.1:18763/console`，正式环境使用管理员提供的 HTTPS 地址）。
2. 系统管理员、安全管理员、审计管理员三个账号（首次初始化时创建，或由部署负责人提供）。
3. 应用技术负责人提供以下材料（可在附录 A 找到准备方法）：

| 材料 | 说明 | 本手册示例值 |
|---|---|---|
| 应用标识 | 应用的英文唯一标识 | `steward` |
| 签发方（Issuer） | 应用后端签发身份断言时用的名称 | `steward-backend` |
| Ed25519 公钥 | 技术同事生成的 43 位字符串（私钥留在应用服务器，不要交给平台） | `3X3Xrs0K2alThWQzhhPWyHWYtdnt8Oq7kaotj7o3Uzg` |
| 用户对应关系 | 应用里的用户 ID 对应平台上的哪位人员 | `usr_8f2c...` → `li-ming` |
| 统一登录回调地址（可选） | 应用接收平台回跳的地址，生产环境必须 HTTPS | `http://127.0.0.1:8000/api/auth/triad/callback` |
| 后台动作（可选） | 后台/定时任务需要调用的动作 | `workspace.read` |
| 能力清单 | 应用支持的动作、资源属性、菜单页面等，模板见第六章 | 本文第六章（表单或 JSON） |

> 如果应用方暂时没有公钥或能力清单，请把 **附录 A** 转给技术同事准备，拿回结果后继续第三章。

---

## 三、初始化平台并登录（部署负责人 / 管理员）

1. 浏览器打开控制台地址，首次访问会进入“初始化平台”页面，按表填写：

| 字段 | 示例 | 说明 |
|---|---|---|
| 集团名称 | `文档审计集团` | 显示名称，按实际填写 |
| 一次性初始化凭据 | 部署时提供的随机串 | 只用于首次初始化 |
| 治理模式 | `严格模式` | 推荐；发起与复核必须由不同人完成 |
| 系统管理员 | `sysadmin` / 示例口令 | 建议使用真实人员，不要共用账号 |
| 安全管理员 | `secadmin` / 示例口令 | 与系统管理员不能是同一人（严格模式） |
| 审计管理员 | `auditadmin` / 示例口令 | 只读查证岗位 |
| 第一/第二位联系人 | `recovery-a`、`recovery-b` | 两位不同的恢复联系人 |

![初始化平台：按表填写集团、三员账号和恢复联系人](application-onboarding/01-setup.png)

2. 点「完成初始化」。页面会进入“恢复凭据”页，**两份恢复凭据只显示这一次**，请立即分别交给两位恢复联系人离线保管（截图、复制均可，但不要放在共享聊天/邮箱里）。

![恢复凭据只显示一次，请离线交给两位联系人](application-onboarding/02-recovery-credentials.png)

3. 点「前往登录」，进入登录页：输入人员标识和密码，选择“本次登录岗位”和“管理范围（集团范围）”，点「登录控制台」。

![登录控制台：选择岗位与管理范围](application-onboarding/03-login.png)

> 后续需要切换岗位时，在左下角点退出，再换另一个账号或用相同账号切换岗位登录。三个岗位看到的菜单不同，这是正常的权限隔离。

---

## 四、建立组织与人员（系统管理员）

1. 用**系统管理员**登录后，默认进入“人员与组织”页。
2. 点右上角「创建组织」按钮，在弹窗中填写组织名称和上级组织，点「创建组织」：

   - 创建 `华东分公司`（上级：`集团直属（无上级）`）
   - 创建 `文档审计部`（上级：`华东分公司`）
   - 创建 `华北分公司`（上级：`集团直属（无上级）`）

   每次成功，页面顶部会出现绿色提示“组织已创建。”。
3. 点右上角「登记人员」按钮，在弹窗中填写：

   - `li-ming`，所属组织选 `文档审计部`
   - `zhao-lei`，所属组织选 `华北分公司`

   点「登记人员」，成功后提示“人员已登记。”。人员标识只能用小写字母、数字、点、连字符或下划线。如果该人员需要通过平台统一登录访问应用，可以在同一个弹窗的“初始登录口令（选填）”里填写一个 12–128 位的初始口令；也可以先留空，登记后在人员行点「设置登录口令」补设。

4. 为需要登录应用的人员开通统一登录口令。除了登记时填写、在人员行点「设置登录口令 / 重置登录口令」逐个办理，也可以点右侧「批量导入登录账号」，上传或粘贴 CSV（每行 `人员标识,初始口令,所属组织`，最多 500 行；初始口令留空时由平台生成并在导入后一次性显示）。所有通过初始口令开通的账号，**第一次登录都必须修改口令**。

   ![人员与组织：已登记人员、开通登录口令与批量导入入口](application-onboarding/04-people.png)

> 这里登记的是**平台人员**（授权和登录使用）。应用自己的用户 ID（例如 Steward 的 `usr_` 开头的 32 位十六进制）不再需要逐个交给平台：应用接入统一登录后，用户第一次登录时平台会自动建立 `sso:<person_id>` 绑定。只有暂时还没接入统一登录的旧应用，才需要继续使用下一章“手工绑定旧应用主体”的方式。

---

## 五、登记应用、保存凭据、配置统一登录与身份绑定（系统管理员）

### 5.1 登记应用

1. 点左侧菜单「应用接入」。
2. 点右上角「登记应用」按钮，弹出“登记应用”窗口，填写三栏：

   | 字段 | 填什么 | 示例 |
   |---|---|---|
   | 应用标识 | 应用的英文唯一标识，小写字母/数字/点/横线 | `steward` |
   | 签发方（Issuer） | 技术同事提供 | `steward-backend` |
   | Ed25519 签名公钥 | 技术同事提供的 43 位公钥 | `3X3Xrs0K2alThWQzhhPWyHWYtdnt8Oq7kaotj7o3Uzg` |

   填完点「登记并签发凭据」。

![登记应用弹窗：填写应用标识、签发方、Ed25519 公钥](application-onboarding/05-app-register-form.png)

### 5.2 保存一次性应用凭据

登记成功后进入“应用凭据已签发”页面：

- **应用凭据只在当前页面显示一次**，刷新或离开后无法再次查看。点「复制凭据」或手动选中复制，**马上交给应用技术负责人**保存到应用的安全配置中（如密码管理器/密钥管理系统）。
- 不要截图发到群里，不要写进代码仓库或普通文档。
- 确认保存好后，点「我已妥善保存，返回应用列表」。

![应用凭据只显示一次，请立即保存后返回应用列表](application-onboarding/06-app-credential.png)

### 5.3 配置统一登录与身份绑定（推荐）

平台现在承担统一身份入口：不再需要管理员把应用里的每个用户 ID 逐个交给平台绑定。用户第一次从应用跳到平台登录时，平台自动建立 `sso:<person_id>` 绑定，应用后端拿到这个主体后即可按现有方式调用判定接口。

1. 确认要登录应用的人员已经在“人员与组织”里登记，并开通了初始登录口令（第四章第 4 步）。
2. 按下一节 5.4 登记应用的统一登录回调地址。
3. 由应用把用户引导到平台统一登录地址（由应用技术负责人配置）：

   `/console/sso/authorize?application_id=steward&redirect_uri=...&state=...`

4. 用户第一次从应用跳过来时，会看到“登录统一身份”页面，输入人员标识和初始口令（账号已启用多因素认证时再填 6 位验证码）：

   ![统一身份登录页](application-onboarding/05b-unified-login.png)

5. 第一次登录会进入“修改登录口令”页面，必须先把管理员设置的初始口令改成自己的新口令：

   ![首次登录修改口令](application-onboarding/05b-password-change.png)

6. 保存新口令后页面自动跳回应用；应用后端调用 `POST /v1/apps/steward/sso/exchange` 换取身份，平台自动登记 `sso:<person_id>` 绑定，之后该用户再次登录不需要再做任何绑定。
7. 人员平时可以打开 `/account` 查看自己的统一身份、修改口令或退出登录；该账号不能进入控制台管理页面。

#### 5.3.1 旧应用暂时仍用 `usr_...` 主体时的手工绑定

如果应用暂时还没有接入统一登录，仍然用应用自己的用户 ID（如 Steward 的 `usr_<32 位十六进制>`）作为断言主体，可以继续在“应用接入”页面右侧的“接入操作”卡片中点击「绑定应用身份」手工绑定：

| 字段 | 示例 | 说明 |
|---|---|---|
| 所属应用 | `steward` | 下拉选择刚登记的应用 |
| 外部主体标识（Subject） | `usr_8f2c1d7a9b3e4f60a5c7d9e1f2b3a4c6` | 应用里的用户 ID |
| 对应平台人员 | `li-ming` | 要对应的平台人员 |

点「绑定身份」，页面顶部提示“应用身份绑定已登记。”。再按同样方式绑定 `usr_1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d` → `zhao-lei`。

![绑定应用身份弹窗](application-onboarding/05b-bind-identity.png)

> 应用接入统一登录后，旧的 `usr_...` 手工绑定可以保留，不影响新的 `sso:<person_id>` 自动绑定；新用户直接走统一登录即可。

### 5.4 登记统一登录回调与后台动作

统一登录回调地址在 5.3 的统一登录流程中需要登记；服务身份动作如果暂时用不到可以跳过，后续随时可以在同一页面补充：

- **登记统一登录回调地址**：右侧「接入操作」→「登记统一登录回调」→ 选择应用、填回调地址 → 点「登记回调地址」。生产环境回调地址必须是 HTTPS。

  ![登记统一登录回调地址弹窗](application-onboarding/05c-sso-redirect.png)

- **授予服务身份动作范围**：供后台任务、定时任务等“没有具体人员”的调用使用。右侧「接入操作」→「授予服务身份动作范围」→ 选择应用、动作填 `workspace.read` → 点「授予服务身份」。

  ![授予服务身份动作弹窗](application-onboarding/05d-service-action.png)

### 5.5 确认接入检查清单

完成以上操作后回到「应用接入」页，右侧“接入检查清单”四项应全部打勾：应用标识与签发方、统一登录回调、服务身份范围、应用当前状态（正常接收鉴权）。

![应用接入：已登记应用、身份绑定和接入检查清单](application-onboarding/07-applications-configured.png)

> 此时应用已经登记成功，但**还不能做权限判断**：下一步必须发布“能力清单”。没有发布清单时，授权、策略和菜单读取都会被平台拒绝（提示“尚未发布能力清单”）。

---

## 六、发布“能力清单”（系统管理员）

**能力清单是做什么的？** 它告诉平台：这个应用有哪些“动作”（如查看工作区 `workspace.read`、修改工作区 `workspace.write`）、每种动作涉及哪些资源字段（如工作区编号 `id`、是否有效成员 `active_member`）、有哪些菜单页面和菜单项。平台必须知道这些信息，才能配置策略、授权和菜单。

页面默认是「表单」方式，字段之间有联动下拉；右上角可在「表单 / JSON」之间切换，两种方式实时同步同一份清单。

### 6.1 填写资源类型与属性

1. 点左侧菜单「接入能力」，在上方点 `steward` 标签页。
2. 在「资源类型与属性」区点「+ 添加资源类型」，「资源类型标识」填 `workspace`。
3. 在属性列表逐行填写 5 个字段（每多一行点「+ 添加属性」）：

   | 字段名 | 类型 | 可空 |
   |---|---|---|
   | `id` | 文本 (string) | 不勾选 |
   | `organization_id` | 唯一标识 (uuid) | 勾选「可空」 |
   | `owner_subject` | 文本 (string) | 不勾选 |
   | `active_member` | 布尔 (boolean) | 不勾选 |
   | `active` | 布尔 (boolean) | 不勾选 |

   字段来源 `source` 默认都是 `state`，一般不用改；需要查看或修改时点该区右上角「高级字段」展开。

### 6.2 登记动作与可选下推能力

1. 在「动作」区点「+ 添加动作」，「动作标识」填 `workspace.read`，「资源类型」下拉选择 `workspace`。
2. 展开该动作下方的「高级：下推能力」，勾选「声明下推能力」：
   - 「应用列表查询可直接执行的属性」勾选 `id`、`owner_subject`、`active_member`、`active`；
   - 「比较方式」勾选 `相等 (eq)`、`属于集合 (in)`、`等于当前主体 (eq_subject)`。
3. 再点「+ 添加动作」添加 `workspace.write`，资源类型同样选择 `workspace`，下推能力按上面同样勾选。

> 下推能力只是性能提示，可选；不声明也能正常发布，平台会改用候选判定兜底。

### 6.3 登记菜单目标页面与菜单项

1. 在「菜单目标页面」区点「+ 添加页面」，逐个填写 7 个页面路径：`/sessions`、`/knowledge`、`/workflows`、`/market`、`/admin/users`、`/admin/audit`、`/admin/governance`。
2. 在「应用登记菜单项」区点「+ 添加菜单项」，填写 5 条菜单项（页面目标从下拉中选择）：

   | 菜单项标识 | 名称 | 页面目标 |
   |---|---|---|
   | `steward-sessions` | 会话与工作区 | `/sessions` |
   | `steward-knowledge` | 知识库 | `/knowledge` |
   | `steward-workflows` | 工作流 | `/workflows` |
   | `steward-market` | 能力市场 | `/market` |
   | `steward-admin-users` | 用户管理 | `/admin/users` |

   上级菜单项都保持「无上级（顶层）」。如需设置顺序或指定机构可见，点该区右上角「高级字段」：顺序分别填 `10`、`20`、`30`、`40`、`50`；可见范围默认「全部人员」。

### 6.4 校验并发布

1. 填完后看页面底部状态栏：应显示「校验通过」及统计（如「2 个动作 · 1 个资源类型 · 7 个菜单目标 · 5 个菜单项」）。如果有红色提示，按提示补齐；点击提示文字可直接定位到对应字段。
2. 在「发布说明」里填一句说明（例如“登记工作区读取/写入动作、资源属性、下推提示与内置菜单项”），点「发布新版本」。

![接入能力：用表单填写资源类型、动作、菜单目标与菜单项并填写发布说明](application-onboarding/08-capability-manifest.png)

3. 发布成功后，页面顶部提示“能力清单已发布，后续判定按新清单校验动作与资源事实。”，右上显示生效版本 `v1`、三项校验✓、发布历史 `v1`。

![接入能力：发布成功后的摘要、校验与发布历史](application-onboarding/09-capability-published.png)

**如果技术同事直接给了 JSON：** 点编辑区右上角「JSON」，把整份清单粘贴到文本框即可自动校验并同步到表单；修正后点「表单」可以看到展开后的字段并继续用表单修改。语法或结构有误时会显示错误位置，修正前不能切回表单。清单 JSON 示例见附录 A.3，字段说明见附录 A.4。

**看懂清单里的几个词（不用背）：**

- **动作**：应用里需要做权限判断的操作，例如 `workspace.read`（查看工作区）。
- **资源类型与属性**：做判断需要知道的字段，例如工作区 `workspace` 的 `id`、`active_member`。**字段必须和应用实际返回的数据一致**，不确定时让技术同事检查。
- **下推（pushdown，可选）**：应用自己的列表查询能直接使用的筛选条件。这只是“性能提示”：没写或做不到的条件也能保存策略和授权，平台会自动改用“候选判定”（把候选资源交给平台逐条判断）来兜底。
- **菜单目标与菜单项**：应用里已有的页面路径和导航项；集团还可以在“菜单管理”里另加自己的菜单项（见下一章）。
- **高级字段**：字段来源、下属顺序、可见范围/机构等默认收起在「高级字段」里，展开修改即可，收起不会丢值。
- **删除被引用的条目会被拦下**：例如资源类型还被动作引用时不能先删，页面会列出引用方，可点击「定位」跳过去先改引用。

> 平台不提供“未发布清单也能用”的默认能力。发布清单后，规则、授权和菜单才能正常生效。

---

## 七、配置应用菜单（系统管理员起草 → 安全管理员批准）

除了能力清单里自带的 5 个菜单项，集团还可以加自己的导航入口，例如只给华东分公司看的“审计日志”。

### 7.1 系统管理员添加菜单项草稿

1. 点左侧「菜单管理」，点 `steward` 标签页。
2. 点右上角「编辑菜单项」按钮，在弹窗中填写第一条：

   | 字段 | 填什么 |
   |---|---|
   | 菜单项标识 | `steward-audit-log` |
   | 上级标识 | `顶层` |
   | 名称 | `审计日志` |
   | 页面目标 | `/admin/audit` |
   | 顺序 | `60` |
   | 可见范围 | `指定机构` |
   | 机构 | `华东分公司` |

   点「保存草稿」。页面提示“草稿已保存，发布前需提交复核。”。

![编辑菜单项弹窗：填写菜单项标识、名称、页面目标、可见范围和机构](application-onboarding/10b-menu-item-form.png)

3. 再点一次「编辑菜单项」，添加第二条：菜单项标识 `steward-governance`、名称 `岗位与权限`、页面目标 `/admin/governance`、顺序 `70`、可见范围 `全部人员`（机构留空），点「保存草稿」。

4. 回到“菜单管理”页，顶部“菜单树·草稿预览”显示 `+2 新增`：

![菜单管理：草稿预览显示新增 2 项](application-onboarding/10-menu-draft.png)

5. 点右上角「发布菜单草稿」按钮，在弹窗填写申请理由（例如“新增审计日志与岗位与权限入口，审计日志仅对华东分公司可见”），点「提交发布申请」。

### 7.2 安全管理员复核发布

1. 退出系统管理员，用**安全管理员**登录。
2. 点左侧「菜单管理」，选择 `steward` 标签页。页面会出现黄色的「待复核」卡片。
3. 在“复核意见”里写一句说明（如“核对页面目标与可见范围，同意发布”），点「批准并发布」。

![菜单管理：安全管理员在待复核卡片中批准发布](application-onboarding/11-menu-pending.png)

4. 发布后生效版本变为 `v1`，两项菜单正式生效（草稿不再显示）：

![菜单管理：批准后已发布 v1 的菜单](application-onboarding/12-menu-published.png)

> 菜单项“可见范围=指定机构”表示只对该机构及其下级机构的人员下发；上级菜单不可见时，下级菜单也不会下发。

---

## 八、配置“策略规则”（系统管理员起草 → 安全管理员批准）

**策略规则是做什么的？** 它是“通用规则”，对某个动作的所有人员/机构/服务身份生效。例如“所有有效成员都可以查看工作区”“归档工作区任何人不能看”。**明确禁止（deny）永远优先于允许（allow）**。

### 8.1 系统管理员添加草稿规则

1. 点左侧「策略管理」，点 `steward` 标签页。
2. 点右上角「编辑草稿规则」按钮，在弹窗中依次填写下面 4 条（每条填完点「保存草稿」）：

   | 规则标识 | 动作 | 效果 | 主体范围 | 主体机构 | 条件属性 | 比较方式 | 比较值 |
   |---|---|---|---|---|---|---|---|
   | `allow-active-member-read` | `workspace.read` | 允许 allow | 全部人员 | 不选 | `active_member` | 等于 eq | `true` |
   | `deny-archive-workspace` | `workspace.read` | 明确禁止 deny | 全部人员 | 不选 | `id` | 等于 eq | `ws-archive-2025` |
   | `allow-service-read` | `workspace.read` | 允许 allow | 服务身份 | 不选 | `active_member` | 等于 eq | `true` |
   | `allow-member-write` | `workspace.write` | 允许 allow | 全部人员 | 不选 | `active_member` | 等于 eq | `true` |

   - **条件属性**必须填能力清单里登记过的字段名（例如 `active_member`、`id`），不确定时问技术同事。
   - **比较方式**：等于（eq）、属于集合（in，多个值用逗号分隔）、等于当前主体（eq_subject，比较值留空）。
   - 需要更复杂的组合条件时，展开弹窗下方“高级：自定义条件 JSON”填写。

![编辑草稿规则弹窗：填写规则标识、动作、效果、主体范围和条件](application-onboarding/13b-policy-rule-form.png)

3. 四条都保存后，页面“草稿与生效版本差异”会列出 4 项新增：

![策略管理：草稿与生效版本差异显示 4 条新增规则](application-onboarding/13-policy-draft.png)

4. 点右上角「发布策略草稿」按钮，在弹窗填写申请理由（例如“发布工作区读取/写入基线策略：有效成员允许读取、归档工作区明确禁止、服务身份允许读取”），点「提交策略发布申请」。

### 8.2 安全管理员复核发布

1. 用**安全管理员**登录，点左侧「策略管理」，选择 `steward` 标签页。
2. 在黄色「待复核」卡片填写复核意见，点「批准并发布」。

![策略管理：安全管理员在待复核卡片中批准发布](application-onboarding/14-policy-pending.png)

3. 发布后“当前生效策略”显示 `v1` 的 4 条规则，应用后续判断立即按新规则执行。

![策略管理：已生效的 v1 策略规则](application-onboarding/15-policy-published.png)

> 草稿保存后不影响正在生效的规则；只有安全管理员批准发布后，新版本才生效。

---

## 九、给具体人员开权限（系统管理员发起 → 安全管理员批准）

**和策略的区别**：策略是“通用规则”；这里是为**某一位人员**在**某个动作 + 某个资源条件**上单独授权或明确禁止。未配置授权级别时，所有个人授权默认按“高风险”处理，需要安全管理员复核。

### 9.1 系统管理员发起申请

1. 点左侧「授权管理」，点右上角「发起授权申请」按钮。
2. 在弹窗中依次提交下面 3 条（每提交一条会跳到“审批收件箱”，返回授权管理后再提交下一条）：

   | 目标应用 | 动作 | 授权人员 | 授权效果 | 条件属性 | 比较方式 | 比较值 | 申请理由 |
   |---|---|---|---|---|---|---|---|
   | `steward` | `workspace.read` | `li-ming · 文档审计部` | 允许 allow | `id` | 等于 eq | `ws-project-01` | 文档审计项目只读协作 |
   | `steward` | `workspace.read` | `li-ming · 文档审计部` | 明确禁止 deny | `id` | 等于 eq | `ws-legal-2026` | 法务归档工作区禁止访问 |
   | `steward` | `workspace.read` | `zhao-lei · 华北分公司` | 允许 allow | `id` | 等于 eq | `ws-project-02` | 华北项目只读协作 |

   - 先选“目标应用”，再选“动作”（动作下拉只显示该应用已登记的动作）。
   - “有效期至”可不填（长期有效）；填写后到期自动失效。
   - 填完点「提交复核」。

![发起动作授权申请弹窗：选择应用、动作、人员、效果和条件](application-onboarding/18b-grant-form.png)

**常见条件怎么填：**

| 目的 | 条件属性 | 比较方式 | 比较值 |
|---|---|---|---|
| 只授权某一个资源（如某个工作区） | `id` | 等于 eq | 资源编号，如 `ws-project-01` |
| 对某个资源明确禁止 | `id` | 等于 eq | 资源编号，如 `ws-legal-2026` |
| 所有“有效成员”都可以访问 | `active_member` | 等于 eq | `true` |
| 只允许资源所有者本人访问 | `owner_subject` | 等于当前主体 eq_subject | 留空 |
| 一次允许几个资源 | `id` | 属于集合 in | 例如 `ws-1,ws-2` |

### 9.2 安全管理员复核批准

1. 用**安全管理员**登录，默认进入「审批收件箱」，左侧“申请列表”看到 3 条待复核申请：

![审批收件箱：左侧待复核列表，右侧申请详情](application-onboarding/16-approvals-inbox.png)

2. 点开一条申请，右侧会看到“变更前 / 拟变更后”对比，以及“批准意见”输入框：

![审批收件箱：查看变更前后对比并填写批准意见](application-onboarding/17-approval-detail.png)

3. 在“批准意见”写一句话（如“已核对应用、人员与工作区范围，批准生效”），点「批准并生效」。页面提示“审批已通过且授权规则已实时生效。”，状态变为“已生效”，下方会追加审计记录：

![审批收件箱：批准后状态为已生效，并显示关联审计事件](application-onboarding/18-approval-applied.png)

4. 对另外两条申请重复“点开 → 填写批准意见 → 批准并生效”。
5. 回到系统管理员登录，进入「授权管理」，可以看到 3 条生效的动作授权：

![授权管理：3 条已生效的动作授权](application-onboarding/19-authorizations-active.png)

**撤销授权**：在“授权管理”列表对应行右侧勾选「确认」，再点「撤销」。撤销后立即生效，应用下一次判断就会拒绝。授权管理页的“授权级别路由”可以配置哪些类型走普通/高风险/核心流程；不配置时统一按高风险（需复核）处理。

---

## 十、交给技术同事开始联调，以及管理员如何验收

到这里，平台上的配置已经完成。请把以下材料交给应用技术负责人（详见附录 A）：

- 应用标识 `steward`、签发方 `steward-backend`
- 应用凭据（第 5.2 步一次性复制的那串 43 位字符）
- 第 3 章准备阶段生成的私钥文件路径（私钥只在应用服务器上，不要发给平台）
- 能力清单里登记的动作（`workspace.read`、`workspace.write`）与字段名
- 已登记的应用用户与平台人员对应关系

**管理员不用看接口，也可以这样确认接入是否成功：**

1. 「应用接入」右侧“接入检查清单”四项全部打勾，应用状态为“启用”。
2. 「策略管理」当前生效策略版本 ≥ v1；「接入能力」生效版本 ≥ v1；「菜单管理」已发布 v1。
3. 「授权管理」能看到预期的生效授权。
4. 请应用方用测试用户操作一次后，让**审计管理员**登录，在「审计记录」按应用过滤，能看到 `decision.checked` 等记录（见第十二章）。

若应用方反馈“被拒绝”，先看是不是以下原因：用户没有绑定或统一登录未建立绑定（5.3 步）、没有覆盖该动作/资源的策略或授权、命中了明确禁止（deny 优先）。详细排错见第十三章。

---

## 十一、受管操作：需要二次确认的敏感变更（可选）

如果应用需要做敏感修改（例如调整工作区配额），不能直接执行，要走“受管操作”：

1. 应用技术侧提交申请后，**安全管理员**点左侧「受管操作」，看到状态为“待复核”的记录。
2. 在对应行点「批准」（或「拒绝」）。批准后 15 分钟内有效，应用必须在这个时间内执行并回报结果。

![受管操作：安全管理员看到待复核记录](application-onboarding/20-operations-pending.png)

3. 应用执行并回报后，刷新页面，状态变为“已执行”，回执显示 `applied`：

![受管操作：执行完成后的状态与回执](application-onboarding/21-operations-applied.png)

> 如果发起人或应用在执行前被停用，在途操作会进入撤销确认，应用看到 `cancel_requested` 后放弃未提交的事务并回报结果。

---

## 十二、审计查证（审计管理员）

1. 用**审计管理员**登录，默认进入「审计记录」。
2. 在顶部筛选区“应用标识”选择 `steward`，点「筛选」，可以看到该应用从登记、发布能力、发布菜单/策略、审批授权到接口判断的全部事件：

![审计记录：按应用筛选的接入全过程事件](application-onboarding/22-audit-overview.png)

3. 想看每一次“允许/拒绝”判断：在“事件类型”输入 `decision.checked`，仍选择应用 `steward`，点「筛选」，右侧可查看每个事件的具体内容（谁、对什么资源、结果是什么）：

![审计记录：逐笔查看 decision.checked 判定事件](application-onboarding/23-audit-decisions.png)

4. 点右上角「导出 CSV」或「导出 JSONL」可以下载审计记录；导出文件带摘要，可交给技术同事核对完整性。
5. 审计记录只能追加、不能修改；查看审计这件事本身也会留下一条记录。

---

## 十三、日常维护与常见问题

### 13.1 常见维护操作

| 想做什么 | 操作路径 |
|---|---|
| 修改菜单 | 系统管理员在「菜单管理」点「编辑菜单项」保存草稿 → 「发布菜单草稿」→ 安全管理员在“菜单管理”页批准 |
| 修改策略规则 | 系统管理员在「策略管理」点「编辑草稿规则」保存草稿 → 「发布策略草稿」→ 安全管理员在“策略管理”页批准 |
| 新增/调整个人授权 | 系统管理员在「授权管理」点「发起授权申请」→ 安全管理员在「审批收件箱」批准 |
| 撤销个人授权 | 「授权管理」列表行右侧勾选「确认」→ 点「撤销」，立即生效 |
| 人员离职/停用 | 「人员与组织」找到该人员 → 勾选「确认」→ 点「停用」，其访问和会话立即失效 |
| 暂停应用接入 | 「应用接入」展开应用卡片 → 勾选「确认」→ 点「停用」；恢复时点「启用」 |
| 凭据泄露或定期更换 | 「应用接入」展开应用卡片 → 勾选「确认」→ 点「轮换凭据」→ 新凭据只显示一次，旧凭据立即失效；务必同步更新应用配置 |
| 更换签名公钥 | 「应用接入」右上角「轮换签名公钥」→ 填新签发方和新公钥 → 勾选确认 → 提交；旧公钥 60 秒后失效 |
| 收回后台动作 | 「应用接入」应用卡片“服务身份动作”标签右侧点 `×` |

### 13.2 页面提示与处理办法

| 看到的提示 | 原因和处理 |
|---|---|
| 该应用尚未发布能力清单 | 到「接入能力」发布清单（第六章）；未发布时不能保存策略/授权，应用也无法判断 |
| 该应用的能力清单未登记此动作 | 动作拼写错了，或清单里还没有这个动作。核对清单动作名称，必要时让技术同事更新清单后重新发布 |
| 条件引用了未登记的资源属性 / 取值类型与登记属性类型不符 | 条件属性名与清单中登记的不一致，或值类型不对（如布尔字段只能填 `true`/`false`）。核对清单或询问技术同事 |
| 严格模式下不能复核本人发起的申请 | 发起人和复核人必须是两个不同的人，请让另一位安全管理员来批准 |
| 相同的授权规则已存在 | 该人员已经有完全相同的授权，无需重复提交 |
| 审批已通过但执行失败：已存在相同的授权规则 | 规则冲突，先解决冲突（例如先撤销旧授权），再点页面上的「重试执行」 |
| 已有待复核的发布申请 | 上一个发布申请还没批完，请先让安全管理员处理或发起人撤回，再提交新的 |
| 等待安全管理员 | 正常提示，说明申请已提交，等安全管理员批准即可 |
| 登录未通过 / 验证码不正确 | 核对人员标识、密码和本次登录岗位是否匹配；启用多因素认证后需输入 6 位验证码，连续错误会暂时锁定 |
| 页面打不开或接口失败 | 联系部署负责人检查平台服务；应用侧接口返回原因见附录 A 错误码 |

### 13.3 安全建议

- 三个管理员账号尽量分别由真实人员使用；严格模式下不要共用或兼任。
- 建议在「多因素认证」页为管理员账号启用 TOTP 验证码。
- 恢复凭据只显示一次，请离线交给两位联系人分别保管。
- **应用凭据**和**签名私钥**不要出现在截图、聊天群、代码仓库或普通文档里。

---

## 附录 A：给技术同事的对接说明（非技术管理员可跳过）

### A.1 准备密钥与配置

应用侧生成 Ed25519 密钥（私钥留在应用服务器）：

```sh
sudo install -d -m 700 /etc/steward/keys
sudo openssl genpkey -algorithm ED25519 -out /etc/steward/keys/triad_ed25519.pem
sudo chmod 600 /etc/steward/keys/triad_ed25519.pem

# 取 32 字节原始公钥，输出 base64url（43 字符，无填充）——把它交给系统管理员登记
sudo openssl pkey -in /etc/steward/keys/triad_ed25519.pem -pubout -outform DER \
  | tail -c 32 | base64 | tr '+/' '-_' | tr -d '=\n'
echo
```

示例公钥：`3X3Xrs0K2alThWQzhhPWyHWYtdnt8Oq7kaotj7o3Uzg`。Steward 侧建议配置（命名按现有 `steward/steward/config.py` 的 `STEWARD_TRIAD_*` 约定）：

```ini
# /etc/steward/triad.env（权限 600，由部署层注入）
STEWARD_TRIAD_ENDPOINT=https://triad.example.com
STEWARD_TRIAD_APPLICATION_ID=steward
STEWARD_TRIAD_ISSUER=steward-backend
STEWARD_TRIAD_CREDENTIAL=<第 5.2 步一次性复制的应用凭据>
STEWARD_TRIAD_SIGNING_KEY_FILE=/etc/steward/keys/triad_ed25519.pem
STEWARD_TRIAD_SSO_REDIRECT_URI=https://steward.example.com/api/auth/triad/callback
```

### A.2 身份断言与请求头

每次调用 `/v1/*` 携带：

- `Authorization: Bearer <应用凭据>`
- `X-Triad-Identity: <payload>.<signature>`（人员断言；`service-check` 不需要）

`payload` 是 `{"iss","aud","sub","iat","exp"}` 的无填充 base64url（`iss`=签发方，`aud`=应用标识，`sub`=已绑定的外部主体，`iat` 不晚于当前时间，`exp-iat ≤ 60` 秒）；`signature` 是对编码后 ASCII 的 Ed25519 签名（无填充 base64url）。

```python
# 示例：triad_identity.py
import base64, json, time
from cryptography.hazmat.primitives import serialization

def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

def load_signing_key(pem_path: str):
    with open(pem_path, "rb") as handle:
        return serialization.load_pem_private_key(handle.read(), password=None)

def triad_assertion(private_key, issuer: str, app_id: str, subject: str, ttl: int = 60) -> str:
    now = int(time.time())
    payload = json.dumps(
        {"iss": issuer, "aud": app_id, "sub": subject, "iat": now, "exp": now + ttl},
        separators=(",", ":"),
    ).encode("utf-8")
    encoded = _b64url(payload)
    signature = private_key.sign(encoded.encode("ascii"))
    return f"{encoded}.{_b64url(signature)}"
```

接入统一登录后，Steward 工作区入口在用户登录回调时调用 `POST /v1/apps/steward/sso/exchange`，把本地用户与返回的 `subject`（`sso:<person_id>`）对应保存，后续断言使用这个 `subject`；不再需要预先登记 `usr_...` 绑定。如果现有入口（`steward/steward/agent/api/routes/workspaces.py` 列表/详情，以及 `steward/steward/platform/state_background_jobs.py` 后台领取）在过渡期仍从当前登录用户取出 `usr_<32 hex>` 作为 `sub`，才需要继续手工绑定平台人员。

### A.3 接口与典型调用

- `POST /v1/decisions/check`：单项判断。请求体 `{"action":"workspace.read","resource":{...}}`，`resource` 必须恰好包含清单为该动作声明的 5 个属性（`id`、`organization_id`、`owner_subject`、`active_member`、`active`）。返回 `allowed`、`reason`（`allowed` / `explicit_deny` / `no_matching_allow` / `account_inactive` / `inactive_resource`）、`decision_id`、`policy_release`、`authorization_version`。
- `POST /v1/decisions/batch`：一次判定最多 100 项，同一快照，逐项返回 `decision_id`；用于列表候选判定。
- `POST /v1/decisions/filter`：请求 `{"action":"workspace.read"}`；返回 `filter`（`subject`/`allow`/`deny`）与 `execution`：
  - `pushdown`：所有条件都能由应用查询直接执行（`execution.pushdown` 给出完整条件）；
  - `partial`：用 `execution.pushdown.allow`（可能为 `null`）与 `pushdown.deny` 收窄候选，其余候选用 `batch` 判定；
  - `candidate`：全部用 `batch` 对候选资源判定。
  无论哪种模式，授权过滤必须在分页与计数前完成；无法判定时拒绝请求。
- `GET /v1/apps/steward/menu`：返回当前人员可见菜单树、`menu_version`、`capability_version`。
- `GET /v1/apps/steward/capability`：返回生效清单与版本；未发布返回 `409 capability_not_published`。
- `POST /v1/decisions/service-check`：服务身份判断（无人员主体，动作需在“授予服务身份动作”中授权）。
- 统一登录：跳转 `/console/sso/authorize?application_id=steward&redirect_uri=...&state=...`；未登录用户先进入 `/login` 输入人员标识和口令（首次登录需先修改初始口令），完成后原路返回授权页并自动回跳应用；平台回跳 `code` 后，后端调用 `POST /v1/apps/steward/sso/exchange`（请求体 `{"code","redirect_uri"}`）换取 `subject`、`person_id`、`username`、`organization_id`，平台自动绑定 `sso:<person_id>`；应用后续断言使用返回的 `subject`。
- 受管操作：`POST /v1/operations` 提交（`action`/`target`/`idempotency_key`/`summary`/`reason`）→ 安全管理员在控制台批准 → `POST /v1/operations/{id}/claim` 核销 → 业务提交后 `POST /v1/operations/{id}/receipt` 回传（幂等）。

**清单 JSON 示例（可直接粘贴到接入能力的「JSON」模式）**：

```json
{
  "actions": [
    {
      "id": "workspace.read",
      "resource_type": "workspace",
      "pushdown": {
        "attributes": ["id", "owner_subject", "active_member", "active"],
        "ops": ["eq", "in", "eq_subject"]
      }
    },
    {
      "id": "workspace.write",
      "resource_type": "workspace",
      "pushdown": {
        "attributes": ["id", "owner_subject", "active_member", "active"],
        "ops": ["eq", "in", "eq_subject"]
      }
    }
  ],
  "resource_types": [
    {
      "id": "workspace",
      "attributes": [
        { "name": "id", "type": "string", "source": "state", "nullable": false },
        { "name": "organization_id", "type": "uuid", "source": "state", "nullable": true },
        { "name": "owner_subject", "type": "string", "source": "state", "nullable": false },
        { "name": "active_member", "type": "boolean", "source": "state", "nullable": false },
        { "name": "active", "type": "boolean", "source": "state", "nullable": false }
      ]
    }
  ],
  "menu_targets": [
    { "page": "/sessions" },
    { "page": "/knowledge" },
    { "page": "/workflows" },
    { "page": "/market" },
    { "page": "/admin/users" },
    { "page": "/admin/audit" },
    { "page": "/admin/governance" }
  ],
  "menu_items": [
    { "id": "steward-sessions", "label": "会话与工作区", "page": "/sessions", "position": 10 },
    { "id": "steward-knowledge", "label": "知识库", "page": "/knowledge", "position": 20 },
    { "id": "steward-workflows", "label": "工作流", "page": "/workflows", "position": 30 },
    { "id": "steward-market", "label": "能力市场", "page": "/market", "position": 40 },
    { "id": "steward-admin-users", "label": "用户管理", "page": "/admin/users", "position": 50 }
  ]
}
```

**清单 `pushdown` 的说明**：它是可选性能提示，不再限制规则/授权能否保存。应用未声明或查询无法执行的条件，平台会通过 `partial`/`candidate` 模式让应用用 `batch` 评估候选资源，因此应用只需保证能读取已声明的资源属性事实，并在列表查询中执行分页前的授权过滤。

### A.4 清单字段速查

| 字段 | 含义 |
|---|---|
| `actions[].id` | 动作标识（如 `workspace.read`） |
| `actions[].resource_type` | 该动作对应的资源类型 |
| `actions[].pushdown`（可选） | 列表查询原生可执行的属性与比较方式（`eq`/`in`/`eq_subject`） |
| `resource_types[].attributes[]` | 属性名、类型（`string`/`uuid`/`boolean`/`integer`）、来源、是否可空 |
| `menu_targets[].page` | 菜单可指向的页面 |
| `menu_items[]` | 应用登记的菜单项（`id`/`label`/`page`/`position`/`parent_id`/`visible_to`） |

条件表达式为合取（AND）：`{"all":[{"op":"eq","attribute":"id","value":"ws-1"}]}`；`op` 支持 `eq`、`in`、`eq_subject`。规则/授权/策略条件只能引用清单声明的属性和匹配类型。

### A.5 常见接口错误码

| HTTP / code | 含义 | 处理 |
|---|---|---|
| `401 identity_invalid` | 凭据错误/停用，或断言签名、issuer、aud、时间、`sub` 绑定无效 | 核对凭据/公钥/签发方，校准时钟，确认主体已绑定且人员启用 |
| `403 approval_forbidden` | 服务动作未授予、应用或操作权限不匹配 | 检查“服务身份动作”授权与请求应用 |
| `409 approval_conflict` | 操作状态已变化、幂等键参数冲突、回执不一致等 | 按最新状态重试或重新发起 |
| `409 capability_not_published` | 应用尚未发布能力清单 | 在「接入能力」发布清单（v1+） |
| `422 unsupported_action` | 动作未在已发布清单登记 | 补登记动作并发布新版本 |
| `422 invalid_resource_facts` | 资源事实缺少/多出属性或类型不符 | 按清单 `resource_types` 构造事实（示例 5 个属性） |
| `422 batch_too_large` | 批量超过 100 项 | 拆分批次；空批次返回 `invalid_resource_facts` |
| `422 invalid_code`（SSO exchange） | 授权码无效/已用/过期/回调地址不匹配 | 重新登录，核对回调地址 |
| `503 decision_unavailable` / `sso_unavailable` | 判定或审计存储不可用 | fail-closed：拒绝访问并退避重试，不要绕过平台放行 |

### A.6 参考位置

- 接口契约：[`openapi.yaml`](../openapi.yaml)
- 平台说明：[`README.md`](../README.md)；部署：[`DEPLOY.md`](../DEPLOY.md)
- Steward 工作区入口：`steward/steward/agent/api/routes/workspaces.py`
- Steward 后台工作区领取：`steward/steward/platform/state_background_jobs.py`
- Steward 用户 ID 规则：`steward/steward/shared/user_id.py`（`usr_<32 位小写十六进制>`）
- Steward 前端路由（菜单目标来源）：`steward/webui/src/router/index.js`
- Steward 配置定义：`steward/steward/config.py`（`Settings`）
