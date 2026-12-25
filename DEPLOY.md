# 三员权限管理平台部署指南

本文给出一个从零开始、尽量简单的部署流程。适合单机内网部署；生产环境建议再按本文末尾的检查清单加固。双实例、nginx 上游与故障演练等高级拓扑见 `deploy/README.md`。

---

## 1. 准备条件

| 项目 | 要求 |
|---|---|
| 操作系统 | Linux x86_64 |
| 数据库 | PostgreSQL 16（独立实例或本机） |
| 程序 | `triad-governance` 二进制及 `migrations/` |
| 反向代理 | 建议 nginx，负责 HTTPS |
| 客户端 | `pg_dump`、`pg_restore`（备份恢复用） |
| 浏览器 | 支持现代 Cookie 与表单的浏览器 |

程序不依赖外部网络，初始化后不需要访问互联网。

---

## 2. 安装程序

将发布包解压到 `/opt/triad`，并创建命令链接：

```sh
sudo mkdir -p /opt/triad
sudo cp -r triad-governance-*/* /opt/triad/
sudo chmod +x /opt/triad/bin/triad-governance
sudo ln -sf /opt/triad/bin/triad-governance /usr/local/bin/triad-governance
```

检查：

```sh
triad-governance --help
```

发布包目录包含：`bin/triad-governance`、`migrations/`、`docs/`、`backup.sh`、`restore.sh`、`MANIFEST.txt`、`SHA256SUMS`。

---

## 3. 创建数据库

用 PostgreSQL 管理员登录：

```sh
sudo -u postgres psql
```

创建数据库账号和库（请替换密码）：

```sql
CREATE ROLE triad LOGIN PASSWORD '请替换为强密码';
CREATE DATABASE triad OWNER triad;
\q
```

说明：

- 简单部署可以让 `triad` 同时作为迁移账号和运行账号。
- 生产环境建议拆分：迁移账号负责建表/升级，运行账号只保留运行所需权限。`/readyz` 会检查运行账号权限。

---

## 4. 配置环境变量

创建配置文件：

```sh
sudo mkdir -p /etc/triad
sudo tee /etc/triad/triad.env >/dev/null <<'EOF'
TRIAD_DATABASE_URL=postgresql://triad:请替换密码@127.0.0.1:5432/triad
TRIAD_HTTP_ADDR=127.0.0.1:8080
TRIAD_CONSOLE_ORIGIN=https://triad.example.com
TRIAD_CONSOLE_SETUP_TOKEN=请替换为一次性初始化凭据
TRIAD_TOTP_KEY=请替换为32字节base64url密钥
EOF
sudo chmod 600 /etc/triad/triad.env
```

生成两个随机值：

```sh
# 一次性初始化凭据（32–256 字符）
openssl rand -hex 32

# TOTP 加密密钥（32 字节 base64url）
openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n'
```

### 四个关键变量

| 变量 | 说明 |
|---|---|
| `TRIAD_DATABASE_URL` | PostgreSQL 连接串 |
| `TRIAD_HTTP_ADDR` | 服务监听地址；建议只监听 `127.0.0.1`，由 nginx 对外 |
| `TRIAD_CONSOLE_ORIGIN` | 浏览器实际访问的完整来源，必须与地址栏完全一致 |
| `TRIAD_CONSOLE_SETUP_TOKEN` | 首次初始化一次性凭据；初始化完成后可删除 |
| `TRIAD_TOTP_KEY` | 加密 MFA 密钥；**必须长期保持不变** |

> `TRIAD_CONSOLE_ORIGIN` 示例：  
> `https://triad.example.com` 可以，`https://triad.example.com/` 不可以；  
> 开发环回可用 `http://127.0.0.1:8080`。

---

## 5. 执行迁移

```sh
export TRIAD_DATABASE_URL='postgresql://triad:请替换密码@127.0.0.1:5432/triad'
triad-governance migrate
```

看到命令正常退出即可。迁移只需要在首次安装和升级时执行。

---

## 6. 启动服务

### 临时前台启动（先验证）

```sh
set -a
. /etc/triad/triad.env
set +a
triad-governance serve
```

看到类似输出：

```text
triad-governance listening on 127.0.0.1:8080
```

### 使用 systemd（推荐）

```sh
sudo tee /etc/systemd/system/triad-governance.service >/dev/null <<'EOF'
[Unit]
Description=Triad governance platform
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=triad
Group=triad
EnvironmentFile=/etc/triad/triad.env
ExecStart=/opt/triad/bin/triad-governance serve
Restart=always
RestartSec=2
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now triad-governance
```

如果系统没有 `triad` 用户，先创建：

```sh
sudo useradd --system --home /nonexistent --shell /usr/sbin/nologin triad
```

查看状态和日志：

```sh
sudo systemctl status triad-governance
sudo journalctl -u triad-governance -f
```

---

## 7. 首次初始化

浏览器打开：

```text
https://triad.example.com/console
```

首次访问会跳到初始化页。填写：

1. 集团名称
2. 治理模式（严格/宽松）
3. 系统管理员、安全管理员、审计管理员及密码
4. 两名恢复联系人

初始化成功后：

- 页面会**一次性显示两名恢复联系人的恢复凭据**；
- 请立即离线保存，系统只保存摘要；
- 初始化完成后可以从环境文件中删除 `TRIAD_CONSOLE_SETUP_TOKEN`。

---

## 8. 配置 nginx 与 HTTPS

最小单实例配置：

```nginx
server {
    listen 443 ssl http2;
    server_name triad.example.com;

    ssl_certificate     /etc/nginx/tls/fullchain.pem;
    ssl_certificate_key /etc/nginx/tls/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_read_timeout 10s;
    }
}
```

检查并重载：

```sh
sudo nginx -t
sudo systemctl reload nginx
```

注意：

- `TRIAD_CONSOLE_ORIGIN` 必须等于 `https://triad.example.com`；
- 控制台使用 `Secure` Cookie，正式环境必须 HTTPS；
- 不建议把 8080 端口直接暴露到内网以外。

---

## 9. 日常检查

```sh
# 进程存活
curl -f https://triad.example.com/livez

# 已初始化且数据库权限正常
curl -f https://triad.example.com/readyz

# 指标
curl https://triad.example.com/metrics
```

`/readyz` 返回非 2xx 时，不要继续放流量，先检查：

- 是否执行过 `migrate`
- 是否完成首次初始化
- 运行数据库账号权限是否完整

---

## 10. 备份与恢复

### 备份

需要 `pg_dump` 在 `PATH` 中：

```sh
export TRIAD_DATABASE_URL='postgresql://triad:请替换密码@127.0.0.1:5432/triad'
triad-governance backup /backup/triad
```

生成：

- `triad-<时间>.dump`
- `triad-<时间>.digest.json`

备份与审计摘要使用同一个数据库快照，不会因为备份期间有写入而错位。

### 恢复

```sh
export TRIAD_DATABASE_URL='postgresql://triad:请替换密码@127.0.0.1:5432/triad'
sh /opt/triad/restore.sh /backup/triad/triad-xxx.dump /backup/triad/triad-xxx.digest.json
```

恢复脚本会校验审计摘要；不一致会直接失败。

---

## 11. 升级与回滚

### 升级

```sh
# 0. 载入环境（备份和迁移都需要数据库连接）
set -a; . /etc/triad/triad.env; set +a

# 1. 备份
triad-governance backup /backup/triad

# 2. 停止服务
sudo systemctl stop triad-governance

# 3. 替换二进制和 migrations
sudo cp -r 新版本/* /opt/triad/

# 4. 迁移
set -a; . /etc/triad/triad.env; set +a
triad-governance migrate

# 5. 启动
sudo systemctl start triad-governance

# 6. 验证
curl -f https://triad.example.com/readyz
```

### 回滚

1. 停止服务；
2. 用备份恢复数据库；
3. 换回旧版二进制；
4. 启动并检查 `/readyz` 和登录。

---

## 12. 常见问题

| 现象 | 原因 | 处理 |
|---|---|---|
| 启动报 `TRIAD_TOTP_KEY is required for serve` | 未配置 TOTP 加密密钥 | 生成 32 字节 base64url 密钥并写入环境文件 |
| 启动报 `TRIAD_CONSOLE_ORIGIN must be ...` | 来源格式不对 | 使用完整来源，不带末尾 `/` |
| `/console/setup` 返回 503 | 初始化入口未配置 | 设置长度 32–256 的 `TRIAD_CONSOLE_SETUP_TOKEN` |
| 登录后立即被踢回登录页 | Cookie 未生效 | 确认使用 HTTPS，且来源与配置完全一致 |
| `/readyz` 返回 503 | 未初始化或数据库权限不足 | 执行 `migrate`、完成初始化，按 README 检查运行账号权限 |
| MFA 验证码总是不对 | 服务器时间不同步 | 启用 NTP/chrony，校准时间 |
| 备份报 `pg_dump: command not found` | 未安装 PostgreSQL 客户端 | 安装 `postgresql-client` |
| 恢复后审计摘要不一致 | 备份/恢复不完整 | 重新执行备份和恢复，检查 dump 文件完整性 |

---

## 13. 上线前检查清单

- [ ] PostgreSQL 已独立备份，数据库端口不对公网开放
- [ ] `TRIAD_CONSOLE_ORIGIN` 与实际 HTTPS 地址完全一致
- [ ] `TRIAD_TOTP_KEY` 已生成并安全保存，且不会随意更换
- [ ] `TRIAD_CONSOLE_SETUP_TOKEN` 初始化后已删除
- [ ] 已执行 `migrate`
- [ ] 三员账号使用不同人员
- [ ] 两名恢复联系人凭据已离线保存
- [ ] `/livez`、`/readyz` 正常
- [ ] nginx 已启用 HTTPS，8080 未直接暴露
- [ ] 已配置每日备份与备份保留策略
- [ ] 已接入 `/metrics` 监控与告警
- [ ] 已验证一次登录、授权、复核、审计导出和备份恢复

---

## 14. Docker Compose 部署（可选）

仓库已提供：

- `Dockerfile`
- `docker-compose.yml`
- `.dockerignore`
- `.env.example`

适用于已经安装 Docker Engine 与 Docker Compose v2 的 Linux 主机。镜像构建阶段需要拉取 `rust:1-bookworm` 和 Cargo 依赖；运行阶段只需要 `postgres:16.9` 和刚构建的应用镜像。

### 14.1 准备环境文件

```sh
cp .env.example .env
```

编辑 `.env`，至少替换以下值：

```sh
POSTGRES_PASSWORD=换成字母数字组成的强密码
TRIAD_TOTP_KEY=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
TRIAD_CONSOLE_SETUP_TOKEN=$(openssl rand -hex 32)
TRIAD_CONSOLE_ORIGIN=http://localhost:8080
```

说明：

- `TRIAD_TOTP_KEY` 必须长期保持不变，不要在每次启动时重新生成。
- `TRIAD_CONSOLE_SETUP_TOKEN` 只用于首次初始化，初始化完成后可以从 `.env` 删除并将该变量置空。
- 如果通过域名访问，将 `TRIAD_CONSOLE_ORIGIN` 改为浏览器实际地址，例如 `https://triad.example.com`。
- `POSTGRES_PASSWORD` 建议先用字母数字，避免 URL 保留字符；如必须使用特殊字符，请进行 URL 编码。

### 14.2 启动

```sh
docker compose up -d --build
docker compose ps
docker compose logs -f app
```

默认行为：

- PostgreSQL 数据保存在 Docker 命名卷 `pgdata`；
- 应用启动时先执行 `triad-governance migrate`，再启动 `serve`；
- 应用端口仅绑定 `127.0.0.1:8080`，不会直接暴露到外网；
- 备份文件保存在命名卷 `backup_data`；
- 健康检查访问 `GET /livez`。

浏览器访问：

```text
http://localhost:8080/console
```

完成后按前文第 7 节使用 `TRIAD_CONSOLE_SETUP_TOKEN` 初始化。

### 14.3 使用 nginx/Caddy 提供 HTTPS

推荐在宿主机或独立反向代理容器终止 TLS，再转发到 `127.0.0.1:8080`。此时：

```sh
TRIAD_CONSOLE_ORIGIN=https://triad.example.com
```

示例 nginx：

```nginx
server {
    listen 443 ssl http2;
    server_name triad.example.com;

    ssl_certificate     /etc/nginx/tls/fullchain.pem;
    ssl_certificate_key /etc/nginx/tls/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

修改 `.env` 后重新创建应用容器：

```sh
docker compose up -d app
```

### 14.4 备份与恢复

备份：

```sh
docker compose exec app triad-governance backup /backup
```

查看生成的文件：

```sh
docker compose exec app ls -l /backup
```

把备份复制到宿主机：

```sh
mkdir -p ./backups
docker compose cp app:/backup/triad-<时间>.dump ./backups/
docker compose cp app:/backup/triad-<时间>.digest.json ./backups/
```

恢复（建议先停止应用）：

```sh
docker compose cp ./backups/triad-<时间>.dump app:/backup/
docker compose cp ./backups/triad-<时间>.digest.json app:/backup/
docker compose stop app
docker compose run --rm app triad-restore /backup/triad-<时间>.dump /backup/triad-<时间>.digest.json
docker compose start app
```

### 14.5 升级

```sh
# 先备份
docker compose exec app triad-governance backup /backup

# 重新构建并替换应用
docker compose build app
docker compose up -d app

# 验证
curl -f http://127.0.0.1:8080/readyz
docker compose logs --tail=50 app
```

`docker compose up` 会重新执行 `migrate`。如果有多个应用副本，建议把 `migrate` 拆成一次性任务，只保留一个实例执行迁移。

### 14.6 停止与清理

```sh
# 停止并删除容器，保留数据库和备份卷
docker compose down

# 停止并删除容器以及所有数据卷（会删除数据库数据，慎用）
docker compose down -v
```

### 14.7 离线交付镜像

在可联网的构建机执行：

```sh
docker compose build app
docker save triad-governance:local | gzip > triad-governance-image.tar.gz
```

复制到内网主机后：

```sh
docker load < triad-governance-image.tar.gz
docker compose up -d --no-build
```

内网主机仍需提前准备 `postgres:16.9` 镜像。

### 14.8 Docker 部署注意

- 不要提交 `.env`，仓库已忽略该文件。
- 不要执行 `docker compose down -v`，除非确认要删除数据库。
- 修改 `POSTGRES_PASSWORD` 不会自动更新已有数据库卷中的密码；需要同时在 PostgreSQL 内修改角色密码，或使用新卷。
- 应用容器内使用 `postgres` 用户运行，并包含 `pg_dump`/`pg_restore`，便于在同版本数据库上备份恢复。
- 镜像基于 `postgres:16.9`，备份工具与数据库大版本一致。
