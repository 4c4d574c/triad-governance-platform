# 参考部署

两台实例加一个内网入口，实例无状态，共用一套 PostgreSQL 与同一份迁移。

| 组件 | 说明 |
| --- | --- |
| 实例 | `triad-governance serve`，由 systemd 托管，见 `triad-governance.service`；两台分别监听 `127.0.0.1:18763` 与 `127.0.0.1:18764` |
| 入口 | `nginx.conf`：被动健康检查（`max_fails`/`fail_timeout`），失败请求在另一实例重试一次 |
| 数据库 | 独立 PostgreSQL，运行时账号与迁移账号分离，权限见项目 README |

## 健康检查

- `/livez`：进程存活。
- `/readyz`：已初始化且运行时账号具备所需表权限；任一实例未就绪时应从入口摘除。
- `/metrics`：Prometheus 文本指标（请求总数、5xx、在途）；示例告警规则见 `deploy/prometheus-alerts.yml`。

## 升级与回滚

1. 备份：`scripts/backup.sh <目录>`，记录审计摘要。
2. 逐台停止实例，执行迁移（`triad-governance migrate`），再启动新版。
3. 升级后核对：`triad-governance audit-digest` 与备份时记录的摘要一致；`/readyz` 通过。
4. 回滚：停止实例，用备份恢复数据库（`scripts/restore.sh`），再启动旧版二进制。

## 故障演练

```sh
DATABASE_URL=... target/release/triad-bench --rate 200 --duration 20 --steps 2 --instances 2 --kill-after 10
```

演练覆盖单实例终止后的切换窗口与全部实例停止时的关闭行为；生产入口仍需按客户环境做一次真实演练。
