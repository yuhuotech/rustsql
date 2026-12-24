# RustSQL COS 不停机全量备份与恢复脚本

本目录保存生产环境使用的腾讯云 COS 每日不停机全量备份与一键恢复脚本（含 `.security/security.db` 安全治理目录的在线一致性快照与恢复校验）。

## 文件说明

- `cos_tool.py`：零第三方依赖的腾讯云 COS XML API V5 客户端（支持分片并发上传、断点校验、列表、下载与自动脱敏报错）。
- `backup.sh`：不停机低优先级在线全量备份脚本（`ionice -c 3 nice -n 19` + SQLite Online Backup API 逐库快照 `main.db` 与 `.security/security.db`、`PRAGMA quick_check`、`zstd` 压缩、SHA256 + `manifest.json`、COS 上传及默认 7 天滚动清理）。
- `restore.sh`：COS 备份列表查看与一键恢复校验脚本（整包 + 逐库 + `.security/security.db` SHA256 与 `quick_check` 校验、防覆盖运行中 RustSQL 数据目录保护、`0700`/`0600` 安全目录权限还原、原子目录切换）。
- `cos.env.example`：COS 环境变量配置模板（**严禁将真实 `cos.env` 提交进仓库**）。
- `systemd/rustsql-backup.{service,timer}`：每日凌晨 `03:30` 自动执行的 systemd 定时单元。

## 生产服务器部署步骤

```bash
# 1. 安装脚本与便捷命令软链
sudo install -d -m 755 /opt/rustsql /etc/rustsql
sudo install -m 755 scripts/backup/cos_tool.py /opt/rustsql/cos_tool.py
sudo install -m 755 scripts/backup/backup.sh   /opt/rustsql/backup.sh
sudo install -m 755 scripts/backup/restore.sh  /opt/rustsql/restore.sh
sudo ln -sf /opt/rustsql/backup.sh  /usr/local/bin/rustsql-backup
sudo ln -sf /opt/rustsql/restore.sh /usr/local/bin/rustsql-restore

# 2. 配置 COS 凭据（若机器上尚未配置）
sudo cp scripts/backup/cos.env.example /etc/rustsql/cos.env
sudo chmod 600 /etc/rustsql/cos.env
# 编辑 /etc/rustsql/cos.env 填入真实的 COS_HOST / COS_SECRET_ID / COS_SECRET_KEY

# 3. 启用每日 03:30 自动定时备份
sudo install -m 644 scripts/backup/systemd/rustsql-backup.service /etc/systemd/system/
sudo install -m 644 scripts/backup/systemd/rustsql-backup.timer   /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now rustsql-backup.timer
```

## 常用运维命令

```bash
# 手动触发一次在线全量备份（不停服）
sudo rustsql-backup

# 仅做本地在线快照、quick_check 与打包校验（不上传 COS）
sudo rustsql-backup --dry-run

# 查看 COS 上全部可用备份
sudo rustsql-restore --list

# 恢复最新备份到全新验证目录（零影响生产）
sudo rustsql-restore --target-dir /data/rustsql-verify/data --owner rustsql:rustsql

# 停服后覆盖恢复指定日期备份到生产目录
sudo systemctl stop rustsql
sudo rustsql-restore --backup rustsql-full-20261224-033000 --target-dir /data/rustsql/data --owner rustsql:rustsql --force
sudo systemctl start rustsql
```
