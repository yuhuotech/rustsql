---
description: RustSQL 项目级操作与运维规范（含 JumpServer 堡垒机 SSH 连接与复用令牌使用约定）
---

# RustSQL 项目规范

## JumpServer 堡垒机 SSH 连接与令牌复用规范

通过自动化脚本经 JumpServer（KoKo）连接远程服务器时，必须遵守以下规则，避免触发令牌提前失效、误触认证风控或中断生产变更：

1. **使用独立 PTY 会话**：
   - 脚本化连接必须建立独立会话与控制终端（如 Python `pty.fork()` 或 `expect`），禁止直接使用未脱离控制终端的 `pty.openpty()`，以免 `ssh` 将密码提示输出到外层终端导致卡死。

2. **强制安全 SSH 认证参数，禁止误填密码**：
   - 必须传入 `-o NumberOfPasswordPrompts=1`、`-o PubkeyAuthentication=no`、`-o PreferredAuthentications=password,keyboard-interactive`。
   - 仅在明确匹配到 `password:` 提示符后短暂等待（约 `0.2s`）再写入密码，严禁在超时或回退分支中将后续业务命令写入二次密码提示符，防止连续认证失败触发风控。

3. **必须优雅退出，严禁强杀活跃会话**：
   - 每次会话结束前必须等远端命令执行完成，发送 `exit\n` 并等待远端返回 `logout` / `closed`，最后用 `os.waitpid` 回收子进程。
   - 严禁在远端命令尚未结束时直接 `os.kill(pid, SIGTERM)` 或粗暴关闭 PTY fd，避免 KoKo 侧残留未释放会话导致复用令牌重连报 `Permission denied`。

4. **长耗时生产操作禁止绑定前台 SSH 会话**：
   - 涉及停启服务、二进制升级（如 `rustsql-upgrade`）、大库 `check-db` 或全量备份等可能超过 60 秒的操作，必须在远端通过 `nohup` / `setsid`（或 `tmux`）脱离当前 SSH 会话并将输出重定向到日志文件，再按需轮询状态；禁止依赖单条前台交互 SSH 等待，防止超时断连打断服务停止与启动的切换窗口。

5. **单会话合并与可靠结束标记**：
   - 多步检查或变更尽量编码为远端临时脚本在单次会话内执行（执行完立即清理临时脚本），结束标记使用拆分拼接输出（如 `echo "DONE_""MARKER=$?"`），避免命令回显造成提前误匹配。
   - 对用户已开启复用的连接令牌，在有效期内可直接复用，无需频繁重新索要；仅在确认过期或明确失败时再提示更新。

6. **零敏感信息落盘**：
   - 严禁将任何堡垒机地址、内网 IP、连接令牌、密码、密钥或 `.env` 内容写入代码仓库文件、临时脚本或提交历史。
