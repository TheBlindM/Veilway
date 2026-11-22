# Triage Labels

保留五个 canonical triage roles 的默认映射。

| Skill role | Local tracker label | Meaning |
| --- | --- | --- |
| `needs-triage` | `needs-triage` | 等待维护者评估 |
| `needs-info` | `needs-info` | 等待补充信息 |
| `ready-for-agent` | `ready-for-agent` | 已充分定义，可在阻塞条件满足后由 Agent 领取 |
| `ready-for-human` | `ready-for-human` | 需要人工实施 |
| `wontfix` | `wontfix` | 不予处理 |

角色记录在本地票据的 `Status` 中。to-tickets 生成并经批准的票直接进入 `ready-for-agent`，不再 triage。

`draft`、`claimed`、`completed` 等本地生命周期状态见 [issue-tracker.md](issue-tracker.md)，不改变上述五个角色映射。
