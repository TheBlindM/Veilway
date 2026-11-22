# Issue tracker: Local Markdown

本仓库使用本地 Markdown 跟踪规格与任务，不自动向 GitHub 或其他远程 tracker 发布。

## Conventions

- 每个 feature 一个目录：`.scratch/<feature-slug>/`。
- Spec 入口是 `.scratch/<feature-slug>/spec.md`。规格正文可存于仓库 docs；此时入口必须明确链接权威正文，消费者继续读取它，不维护第二份独立正文。
- 每个实施 ticket 单独存于 `.scratch/<feature-slug>/issues/<NN>-<slug>.md`，从 `01` 开始，按依赖顺序编号；不能将所有 tickets 合为一个 issue 文件。
- 每票在顶部附近保留 `What to build`、`Blocked by`、`Status` 和可验证的验收条件。
- `Blocked by` 列出直接阻塞的本地 ticket 链接；无阻塞时写 `None — can start immediately`。
- 角色标签见 [triage-labels.md](triage-labels.md)。评论与后续讨论追加到对应票的 `## Comments`。
- `.scratch/` 按当前仓库约定被 Git 忽略，本地发布不意味着已提交 Git。

## Publish and fetch

当技能要求发布到 tracker 时，在上述本地位置写文件；不调用 GitHub issue 创建接口。

未批准的规格或拆分放在 `drafts/`，状态为 `draft`。经批准的实施票发布到 `issues/` 并标为 `ready-for-agent`，不重复 triage。消费者读取票据正文、规格入口及其权威正文、相关 ADR 和 blocker 的结果。

## Blocking and execution

- `ready-for-agent` 表示票据已充分定义，不表示其 blockers 已完成。
- 实施 frontier 是所有 blocker 均已 `completed`、且尚未领取的 `ready-for-agent` tickets；无 blocker 的票可首先领取。
- 领取后记录 `claimed`，完成且验收有证据后记录 `completed`；`draft`、`claimed`、`completed` 是本地生命周期状态，不是额外的 triage 角色。
- 每票按实现流程独立开展。发布计划不自动领取任务、启动实现、创建聊天或发布版本。

## Wayfinding operations

如使用 wayfinder，map 为 `.scratch/<effort>/map.md`，decision tickets 每票一个文件，保留 `Type`、`Status` 和 `Blocked by`。其 `claimed/resolved` 决策生命周期与实施票的完成状态分开；解决后把答案及链接写回 map。已有可实施规格不必重新进入 wayfinding。
