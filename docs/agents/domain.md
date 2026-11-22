# Domain Docs

本仓库采用 single-context 布局：根目录 `CONTEXT.md` 定义领域语言，`docs/adr/` 记录架构决策；不新增 `CONTEXT-MAP.md` 或按 crate 复制领域词汇。

## Before exploring

- 工程探索前读取根 `CONTEXT.md`，以及与工作相关的 ADR。
- 如文档不存在，静默继续；仅在真实领域概念或决策需要记录时创建，不为满足目录形式而添加空文件。
- 规格和任务也属于上下文：先读取对应票、feature 的 spec 入口及权威正文，再看相关实现。

## Vocabulary

沿用 `CONTEXT.md` 的概念名称，区分用户、设备身份、Agent Session、Agent Runtime Session、MCP Session 和连接会话。

新增或改变领域概念时，检查是否已有不同含义的同名词。需要的新词及其边界随实际设计记录，不把内部实现名直接当作产品术语。

## ADR conflicts

当计划或实现与既有 ADR 冲突时，明确引用冲突的决策和调整依据，不能静默覆盖。用户已经授权的架构变更可记录替代决策；仍保留有效的产品语义和无关决策。

标明文档是计划、已接受决策还是已实现事实。过时的实现说明随替换更新、删除或明确标记历史版本，不能继续作为当前产品承诺。
