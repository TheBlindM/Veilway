# ADR-0015：工作区成员与 Agent 操作授权分别决定

日期：2026-10-14。状态：Accepted；具体首版范围和验证见 [实现记录](../63-workspace-sharing-implementation.md)。依据：[共享工作区方案](../62-multi-user-workspace-sharing-design.md)、[WeKnora 源码调研](../61-weknora-sharing-research.md)。

多人协作首先复用现有 Workspace 及其资源归属，以独立 User/Member/Invitation 表达共享关系；不为同一工作区新增跨工作区 Organization 层。只读/可编辑是成员权限上限，资源创建者身份不能绕过角色降级。设备归属用户与批准人分开；实际 Agent 操作还受用户应用授予、设备范围和现有 Capability/应用策略约束。

此边界比直接将编辑者升级为现有 platform-admin 更复杂，但避免把配置编辑、秘密披露与任意 SSH 执行合并成一个权限。更换既有凭证的发送目标必须在实际发送前独立确认，单纯禁止“查看明文”或暂停 Agent 调用不足以保护该凭证。跨工作区分享具体资源留给后续明确需求，届时仍保留来源归属并计算授权交集。

首版采用保守的敏感配置边界：Editor 可以创建使用自己封存材料的草稿、维护未引用且当前材料归属自己的凭证，以及修改应用名称与说明。所有已有连接的敏感修改和检测由 Owner 操作，暂不提供 Editor 提案审批流程。材料归属随 Owner 旋转更新，与不可变创建者记录分开；元数据和删除均在一致锁序的事务中复核权限。
