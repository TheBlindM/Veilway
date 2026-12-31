//! Folder bindings are references. Resolve the exact template versions in the sidecar
//! for both the editor and the session, without copying rules into every application.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use veilway_domain::{ApplicationGroupId, DomainError};
use veilway_persistence::group_guards::GroupGuardEntry;

use crate::{
    ApprovalPrincipal, ApprovalStore, ExperimentalApprovalConfig, GuardPolicy, PermissionRules,
    PermissionTemplate, SshGuardPolicy, TemplateBinding, groups_for_family,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupGuardConfig {
    pub owner: ApprovalPrincipal,
    pub templates: BTreeMap<String, TemplateBinding>,
    pub auto_ssh: Option<GuardPolicy>,
}

impl GroupGuardConfig {
    pub fn read(
        group: &GroupGuardEntry,
        owner: &ApprovalPrincipal,
    ) -> Result<Option<Self>, DomainError> {
        let Some(value) = &group.config else {
            return Ok(None);
        };
        let config: Self = serde_json::from_value(value.clone())
            .map_err(|_| DomainError::validation("Invalid folder guard configuration"))?;
        if &config.owner != owner {
            return Err(DomainError::capability_denied(
                "Only the folder template owner may use this configuration",
            ));
        }
        Ok(Some(config))
    }

    fn ssh_policy(&self) -> Result<Option<SshGuardPolicy>, DomainError> {
        match &self.auto_ssh {
            None => Ok(None),
            Some(GuardPolicy::SshRestricted(policy)) => {
                policy.validate()?;
                let family = if policy.mode == "fixed" {
                    "fixed"
                } else {
                    "shell"
                };
                if !self.templates.contains_key(family) {
                    return Err(DomainError::validation(
                        "Automatic SSH guards require a matching template on this folder",
                    ));
                }
                Ok(Some(policy.clone()))
            }
            Some(_) => Err(DomainError::validation("Expected an SSH guard policy")),
        }
    }
}

/// Sources are ordered root-to-leaf. A final entry with no group is the application's own binding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemplateSource {
    pub group_id: Option<ApplicationGroupId>,
    pub group_name: Option<String>,
    pub group_revision: Option<u64>,
    pub template_id: String,
    pub template_name: String,
    pub version: u32,
    pub follow_latest: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EffectiveRules {
    pub family: String,
    pub rules: PermissionRules,
    pub sources: Vec<TemplateSource>,
}

impl EffectiveRules {
    fn empty(family: &str) -> Self {
        Self {
            family: family.to_owned(),
            rules: PermissionRules::default(),
            sources: vec![],
        }
    }

    fn apply(
        &mut self,
        template: PermissionTemplate,
        binding: &TemplateBinding,
        group: Option<&GroupGuardEntry>,
    ) {
        self.rules = std::mem::take(&mut self.rules).tighten(&template.rules);
        self.sources.push(TemplateSource {
            group_id: group.map(|g| g.group_id),
            group_name: group.map(|g| g.name.clone()),
            group_revision: group.map(|g| g.revision),
            template_id: template.id,
            template_name: template.name,
            version: template.version,
            follow_latest: binding.follow_latest,
        });
    }
}

#[derive(Debug, Default, Serialize)]
pub struct GroupGuardView {
    pub revision: u64,
    pub bindings: BTreeMap<String, TemplateBinding>,
    pub ssh_policy: Option<SshGuardPolicy>,
    pub inherited_ssh_policy: Option<SshGuardPolicy>,
    pub effective: BTreeMap<String, EffectiveRules>,
}

impl ApprovalStore {
    /// When opening a connection, look up only its own protocol's templates.
    pub async fn group_guard_view(
        &self,
        owner: &ApprovalPrincipal,
        chain: &[GroupGuardEntry],
        only_family: Option<&str>,
    ) -> Result<GroupGuardView, DomainError> {
        let mut result = GroupGuardView::default();
        for (index, group) in chain.iter().enumerate() {
            result.revision = group.revision;
            let Some(config) = GroupGuardConfig::read(group, owner)? else {
                continue;
            };
            let ssh = config.ssh_policy()?;
            let is_leaf = index + 1 == chain.len();
            let mut leaf_bindings = BTreeMap::new();
            for (family, binding) in &config.templates {
                if groups_for_family(family).is_empty() {
                    return Err(DomainError::validation("Unknown folder template family"));
                }
                if only_family.is_some_and(|f| f != family) {
                    continue;
                }
                let template = self.resolve_template(owner, binding, family).await?;
                if is_leaf {
                    let mut resolved_binding = binding.clone();
                    resolved_binding.version = template.version;
                    leaf_bindings.insert(family.clone(), resolved_binding);
                }
                result
                    .effective
                    .entry(family.clone())
                    .or_insert_with(|| EffectiveRules::empty(family))
                    .apply(template, binding, Some(group));
            }
            if is_leaf {
                result.bindings = leaf_bindings;
                result.ssh_policy = ssh;
            } else if let Some(ssh) = ssh {
                result.inherited_ssh_policy = Some(ssh);
            }
        }
        Ok(result)
    }

    pub async fn application_effective_rules(
        &self,
        owner: &ApprovalPrincipal,
        config: &ExperimentalApprovalConfig,
        groups: &[GroupGuardEntry],
    ) -> Result<EffectiveRules, DomainError> {
        let policy = config
            .policy
            .as_ref()
            .ok_or_else(|| DomainError::validation("Missing guard policy"))?;
        let family = policy.family();
        let mut view = self.group_guard_view(owner, groups, Some(family)).await?;
        let mut effective = view
            .effective
            .remove(family)
            .unwrap_or_else(|| EffectiveRules::empty(family));
        effective.rules = effective.rules.tighten(&config.rules);
        if let Some(binding) = &config.template_binding {
            let template = self.resolve_template(owner, binding, family).await?;
            effective.apply(template, binding, None);
        }
        Ok(effective)
    }
}
