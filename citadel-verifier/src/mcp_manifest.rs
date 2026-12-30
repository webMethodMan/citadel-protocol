use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct McpBindingManifest {
    pub schema_version: String, // const "0.2"
    pub mapping_id: String,
    pub mapping_version: String,
    pub mapping_source: MappingSource,
    pub tool_name: String,
    pub tool_definition_digest: String, // ^sha256:[0-9a-f]{64}$
    #[serde(default)]
    pub reapproval_policy: ReapprovalPolicy,
    #[serde(default = "default_canonicalization")]
    pub canonicalization: String, // "RFC8785-JCS"
    pub bindings: Vec<BindingRule>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MappingSource {
    ExplicitManifest,
    Default,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ReapprovalPolicy {
    #[serde(default = "default_true")]
    pub require_fresh_approval_on_digest_change: bool,
    #[serde(default)]
    pub allow_non_substantive_override: bool,
}

impl Default for ReapprovalPolicy {
    fn default() -> Self {
        Self {
            require_fresh_approval_on_digest_change: true,
            allow_non_substantive_override: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BindingRule {
    pub constraint_key: ConstraintKey,
    pub pointer: String, // RFC 6901 JSON Pointer
    pub evaluator: Evaluator,
    #[serde(default = "default_missing_outcome")]
    pub missing_pointer_outcome: MissingPointerOutcome,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConstraintKey {
    PathPrefix,
    MaxAmount,
    AllowedResources,
    AllowedRecipients,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Evaluator {
    PrefixMatch,
    LteNumeric,
    MemberOf,
    SubsetOf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub enum MissingPointerOutcome {
    #[serde(rename = "NOT_EVALUABLE")]
    NotEvaluable,
    #[serde(rename = "scope_widened")]
    ScopeWidened,
}

fn default_canonicalization() -> String {
    "RFC8785-JCS".to_string()
}

fn default_true() -> bool {
    true
}

fn default_missing_outcome() -> MissingPointerOutcome {
    MissingPointerOutcome::NotEvaluable
}
