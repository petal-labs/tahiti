use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{BrowserElementId, BrowserProcessError};

/// Largest browser-reported tree the broker will parse.
pub const MAX_SNAPSHOT_INPUT_NODES: usize = 20_000;
/// Largest number of nodes returned in one snapshot.
pub const MAX_SNAPSHOT_NODES: usize = 1_000;
/// Deepest returned node, counting the root as depth one.
pub const MAX_SNAPSHOT_DEPTH: usize = 32;
/// Longest returned accessible name, in UTF-8 bytes.
pub const MAX_SNAPSHOT_NAME_BYTES: usize = 256;

const MAX_DOCUMENT_ID_BYTES: usize = 128;
const MAX_NODE_ID_BYTES: usize = 64;
const MAX_ROLE_BYTES: usize = 32;
/// Names are pre-truncated before redaction so hostile text costs O(1).
const MAX_NAME_SCAN_BYTES: usize = 4 * MAX_SNAPSHOT_NAME_BYTES;
const MIN_TOKEN_BYTES: usize = 20;
const MIN_PREFIXED_TOKEN_BYTES: usize = 12;
const REDACTED: &str = "[redacted]";

/// Roles whose contents are user-entered values; only the field is returned.
const EDITABLE_ROLES: [&str; 3] = ["textbox", "searchbox", "spinbutton"];
/// Purely presentational text fragments that duplicate their parent.
const SKIPPED_ROLES: [&str; 1] = ["InlineTextBox"];
/// Boolean states that may be returned, in canonical output order.
const BOOLEAN_STATES: [&str; 9] = [
    "focusable",
    "focused",
    "disabled",
    "readonly",
    "required",
    "expanded",
    "selected",
    "modal",
    "multiselectable",
];
const SECRET_PREFIXES: [&str; 14] = [
    "sk-",
    "sk_",
    "rk_",
    "pk_live",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "github_pat_",
    "glpat-",
    "xox",
    "AKIA",
    "ASIA",
    "eyJ",
];

/// Unparsed accessibility nodes and the document they were read from.
pub struct RawAccessibilityTree {
    document_id: String,
    nodes: Value,
}

impl RawAccessibilityTree {
    /// Wraps a browser-reported tree for bounded broker parsing.
    ///
    /// # Errors
    ///
    /// Rejects empty, oversized, or non-printable document identifiers.
    pub fn new(document_id: impl Into<String>, nodes: Value) -> Result<Self, BrowserProcessError> {
        let document_id = document_id.into();
        if !valid_document_id(&document_id) {
            return Err(BrowserProcessError);
        }
        Ok(Self { document_id, nodes })
    }

    #[must_use]
    pub fn document_id(&self) -> &str {
        &self.document_id
    }
}

impl fmt::Debug for RawAccessibilityTree {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RawAccessibilityTree { redacted: true }")
    }
}

pub(crate) fn valid_document_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_DOCUMENT_ID_BYTES
        && value.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Redacted, bounded accessibility tree returned to the caller.
#[derive(Clone, Eq, PartialEq, Serialize)]
pub struct AccessibilitySnapshot {
    generation: u64,
    expires_at_unix_ms: u64,
    truncated: bool,
    node_count: usize,
    root: SnapshotNode,
}

impl AccessibilitySnapshot {
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub const fn expires_at_unix_ms(&self) -> u64 {
        self.expires_at_unix_ms
    }

    #[must_use]
    pub const fn truncated(&self) -> bool {
        self.truncated
    }

    #[must_use]
    pub const fn node_count(&self) -> usize {
        self.node_count
    }

    #[must_use]
    pub const fn root(&self) -> &SnapshotNode {
        &self.root
    }
}

impl fmt::Debug for AccessibilitySnapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AccessibilitySnapshot { redacted: true }")
    }
}

#[derive(Clone, Eq, PartialEq, Serialize)]
pub struct SnapshotNode {
    element_id: Option<BrowserElementId>,
    role: String,
    name: String,
    states: Vec<&'static str>,
    has_value: bool,
    children: Vec<SnapshotNode>,
}

impl SnapshotNode {
    #[must_use]
    pub const fn element_id(&self) -> Option<&BrowserElementId> {
        self.element_id.as_ref()
    }

    #[must_use]
    pub fn role(&self) -> &str {
        &self.role
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn states(&self) -> &[&'static str] {
        &self.states
    }

    /// Whether the field holds a value; the value itself is never returned.
    #[must_use]
    pub const fn has_value(&self) -> bool {
        self.has_value
    }

    #[must_use]
    pub fn children(&self) -> &[SnapshotNode] {
        &self.children
    }
}

impl fmt::Debug for SnapshotNode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SnapshotNode { redacted: true }")
    }
}

/// Broker-private target of one element ID.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct ElementTarget {
    pub(crate) backend_node_id: i64,
    pub(crate) role: String,
}

pub(crate) struct BuiltSnapshot {
    root: SnapshotNode,
    node_count: usize,
    truncated: bool,
    pub(crate) elements: Vec<(BrowserElementId, ElementTarget)>,
}

impl BuiltSnapshot {
    pub(crate) fn into_snapshot(
        self,
        generation: u64,
        expires_at_unix_ms: u64,
    ) -> AccessibilitySnapshot {
        AccessibilitySnapshot {
            generation,
            expires_at_unix_ms,
            truncated: self.truncated,
            node_count: self.node_count,
            root: self.root,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SnapshotBuildError {
    TooLarge,
    Malformed,
}

#[derive(Default, Deserialize)]
struct CdpValue {
    #[serde(default)]
    value: Option<Value>,
}

#[derive(Deserialize)]
struct CdpProperty {
    name: String,
    #[serde(default)]
    value: CdpValue,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdpNode {
    node_id: String,
    #[serde(default)]
    ignored: bool,
    #[serde(default)]
    role: CdpValue,
    #[serde(default)]
    name: CdpValue,
    #[serde(default)]
    value: CdpValue,
    #[serde(default)]
    properties: Vec<CdpProperty>,
    #[serde(default)]
    child_ids: Vec<String>,
    #[serde(default, rename = "backendDOMNodeId")]
    backend_dom_node_id: Option<i64>,
}

impl CdpNode {
    fn property(&self, name: &str) -> Option<&Value> {
        self.properties
            .iter()
            .find(|property| property.name == name)
            .and_then(|property| property.value.value.as_ref())
    }

    fn flag(&self, name: &str) -> bool {
        self.property(name).is_some_and(truthy)
    }

    fn role(&self) -> &str {
        self.role
            .value
            .as_ref()
            .and_then(Value::as_str)
            .unwrap_or_default()
    }

    fn excluded(&self) -> bool {
        self.flag("hidden") || SKIPPED_ROLES.contains(&self.role())
    }

    fn editable(&self) -> bool {
        EDITABLE_ROLES.contains(&self.role()) || self.flag("editable")
    }
}

/// Builds a redacted snapshot from an untrusted browser-reported tree.
///
/// The first node is the root. Ignored wrappers are hoisted through, hidden
/// subtrees and editable-field contents are dropped, and every limit is
/// enforced while walking so hostile documents cannot exhaust the broker.
pub(crate) fn build(
    tree: &RawAccessibilityTree,
    mint: impl FnMut(usize) -> BrowserElementId,
) -> Result<BuiltSnapshot, SnapshotBuildError> {
    let raw = tree.nodes.as_array().ok_or(SnapshotBuildError::Malformed)?;
    if raw.len() > MAX_SNAPSHOT_INPUT_NODES {
        return Err(SnapshotBuildError::TooLarge);
    }
    let nodes = raw
        .iter()
        .map(CdpNode::deserialize)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_error| SnapshotBuildError::Malformed)?;
    let mut index = BTreeMap::new();
    for node in &nodes {
        if node.node_id.is_empty()
            || node.node_id.len() > MAX_NODE_ID_BYTES
            || index.insert(node.node_id.as_str(), node).is_some()
        {
            return Err(SnapshotBuildError::Malformed);
        }
    }
    let root = nodes.first().ok_or(SnapshotBuildError::Malformed)?;
    let mut walker = Walker {
        index,
        visited: BTreeSet::from([root.node_id.as_str()]),
        emitted: 0,
        truncated: false,
        mint,
        elements: Vec::new(),
    };
    let root = walker.emit(root, 1).ok_or(SnapshotBuildError::Malformed)?;
    Ok(BuiltSnapshot {
        root,
        node_count: walker.emitted,
        truncated: walker.truncated,
        elements: walker.elements,
    })
}

struct Walker<'a, F> {
    index: BTreeMap<&'a str, &'a CdpNode>,
    visited: BTreeSet<&'a str>,
    emitted: usize,
    truncated: bool,
    mint: F,
    elements: Vec<(BrowserElementId, ElementTarget)>,
}

impl<'a, F: FnMut(usize) -> BrowserElementId> Walker<'a, F> {
    /// Emits one node; recursion depth is bounded by `MAX_SNAPSHOT_DEPTH`.
    fn emit(&mut self, node: &'a CdpNode, depth: usize) -> Option<SnapshotNode> {
        if self.emitted >= MAX_SNAPSHOT_NODES {
            self.truncated = true;
            return None;
        }
        self.emitted += 1;
        let role = normalized_role(node.role());
        let element_id = node.backend_dom_node_id.filter(|id| *id > 0).map(|id| {
            let element = (self.mint)(self.elements.len());
            self.elements.push((
                element.clone(),
                ElementTarget {
                    backend_node_id: id,
                    role: role.clone(),
                },
            ));
            element
        });
        let editable = node.editable();
        let children = if editable {
            Vec::new()
        } else if depth >= MAX_SNAPSHOT_DEPTH {
            if !node.child_ids.is_empty() {
                self.truncated = true;
            }
            Vec::new()
        } else {
            self.children(node, depth + 1)
        };
        Some(SnapshotNode {
            element_id,
            role,
            name: redact_text(
                node.name
                    .value
                    .as_ref()
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            ),
            states: states(node, editable),
            has_value: node.value.value.as_ref().is_some_and(present),
            children,
        })
    }

    /// Collects emitted children, hoisting through ignored nodes iteratively.
    fn children(&mut self, parent: &'a CdpNode, depth: usize) -> Vec<SnapshotNode> {
        let mut children = Vec::new();
        let mut pending: Vec<&'a str> = parent.child_ids.iter().rev().map(String::as_str).collect();
        while let Some(id) = pending.pop() {
            let Some(&child) = self.index.get(id) else {
                continue;
            };
            if !self.visited.insert(child.node_id.as_str()) || child.excluded() {
                continue;
            }
            if child.ignored {
                pending.extend(child.child_ids.iter().rev().map(String::as_str));
                continue;
            }
            match self.emit(child, depth) {
                Some(node) => children.push(node),
                None => break,
            }
        }
        children
    }
}

fn states(node: &CdpNode, editable: bool) -> Vec<&'static str> {
    let mut states: Vec<&'static str> = BOOLEAN_STATES
        .iter()
        .copied()
        .filter(|state| node.flag(state))
        .collect();
    match node.property("checked").and_then(Value::as_str) {
        Some("true") => states.push("checked"),
        Some("mixed") => states.push("mixed"),
        _ if node.property("checked") == Some(&Value::Bool(true)) => states.push("checked"),
        _ => {}
    }
    if editable {
        states.push("editable");
    }
    states
}

fn truthy(value: &Value) -> bool {
    match value {
        Value::Bool(flag) => *flag,
        Value::String(text) => !text.is_empty() && text != "false",
        _ => false,
    }
}

fn present(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::String(text) => !text.is_empty(),
        _ => true,
    }
}

fn normalized_role(role: &str) -> String {
    if role.is_empty()
        || role.len() > MAX_ROLE_BYTES
        || !role.bytes().all(|byte| byte.is_ascii_alphanumeric())
    {
        return "generic".to_owned();
    }
    role.to_owned()
}

/// Strips control and invisible formatting characters, replaces
/// secret-shaped words, collapses whitespace, and bounds the result.
pub(crate) fn redact_text(raw: &str) -> String {
    let cleaned: String = truncate(raw, MAX_NAME_SCAN_BYTES)
        .chars()
        .filter_map(|character| {
            if character.is_whitespace() {
                Some(' ')
            } else if character.is_control() || invisible_format(character) {
                None
            } else {
                Some(character)
            }
        })
        .collect();
    let redacted = cleaned
        .split_whitespace()
        .map(|word| if secret_shaped(word) { REDACTED } else { word })
        .collect::<Vec<_>>()
        .join(" ");
    truncate(&redacted, MAX_SNAPSHOT_NAME_BYTES).to_owned()
}

fn invisible_format(character: char) -> bool {
    matches!(
        character,
        '\u{00ad}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}'
    )
}

fn secret_shaped(word: &str) -> bool {
    let core = word.trim_matches(|character| {
        matches!(
            character,
            '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | '"' | '\'' | ',' | ';'
        )
    });
    if core.len() >= MIN_PREFIXED_TOKEN_BYTES
        && SECRET_PREFIXES
            .iter()
            .any(|prefix| core.starts_with(prefix))
    {
        return true;
    }
    core.len() >= MIN_TOKEN_BYTES
        && core.bytes().any(|byte| byte.is_ascii_digit())
        && core.bytes().any(|byte| byte.is_ascii_alphabetic())
        && core.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'-' | b'_' | b'+' | b'/' | b'=' | b'.' | b':' | b'~' | b'%'
                )
        })
}

fn truncate(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

#[cfg(test)]
mod tests {
    use super::{MAX_SNAPSHOT_NAME_BYTES, redact_text};

    #[test]
    fn redaction_keeps_ordinary_text_and_bounds_output() {
        assert_eq!(redact_text("  Sign\tin\n now "), "Sign in now");
        assert_eq!(
            redact_text("Order 2024-11-17 total $25.00"),
            "Order 2024-11-17 total $25.00"
        );
        assert_eq!(
            redact_text("token: (ghp_abcdefghijklmnop1234)"),
            "token: [redacted]"
        );
        assert_eq!(
            redact_text(&"é".repeat(1_000)).len(),
            MAX_SNAPSHOT_NAME_BYTES
        );
    }
}
