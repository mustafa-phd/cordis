use crate::context::RealmId;
use crate::fiber::FiberState;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Node in a [`DependencyGraphSnapshot`] representing a single fiber.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyGraphNode {
    /// Unique identifier of the fiber (`fiber.id()`).
    pub fiber_id: u64,
    /// Display name of the fiber (`fiber.name()`).
    pub name: String,
    /// Current lifecycle state of the fiber.
    pub state: FiberState,
    /// Sorted, deduplicated isolation realm IDs referenced by this fiber's services and dependencies.
    pub realms: Vec<RealmId>,
    /// Sorted, deduplicated service names declared via `Component::with_provide`.
    pub declared_provides: Vec<String>,
    /// Sorted, deduplicated service names currently provided live by this fiber.
    pub live_provides: Vec<String>,
}

/// Directed service dependency edge in a [`DependencyGraphSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyGraphEdge {
    /// Consumer fiber ID that injects `service`.
    pub from_fiber_id: u64,
    /// Provider fiber ID supplying `service` in `realm_id`, or `None` if unresolved.
    pub to_fiber_id: Option<u64>,
    /// Name of the injected service.
    pub service: String,
    /// Isolation realm in which `service` is resolved.
    pub realm_id: RealmId,
    /// Whether `service` resolved to a live/declared provider in `realm_id`.
    pub resolved: bool,
}

/// Complete, deterministically sorted read-only snapshot of the dependency graph.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyGraphSnapshot {
    /// All known fibers (sorted by `fiber_id`), including active, pending, loading,
    /// failed, unloading, updating, and disposed fibers.
    pub nodes: Vec<DependencyGraphNode>,
    /// All injected service edges (both resolved and unresolved), sorted deterministically.
    pub edges: Vec<DependencyGraphEdge>,
}

fn fiber_state_label(state: FiberState) -> &'static str {
    match state {
        FiberState::Pending => "Pending",
        FiberState::Loading => "Loading",
        FiberState::Active => "Active",
        FiberState::Failed => "Failed",
        FiberState::Disposed => "Disposed",
        FiberState::Unloading => "Unloading",
        FiberState::Updating => "Updating",
    }
}

/// Linear-time ASCII character escaping for Graphviz DOT double-quoted labels.
///
/// Escapes quotes, brackets, backslashes, and control whitespace without regex
/// or temporary string allocations.
fn write_dot_escaped(out: &mut impl fmt::Write, s: &str) -> fmt::Result {
    let mut start = 0;
    for (idx, ch) in s.char_indices() {
        let replacement = match ch {
            '\\' => "\\\\",
            '"' => "\\\"",
            '[' => "\\[",
            ']' => "\\]",
            '\n' => "\\n",
            '\r' => "\\r",
            '\t' => "\\t",
            _ => continue,
        };
        if start < idx {
            out.write_str(&s[start..idx])?;
        }
        out.write_str(replacement)?;
        start = idx + ch.len_utf8();
    }
    if start < s.len() {
        out.write_str(&s[start..])?;
    }
    Ok(())
}

/// Linear-time ASCII character escaping for Mermaid node and edge labels.
///
/// Escapes quotes, brackets, braces, parentheses, angle brackets, pipes, backslashes,
/// and newlines without regex or temporary string allocations.
fn write_mermaid_escaped(out: &mut impl fmt::Write, s: &str) -> fmt::Result {
    let mut start = 0;
    for (idx, ch) in s.char_indices() {
        let replacement = match ch {
            '"' => "&quot;",
            '[' => "&#91;",
            ']' => "&#93;",
            '(' => "&#40;",
            ')' => "&#41;",
            '{' => "&#123;",
            '}' => "&#125;",
            '<' => "&lt;",
            '>' => "&gt;",
            '|' => "&#124;",
            '\\' => "&#92;",
            '\n' => "<br/>",
            '\r' => "",
            '\t' => " ",
            _ => continue,
        };
        if start < idx {
            out.write_str(&s[start..idx])?;
        }
        out.write_str(replacement)?;
        start = idx + ch.len_utf8();
    }
    if start < s.len() {
        out.write_str(&s[start..])?;
    }
    Ok(())
}

impl DependencyGraphSnapshot {
    /// Writes this dependency graph snapshot in Graphviz DOT format directly into `out`.
    pub fn write_dot(&self, out: &mut impl fmt::Write) -> fmt::Result {
        out.write_str("digraph cordis_dependencies {\n  rankdir=LR;\n  node [shape=box];\n")?;
        for node in &self.nodes {
            write!(out, "  f{} [label=\"", node.fiber_id)?;
            write_dot_escaped(out, &node.name)?;
            writeln!(out, " ({})\"];", fiber_state_label(node.state))?;
        }
        for (idx, edge) in self.edges.iter().enumerate() {
            if let Some(target) = edge.to_fiber_id {
                write!(out, "  f{} -> f{} [label=\"", edge.from_fiber_id, target)?;
                write_dot_escaped(out, &edge.service)?;
                writeln!(out, " (r{})\"];", edge.realm_id.raw())?;
            } else {
                write!(out, "  missing_{idx} [label=\"")?;
                write_dot_escaped(out, &edge.service)?;
                writeln!(
                    out,
                    " (r{})\", style=dashed, shape=ellipse];",
                    edge.realm_id.raw()
                )?;
                write!(out, "  f{} -> missing_{idx} [label=\"", edge.from_fiber_id)?;
                write_dot_escaped(out, &edge.service)?;
                writeln!(out, " (r{})\", style=dashed];", edge.realm_id.raw())?;
            }
        }
        out.write_str("}\n")
    }

    /// Writes this dependency graph snapshot in Mermaid flowchart format directly into `out`.
    pub fn write_mermaid(&self, out: &mut impl fmt::Write) -> fmt::Result {
        out.write_str("graph LR\n")?;
        for node in &self.nodes {
            write!(out, "  f{}[\"", node.fiber_id)?;
            write_mermaid_escaped(out, &node.name)?;
            writeln!(out, " ({})\"]", fiber_state_label(node.state))?;
        }
        for (idx, edge) in self.edges.iter().enumerate() {
            if let Some(target) = edge.to_fiber_id {
                write!(out, "  f{} -->|\"", edge.from_fiber_id)?;
                write_mermaid_escaped(out, &edge.service)?;
                writeln!(out, " (r{})\"| f{}", edge.realm_id.raw(), target)?;
            } else {
                write!(out, "  missing_{idx}([\"")?;
                write_mermaid_escaped(out, &edge.service)?;
                writeln!(out, " (r{})\"])", edge.realm_id.raw())?;
                write!(out, "  f{} -.->|\"", edge.from_fiber_id)?;
                write_mermaid_escaped(out, &edge.service)?;
                writeln!(out, " (r{})\"| missing_{idx}", edge.realm_id.raw())?;
            }
        }
        Ok(())
    }

    /// Renders this dependency graph snapshot as a Graphviz DOT string.
    pub fn to_dot(&self) -> String {
        let cap = 64 + self.nodes.len() * 48 + self.edges.len() * 72;
        let mut out = String::with_capacity(cap);
        let _ = self.write_dot(&mut out);
        out
    }

    /// Renders this dependency graph snapshot as a Mermaid flowchart string.
    pub fn to_mermaid(&self) -> String {
        let cap = 16 + self.nodes.len() * 40 + self.edges.len() * 64;
        let mut out = String::with_capacity(cap);
        let _ = self.write_mermaid(&mut out);
        out
    }
}
