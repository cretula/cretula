// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Direct-pin cycle check. Grading does not call this and does not recurse,
//! so a cycle cannot change a level. Writers reject cycles as a hard invariant.
//! The walk stops at [`super::PIN_MAX_DEPTH`] edges and returns [`PinCycle::Limit`]
//! instead of calling a longer graph acyclic.

use std::collections::{BTreeMap, BTreeSet};

use super::PIN_MAX_DEPTH;

/// One end of a pin, ignoring the pinned hash.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PinRef {
    /// Table.
    pub table: String,
    /// Record id.
    pub id: String,
}

/// One direct pin edge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinEdge {
    /// Record that stores the pin.
    pub from: PinRef,
    /// Record the pin names.
    pub to: PinRef,
}

/// Result of [`find_pin_cycle`]. Input order does not change it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PinCycle {
    /// No directed cycle within the depth cap.
    Acyclic,
    /// One directed cycle. The smallest record is first, and it is not repeated at the end.
    Cycle(Vec<PinRef>),
    /// A path longer than [`PIN_MAX_DEPTH`] edges was reached before the walk finished.
    Limit,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Walk {
    Done,
    Found(PinCycle),
}

/// Walks direct pin edges. Depth is the number of edges on the current path.
#[must_use]
pub fn find_pin_cycle(edges: &[PinEdge]) -> PinCycle {
    let mut adj: BTreeMap<PinRef, BTreeSet<PinRef>> = BTreeMap::new();
    for edge in edges {
        adj.entry(edge.from.clone()).or_default().insert(edge.to.clone());
        adj.entry(edge.to.clone()).or_default();
    }
    let nodes: Vec<PinRef> = adj.keys().cloned().collect();
    let mut color: BTreeMap<PinRef, u8> = BTreeMap::new();
    for node in &nodes {
        if color.get(node).copied().unwrap_or(0) == 0 {
            let mut stack = Vec::new();
            if let Walk::Found(found) = dfs(node, &adj, &mut color, &mut stack) {
                return found;
            }
        }
    }
    PinCycle::Acyclic
}

fn dfs(
    node: &PinRef,
    adj: &BTreeMap<PinRef, BTreeSet<PinRef>>,
    color: &mut BTreeMap<PinRef, u8>,
    stack: &mut Vec<PinRef>,
) -> Walk {
    color.insert(node.clone(), 1);
    stack.push(node.clone());
    if let Some(nexts) = adj.get(node) {
        for next in nexts {
            match color.get(next).copied().unwrap_or(0) {
                1 => {
                    let at = stack.iter().position(|item| item == next).unwrap_or(0);
                    return Walk::Found(PinCycle::Cycle(canon_cycle(stack, at)));
                }
                2 => {}
                _ => {
                    // `stack` already includes `node`. Pushing `next` adds one edge.
                    if stack.len() > PIN_MAX_DEPTH {
                        return Walk::Found(PinCycle::Limit);
                    }
                    match dfs(next, adj, color, stack) {
                        Walk::Done => {}
                        found => return found,
                    }
                }
            }
        }
    }
    stack.pop();
    color.insert(node.clone(), 2);
    Walk::Done
}

fn canon_cycle(stack: &[PinRef], at: usize) -> Vec<PinRef> {
    let cyc = &stack[at..];
    let min_at = cyc
        .iter()
        .enumerate()
        .min_by(|left, right| left.1.cmp(right.1))
        .map(|(i, _)| i)
        .unwrap_or(0);
    let mut out = Vec::with_capacity(cyc.len());
    out.extend(cyc[min_at..].iter().cloned());
    out.extend(cyc[..min_at].iter().cloned());
    out
}
