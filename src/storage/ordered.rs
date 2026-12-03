// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
#![allow(clippy::expect_used)] // AVL rotation and minimum-removal invariants.

//! A persistent ordered map for one transaction's index. Each update
//! detaches only the shared nodes on its search and rotation paths.

use std::borrow::Borrow;
use std::cmp::Ordering;
use std::ops::Bound;
use std::sync::Arc;

type Link<K, V> = Option<Arc<Node<K, V>>>;

#[derive(Clone, Debug)]
struct Node<K, V> {
    key: K,
    value: V,
    left: Link<K, V>,
    right: Link<K, V>,
    height: i16,
}

fn height<K, V>(link: &Link<K, V>) -> i16 {
    link.as_ref().map_or(0, |n| n.height)
}

fn private<K: Clone, V: Clone>(node: &mut Arc<Node<K, V>>) -> &mut Node<K, V> {
    #[cfg(feature = "fault-injection")]
    if Arc::strong_count(node) > 1 {
        super::growth_probe::record(|work| work.node_copies += 1);
    }
    Arc::make_mut(node)
}

impl<K: Clone, V: Clone> Node<K, V> {
    fn update_height(&mut self) {
        self.height = 1 + height(&self.left).max(height(&self.right));
    }

    fn rotate(root: &mut Arc<Self>, left: bool) {
        let old = private(root);
        let pivot = if left { old.right.take() } else { old.left.take() };
        let mut pivot = pivot.expect("AVL rotation has a pivot");
        let new = private(&mut pivot);
        if left {
            old.right = new.left.take();
        } else {
            old.left = new.right.take();
        }
        old.update_height();
        // The new child slot is empty after moving the middle subtree.
        let old = std::mem::replace(root, pivot);
        let new = Arc::get_mut(root).expect("rotation made the pivot private");
        if left {
            new.left = Some(old);
        } else {
            new.right = Some(old);
        }
        new.update_height();
    }

    fn rebalance(root: &mut Arc<Self>) {
        let n = private(root);
        n.update_height();
        let balance = height(&n.left) - height(&n.right);
        if balance > 1 {
            if let Some(l) = &mut n.left
                && height(&l.right) > height(&l.left)
            {
                Self::rotate(l, true);
            }
            Self::rotate(root, false);
        } else if balance < -1 {
            if let Some(r) = &mut n.right
                && height(&r.left) > height(&r.right)
            {
                Self::rotate(r, false);
            }
            Self::rotate(root, true);
        }
    }

    fn insert(link: &mut Link<K, V>, key: K, value: V) -> bool
    where
        K: Ord,
    {
        let Some(root) = link else {
            *link = Some(Arc::new(Self { key, value, left: None, right: None, height: 1 }));
            return true;
        };
        let n = private(root);
        let inserted = match key.cmp(&n.key) {
            Ordering::Less => Self::insert(&mut n.left, key, value),
            Ordering::Greater => Self::insert(&mut n.right, key, value),
            Ordering::Equal => {
                n.value = value;
                return false;
            }
        };
        if inserted {
            Self::rebalance(root);
        }
        inserted
    }

    fn take_min(link: &mut Link<K, V>) -> (K, V) {
        let root = link.as_mut().expect("nonempty AVL subtree");
        if root.left.is_none() {
            #[cfg(feature = "fault-injection")]
            if Arc::strong_count(root) > 1 {
                super::growth_probe::record(|work| work.node_copies += 1);
            }
            let n = Arc::unwrap_or_clone(link.take().expect("nonempty AVL subtree"));
            *link = n.right;
            return (n.key, n.value);
        }
        let min = Self::take_min(&mut private(root).left);
        Self::rebalance(root);
        min
    }

    fn remove<Q: Ord + ?Sized>(link: &mut Link<K, V>, key: &Q) -> bool
    where
        K: Borrow<Q>,
    {
        let Some(root) = link else { return false };
        let order = key.cmp(root.key.borrow());
        let n = private(root);
        let removed = match order {
            Ordering::Less => Self::remove(&mut n.left, key),
            Ordering::Greater => Self::remove(&mut n.right, key),
            Ordering::Equal => {
                if n.left.is_none() || n.right.is_none() {
                    *link = n.left.take().or_else(|| n.right.take());
                    return true;
                }
                (n.key, n.value) = Self::take_min(&mut n.right);
                true
            }
        };
        if removed {
            Self::rebalance(root);
        }
        removed
    }
}

#[derive(Clone, Debug)]
pub(super) struct Ordered<K, V> {
    root: Link<K, V>,
    len: usize,
}

impl<K, V> Default for Ordered<K, V> {
    fn default() -> Self {
        Self { root: None, len: 0 }
    }
}

impl<K, V> Ordered<K, V> {
    pub(super) fn len(&self) -> usize {
        self.len
    }

    pub(super) fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(super) fn get<Q: Ord + ?Sized>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
    {
        let mut node = self.root.as_deref();
        while let Some(n) = node {
            node = match key.cmp(n.key.borrow()) {
                Ordering::Less => n.left.as_deref(),
                Ordering::Greater => n.right.as_deref(),
                Ordering::Equal => return Some(&n.value),
            };
        }
        None
    }

    pub(super) fn iter(&self) -> Iter<'_, K, V> {
        self.seek(|_, _| false)
    }

    /// Seeks the first entry after a prefix of the ordered sequence.
    pub(super) fn seek(&self, before: impl Fn(&K, &V) -> bool) -> Iter<'_, K, V> {
        let mut stack = Vec::new();
        let mut node = self.root.as_deref();
        while let Some(n) = node {
            if before(&n.key, &n.value) {
                node = n.right.as_deref();
            } else {
                stack.push(n);
                node = n.left.as_deref();
            }
        }
        Iter(stack)
    }

    pub(super) fn range<'a, Q: Ord + ?Sized + 'a>(
        &'a self, (start, end): (Bound<&Q>, Bound<&'a Q>),
    ) -> impl Iterator<Item = (&'a K, &'a V)> + 'a
    where
        K: Borrow<Q>,
    {
        self.seek(|k, _| match start {
            Bound::Unbounded => false,
            Bound::Included(s) => k.borrow() < s,
            Bound::Excluded(s) => k.borrow() <= s,
        })
        .take_while(move |(k, _)| match end {
            Bound::Unbounded => true,
            Bound::Included(e) => (*k).borrow() <= e,
            Bound::Excluded(e) => (*k).borrow() < e,
        })
    }
}

impl<K: Clone + Ord, V: Clone> Ordered<K, V> {
    pub(super) fn insert(&mut self, key: K, value: V) {
        self.len += usize::from(Node::insert(&mut self.root, key, value));
    }

    pub(super) fn remove<Q: Ord + ?Sized>(&mut self, key: &Q)
    where
        K: Borrow<Q>,
    {
        self.len -= usize::from(Node::remove(&mut self.root, key));
    }
}

impl<K: PartialEq, V: PartialEq> PartialEq for Ordered<K, V> {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len && self.iter().eq(other.iter())
    }
}

pub(super) struct Iter<'a, K, V>(Vec<&'a Node<K, V>>);

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        let n = self.0.pop()?;
        let mut right = n.right.as_deref();
        while let Some(r) = right {
            self.0.push(r);
            right = r.left.as_deref();
        }
        Some((&n.key, &n.value))
    }
}
