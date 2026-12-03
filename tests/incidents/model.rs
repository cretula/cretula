// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Structured incident scripts. The fields are the loader contract for a later engine.

#![allow(dead_code)]

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Scalar(String),
    List(Vec<Value>),
    Map(BTreeMap<String, Value>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VtxField {
    pub path: String,
    pub nonce: Option<String>,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VtxRecord {
    pub id: String,
    pub fields: Vec<VtxField>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VtxDoc {
    pub line: usize,
    pub raw: String,
    pub header: String,
    pub version: String,
    pub attrs: BTreeMap<String, String>,
    pub records: Vec<VtxRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VtpOp {
    pub action: String,
    pub id: String,
    pub args: BTreeMap<String, String>,
    pub fields: Vec<VtxField>,
    pub raw: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VtpDoc {
    pub line: usize,
    pub raw: String,
    pub header: String,
    pub version: String,
    pub attrs: BTreeMap<String, String>,
    pub ops: Vec<VtpOp>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimSpec {
    pub line: usize,
    pub raw: String,
    pub attrs: BTreeMap<String, String>,
    pub ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryOp {
    Write {
        line: usize,
        session: String,
        grant: Option<String>,
        id: String,
        field: String,
        value: String,
    },
    Delete {
        line: usize,
        session: String,
        id: String,
    },
    Insert {
        line: usize,
        session: String,
        id: String,
        fields: Vec<VtxField>,
    },
    Landed {
        line: usize,
        attrs: BTreeMap<String, String>,
        template: Vec<VtxField>,
        ids: Vec<String>,
    },
    Rewrite {
        line: usize,
        attrs: BTreeMap<String, String>,
        ids: Vec<String>,
    },
    Suspend {
        line: usize,
        session: String,
        target: String,
    },
    Freeze {
        line: usize,
        session: String,
    },
    Claim(ClaimSpec),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub line: usize,
    pub name: String,
    pub fields: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub line: usize,
    pub number: u64,
    pub fields: BTreeMap<String, Value>,
    pub vtx: Option<VtxDoc>,
    pub vtp: Option<VtpDoc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Case {
    pub line: usize,
    pub name: String,
    pub premise: Option<BTreeMap<String, Value>>,
    pub history: Option<Vec<HistoryOp>>,
    pub grants: Option<Vec<Grant>>,
    pub claims: Option<Vec<ClaimSpec>>,
    pub steps: Vec<Step>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Retained {
    pub line: usize,
    pub fields: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scenario {
    pub basis: String,
    pub header: BTreeMap<String, Value>,
    pub policy: BTreeMap<String, Value>,
    pub premise: BTreeMap<String, Value>,
    pub start: Vec<VtxDoc>,
    pub claims: Vec<ClaimSpec>,
    pub history: Vec<HistoryOp>,
    pub grants: Vec<Grant>,
    pub cases: Vec<Case>,
    pub retained: Vec<Retained>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub line: usize,
    pub message: String,
}

impl ParseError {
    pub fn new(line: usize, message: impl Into<String>) -> Self {
        Self {
            line,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "line {}: {}", self.line, self.message)
    }
}

impl Scenario {
    pub fn name(&self) -> &str {
        scalar_at(&self.header, "name").unwrap_or("")
    }

    pub fn steps(&self) -> impl Iterator<Item = &Step> {
        self.cases.iter().flat_map(|case| case.steps.iter())
    }
}

impl Case {
    pub fn history<'a>(&'a self, scenario: &'a Scenario) -> &'a [HistoryOp] {
        self.history.as_deref().unwrap_or(&scenario.history)
    }

    pub fn grants<'a>(&'a self, scenario: &'a Scenario) -> &'a [Grant] {
        self.grants.as_deref().unwrap_or(&scenario.grants)
    }

    pub fn claims<'a>(&'a self, scenario: &'a Scenario) -> &'a [ClaimSpec] {
        self.claims.as_deref().unwrap_or(&scenario.claims)
    }

    pub fn premise<'a>(&'a self, scenario: &'a Scenario) -> &'a BTreeMap<String, Value> {
        self.premise.as_ref().unwrap_or(&scenario.premise)
    }
}

impl Step {
    pub fn scalar(&self, key: &str) -> Option<&str> {
        scalar_at(&self.fields, key)
    }

    pub fn expect(&self) -> Option<&BTreeMap<String, Value>> {
        match self.fields.get("expect") {
            Some(Value::Map(map)) => Some(map),
            _ => None,
        }
    }

    pub fn expect_scalar(&self, key: &str) -> Option<&str> {
        self.expect().and_then(|map| scalar_at(map, key))
    }
}

pub fn scalar_at<'a>(map: &'a BTreeMap<String, Value>, key: &str) -> Option<&'a str> {
    match map.get(key) {
        Some(Value::Scalar(text)) => Some(text.as_str()),
        _ => None,
    }
}

pub fn map_at<'a>(map: &'a BTreeMap<String, Value>, key: &str) -> Option<&'a BTreeMap<String, Value>> {
    match map.get(key) {
        Some(Value::Map(inner)) => Some(inner),
        _ => None,
    }
}

pub fn list_at<'a>(map: &'a BTreeMap<String, Value>, key: &str) -> Option<&'a [Value]> {
    match map.get(key) {
        Some(Value::List(items)) => Some(items),
        _ => None,
    }
}
