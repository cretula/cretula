// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! `.vtp` proposal sections, placeholder keys, and line errors.

#![forbid(unsafe_code)]

use cretula::ce::Value;
use cretula::rand::SplitMix64;
use cretula::record::Record;
use cretula::vtp::{self, Action, PatchOp};

const PROPOSAL: &str = "\
cretula-proposal 1 base=main instruction=b-20261127-03 grant=g-20261127-03\n\
\n\
insert stall.snag:gb-ie:s051\n\
@ kind\n\
= \"stall.snag\"\n\
/ kind\n\
@ body.text\n\
= \"One moment, the card is in my other bag.\"\n\
/ body.text\n\
end\n\
\n\
patch stall.snag:gb-ie:s001\n\
@ weight\n\
= 4\n\
/ weight\n\
- sources[k=9c1e2b7a04d1-1].note\n\
@ sources[k=new-1]\n\
= {}\n\
/ sources[k=new-1]\n\
@ sources[k=new-1].url\n\
= \"https://example.org/notice\"\n\
/ sources[k=new-1].url\n\
end\n\
\n\
replace card.note:jp:c014 why=\"來源改版，整條重寫\"\n\
@ kind\n\
= \"card.note\"\n\
/ kind\n\
end\n\
\n\
delete stall.snag:gb-ie:s007 reason=duplicate\n\
end\n\
\n\
claim audit stall.snag:gb-ie:s001 result=pass\n\
end\n\
";

#[test]
fn example_round_trip_and_section_shape() {
    let proposal = vtp::parse(PROPOSAL).unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(proposal.base, "main");
    assert_eq!(proposal.instruction, "b-20261127-03");
    assert_eq!(proposal.grant, "g-20261127-03");
    assert_eq!(proposal.sections.len(), 5);
    assert_eq!(proposal.sections[0].line, 3);
    assert_eq!(proposal.sections[1].line, 12);
    assert_eq!(proposal.sections[2].line, 25);
    match &proposal.sections[0].action {
        Action::Insert { id, value } => {
            assert_eq!(id, "stall.snag:gb-ie:s051");
            assert_eq!(
                value,
                &Value::Map(vec![
                    ("kind".to_owned(), Value::Str("stall.snag".to_owned())),
                    (
                        "body".to_owned(),
                        Value::Map(vec![(
                            "text".to_owned(),
                            Value::Str("One moment, the card is in my other bag.".to_owned()),
                        )]),
                    ),
                ])
            );
        }
        other => panic!("insert, got {other:?}"),
    }
    match &proposal.sections[1].action {
        Action::Patch { id, ops } => {
            assert_eq!(id, "stall.snag:gb-ie:s001");
            assert_eq!(ops.len(), 4);
            assert!(matches!(
                &ops[0],
                PatchOp::Assign { path, value: Value::Int(4) } if path == "weight"
            ));
            assert!(matches!(
                &ops[1],
                PatchOp::Delete { path } if path == "sources[k=9c1e2b7a04d1-1].note"
            ));
            assert!(matches!(
                &ops[2],
                PatchOp::Assign { path, value: Value::Map(pairs) }
                    if path == "sources[k=new-1]" && pairs.is_empty()
            ));
        }
        other => panic!("patch, got {other:?}"),
    }
    match &proposal.sections[2].action {
        Action::Replace { id, why, .. } => {
            assert_eq!(id, "card.note:jp:c014");
            assert_eq!(why, "來源改版，整條重寫");
        }
        other => panic!("replace, got {other:?}"),
    }
    assert!(matches!(
        &proposal.sections[3].action,
        Action::Delete { reason, .. } if reason == "duplicate"
    ));
    assert!(matches!(
        &proposal.sections[4].action,
        Action::Claim { kind, result, .. } if kind == "audit" && result == "pass"
    ));
    assert_eq!(vtp::write(&proposal).unwrap(), PROPOSAL);
}

#[test]
fn format_errors_carry_section_and_line() {
    let bad = PROPOSAL.replacen("https://example.org/notice", "\\q", 1);
    let error = vtp::parse(&bad).expect_err("escape");
    assert_eq!(error.section, 2);
    assert!(error.line >= 1);
    assert!(error.message.contains("unknown escape"));

    let duplicate = "\
cretula-proposal 1 base=main instruction=b grant=g\n\
\n\
patch id-1\n\
@ a[k=new-1]\n\
= {}\n\
/ a[k=new-1]\n\
@ b[k=new-1]\n\
= {}\n\
/ b[k=new-1]\n\
end\n\
";
    let dup = vtp::parse(duplicate).expect_err("duplicate");
    assert_eq!(dup.section, 1);
    assert!(dup.line >= 1);
    assert!(dup.message.contains("duplicate placeholder"));

    let delete_in_insert = "\
cretula-proposal 1 base=main instruction=b grant=g\n\
\n\
insert id-1\n\
- kind\n\
end\n\
";
    let denied = vtp::parse(delete_in_insert).expect_err("delete");
    assert_eq!(denied.section, 1);
    assert!(denied.message.contains("only a patch"));

    let dot = "\
cretula-proposal 1 base=main instruction=b grant=g\n\
\n\
patch id-1\n\
@ a[.]\n\
= \"x\"\n\
/ a[.]\n\
end\n\
";
    let bracket = vtp::parse(dot).expect_err("bracket");
    assert_eq!(bracket.section, 1);
    assert!(bracket.line >= 1);
    assert!(bracket.message.contains("invalid field path"));

    let reason = "\
cretula-proposal 1 base=main instruction=b grant=g\n\
\n\
delete id-1\n\
end\n\
";
    let missing = vtp::parse(reason).expect_err("reason");
    assert_eq!(missing.section, 1);
    assert!(missing.message.contains("missing reason"));

    let header = vtp::parse("cretula-proposal 1 base=main\n").expect_err("instruction");
    assert_eq!(header.section, 0);
    assert!(header.line >= 1);
    assert!(header.message.contains("instruction"), "{header}");
}

#[test]
fn same_placeholder_in_two_sections_is_allowed() {
    let text = "\
cretula-proposal 1 base=main instruction=b grant=g\n\
\n\
patch id-1\n\
@ a[k=new-1]\n\
= {}\n\
/ a[k=new-1]\n\
end\n\
\n\
patch id-2\n\
@ a[k=new-1]\n\
= {}\n\
/ a[k=new-1]\n\
@ a[k=new-1].name\n\
= \"n\"\n\
/ a[k=new-1].name\n\
end\n\
";
    let proposal = vtp::parse(text).unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(proposal.sections.len(), 2);
    assert_eq!(vtp::write(&proposal).unwrap(), text);
}

#[test]
fn missing_trailing_newline_is_rejected() {
    let text = "cretula-proposal 1 base=main instruction=b grant=g\n\ndelete id-1 reason=dup\nend";
    let error = vtp::parse(text).expect_err("newline");
    assert_eq!(error.section, 0);
    assert!(error.line >= 1);
    assert!(error.message.contains("newline"), "{error}");
}

#[test]
fn patch_new_element_needs_a_start_and_delete_rejects_placeholder() {
    let no_start = "\
cretula-proposal 1 base=main instruction=b grant=g\n\
\n\
patch id-1\n\
@ a[k=new-1].url\n\
= \"u\"\n\
/ a[k=new-1].url\n\
@ b[k=new-1].url\n\
= \"v\"\n\
/ b[k=new-1].url\n\
end\n\
";
    let missing = vtp::parse(no_start).expect_err("no start");
    assert_eq!(missing.section, 1);
    assert!(missing.message.contains("no start"), "{missing}");

    let other_prefix = "\
cretula-proposal 1 base=main instruction=b grant=g\n\
\n\
patch id-1\n\
@ a[k=new-1]\n\
= {}\n\
/ a[k=new-1]\n\
@ b[k=new-1].url\n\
= \"u\"\n\
/ b[k=new-1].url\n\
end\n\
";
    let crossed = vtp::parse(other_prefix).expect_err("prefix");
    assert_eq!(crossed.section, 1);
    assert!(crossed.message.contains("no start"), "{crossed}");

    let delete_new = "\
cretula-proposal 1 base=main instruction=b grant=g\n\
\n\
patch id-1\n\
- a[k=new-1]\n\
end\n\
";
    let deleted = vtp::parse(delete_new).expect_err("delete placeholder");
    assert_eq!(deleted.section, 1);
    assert!(deleted.message.contains("invalid element key"), "{deleted}");

    let opened = "\
cretula-proposal 1 base=main instruction=b grant=g\n\
\n\
patch id-1\n\
@ a[k=new-1]\n\
= {}\n\
/ a[k=new-1]\n\
@ a[k=new-1].url\n\
= \"u\"\n\
/ a[k=new-1].url\n\
end\n\
";
    let proposal = vtp::parse(opened).unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(vtp::write(&proposal).unwrap(), opened);
}

#[test]
fn write_rejects_unchecked_ids_and_paths() {
    let bad_id = sample(Action::Delete {
        id: "a b".to_owned(),
        reason: "dup".to_owned(),
    });
    assert!(vtp::write(&bad_id).is_err());
    let bad_reason = sample(Action::Delete {
        id: "id-1".to_owned(),
        reason: "not a name".to_owned(),
    });
    assert!(vtp::write(&bad_reason).is_err());
    let bad_kind = sample(Action::Claim {
        kind: "bad kind".to_owned(),
        id: "id-1".to_owned(),
        result: "pass".to_owned(),
    });
    assert!(vtp::write(&bad_kind).is_err());
    let bad_result = sample(Action::Claim {
        kind: "audit".to_owned(),
        id: "id-1".to_owned(),
        result: "not a name".to_owned(),
    });
    assert!(vtp::write(&bad_result).is_err());
    let bad_path = sample(Action::Patch {
        id: "id-1".to_owned(),
        ops: vec![PatchOp::Assign {
            path: "a b".to_owned(),
            value: Value::Int(1),
        }],
    });
    assert!(vtp::write(&bad_path).is_err());
    let bracket = sample(Action::Patch {
        id: "id-1".to_owned(),
        ops: vec![PatchOp::Delete {
            path: "[+]".to_owned(),
        }],
    });
    assert!(vtp::write(&bracket).is_err());
}

/// A deletion's reason is a reason code, the same rule as session headers:
/// 1 to 32 bytes of `a`-`z` words joined by single `-`.
#[test]
fn delete_reason_is_a_reason_code() {
    let text = |reason: &str| format!("cretula-proposal 1 base=main instruction=b grant=g\n\ndelete id-1 reason={reason}\nend\n");
    let longest = "a".repeat(32);
    for ok in ["dup", "bad-batch", "same-as-other", longest.as_str()] {
        let t = text(ok);
        let proposal = vtp::parse(&t).unwrap_or_else(|error| panic!("{ok}: {error}"));
        assert_eq!(vtp::write(&proposal).unwrap(), t);
    }
    let too_long = "a".repeat(33);
    for bad in ["Dup", "dup1", "dup_x", "-", "-dup", "dup-", "bad--batch", "x:y", too_long.as_str()] {
        let error = vtp::parse(&text(bad)).expect_err(bad);
        assert_eq!(error.section, 1, "{bad}");
        assert!(error.message.contains("reason code"), "{bad}: {error}");
        let written = sample(Action::Delete { id: "id-1".to_owned(), reason: bad.to_owned() });
        assert!(vtp::write(&written).is_err(), "{bad}");
    }
}

fn sample(action: Action) -> vtp::Proposal {
    vtp::Proposal {
        base: "main".to_owned(),
        instruction: "b".to_owned(),
        grant: "g".to_owned(),
        sections: vec![vtp::Section { line: 3, action }],
    }
}

#[test]
fn grant_may_be_omitted_and_base_is_a_branch_name() {
    let text = "cretula-proposal 1 base=feature/topic.1 instruction=b-1\n";
    let proposal = vtp::parse(text).unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(proposal.base, "feature/topic.1");
    assert_eq!(proposal.instruction, "b-1");
    assert_eq!(proposal.grant, "");
    assert_eq!(vtp::write(&proposal).unwrap(), text);

    for base in ["main", "feature/widget", "release-1.2"] {
        let line = format!("cretula-proposal 1 base={base} instruction=b\n");
        let parsed = vtp::parse(&line).unwrap_or_else(|error| panic!("{base}: {error}"));
        assert_eq!(parsed.base, base);
    }
    for base in ["/abs", ".hidden", "a/../b", "a//b", "a/", "refs.lock", "a.lock"] {
        let line = format!("cretula-proposal 1 base={base} instruction=b\n");
        let error = vtp::parse(&line).expect_err(base);
        assert_eq!(error.section, 0);
        assert!(error.message.contains("base"), "{base}: {error}");
    }
}

#[test]
fn element_key_rejects_upper_hex_leading_zero_and_past_u64() {
    for path in [
        "rows[k=0123456789AB-1]",
        "rows[k=0123456789ab-01]",
        "rows[k=0123456789ab-18446744073709551616]",
        "a[k=new-01]",
        "a[k=new-18446744073709551616]",
    ] {
        let text = format!(
            "cretula-proposal 1 base=main instruction=b grant=g\n\npatch id-1\n@ {path}\n= {{}}\n/ {path}\nend\n"
        );
        let error = vtp::parse(&text).expect_err(path);
        assert!(error.message.contains("invalid element key"), "{path}: {error}");
        let written = sample(Action::Patch {
            id: "id-1".to_owned(),
            ops: vec![PatchOp::Assign {
                path: path.to_owned(),
                value: Value::Map(Vec::new()),
            }],
        });
        let write_error = vtp::write(&written).expect_err(path);
        assert!(
            write_error.message.contains("invalid element key"),
            "{path}: {write_error}"
        );
    }
    let max = format!("a[k=new-{}]", u64::MAX);
    let text = format!(
        "cretula-proposal 1 base=main instruction=b grant=g\n\npatch id-1\n@ {max}\n= {{}}\n/ {max}\nend\n"
    );
    vtp::parse(&text).unwrap_or_else(|error| panic!("{error}"));
    let real = format!("rows[k=0123456789ab-{}].n", u64::MAX);
    let delete = format!(
        "cretula-proposal 1 base=main instruction=b grant=g\n\npatch id-1\n- {real}\nend\n"
    );
    vtp::parse(&delete).unwrap_or_else(|error| panic!("{error}"));
}

/// Base versions of the two records the example proposal changes: the
/// patched `s001` and the replaced `c014` (same `kind` value as the
/// proposal writes).
fn example_base(id: &str) -> Option<Record> {
    let fields = match id {
        "stall.snag:gb-ie:s001" => vec![("weight".to_owned(), Value::Int(3))],
        "card.note:jp:c014" => vec![("kind".to_owned(), Value::Str("card.note".to_owned()))],
        _ => return None,
    };
    let mut n = 0u8;
    let mut fresh = || -> cretula::Result<[u8; 16]> {
        n += 1;
        Ok([n; 16])
    };
    Some(Record::from_values("stall", id, fields, None, &mut fresh).expect("base record"))
}

#[test]
fn emit_mints_a_nonce_for_each_new_top_level_field() {
    let proposal = vtp::parse(PROPOSAL).unwrap_or_else(|error| panic!("{error}"));
    let first = vtp::emit(&proposal, "stall", &example_base).unwrap_or_else(|error| panic!("{error}"));
    let second = vtp::emit(&proposal, "stall", &example_base).unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(first.len(), 2, "insert and replace");
    assert_eq!(first[0].id, "stall.snag:gb-ie:s051");
    assert_eq!(first[0].fields.len(), 2);
    assert_eq!(first[1].fields.len(), 1);
    assert_ne!(first[0].fields[0].nonce, first[0].fields[1].nonce);
    assert_ne!(first[0].fields[0].nonce, second[0].fields[0].nonce);
    let _ = first[0].hash().expect("record hash");
    assert!(vtp::emit(&proposal, "not a table", &example_base).is_err());
}

#[test]
fn emit_replace_with_equal_values_keeps_the_base_record_hash() {
    let proposal = vtp::parse(PROPOSAL).unwrap_or_else(|error| panic!("{error}"));
    let base = example_base("card.note:jp:c014").expect("base");
    let mut never = || -> cretula::Result<[u8; 16]> { panic!("an equal value must not draw a nonce") };
    let only_replace = vtp::Proposal {
        sections: proposal
            .sections
            .iter()
            .filter(|s| matches!(s.action, Action::Replace { .. }))
            .cloned()
            .collect(),
        ..proposal.clone()
    };
    let out = vtp::emit_with(&only_replace, "stall", &example_base, &mut never).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].fields[0].nonce, base.fields[0].nonce);
    assert_eq!(out[0].hash().expect("hash"), base.hash().expect("hash"));
    // Twice: still the same record hash, no new nonce.
    let again = vtp::emit_with(&only_replace, "stall", &example_base, &mut never).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(again, out);
}

#[test]
fn emit_without_a_base_version_is_an_error() {
    let proposal = vtp::parse(PROPOSAL).unwrap_or_else(|error| panic!("{error}"));
    let none = |_: &str| -> Option<Record> { None };
    let err = vtp::emit(&proposal, "stall", &none).expect_err("patch without base");
    assert!(err.message.contains("patch needs the base"), "{err}");
    assert_eq!(err.section, 2);
    let no_patch = vtp::Proposal {
        sections: proposal
            .sections
            .iter()
            .filter(|s| !matches!(s.action, Action::Patch { .. }))
            .cloned()
            .collect(),
        ..proposal.clone()
    };
    let err = vtp::emit(&no_patch, "stall", &none).expect_err("replace without base");
    assert!(err.message.contains("replace needs the base"), "{err}");
    let everything = |id: &str| {
        example_base(id).or_else(|| Some(Record::new("stall", id)))
    };
    let err = vtp::emit(&no_patch, "stall", &everything).expect_err("insert over a base record");
    assert!(err.message.contains("insert"), "{err}");
    let wrong = |id: &str| example_base(id).map(|mut r| {
        r.id = "other".to_owned();
        r
    });
    let err = vtp::emit(&no_patch, "stall", &wrong).expect_err("base of another id");
    assert!(err.message.contains("another record"), "{err}");
}

#[test]
fn random_bytes_do_not_panic() {
    let mut rng = SplitMix64::new(0xE5A0_0712);
    for _ in 0..100_000 {
        let len = rng.next_below(49) as usize;
        let bytes: Vec<u8> = (0..len).map(|_| rng.next_below(256) as u8).collect();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = vtp::parse_bytes(&bytes);
        }));
        assert!(outcome.is_ok(), "proposal parser panicked");
    }
}
