// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
use cretula::Hash;
use cretula::error::Error;
use cretula::proof::{FORMAT, Proof, Slice, TEXT_HEADER, verify_proof_bytes, verify_proof_text};

#[test]
fn unknown_binary_format_and_kind_are_unsupported() {
    for bytes in [[2, 1], [FORMAT, 3]] {
        let err = verify_proof_bytes(&bytes, &Hash::ZERO).expect_err("unsupported proof header");
        assert!(matches!(err, Error::Unsupported { .. }), "{err}");
    }
    for bytes in [[2, 2], [FORMAT, 3]] {
        let err = Slice::decode(&bytes).expect_err("unsupported slice header");
        assert!(matches!(err, Error::Unsupported { .. }), "{err}");
    }
}

#[test]
fn supported_binary_headers_with_truncated_content_are_tampered() {
    let err = Proof::decode(&[FORMAT, 1]).expect_err("truncated proof");
    assert!(matches!(err, Error::Tampered { .. }), "{err}");
    let err = Slice::decode(&[FORMAT, 2]).expect_err("truncated slice");
    assert!(matches!(err, Error::Tampered { .. }), "{err}");
}

#[test]
fn unknown_text_version_is_unsupported() {
    for version in ["2", "65536"] {
        let text = format!("cretula-proof {version}\n");
        let err = verify_proof_text(&text, &Hash::ZERO).expect_err("unsupported text version");
        assert!(matches!(err, Error::Unsupported { .. }), "{err}");
    }
}

#[test]
fn unknown_binary_format_and_kind_in_text_are_unsupported() {
    for bytes in [[2, 1], [FORMAT, 3]] {
        let body = cretula::base64::encode(&bytes);
        let text = format!("{TEXT_HEADER}\nbegin\n{body}\nend\n");
        let err = verify_proof_text(&text, &Hash::ZERO).expect_err("unsupported embedded header");
        assert!(matches!(err, Error::Unsupported { .. }), "{err}");
    }
}

#[test]
fn malformed_text_header_or_content_is_a_parse_error() {
    for header in ["cretula-proof", "cretula-proof 01", "cretula-proof +2", "cretula-proof 2\r"] {
        let text = format!("{header}\n");
        let err = verify_proof_text(&text, &Hash::ZERO).expect_err("malformed text header");
        assert!(matches!(err, Error::Parse { line: 1, .. }), "{err}");
    }

    let body = cretula::base64::encode(&[FORMAT, 1]);
    let text = format!("{TEXT_HEADER}\nbegin\n{body}\nend\n");
    let err = verify_proof_text(&text, &Hash::ZERO).expect_err("truncated embedded proof");
    assert!(matches!(err, Error::Parse { line: 3, .. }), "{err}");
}
