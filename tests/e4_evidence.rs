// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Evidence formats. Claim, batch, seal, and anchor
//! statement bytes, ids, and signed messages against golden values that
//! `tests/ref_py/e4_evidence_ref.py` recomputes independently
//! (`test_e4_evidence_ref.py` compares them); the signature entry;
//! batch roots and inclusion proofs; the seal scope table; dump paths and
//! the strict loader. Every key here is made inside the test from a fixed
//! seed and is test only.

#![cfg(feature = "build")]

mod e4_common;

use cretula::Hash;
use cretula::base64;
use cretula::ce::Value;
use cretula::commit::State;
use cretula::dump::{self, BadReason, DumpOptions, Item, Layout};
use cretula::evidence::{
    AnchorStatement, Batch, BatchProof, Claim, Leaf, NAMESPACE, PublicKey, Revocation, Revoked, Role, Scope, Seal, SealFault,
    Sig, SignedClaim, Subject, release_root,
};
use cretula::hash::sha256::sha256;
use cretula::record::{Nonce, Record};
use cretula::sshsig;
use cretula::systables::SystemRecord;
use e4_common::{public_key, seed, sign, sshsig_sign};

type Res<T> = cretula::Result<T>;

fn code<T>(r: Res<T>) -> Result<T, &'static str> {
    r.map_err(|e| e.code())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

fn h(b: u8) -> Hash {
    Hash([b; 32])
}

fn hx(s: &str) -> Hash {
    Hash(unhex(s).try_into().expect("32 bytes"))
}

fn nonces(seed: u64) -> impl FnMut() -> Res<Nonce> {
    let mut n = seed << 32;
    move || {
        n += 1;
        let d = sha256(&n.to_be_bytes());
        let mut out = [0u8; 16];
        out.copy_from_slice(&d[..16]);
        Ok(out)
    }
}

// Golden values from tests/ref_py/e4_evidence_ref.py (python3 3.9.6).
const PK_A: &str = "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737";
const PK_OWNER: &str = "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0";
const PK_RELEASE: &str = "17cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce";
const PK_MAINT: &str = "d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d0992d99b825ad2c48";
const PK_RELEASE2: &str = "c6822637c7d310ec57627be00ba259d253749f4aaf644470cffbe53a35f73242";
const RFC1_SIG: &str = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
const C1_CE: &str = "0707050561756469740704050776657273696f6e0505706c616365050674772d3030310620c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c10506617574686f720380a0abfef962080206726573756c74050470617373047370656306205a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a0620abababababababababababababababababababababababababababababababab00";
const C1_ID: &str = "2519bd4dfd743bd19b780c047e312cf8c445bb7a88f4d85699a76d731b154e47";
const C1_MSG: &str = "63726574756c612f76312f636c61696d2d736967002519bd4dfd743bd19b780c047e312cf8c445bb7a88f4d85699a76d731b154e47";
const C1_SIG: &str = "ada864f8d23bbe5e72df93448da0ab289145257d1e88b7fe65c3fc8b3f80b7dc1db652f99f7ade8584a3f3682fcee9609d2d595ae4640289b385f1b62b9ac809";
const C1_BLOB_B64: &str = "U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAg0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzcAAAAHY3JldHVsYQAAAAAAAAAGc2hhNTEyAAAAUwAAAAtzc2gtZWQyNTUxOQAAAECtqGT40ju+XnLfk0SNoKsokUUlfR6It/5lw/yLP4C33B22Uvmfet6FhKPzaC/O6WCdLVla5GQCibOF8bYrmsgJ";
const C2_ID: &str = "d5a99585eb2332c6d1251dc372fe4bb5d3397b1c3a560a3d0f0e2bfaac5e6e65";
const C3_ID: &str = "8b212cc160b9e14fb018bf31e48dbc2b052bbd85a2b8393004e96e028cae8a92";
const C4_ID: &str = "a1a490581b052726331501dacca0877e428d659f322c9c33d0699bb3bc3950f6";
const C5_ID: &str = "e57165f7bb0ba0be783d404a7ae01f37377aa97e3463d2c0e9600b5c16a8486d";
const C5N_ID: &str = "e3298f19b4a6493e17a222fb739ef6b19f68006ad3c082154255bde7277f173e";
const FREEZE_MSG: &str = "63726574756c612f76312f667265657a652d73696700070205086f70732d68616c7406080000000000000007";
const GRANT_MSG: &str = "63726574756c612f76312f6772616e742d736967000f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f";
const SUSPEND_MSG: &str = "63726574756c612f76312f73757370656e642d736967000f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f";
const C6_ID: &str = "5df754afaecfb08dddb937fca2ecf75ae0888075e0460db8ae28c0362f95e4e5";
const C7_ID: &str = "d9e944493118dc36860f7703d41e77f41594a37698a1775a361c9456564b7617";
const C8_ID: &str = "b842e850f9183073373f65fd2cc15cce89a57bebe6977094166560987e13df8d";
const B1_ROOT: &str = "92f6db51f773e3249291a7cb4c8f2c9e3009b6f9bbe7f37a98623f74ede02d18";
const B1_LEAF0: &str = "2565bfdb5d04f1835decb2015b7bdc3f9b6e83eaba3b169a4929f42f9c62753c";
const B1_PATH2: &str = "4934dc2718cfbaa21d86dd445b245cb5b0dfc63254c21c61a8f627c8ba53b52d5265fa9c124a84d0a1eebf570214d7d4e7e46ed09c8561d08100557cc1953a228fafed00755e2ea0e644d8a2732478ef4e175bae29e59eaac2fd25f770bb3227";
const BN: [(usize, &str); 7] = [
    (1, "f3d94c4075d18292089e8e4d6928f786175e13bf146ca02109a9285ef92cf8ad"),
    (2, "20d550ca7fbeb69f72e66387a5b78e02f2f53d129945ba946c01c4808414891a"),
    (3, "7826f6fae8989a9da6d093ac38d2c60f1c0438c78d87f5c08ed07ce7a20ec3c5"),
    (4, "0c9eee4c7ae8b0b022ba721e37e16e7dbfd16e892cf13665f080c1c5c1d40900"),
    (5, "9480a5708ae968102a6a03ae8bce363a4cd3c3a081d8e18f22f5dbe9635322f8"),
    (8, "28cff9f23382464f7ce20afbbeb190a7b9378a6a4da5c8a1383d6c5d23b8cd16"),
    (9, "cb16549ef1d3fa22be526f703f57c2b566307e253029505489e0de4a9c548c36"),
];
const S_BATCH_MSG_SHA256: &str = "b9b9dcf8fd3c41e502b7ddcc3b94ac5a2600e3618cbad99b2c537591c8046d09";
const S_BATCH_SIG: &str = "0284872b4db4b8957851f6b290eb068ee3672a5462f3ba2f203ea11e8fa658d3716b5e2b9cacb1886505548679df015a5f3433ce2877493c4005a86176494f0f";
const S_BATCH_ID: &str = "67a859900315b22d7f726ae821ebf6d97e2c76572c9219711f204a9e72394564";
const STATE_HASH: &str = "dc7aa5ff582a8fb411ac24c9906df70af6b1e0d51458841f0dcef39db3b64c77";
const S_SNAP_ID: &str = "10bd5d03f067bfb0321fb454b86257b049e94fe33b0c47ca0bf35de31270f557";
const PACK_ROOT: &str = "bb13b322b656a75d19a58f6f3a650a53de0e53a84072169a67bc95d36e8cabb2";
const S_REL1_ID: &str = "b74ad887c101eafeaf4da741d3b92bd39aff81a753cba82bf94353b0b87fdb99";
const S_REL2_ID: &str = "0562b333135176c9bfd7cc878202d3b156fd2f7b9e5518cfe1aae646f608eaad";
const CARRY_ROOT: &str = "e229dcf0fce6f1f2aea48dfbe82ed804c9c75b2d82ec19b6d4355ac10f9c7eb9";
const S_CARRY_ID: &str = "a7bd1ae4e0305f6eda258f81efdf653ad3b2451921c1fd35075934b98a999f40";
// Anchor ids (automation_keys, release_floor, withdrawn).
const ANCHOR0_ID: &str = "a4ecc8387dd5fe68ff195c38083230f5be30983ffac8535375e32cf8ecad83b5";
const ANCHOR1_ID: &str = "334e1bce9fefe2dff17820eae926e55f21f3f772dd3382a45fbc522ac67cba05";
const RSA_SEAL_ID: &str = "d2c3e1ac3a612324fe7d14f76ec90dbf0764859c4accb550b275390d1f5d0b2a";
const RSA_ANCHOR_ID: &str = "db50accbffa6e11d30d3191a1bc3aa9e1200809786ff67e95d1123d81f8a353b";
const RSA_BLOB_SHA256: &str = "5a34a64d780eec25ac518c1ad3a211e55cb7b8c2ccf003fb2120d45fd795009c";

// Test-only seeds.
const A: u8 = 0x11;
const OWN: u8 = 0x22;
const REL: u8 = 0x33;
const MNT: u8 = 0x44;
const REL2: u8 = 0x55;

fn pk(s: u8) -> [u8; 32] {
    public_key(&seed(s))
}

fn epk(s: u8) -> PublicKey {
    PublicKey::Ed25519(pk(s))
}

fn s(t: &str) -> Value {
    Value::Str(t.to_owned())
}

fn kv(k: &str, v: Value) -> (String, Value) {
    (k.to_owned(), v)
}

fn claim(kind: &str, subject: Subject, actor: &str, valid_ms: i64, body: Vec<(String, Value)>, session: Hash) -> Claim {
    Claim {
        kind: kind.to_owned(),
        subject,
        actor: actor.to_owned(),
        valid_ms,
        body,
        session,
        supersedes: None,
    }
}

fn c1() -> Claim {
    claim(
        "audit",
        Subject::Version {
            table: "place".into(),
            id: "tw-001".into(),
            content_hash: h(0xc1),
        },
        "author",
        1_700_000_000_000,
        vec![kv("result", s("pass")), kv("spec", Value::Bytes(vec![0x5a; 32]))],
        h(0xab),
    )
}

fn c2() -> Claim {
    claim(
        "source_check",
        Subject::Key {
            ns: "source".into(),
            key: "https://example.org/a".into(),
        },
        "author",
        1_700_000_000_001,
        vec![
            kv("result", s("ok")),
            kv("tries", Value::List(vec![Value::Int(1), Value::Int(2), Value::Null, Value::Bool(true)])),
        ],
        h(0xab),
    )
}

/// A confirmation; `None` leaves `expires_ms` out (no expiry).
fn confirm(expires: Option<Value>) -> Claim {
    let mut body = vec![kv("level", s("high"))];
    if let Some(v) = expires {
        body.insert(0, kv("expires_ms", v));
    }
    claim("confirm", Subject::Change(h(0xcd)), "owner", 1_700_000_000_004, body, h(0xae))
}

fn retract(target: Hash) -> Claim {
    let mut c = claim(
        "retract",
        Subject::Claim(target),
        "author",
        1_700_000_000_005,
        vec![kv("reason", s("wrong-source"))],
        h(0xab),
    );
    c.supersedes = Some(target);
    c
}

fn target(t: &str, i: &str, b: u8) -> Value {
    Value::List(vec![s(t), s(i), Value::Bytes(vec![b; 32])])
}

fn purge(targets: Vec<Value>) -> Claim {
    claim(
        "purge",
        Subject::Change(h(0xee)),
        "owner",
        1_700_000_000_006,
        vec![kv("reason", s("personal-data")), kv("targets", Value::List(targets))],
        h(0xaf),
    )
}

fn void(key: &str) -> Claim {
    claim(
        "void",
        Subject::Key {
            ns: "void".into(),
            key: key.into(),
        },
        "owner",
        1_700_000_000_007,
        vec![kv("reason", s("forged-signature"))],
        h(0xb1),
    )
}

fn signed(c: Claim, by: u8) -> SignedClaim {
    let msg = c.signing_message().expect("msg");
    SignedClaim {
        sig: Some(Sig::ed25519(pk(by), sshsig_sign(&seed(by), NAMESPACE, &msg))),
        claim: c,
    }
}

// ---------------------------------------------------------------- test keys

#[test]
fn test_signer_matches_rfc8032_and_the_python_reference() {
    let sk: [u8; 32] = unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").try_into().expect("32");
    assert_eq!(hex(&public_key(&sk)), "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    assert_eq!(hex(&sign(&sk, b"")), RFC1_SIG);
    for (sd, want) in [(A, PK_A), (OWN, PK_OWNER), (REL, PK_RELEASE), (MNT, PK_MAINT), (REL2, PK_RELEASE2)] {
        assert_eq!(hex(&pk(sd)), want);
    }
}

// ---------------------------------------------------------------- claims

#[test]
fn claim_golden_vectors() {
    let c = c1();
    assert_eq!(hex(&c.canonical().expect("ce")), C1_CE);
    assert_eq!(c.id().expect("id").to_hex(), C1_ID);
    assert_eq!(hex(&c.signing_message().expect("msg")), C1_MSG);
    let sc = signed(c.clone(), A);
    let sig = sc.sig.clone().expect("sig");
    assert_eq!(hex(sig.sig()), C1_SIG);
    assert_eq!(base64::encode(&sig.blob()), C1_BLOB_B64);
    assert!(sc.verify_sig().expect("verify"));
    assert_eq!(c.malformed(), None);

    let c3 = claim("finding_close", Subject::Claim(hx(C1_ID)), "reviewer", 1_700_000_000_002, vec![], h(0xac));
    let c4 = claim(
        "audit_batch_invalid",
        Subject::Batch(h(0xb0)),
        "maintainer",
        1_700_000_000_003,
        vec![kv("why", s("sample-fail"))],
        h(0xad),
    );
    let c7 = purge(vec![target("place", "tw-001", 0xd1), target("place", "tw-002", 0xd2)]);
    for (name, c, want) in [
        ("key subject", c2(), C2_ID),
        ("claim subject", c3, C3_ID),
        ("batch subject", c4, C4_ID),
        ("confirm with expiry", confirm(Some(Value::Int(1_700_086_400_000))), C5_ID),
        ("confirm without expiry", confirm(None), C5N_ID),
        ("retract", retract(hx(C1_ID)), C6_ID),
        ("purge", c7, C7_ID),
        ("void", void(&format!("claim:{C1_ID}")), C8_ID),
    ] {
        assert_eq!(c.id().expect("id").to_hex(), want, "{name}");
        assert_eq!(c.malformed(), None, "{name}");
    }
}

#[test]
fn claim_records_round_trip_and_keep_one_layout() {
    let sc = signed(c1(), A);
    let rec = sc.to_record(&mut nonces(1)).expect("record");
    assert_eq!(rec.table, "_claims");
    assert_eq!(rec.id, C1_ID);
    assert_eq!(SignedClaim::from_record(&rec).expect("decode"), sc);

    // Same claim, other nonces or no signature: same claim id, other record
    // bytes (a second version under one id: the append-only rules decide).
    let again = sc.to_record(&mut nonces(2)).expect("record");
    assert_eq!(again.id, rec.id);
    assert_ne!(again.hash().expect("h"), rec.hash().expect("h"));
    let unsigned = SignedClaim {
        claim: c1(),
        sig: None,
    };
    let urec = unsigned.to_record(&mut nonces(1)).expect("record");
    assert_eq!(urec.id, rec.id);
    assert!(!unsigned.verify_sig().expect("none"));

    let mut bad_id = rec.clone();
    bad_id.id = C2_ID.into();
    assert_eq!(code(SignedClaim::from_record(&bad_id)), Err("Invalid"));
    let mut swapped = rec.clone();
    swapped.fields.swap(0, 2);
    assert_eq!(code(SignedClaim::from_record(&swapped)), Err("Invalid"));
    let mut extra = rec.clone();
    extra.fields.push(extra.fields[0].clone());
    extra.fields.last_mut().expect("f").name = "note".into();
    assert_eq!(code(SignedClaim::from_record(&extra)), Err("Invalid"));
    let mut short_sig = rec.clone();
    short_sig.fields[7].value = Value::Map(vec![kv("key", Value::Bytes(pk(A).to_vec())), kv("sig", Value::Bytes(vec![1; 63]))]);
    assert_eq!(code(SignedClaim::from_record(&short_sig)), Err("Invalid"));
    let mut bad_subject = rec.clone();
    bad_subject.fields[1].value = Value::List(vec![s("table"), s("x")]);
    assert_eq!(code(SignedClaim::from_record(&bad_subject)), Err("Invalid"));
    let mut int_kind = rec.clone();
    int_kind.fields[0].value = Value::Int(1);
    assert_eq!(code(SignedClaim::from_record(&int_kind)), Err("Invalid"));
    let mut other_table = rec;
    other_table.table = "_seals".into();
    assert_eq!(code(SignedClaim::from_record(&other_table)), Err("Invalid"));

    // A tampered signature still decodes, and fails to verify.
    let mut forged = sc.clone();
    let mut flipped = sc.sig.clone().expect("sig").sig().to_vec();
    flipped[5] ^= 1;
    forged.sig = Some(Sig::new(epk(A), &flipped).expect("sig"));
    assert_eq!(code(forged.verify_sig()), Err("Invalid"));
    let mut moved = sc;
    moved.claim.valid_ms += 1;
    assert_eq!(code(moved.verify_sig()), Err("Invalid"));
}

#[test]
fn claim_value_rules_make_malformed_claims() {
    let base = c1();
    let mut cases: Vec<(&str, Claim)> = Vec::new();
    let mut add = |name, f: &dyn Fn(&mut Claim)| {
        let mut c = base.clone();
        f(&mut c);
        cases.push((name, c));
    };
    add("kind with capital", &|c| c.kind = "Audit".into());
    add("kind too long", &|c| c.kind = "a".repeat(33));
    add("actor unattributed", &|c| c.actor = "unattributed".into());
    add("actor with space", &|c| c.actor = "author name".into());
    add("valid_ms 0", &|c| c.valid_ms = 0);
    add("zero session", &|c| c.session = Hash::ZERO);
    add("zero supersedes", &|c| c.supersedes = Some(Hash::ZERO));
    add("zero content hash", &|c| {
        c.subject = Subject::Version {
            table: "place".into(),
            id: "tw-001".into(),
            content_hash: Hash::ZERO,
        }
    });
    add("key with NUL", &|c| {
        c.subject = Subject::Key {
            ns: "source".into(),
            key: "a\0b".into(),
        }
    });
    add("body not ascending", &|c| c.body.reverse());
    add("body free text", &|c| c.body[0].1 = s("Pass it"));
    add("body num", &|c| c.body[0].1 = Value::Num("1.5".into()));
    add("body map", &|c| c.body[0].1 = Value::Map(vec![]));
    add("body nested list", &|c| c.body[0].1 = Value::List(vec![Value::List(vec![])]));
    add("body bytes 65", &|c| c.body[1].1 = Value::Bytes(vec![1; 65]));
    add("body list 257", &|c| c.body[0].1 = Value::List(vec![Value::Null; 257]));
    add("body 33 fields", &|c| c.body = (0..33).map(|i| kv(&format!("f{i:02}"), Value::Null)).collect());
    add("larger than 4 KiB", &|c| {
        c.body = (0..32).map(|i| kv(&format!("f{i:02}"), Value::List(vec![Value::Bytes(vec![7; 64]); 2]))).collect()
    });
    add("retract without supersedes", &|c| *c = retract(h(0x01)).tap(|r| r.supersedes = None));
    add("retract other target", &|c| *c = retract(h(0x01)).tap(|r| r.supersedes = Some(h(0x02))));
    add("retract free reason", &|c| *c = retract(h(0x01)).tap(|r| r.body[0].1 = s("wrong source")));
    add("retract extra field", &|c| *c = retract(h(0x01)).tap(|r| r.body.push(kv("zz", Value::Null))));
    add("purge by an actor", &|c| *c = purge(vec![target("t", "i", 1)]).tap(|p| p.actor = "author".into()));
    add("purge on a version", &|c| {
        *c = purge(vec![target("t", "i", 1)]).tap(|p| p.subject = Subject::Claim(h(1)));
    });
    add("purge no targets", &|c| *c = purge(vec![]));
    add("purge unsorted", &|c| *c = purge(vec![target("t", "j", 1), target("t", "i", 1)]));
    add("purge duplicate", &|c| *c = purge(vec![target("t", "i", 1), target("t", "i", 1)]));
    add("purge zero hash", &|c| *c = purge(vec![target("t", "i", 0)]));
    add("purge bad target", &|c| *c = purge(vec![Value::List(vec![s("t"), s("i")])]));
    add("purge 4097 targets", &|c| {
        *c = purge((0..4097).map(|i| target("t", &format!("{i:05}"), 1)).collect());
    });
    add("purge extra field", &|c| *c = purge(vec![target("t", "i", 1)]).tap(|p| p.body.push(kv("zz", Value::Null))));
    add("confirm expiry null", &|c| *c = confirm(Some(Value::Null)));
    add("confirm expiry 0", &|c| *c = confirm(Some(Value::Int(0))));
    add("confirm expiry negative", &|c| *c = confirm(Some(Value::Int(-5))));
    add("confirm expiry text", &|c| *c = confirm(Some(s("tomorrow"))));
    add("confirm expiry bytes", &|c| *c = confirm(Some(Value::Bytes(vec![1; 8]))));
    add("void by an actor", &|c| *c = void(&format!("claim:{C1_ID}")).tap(|v| v.actor = "author".into()));
    add("void other namespace", &|c| {
        *c = void(&format!("claim:{C1_ID}")).tap(|v| {
            v.subject = Subject::Key {
                ns: "source".into(),
                key: format!("claim:{C1_ID}"),
            }
        });
    });
    add("void on a claim subject", &|c| *c = void("x").tap(|v| v.subject = Subject::Claim(hx(C1_ID))));
    add("void no kind", &|c| *c = void(C1_ID));
    add("void upper hex", &|c| *c = void(&format!("claim:{}", C1_ID.to_uppercase())));
    add("void short id", &|c| *c = void(&format!("claim:{}", &C1_ID[..63])));
    add("void bad kind", &|c| *c = void(&format!("Claim:{C1_ID}")));
    add("void free reason", &|c| *c = void(&format!("claim:{C1_ID}")).tap(|v| v.body[0].1 = s("Forged!")));
    for (name, c) in &cases {
        assert!(c.malformed().is_some(), "{name} should be malformed");
        let sc = SignedClaim {
            claim: c.clone(),
            sig: None,
        };
        let size = name.starts_with("larger") || name.ends_with("4097 targets");
        assert_eq!(c.over_limit(), size, "{name}");
        let want = if size { "Limit" } else { "Invalid" };
        assert_eq!(code(sc.to_record(&mut nonces(3))), Err(want), "{name} written");
    }
    // A malformed claim that reaches a store still decodes; its status
    // (E4 T3) is `malformed`.
    let mut c = base;
    c.actor = "unattributed".into();
    let mut rec = Record::new("_claims", &c.id().expect("id").to_hex());
    for (i, (n, v)) in [
        ("kind", s("audit")),
        ("subject", c.subject.to_value()),
        ("actor", s("unattributed")),
        ("valid_ms", Value::Int(c.valid_ms)),
        ("body", Value::Map(c.body.clone())),
        ("session", Value::Bytes(vec![0xab; 32])),
        ("supersedes", Value::Null),
        ("sig", Value::Null),
    ]
    .into_iter()
    .enumerate()
    {
        rec.fields.push(cretula::record::Field {
            name: n.into(),
            nonce: [i as u8; 16],
            value: v,
        });
    }
    let back = SignedClaim::from_record(&rec).expect("decodes");
    assert!(back.claim.malformed().is_some());
    // Largest purge: 4096 targets of the longest table and id fit.
    let big: Vec<Value> = (0..4096)
        .map(|i| target(&"t".repeat(128), &format!("{i:04}{}", "x".repeat(508)), 1))
        .collect();
    assert_eq!(purge(big).malformed(), None);
    // What a void names.
    assert_eq!(void(&format!("grant:{C1_ID}")).void_target(), Some(("grant".to_owned(), hx(C1_ID))));
    assert_eq!(void(&format!("claim:{C1_ID}")).void_target(), Some(("claim".to_owned(), hx(C1_ID))));
    assert_eq!(c1().void_target(), None);
}

trait Tap: Sized {
    fn tap(self, f: impl FnOnce(&mut Self)) -> Self;
}

impl<T> Tap for T {
    fn tap(mut self, f: impl FnOnce(&mut Self)) -> Self {
        f(&mut self);
        self
    }
}

#[test]
fn confirm_expiry_is_signed_and_judged_by_event_time() {
    let with = confirm(Some(Value::Int(1_700_086_400_000)));
    let without = confirm(None);
    assert_eq!(with.confirm_expiry(), Some(Some(1_700_086_400_000)));
    assert_eq!(without.confirm_expiry(), Some(None));
    assert_eq!(confirm(Some(Value::Null)).confirm_expiry(), None);
    assert_eq!(confirm(Some(Value::Int(i64::MAX))).confirm_expiry(), Some(Some(i64::MAX)));
    assert_eq!(c1().confirm_expiry(), None);
    assert!(with.confirm_usable_at(1_700_086_399_999));
    assert!(!with.confirm_usable_at(1_700_086_400_000), "expired at expires_ms");
    assert!(without.confirm_usable_at(i64::MAX));
    assert!(!confirm(Some(Value::Null)).confirm_usable_at(1));
    assert!(!c1().confirm_usable_at(1));
    // The expiry is in the claim id, so in the signed message.
    assert_ne!(with.id().expect("id"), without.id().expect("id"));
    let sc = signed(with.clone(), OWN);
    assert!(sc.verify_sig().expect("ok"));
    let mut later = sc;
    later.claim.body[0].1 = Value::Int(1_800_000_000_000);
    assert_eq!(code(later.verify_sig()), Err("Invalid"));
    let rec = signed(with, OWN).to_record(&mut nonces(4)).expect("record");
    assert_eq!(rec.id, C5_ID);
}

// ---------------------------------------------------------------- signature entry

#[test]
fn signature_entry_takes_only_the_fixed_frame() {
    let blob = base64::decode(C1_BLOB_B64.as_bytes()).expect("b64");
    let key = epk(A);
    let sig = Sig::from_blob(&blob, &key).expect("entry");
    assert_eq!(hex(sig.sig()), C1_SIG);
    assert_eq!(sig.blob(), blob);
    sig.verify(&unhex(C1_MSG)).expect("verify");
    assert!(sig.verify(b"other").is_err());
    let raw: [u8; 64] = sig.sig().try_into().expect("64");
    assert!(sshsig::verify_raw(&pk(A), b"", &unhex(C1_MSG), &raw).is_err());

    let armored = sig.armored();
    assert_eq!(armored, sshsig::armor(&blob));
    assert!(armored.lines().skip(1).take(2).all(|l| l.len() <= 70));
    assert_eq!(Sig::from_armored(armored.as_bytes(), &key).expect("armored"), sig);
    sshsig::verify_armored(&pk(A), NAMESPACE, &unhex(C1_MSG), armored.as_bytes()).expect("old path agrees");

    let mut parsed = sshsig::parse_blob(&blob).expect("parse");
    let reframe = |p: &sshsig::Signature| {
        // Rebuild with the given fields, reserved included.
        let mut out = b"SSHSIG".to_vec();
        out.extend_from_slice(&1u32.to_be_bytes());
        let put = |o: &mut Vec<u8>, b: &[u8]| {
            o.extend_from_slice(&(b.len() as u32).to_be_bytes());
            o.extend_from_slice(b);
        };
        let mut k = Vec::new();
        put(&mut k, b"ssh-ed25519");
        put(&mut k, &p.public_key);
        let mut sg = Vec::new();
        put(&mut sg, b"ssh-ed25519");
        put(&mut sg, &p.signature);
        put(&mut out, &k);
        put(&mut out, &p.namespace);
        put(&mut out, &p.reserved);
        put(&mut out, &p.hash_algorithm);
        put(&mut out, &sg);
        out
    };
    assert_eq!(reframe(&parsed), blob);
    parsed.reserved = b"x".to_vec();
    let with_reserved = reframe(&parsed);
    // The old parser keeps its compatible behaviour; the entry refuses.
    sshsig::verify(&pk(A), NAMESPACE, &unhex(C1_MSG), &sshsig::parse_blob(&with_reserved).expect("parse")).expect("compat");
    assert_eq!(code(Sig::from_blob(&with_reserved, &key)), Err("Invalid"));
    assert_eq!(code(Sig::from_armored(sshsig::armor(&with_reserved).as_bytes(), &key)), Err("Invalid"));
    parsed.reserved.clear();
    parsed.namespace = b"git".to_vec();
    assert_eq!(code(Sig::from_blob(&reframe(&parsed), &key)), Err("Invalid"));
    parsed.namespace = NAMESPACE.to_vec();
    parsed.hash_algorithm = b"sha256".to_vec();
    assert_eq!(code(Sig::from_blob(&reframe(&parsed), &key)), Err("Invalid"));
    assert_eq!(code(Sig::from_blob(&blob, &epk(OWN))), Err("Invalid"));
    let mut trailing = blob.clone();
    trailing.push(0);
    assert_eq!(code(Sig::from_blob(&trailing, &key)), Err("Invalid"));
}

#[test]
fn armor_is_byte_for_byte_what_ssh_keygen_writes() {
    // An armored file written by ssh-keygen (sha256 frame, so it is only
    // re-armored here, not parsed).
    let text = include_str!("data/sshsig/sha256.sig");
    let b64: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
    let blob = base64::decode(b64.as_bytes()).expect("b64");
    assert_eq!(sshsig::armor(&blob), text);
}

#[test]
fn other_signing_messages() {
    assert_eq!(hex(&cretula::evidence::freeze_signing_message("ops-halt", 7).expect("msg")), FREEZE_MSG);
    assert_eq!(code(cretula::evidence::freeze_signing_message("Ops halt", 7)), Err("Invalid"));
    assert_eq!(hex(&cretula::evidence::grant_signing_message(&h(0x0f))), GRANT_MSG);
    let m = cretula::evidence::suspend_signing_message(&h(0x0f));
    assert_eq!(hex(&m), SUSPEND_MSG);
    assert_eq!(&m[..23], b"cretula/v1/suspend-sig\0");
    assert_eq!(&m[23..], &[0x0f; 32]);
}

#[test]
fn rebuilt_frames_equal_ssh_keygen_output() {
    let key = PublicKey::Ed25519(sshsig::parse_public_key(include_bytes!("data/sshsig/key.pub")).expect("key").key);
    let cases = include_str!("data/sshsig/cases.txt");
    let mut n = 0;
    for line in cases.lines().filter(|l| !l.trim().is_empty()) {
        let (msg, b64) = match line.split_once(' ') {
            Some((m, b)) => (unhex(m), b),
            None => (Vec::new(), line.trim()),
        };
        let blob = base64::decode(b64.trim().as_bytes()).expect("b64");
        let sig = Sig::from_blob(&blob, &key).expect("entry");
        assert_eq!(sig.blob(), blob, "case {n}");
        sig.verify(&msg).expect("verify");
        n += 1;
    }
    assert!(n >= 1000, "{n} cases");
}

// ---------------------------------------------------------------- batches

fn b1() -> Batch {
    Batch::sorted(
        "author",
        vec![("place".into(), "tw-002".into(), h(0xd2)), ("place".into(), "tw-001".into(), h(0xd1))],
        vec![hx(C2_ID), hx(C1_ID)],
        vec![h(0xab)],
    )
}

fn claims_batch(n: usize) -> Batch {
    Batch::sorted("x", vec![], (0..n).map(|i| h(i as u8 + 1)).collect(), vec![])
}

#[test]
fn batch_golden_vectors() {
    let b = b1();
    assert_eq!(b.root().expect("root").to_hex(), B1_ROOT);
    assert_eq!(b.leaves()[0].hash().to_hex(), B1_LEAF0);
    let p = b.prove(2).expect("proof");
    assert_eq!(p.leaf, Leaf::Claim(hx(C1_ID)));
    assert_eq!(hex(&p.siblings.iter().flat_map(|s| s.0).collect::<Vec<_>>()), B1_PATH2);
    for (n, want) in BN {
        assert_eq!(claims_batch(n).root().expect("root").to_hex(), want, "{n} leaves");
    }
    let rec = b.to_record(&mut nonces(5)).expect("record");
    assert_eq!(rec.id, B1_ROOT);
    assert_eq!(Batch::from_record(&rec).expect("decode"), b);
}

#[test]
fn batch_proofs_verify_and_bind_everything() {
    for n in [1usize, 2, 3, 4, 5, 7, 8, 9, 16, 17, 33] {
        let b = claims_batch(n);
        let root = b.root().expect("root");
        for i in 0..n {
            let p = b.prove(i).expect("proof");
            p.verify(&root).expect("verify");
            assert_eq!(b.position(&p.leaf), Some(i));
        }
        assert_eq!(code(b.prove(n)), Err("Invalid"));
    }
    let b = b1();
    let root = b.root().expect("root");
    for i in 0..5 {
        b.prove(i).expect("proof").verify(&root).expect("verify");
    }
    let p = b.prove(1).expect("proof");
    let other_root = claims_batch(5).root().expect("root");
    assert_eq!(code(p.verify(&other_root)), Err("Invalid"));
    let tweak = |f: &dyn Fn(&mut BatchProof)| {
        let mut q = p.clone();
        f(&mut q);
        q.verify(&root)
    };
    assert_eq!(code(tweak(&|q| q.actor = "author-b".into())), Err("Invalid"), "actor");
    assert_eq!(code(tweak(&|q| q.counts = [2, 3, 0])), Err("Invalid"), "counts");
    assert_eq!(code(tweak(&|q| q.index = 0)), Err("Invalid"), "index");
    assert_eq!(code(tweak(&|q| q.index = 5)), Err("Invalid"), "index past");
    assert_eq!(code(tweak(&|q| q.siblings.pop().map(drop).unwrap_or(()))), Err("Invalid"), "short path");
    assert_eq!(code(tweak(&|q| q.siblings[0].0[0] ^= 1)), Err("Invalid"), "sibling");
    assert_eq!(code(tweak(&|q| q.counts = [0, 0, 0])), Err("Invalid"), "no leaves");
    assert_eq!(code(tweak(&|q| q.counts = [u64::MAX, 1, 0])), Err("Invalid"), "overflow");
    assert_eq!(
        code(tweak(&|q| {
            if let Leaf::Item { record_hash, .. } = &mut q.leaf {
                record_hash.0[0] ^= 1;
            }
        })),
        Err("Invalid"),
        "leaf"
    );
}

#[test]
fn proof_leaf_kind_must_match_its_list() {
    // A batch whose claims list holds h and whose sessions list holds the
    // same 32 bytes: the leaf content is equal, the kind byte is not.
    let b = Batch::sorted("x", vec![], vec![h(9)], vec![h(9)]);
    let root = b.root().expect("root");
    let mut p = b.prove(0).expect("proof");
    assert_eq!(p.leaf, Leaf::Claim(h(9)));
    p.verify(&root).expect("ok");
    // Present the claim leaf at the session's index with the claim's path.
    p.index = 1;
    p.siblings = b.prove(1).expect("proof").siblings;
    p.leaf = Leaf::Claim(h(9));
    assert_eq!(code(p.verify(&root)), Err("Invalid"));
    // The kind check itself, without comparing to any root.
    assert_eq!(code(p.root()), Err("Invalid"));
    let one = Batch::sorted("x", vec![("t".into(), "i".into(), h(3))], vec![h(9)], vec![]);
    let mut q = one.prove(1).expect("proof");
    q.root().expect("claim leaf in the claim list");
    q.leaf = Leaf::Session(h(9));
    assert_eq!(code(q.root()), Err("Invalid"), "session leaf in the claim list");
    q.index = 0;
    q.leaf = Leaf::Claim(h(9));
    assert_eq!(code(q.root()), Err("Invalid"), "claim leaf in the item list");
    p.leaf = Leaf::Session(h(9));
    p.verify(&root).expect("the real session leaf");
}

#[test]
fn batch_rules() {
    let ok = b1();
    let mut cases: Vec<(&str, Batch)> = Vec::new();
    cases.push(("empty", Batch::sorted("x", vec![], vec![], vec![])));
    cases.push(("actor text", Batch { actor: "Team Author".into(), ..ok.clone() }));
    let mut unsorted = ok.clone();
    unsorted.items.swap(0, 1);
    cases.push(("items unsorted", unsorted));
    let mut unsorted = ok.clone();
    unsorted.claims.swap(0, 1);
    cases.push(("claims unsorted", unsorted));
    cases.push(("duplicate claim", Batch::sorted("x", vec![], vec![h(1), h(1)], vec![])));
    cases.push(("zero session", Batch::sorted("x", vec![], vec![], vec![Hash::ZERO])));
    cases.push(("item key NUL", Batch::sorted("x", vec![("t".into(), "a\0".into(), h(1))], vec![], vec![])));
    cases.push(("item zero hash", Batch::sorted("x", vec![("t".into(), "a".into(), Hash::ZERO)], vec![], vec![])));
    for (name, b) in &cases {
        assert!(b.root().is_err(), "{name}");
        assert!(b.to_record(&mut nonces(6)).is_err(), "{name}");
    }
    let too_many = Batch::sorted("x", vec![], vec![], (0..65_537u32).map(|i| {
        let mut x = [1u8; 32];
        x[..4].copy_from_slice(&i.to_be_bytes());
        Hash(x)
    }).collect());
    assert_eq!(code(too_many.root()), Err("Limit"));
    // Items sort by leaf content: the length prefix comes first.
    let b = Batch::sorted("x", vec![("bb".into(), "1".into(), h(1)), ("c".into(), "1".into(), h(1))], vec![], vec![]);
    assert_eq!(b.items[0].0, "c");
    b.root().expect("sorted");
    // A record whose stored order is not ascending does not decode.
    let rec = ok.to_record(&mut nonces(7)).expect("record");
    let mut bad = rec.clone();
    if let Value::List(items) = &mut bad.fields[1].value {
        items.swap(0, 1);
    }
    assert_eq!(code(Batch::from_record(&bad)), Err("Invalid"));
    let mut bad = rec;
    bad.id = h(1).to_hex();
    assert_eq!(code(Batch::from_record(&bad)), Err("Invalid"));
}

// ---------------------------------------------------------------- seals

#[allow(clippy::too_many_arguments)]
fn seal(by: u8, scope: Scope, root: Hash, state: Option<State>, chain: &str, prev: Option<Hash>, seq: u64, actor: &str, time_ms: i64) -> Seal {
    let mut s = Seal {
        scope,
        root,
        state,
        chain: chain.into(),
        prev,
        seq,
        actor: actor.into(),
        time_ms,
        sig: Sig::ed25519(pk(by), [0; 64]),
    };
    s.sig = Sig::ed25519(pk(by), sshsig_sign(&seed(by), NAMESPACE, &s.signing_message().expect("msg")));
    s
}

fn state() -> State {
    State {
        db_root: h(0xe1),
        level_roots: vec![(0, h(0xe2)), (1, h(0xe3))],
    }
}

const PACK: &[u8] = b"datadesk test pack bytes";

/// A claim lookup that finds nothing (these seals are not automation batch
/// seals; `tests/e4_t3_status.rs` covers the automation rule).
fn no_claim(_: &Hash) -> Option<&'static Claim> {
    None
}

fn four_seals() -> [Seal; 5] {
    let batch = seal(A, Scope::Batch, hx(B1_ROOT), None, "", None, 0, "author", 1_700_000_100_000);
    let snap = seal(MNT, Scope::Snapshot, hx(STATE_HASH), Some(state()), "", None, 0, "maintainer", 1_700_000_200_000);
    let rel1 = seal(REL, Scope::Release, release_root(PACK), None, "release", None, 1, "release", 1_700_000_300_000);
    let rel2 = seal(
        REL,
        Scope::Release,
        release_root(b"datadesk test pack bytes 2"),
        None,
        "release",
        Some(rel1.id().expect("id")),
        2,
        "release",
        1_700_000_400_000,
    );
    let carry = seal(OWN, Scope::Carry, hx(CARRY_ROOT), None, "", None, 0, "owner", 1_700_000_500_000);
    [batch, snap, rel1, rel2, carry]
}

fn carry_batch() -> Batch {
    Batch::sorted("owner", vec![("_claims".into(), C1_ID.into(), h(0xf1))], vec![], vec![])
}

#[test]
fn seal_golden_vectors() {
    let [batch, snap, rel1, rel2, carry] = four_seals();
    assert_eq!(hex(&sha256(&batch.signing_message().expect("msg"))), S_BATCH_MSG_SHA256);
    assert_eq!(hex(batch.sig.sig()), S_BATCH_SIG);
    assert_eq!(state().hash().expect("state").to_hex(), STATE_HASH);
    assert_eq!(release_root(PACK).to_hex(), PACK_ROOT);
    assert_eq!(carry_batch().root().expect("root").to_hex(), CARRY_ROOT);
    for (name, s, want) in [
        ("batch", &batch, S_BATCH_ID),
        ("snapshot", &snap, S_SNAP_ID),
        ("release 1", &rel1, S_REL1_ID),
        ("release 2", &rel2, S_REL2_ID),
        ("carry", &carry, S_CARRY_ID),
    ] {
        assert_eq!(s.id().expect("id").to_hex(), want, "{name}");
        s.verify_sig().expect("signature");
        assert_eq!(s.check(), Ok(()), "{name}");
        let rec = s.to_record(&mut nonces(8)).expect("record");
        assert_eq!(rec.id, want);
        assert_eq!(&Seal::from_record(&rec).expect("decode"), s);
    }
    assert_eq!(batch.check_batch(&b1(), no_claim), Ok(()));
    assert_eq!(carry.check_batch(&carry_batch(), no_claim), Ok(()));
    assert_eq!(rel1.check_release(PACK), Ok(()));
    // The signature covers the key: a seal re-labelled with another key
    // fails, and so does any changed field.
    let mut other = batch.clone();
    other.sig = Sig::ed25519(pk(OWN), batch.sig.sig().try_into().expect("64"));
    assert!(other.verify_sig().is_err());
    let mut moved = batch;
    moved.time_ms += 1;
    assert!(moved.verify_sig().is_err());
    assert_ne!(moved.id().expect("id").to_hex(), S_BATCH_ID);
}

#[test]
fn seal_scope_table() {
    let [batch, snap, rel1, rel2, carry] = four_seals();
    let bad = |s: &Seal| matches!(s.check(), Err(SealFault::BadScope(_)));
    let edit = |s: &Seal, f: &dyn Fn(&mut Seal)| {
        let mut x = s.clone();
        f(&mut x);
        x
    };
    // Only release seals are chained.
    for s in [&batch, &snap, &carry] {
        assert!(bad(&edit(s, &|x| x.chain = "release".into())), "{:?} chain", s.scope);
        assert!(bad(&edit(s, &|x| x.seq = 1)), "{:?} seq", s.scope);
        assert!(bad(&edit(s, &|x| x.prev = Some(h(1)))), "{:?} prev", s.scope);
    }
    assert!(bad(&edit(&rel1, &|x| x.seq = 0)));
    assert!(bad(&edit(&rel1, &|x| x.chain = "release-2".into())));
    assert!(bad(&edit(&rel1, &|x| x.prev = Some(h(1)))), "seq 1 with prev");
    assert!(bad(&edit(&rel2, &|x| x.prev = None)), "seq 2 without prev");
    // Only snapshot seals carry a state, and it must hash to the root.
    for s in [&batch, &rel1, &carry] {
        assert!(bad(&edit(s, &|x| x.state = Some(state()))), "{:?} state", s.scope);
    }
    assert!(bad(&edit(&snap, &|x| x.state = None)));
    assert!(bad(&edit(&snap, &|x| x.state.as_mut().expect("st").level_roots[1].1 = h(0xe1))), "same db_root, other level root");
    assert!(bad(&edit(&snap, &|x| x.state.as_mut().expect("st").level_roots.pop().map(drop).unwrap_or(()))), "level dropped");
    assert!(bad(&edit(&snap, &|x| x.root = h(9))), "root not the state");
    // Who signs which scope (names only; keys are the trust view's).
    assert!(bad(&edit(&batch, &|x| x.actor = "owner".into())));
    assert!(bad(&edit(&batch, &|x| x.actor = "release".into())));
    assert!(bad(&edit(&batch, &|x| x.actor = "unattributed".into())));
    assert_eq!(edit(&batch, &|x| x.actor = "maintainer".into()).check(), Ok(()));
    assert!(bad(&edit(&snap, &|x| x.actor = "author".into())));
    assert_eq!(edit(&snap, &|x| x.actor = "owner".into()).check(), Ok(()));
    assert!(bad(&edit(&rel1, &|x| x.actor = "maintainer".into())));
    assert!(bad(&edit(&carry, &|x| x.actor = "maintainer".into())));
    // Value rules.
    let malformed = |s: &Seal| matches!(s.check(), Err(SealFault::Malformed(_)));
    assert!(malformed(&edit(&batch, &|x| x.actor = "Author".into())));
    assert!(malformed(&edit(&batch, &|x| x.root = Hash::ZERO)));
    assert!(malformed(&edit(&rel2, &|x| x.prev = Some(Hash::ZERO))));
    assert!(malformed(&edit(&rel1, &|x| x.seq = u64::MAX)));
    assert!(malformed(&edit(&snap, &|x| {
        x.state.as_mut().expect("st").level_roots = (0..=150).map(|l| (l, h(l + 1))).collect();
    })));
    // Over 4 KiB: writing is Limit, not Invalid.
    let huge = edit(&snap, &|x| {
        let st = State {
            db_root: h(0xe1),
            level_roots: (0..=150).map(|l| (l, h(l + 1))).collect(),
        };
        x.root = st.hash().expect("h");
        x.state = Some(st);
    });
    assert!(huge.over_limit());
    assert_eq!(code(huge.to_record(&mut nonces(9))), Err("Limit"));
    assert!(!snap.over_limit());
    // Binding to the signed object.
    assert!(matches!(batch.check_batch(&claims_batch(2), no_claim), Err(SealFault::BadScope(_))));
    let mut other_actor = b1();
    other_actor.actor = "author-b".into();
    assert!(matches!(edit(&batch, &|x| x.root = other_actor.root().expect("r")).check_batch(&other_actor, no_claim), Err(SealFault::BadScope(_))));
    let with_claim = Batch::sorted("owner", carry_batch().items, vec![h(3)], vec![]);
    assert!(matches!(edit(&carry, &|x| x.root = with_claim.root().expect("r")).check_batch(&with_claim, no_claim), Err(SealFault::BadScope(_))));
    assert!(matches!(snap.check_batch(&b1(), no_claim), Err(SealFault::BadScope(_))));
    assert!(matches!(rel1.check_release(b"datadesk test pack bytes 2"), Err(SealFault::BadScope(_))));
    let mut flipped = PACK.to_vec();
    flipped[3] ^= 1;
    assert!(matches!(rel1.check_release(&flipped), Err(SealFault::BadScope(_))));
    assert!(matches!(batch.check_release(PACK), Err(SealFault::BadScope(_))));
    assert_eq!(SealFault::BadScope("x").code(), "bad-scope");
    assert_eq!(SealFault::Malformed("x").code(), "malformed");
    // A seal out of scope is refused on write, decodes on read.
    let out = edit(&rel1, &|x| x.seq = 0);
    assert_eq!(code(out.to_record(&mut nonces(9))), Err("Invalid"));
    let rec = rel1.to_record(&mut nonces(9)).expect("record");
    let mut zero_seq = rec.clone();
    zero_seq.fields[5].value = Value::Int(0);
    zero_seq.id = out.id().expect("id").to_hex();
    assert!(bad(&Seal::from_record(&zero_seq).expect("decodes")));
    let mut neg = rec.clone();
    neg.fields[5].value = Value::Int(-1);
    assert_eq!(code(Seal::from_record(&neg)), Err("Invalid"));
    let mut alg = rec.clone();
    alg.fields[8].value = s("ssh-rsa");
    assert_eq!(code(Seal::from_record(&alg)), Err("Invalid"));
    let mut scope = rec;
    scope.fields[0].value = s("reset");
    assert_eq!(code(Seal::from_record(&scope)), Err("Invalid"));
}

// ---------------------------------------------------------------- anchors

fn anchor(seq: u64, prev: Option<Hash>, release: u8, revoked: Vec<Revoked>, signers: &[u8]) -> AnchorStatement {
    let mut a = AnchorStatement {
        seq,
        prev,
        owner_keys: vec![epk(OWN)],
        maintainer_keys: vec![epk(MNT)],
        release_keys: vec![epk(release)],
        automation_keys: vec![],
        revoked,
        release_floor: 0,
        withdrawn: vec![],
        sigs: vec![],
    };
    let msg = a.signing_message().expect("msg");
    let mut sigs: Vec<Sig> = signers
        .iter()
        .map(|sd| Sig::ed25519(pk(*sd), sshsig_sign(&seed(*sd), NAMESPACE, &msg)))
        .collect();
    sigs.sort_by_key(|s| s.key().bytes());
    a.sigs = sigs;
    a
}

#[test]
fn anchor_golden_vectors_and_rules() {
    let a0 = anchor(0, None, REL, vec![], &[OWN]);
    assert_eq!(a0.id().expect("id").to_hex(), ANCHOR0_ID);
    let rel1 = hx(S_REL1_ID);
    let retire = Revoked {
        key: epk(REL),
        role: Role::Release,
        kind: Revocation::Retired,
        cut: Some((1, rel1)),
    };
    let a1 = anchor(1, Some(hx(ANCHOR0_ID)), REL2, vec![retire.clone()], &[OWN]);
    assert_eq!(a1.id().expect("id").to_hex(), ANCHOR1_ID);
    for a in [&a0, &a1] {
        let bytes = a.encode().expect("encode");
        assert_eq!(&AnchorStatement::decode(&bytes).expect("decode"), a);
        let msg = a.signing_message().expect("msg");
        a.sigs[0].verify(&msg).expect("owner signature");
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(code(AnchorStatement::decode(&trailing)), Err("Invalid"));
    }
    // The signatures are in the id, not in the signed message.
    let mut unsigned = a1.clone();
    unsigned.sigs.clear();
    assert_eq!(unsigned.signing_message().expect("m"), a1.signing_message().expect("m"));
    assert_ne!(unsigned.id().expect("id"), a1.id().expect("id"));

    let edit = |f: &dyn Fn(&mut AnchorStatement)| {
        let mut x = a1.clone();
        f(&mut x);
        x.check()
    };
    assert!(edit(&|x| x.owner_keys.clear()).is_err(), "no owner");
    assert!(edit(&|x| x.owner_keys = vec![epk(OWN), epk(1), epk(2)]).is_err(), "three owners");
    edit(&|x| {
        x.owner_keys = vec![epk(OWN), epk(1)];
        x.owner_keys.sort_by_key(PublicKey::bytes);
    })
    .expect("two owners");
    assert!(edit(&|x| x.maintainer_keys = (1..=5).map(epk).collect()).is_err(), "five maintainers");
    assert!(edit(&|x| x.prev = None).is_err(), "seq 1 without prev");
    assert!(edit(&|x| x.seq = 0).is_err(), "seq 0 with prev");
    assert!(edit(&|x| x.prev = Some(Hash::ZERO)).is_err(), "zero prev");
    assert!(edit(&|x| x.maintainer_keys = vec![epk(OWN)]).is_err(), "key in two roles");
    assert!(edit(&|x| x.release_keys = vec![epk(REL)]).is_err(), "revoked key in a role");
    assert!(edit(&|x| x.revoked.push(retire.clone())).is_err(), "revoked twice");
    assert!(
        edit(&|x| x.revoked = vec![Revoked { key: epk(7), role: Role::Maintainer, kind: Revocation::Compromised, cut: Some((1, rel1)) }]).is_err(),
        "cut on a maintainer key"
    );
    edit(&|x| x.revoked.push(Revoked { key: epk(7), role: Role::Maintainer, kind: Revocation::Compromised, cut: None })).expect("plain");
    assert!(edit(&|x| x.revoked[0].cut = Some((1, Hash::ZERO))).is_err(), "zero cut");
    assert!(
        edit(&|x| {
            let s = x.sigs[0].clone();
            x.sigs = vec![s.clone(), s];
        })
        .is_err(),
        "signature keys not ascending"
    );
    assert!(edit(&|x| x.seq = u64::MAX).is_err(), "seq past i64");
}

// ---------------------------------------------------------------- dump

fn claim_rec(c: Claim, seed_n: u64) -> Record {
    SignedClaim { claim: c, sig: None }.to_record(&mut nonces(seed_n)).expect("record")
}

#[test]
fn dump_paths_buckets_and_strict_load() {
    let mut near = [0xab; 32];
    near[31] = 0x01;
    let c_near = claim("audit", c1().subject, "author", 1_700_000_000_010, vec![], Hash(near));
    let c_other = claim("audit", c1().subject, "author", 1_700_000_000_011, vec![], h(0xac));
    let batch = b1();
    let seals = four_seals();
    let mut items = vec![
        Item::full(claim_rec(c1(), 10)).expect("i"),
        Item::full(claim_rec(c2(), 11)).expect("i"),
        Item::full(claim_rec(c_near.clone(), 12)).expect("i"),
        Item::full(claim_rec(c_other, 13)).expect("i"),
        Item::full(batch.to_record(&mut nonces(14)).expect("r")).expect("i"),
    ];
    for (i, s) in seals.iter().enumerate() {
        items.push(Item::full(s.to_record(&mut nonces(20 + i as u64)).expect("r")).expect("i"));
    }
    let layout = Layout::new();
    let plan = dump::plan(items, &DumpOptions::new(&layout)).expect("plan");
    let paths: Vec<&str> = plan.files().map(|(p, _)| p).collect();
    let same = "db/_claims/ab/abababababab.vtx";
    assert!(paths.contains(&same));
    assert!(paths.contains(&"db/_claims/ac/acacacacacac.vtx"));
    assert!(paths.contains(&format!("db/_batches/92/{}.vtx", &B1_ROOT[..12]).as_str()));
    assert!(paths.contains(&format!("db/_seals/67/{}.vtx", &S_BATCH_ID[..12]).as_str()));
    assert!(paths.contains(&format!("db/_seals/b7/{}.vtx", &S_REL1_ID[..12]).as_str()));
    // c1, c2, and c_near share a session prefix: one file, in id order.
    let parsed = dump::classify(same, plan.get(same).expect("file")).expect("strict");
    let ids: Vec<&str> = parsed.dump.records.iter().map(|r| r.id()).collect();
    let mut want = vec![C1_ID.to_owned(), C2_ID.to_owned(), c_near.id().expect("id").to_hex()];
    want.sort();
    assert_eq!(ids, want);
    for (p, b) in plan.files() {
        dump::classify(p, b).expect("every evidence file loads strictly");
    }

    // Masked versions: a claim's session is gone, so its path is the one
    // recorded; batches and seals take theirs from the id.
    let masked_claim = claim_rec(c1(), 10).mask().expect("mask");
    assert_eq!(code(dump::plan(vec![Item::masked(masked_claim.clone())], &DumpOptions::new(&layout))), Err("Invalid"));
    let recorded = |t: &str, _: &str| (t == "_claims").then(|| same.to_owned());
    let opts = DumpOptions {
        layout: &layout,
        held: None,
        masked_path: Some(&recorded),
    };
    let mp = dump::plan(vec![Item::masked(masked_claim)], &opts).expect("recorded path");
    assert_eq!(mp.files().map(|(p, _)| p).collect::<Vec<_>>(), vec![same]);
    dump::classify(same, mp.get(same).expect("f")).expect("masked loads");
    let masked_batch = batch.to_record(&mut nonces(14)).expect("r").mask().expect("mask");
    let bp = dump::plan(vec![Item::masked(masked_batch)], &DumpOptions::new(&layout)).expect("id path");
    assert_eq!(
        bp.files().map(|(p, _)| p.to_owned()).collect::<Vec<_>>(),
        vec![format!("db/_batches/92/{}.vtx", &B1_ROOT[..12])]
    );

    // A live evidence record whose id is not its content id makes the file
    // unusable.
    let bad_claim = {
        let mut r = claim_rec(c1(), 30);
        r.id = C2_ID.into();
        r
    };
    let bad_batch = {
        let mut r = batch.to_record(&mut nonces(31)).expect("r");
        r.id = h(0x7b).to_hex();
        r
    };
    let bad_seal = {
        let mut r = seals[0].to_record(&mut nonces(32)).expect("r");
        r.fields[7].value = Value::Int(5);
        r
    };
    for (name, rec) in [("claim", bad_claim), ("batch", bad_batch), ("seal", bad_seal)] {
        let plan = dump::plan(vec![Item::full(rec).expect("i")], &DumpOptions::new(&layout)).expect("plan");
        let (p, b) = plan.files().next().expect("one file");
        assert!(matches!(dump::classify(p, b), Err(BadReason::SystemRecord { .. })), "{name}");
    }
    // A claim without a session field has no path.
    let mut no_session = claim_rec(c1(), 33);
    no_session.fields.retain(|f| f.name != "session");
    assert_eq!(code(layout.path_of(&no_session)), Err("Invalid"));
}

// ---------------------------------------------------------------- RSA-4096 shapes and automation

/// Stored bytes of a format-only RSA-4096 key (test only: dummy modulus,
/// no signing secret exists).
fn rsa_bytes(i: u8) -> Vec<u8> {
    let mut b = cretula::evidence::RSA_PREFIX.to_vec();
    b.push(0xc0 + i);
    b.extend(std::iter::repeat_n(i, 510));
    b.push(1);
    b
}

fn rsa(i: u8) -> PublicKey {
    PublicKey::from_bytes(&rsa_bytes(i)).expect("rsa key")
}

#[test]
fn key_and_signature_shapes() {
    assert_eq!(rsa(1).bytes(), rsa_bytes(1));
    assert_eq!(rsa(1).bytes().len(), 535);
    assert!(rsa(1).is_rsa() && !epk(A).is_rsa());
    assert_eq!(epk(A).bytes(), pk(A).to_vec());
    let mut bad = rsa_bytes(1);
    bad[14] ^= 1; // exponent byte
    assert_eq!(code(PublicKey::from_bytes(&bad)), Err("Invalid"), "prefix");
    let mut bad = rsa_bytes(1);
    bad[23] = 0x40;
    assert_eq!(code(PublicKey::from_bytes(&bad)), Err("Invalid"), "4095-bit modulus");
    let mut bad = rsa_bytes(1);
    bad[534] = 2;
    assert_eq!(code(PublicKey::from_bytes(&bad)), Err("Invalid"), "even modulus");
    for len in [0, 31, 33, 64, 534, 536] {
        assert_eq!(code(PublicKey::from_bytes(&vec![0x80; len])), Err("Invalid"), "{len}");
    }
    for len in [0, 63, 65, 511, 513] {
        assert_eq!(code(Sig::new(rsa(1), &vec![1; len])), Err("Invalid"), "rsa {len}");
    }
    assert_eq!(code(Sig::new(epk(A), &[1; 512])), Err("Invalid"));
    let rs = Sig::new(rsa(1), &[0x5a; 512]).expect("rsa sig");
    assert_eq!(code(rs.verify(b"anything")), Err("Invalid"), "filler RSA signature fails rsa.rs verification");

    // The RSA frame: ssh-rsa key blob, rsa-sha2-512, exactly 512 bytes.
    let blob = rs.blob();
    assert_eq!(hex(&sha256(&blob)), RSA_BLOB_SHA256);
    let f = sshsig::parse_frame(&blob).expect("frame");
    assert_eq!(f.key_blob, rsa_bytes(1));
    assert_eq!(f.sig_type, b"rsa-sha2-512");
    assert_eq!(Sig::from_blob(&blob, &rsa(1)).expect("entry"), rs);
    assert_eq!(Sig::from_armored(rs.armored().as_bytes(), &rsa(1)).expect("armored"), rs);
    assert_eq!(code(Sig::from_blob(&blob, &rsa(2))), Err("Invalid"), "other key");
    for (ty, len) in [(&b"rsa-sha2-256"[..], 512), (b"ssh-rsa", 512), (b"rsa-sha2-512", 511), (b"rsa-sha2-512", 513)] {
        let other = sshsig::frame_blob(&rsa_bytes(1), NAMESPACE, ty, &vec![0x5a; len]).expect("blob");
        assert_eq!(code(Sig::from_blob(&other, &rsa(1))), Err("Invalid"), "{len}");
    }
    // An Ed25519 frame never passes as RSA and back.
    let ed = base64::decode(C1_BLOB_B64.as_bytes()).expect("b64");
    assert_eq!(code(Sig::from_blob(&ed, &rsa(1))), Err("Invalid"));
    // Ed25519 frames are byte for byte what they were.
    assert_eq!(Sig::from_blob(&ed, &epk(A)).expect("ed").blob(), ed);
}

#[test]
fn rsa_keys_only_for_anchor_roles() {
    // Claims: owner may sign with RSA; a role actor may not.
    let owner = SignedClaim {
        claim: confirm(None),
        sig: Some(Sig::new(rsa(1), &[0x5a; 512]).expect("sig")),
    };
    assert_eq!(owner.malformed(), None);
    let rec = owner.to_record(&mut nonces(40)).expect("record");
    assert_eq!(SignedClaim::from_record(&rec).expect("decode"), owner);
    let actor = SignedClaim {
        claim: c1(),
        sig: Some(Sig::new(rsa(1), &[0x5a; 512]).expect("sig")),
    };
    assert!(actor.malformed().is_some());
    assert_eq!(code(actor.to_record(&mut nonces(41))), Err("Invalid"));

    // Seals: an RSA release seal; its record and id.
    let mut rel = seal(REL, Scope::Release, release_root(PACK), None, "release", None, 1, "release", 1_700_000_600_000);
    rel.sig = Sig::new(rsa(1), &[0x5a; 512]).expect("sig");
    assert_eq!(rel.id().expect("id").to_hex(), RSA_SEAL_ID);
    assert_eq!(rel.check(), Ok(()));
    let rec = rel.to_record(&mut nonces(42)).expect("record");
    assert_eq!(rec.field("alg"), Some(&s("sshsig-rsa-sha2-512")));
    assert_eq!(Seal::from_record(&rec).expect("decode"), rel);
    let mut wrong_alg = rec.clone();
    wrong_alg.fields[8].value = s("sshsig-ed25519");
    assert_eq!(code(Seal::from_record(&wrong_alg)), Err("Invalid"));
    let mut short = rec;
    short.fields[10].value = Value::Bytes(vec![0x5a; 511]);
    assert_eq!(code(Seal::from_record(&short)), Err("Invalid"));
    let [batch, ..] = four_seals();
    let mut rsa_batch = batch;
    rsa_batch.sig = Sig::new(rsa(1), &[0x5a; 512]).expect("sig");
    assert!(matches!(rsa_batch.check(), Err(SealFault::BadScope(_))), "role actor with an RSA key");
    // A snapshot seal with 16 level roots and an RSA key fits in 4 KiB.
    let st = State {
        db_root: h(0xe1),
        level_roots: (0..16).map(|l| (l, h(l + 1))).collect(),
    };
    let mut big = seal(MNT, Scope::Snapshot, st.hash().expect("h"), Some(st), "", None, 0, "maintainer", 1);
    big.sig = Sig::new(rsa(2), &[0x5a; 512]).expect("sig");
    assert_eq!(big.check(), Ok(()));

    // Anchors: two RSA owners, two RSA release keys, one Ed25519 maintainer.
    let sigs = vec![
        Sig::new(rsa(1), &[0x5b; 512]).expect("sig"),
        Sig::new(rsa(2), &[0x5c; 512]).expect("sig"),
    ];
    let a = AnchorStatement {
        seq: 0,
        prev: None,
        owner_keys: vec![rsa(1), rsa(2)],
        maintainer_keys: vec![epk(MNT)],
        release_keys: vec![rsa(3), rsa(4)],
        automation_keys: vec![],
        revoked: vec![],
        release_floor: 0,
        withdrawn: vec![],
        sigs,
    };
    assert_eq!(a.id().expect("id").to_hex(), RSA_ANCHOR_ID);
    assert_eq!(AnchorStatement::decode(&a.encode().expect("e")).expect("d"), a);
    let mut dup = a.clone();
    dup.release_keys = vec![rsa(1)];
    assert!(dup.check().is_err(), "RSA key in two roles");
    let mut unsorted = a;
    unsorted.sigs.reverse();
    assert!(unsorted.check().is_err(), "signature keys not ascending by bytes");
}

#[test]
fn automation_states_only_confirm_and_retract() {
    let mut c = confirm(Some(Value::Int(1_700_086_400_000)));
    c.actor = "automation".into();
    assert_eq!(c.malformed(), None);
    let mut r = retract(hx(C1_ID));
    r.actor = "automation".into();
    assert_eq!(r.malformed(), None);
    let mut a = c1();
    a.actor = "automation".into();
    assert!(a.malformed().is_some());
    let mut p = purge(vec![target("t", "i", 1)]);
    p.actor = "automation".into();
    assert!(p.malformed().is_some());
    // Its own batch seal; never a snapshot seal.
    let auto_batch = seal(A, Scope::Batch, h(7), None, "", None, 0, "automation", 1);
    assert_eq!(auto_batch.check(), Ok(()));
    let auto_snap = seal(A, Scope::Snapshot, hx(STATE_HASH), Some(state()), "", None, 0, "automation", 1);
    assert!(matches!(auto_snap.check(), Err(SealFault::BadScope(_))));
}
// ---------------------------------------------------------------- frame checks, key entries, write limits

/// An SSHSIG blob built field by field, so one field at a time can break.
fn frame(magic: &[u8], version: u32, key_blob: &[u8], sig_type: &[u8], sig: &[u8], extra_in_sig: &[u8]) -> Vec<u8> {
    let put = |o: &mut Vec<u8>, b: &[u8]| {
        o.extend_from_slice(&u32::try_from(b.len()).expect("len").to_be_bytes());
        o.extend_from_slice(b);
    };
    let mut sg = Vec::new();
    put(&mut sg, sig_type);
    put(&mut sg, sig);
    sg.extend_from_slice(extra_in_sig);
    let mut out = magic.to_vec();
    out.extend_from_slice(&version.to_be_bytes());
    put(&mut out, key_blob);
    put(&mut out, NAMESPACE);
    put(&mut out, b"");
    put(&mut out, b"sha512");
    put(&mut out, &sg);
    out
}

#[test]
fn frame_checks_hold_for_both_key_types() {
    let ed = Sig::from_blob(&base64::decode(C1_BLOB_B64.as_bytes()).expect("b64"), &epk(A)).expect("ed");
    let rs = Sig::new(rsa(1), &[0x5a; 512]).expect("rsa");
    for (name, s, ty) in [("ed25519", &ed, &b"ssh-ed25519"[..]), ("rsa", &rs, &b"rsa-sha2-512"[..])] {
        let key = s.key().clone();
        let kb = key.ssh_blob();
        let good = frame(b"SSHSIG", 1, &kb, ty, s.sig(), b"");
        assert_eq!(good, s.blob(), "{name}");
        assert_eq!(&Sig::from_blob(&good, &key).expect("good"), s, "{name}");
        for (what, bad) in [
            ("version 0", frame(b"SSHSIG", 0, &kb, ty, s.sig(), b"")),
            ("version 2", frame(b"SSHSIG", 2, &kb, ty, s.sig(), b"")),
            ("magic", frame(b"SSHSIH", 1, &kb, ty, s.sig(), b"")),
            ("magic case", frame(b"sshsig", 1, &kb, ty, s.sig(), b"")),
            ("byte after the signature string", frame(b"SSHSIG", 1, &kb, ty, s.sig(), &[0])),
        ] {
            assert!(sshsig::parse_frame(&bad).is_err(), "{name} {what}: parse_frame");
            assert_eq!(code(Sig::from_blob(&bad, &key)), Err("Invalid"), "{name} {what}");
            assert_eq!(code(Sig::from_armored(sshsig::armor(&bad).as_bytes(), &key)), Err("Invalid"), "{name} {what} armored");
        }
        let armored = s.armored();
        assert_eq!(&Sig::from_armored(armored.as_bytes(), &key).expect("armored"), s, "{name}");
        for (what, tail) in [("x", "x".to_owned()), ("space", " ".to_owned()), ("second armor", armored.clone())] {
            let text = format!("{armored}{tail}");
            assert!(sshsig::dearmor(text.as_bytes()).is_err(), "{name} {what}: dearmor");
            assert_eq!(code(Sig::from_armored(text.as_bytes(), &key)), Err("Invalid"), "{name} text after END: {what}");
        }
    }
}

#[test]
fn key_entries_from_frames_blobs_and_pub_lines() {
    // From a frame.
    let ed_blob = base64::decode(C1_BLOB_B64.as_bytes()).expect("b64");
    assert_eq!(Sig::framed_key(&ed_blob).expect("ed"), epk(A));
    let rs = Sig::new(rsa(1), &[0x5a; 512]).expect("rsa");
    assert_eq!(Sig::framed_key(&rs.blob()).expect("rsa"), rsa(1));
    assert_eq!(code(Sig::framed_key(&ed_blob[..20])), Err("Invalid"));
    // From OpenSSH key blobs.
    assert_eq!(PublicKey::from_ssh_blob(&epk(A).ssh_blob()).expect("ed"), epk(A));
    assert_eq!(PublicKey::from_ssh_blob(&rsa_bytes(1)).expect("rsa"), rsa(1));
    let mut trailing = epk(A).ssh_blob();
    trailing.push(0);
    assert_eq!(code(PublicKey::from_ssh_blob(&trailing)), Err("Invalid"));
    let mut short = epk(A).ssh_blob();
    short.pop();
    assert_eq!(code(PublicKey::from_ssh_blob(&short)), Err("Invalid"));
    let mut rsa_trailing = rsa_bytes(1);
    rsa_trailing.push(0);
    assert_eq!(code(PublicKey::from_ssh_blob(&rsa_trailing)), Err("Invalid"));
    // A 32-byte prefix of an ssh-rsa blob is not a raw Ed25519 key (found by
    // the fuzz loop).
    assert_eq!(code(PublicKey::from_ssh_blob(&rsa_bytes(1)[..32])), Err("Invalid"));
    let mut ecdsa = Vec::new();
    ecdsa.extend_from_slice(&19u32.to_be_bytes());
    ecdsa.extend_from_slice(b"ecdsa-sha2-nistp256");
    assert_eq!(code(PublicKey::from_ssh_blob(&ecdsa)), Err("Invalid"));
    // From .pub lines (the ssh-keygen test key, and an RSA-4096 line).
    let line = include_bytes!("data/sshsig/key.pub");
    let want = PublicKey::Ed25519(sshsig::parse_public_key(line).expect("key").key);
    assert_eq!(PublicKey::from_openssh_line(line).expect("ed line"), want);
    let rsa_line = format!("ssh-rsa {} owner-main\n", base64::encode(&rsa_bytes(1)));
    assert_eq!(PublicKey::from_openssh_line(rsa_line.as_bytes()).expect("rsa line"), rsa(1));
    let no_comment = format!("  ssh-rsa\t{}  ", base64::encode(&rsa_bytes(2)));
    assert_eq!(PublicKey::from_openssh_line(no_comment.as_bytes()).expect("rsa line"), rsa(2));
    for (what, bad) in [
        ("type differs", format!("ssh-ed25519 {}", base64::encode(&rsa_bytes(1)))),
        ("type differs 2", format!("ssh-rsa {}", base64::encode(&epk(A).ssh_blob()))),
        ("no blob", "ssh-rsa".to_owned()),
        ("bad base64", "ssh-rsa AAAA=AAA".to_owned()),
        ("two lines", format!("ssh-rsa {}\nssh-rsa x", base64::encode(&rsa_bytes(1)))),
        ("3072-bit", format!("ssh-rsa {}", base64::encode(&rsa_bytes(1)[..400]))),
    ] {
        assert_eq!(code(PublicKey::from_openssh_line(bad.as_bytes())), Err("Invalid"), "{what}");
    }
}

#[test]
fn every_write_over_a_size_limit_is_limit() {
    // Anchor statements over 32 KiB.
    let a = AnchorStatement {
        seq: 0,
        prev: None,
        owner_keys: vec![epk(OWN)],
        maintainer_keys: vec![],
        release_keys: vec![],
        automation_keys: vec![],
        revoked: (1..=60)
            .map(|i| Revoked {
                key: rsa(i),
                role: Role::Owner,
                kind: Revocation::Retired,
                cut: None,
            })
            .collect(),
        release_floor: 0,
        withdrawn: vec![],
        sigs: vec![],
    };
    assert_eq!(code(a.check()), Err("Limit"));
    assert_eq!(code(a.encode()), Err("Limit"));
    assert_eq!(code(a.signing_message()), Err("Limit"));
    assert_eq!(code(AnchorStatement::decode(&vec![0; 33 << 10])), Err("Limit"));
    // Batches over 65,536 leaves (also in batch_rules), through the record.
    let many = Batch::sorted(
        "x",
        vec![],
        (0..65_537u32)
            .map(|i| {
                let mut x = [1u8; 32];
                x[..4].copy_from_slice(&i.to_be_bytes());
                Hash(x)
            })
            .collect(),
        vec![],
    );
    assert_eq!(code(many.to_record(&mut nonces(50))), Err("Limit"));
    // Claims over 4 KiB and purges over 4,096 targets are in
    // claim_value_rules_make_malformed_claims; seals over 4 KiB in
    // seal_scope_table.
}