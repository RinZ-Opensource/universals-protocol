//! Checks the `ws_admission` section of `vectors/proto/relay_ticket_v3.json`:
//! the RT3 WebSocket upgrade proof and the query / Hello / claims consistency
//! cases.
//!
//! This crate does not implement RT3 token verification, the upgrade proof, the
//! query parser or the Hello identity check; the relay (Cloud) does, and the
//! Hub and Link only sign. So this test carries a small reference verifier,
//! built on the crate's wire types and `universals-crypto`'s Ed25519, and
//! checks that it reaches every expected verdict. It is test code, not API.

use serde_json::Value;
use universals_crypto::{ed25519_public_key_from_pkcs8, sign_ed25519, verify_ed25519};
use universals_proto::{
    decode_hex, encode_hex, RelayCapabilityTicketAuthorizationV3, RelayCapabilityTicketClaimsV3,
    RelayClientMessage, RelayPeerRole, RelaySessionAdmissionV1,
    RELAY_CAPABILITY_TICKET_V3_AUDIENCE, RELAY_CAPABILITY_TICKET_V3_ISSUER,
    RELAY_SESSION_ADMISSION_SCHEMA_V1, RELAY_TICKET_V3_VECTORS_JSON,
};

const TOKEN_PREFIX: &str = "universals-rt3.";
const TICKET_DOMAIN: &[u8] = b"universals-relay-ticket-v3\0";
const PROOF_DOMAIN: &str = "universals-relay-ws-proof-v1";
const PROOF_HEADER_MAX_LEN: usize = 256;
const PKCS8_V2_PREFIX: &str = "3051020101300506032b657004220420";
/// The proof `src-tauri/src/agent/relay_auth.rs` in the Hub pins for the same
/// agent ticket fields and key. Keeping it here ties the two together.
const HUB_PINNED_AGENT_PROOF: &str =
    "v1.qlnsf_062Mu3xUQZouK5moTOLx_VQCFVjTDmazpAp_tcg4QpHNGss2iDtKNVO0VG1QKSTkPtsbcGE9XJJVIVDg";

fn document() -> Value {
    serde_json::from_str(RELAY_TICKET_V3_VECTORS_JSON).expect("relay ticket vector should parse")
}

fn section(document: &Value) -> &Value {
    &document["ws_admission"]
}

fn str_of<'a>(value: &'a Value, name: &str) -> &'a str {
    value[name]
        .as_str()
        .unwrap_or_else(|| panic!("{name} should be a string"))
}

// ---- strict unpadded base64url (RFC 4648 §5) -----------------------------

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64u_encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let block = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        let chars = chunk.len() + 1;
        for index in 0..chars {
            out.push(ALPHABET[((block >> (18 - 6 * index)) & 0x3f) as usize] as char);
        }
    }
    out
}

/// Rejects padding, the standard alphabet, and non-zero trailing bits.
fn b64u_decode(input: &str) -> Option<Vec<u8>> {
    if input.is_empty() || input.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::new();
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    for byte in input.bytes() {
        let value = ALPHABET.iter().position(|&symbol| symbol == byte)? as u32;
        accumulator = (accumulator << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((accumulator >> bits) as u8);
            accumulator &= (1 << bits) - 1;
        }
    }
    (accumulator == 0 && b64u_encode(&out) == input).then_some(out)
}

#[test]
fn strict_base64url_helpers_round_trip() {
    for length in 0..70 {
        let bytes: Vec<u8> = (0..length).map(|index| (index * 37 + 11) as u8).collect();
        let encoded = b64u_encode(&bytes);
        assert!(!encoded.contains('='));
        if !bytes.is_empty() {
            assert_eq!(b64u_decode(&encoded).as_deref(), Some(bytes.as_slice()));
        }
    }
    assert_eq!(b64u_decode("AA=="), None);
    assert_eq!(b64u_decode("AB"), None, "non-zero trailing bits");
    assert_eq!(b64u_decode("+/"), None, "standard alphabet");
}

// ---- reference verifier --------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
struct Rejection {
    stage: &'static str,
    reason: &'static str,
}

const INVALID_REQUEST: Rejection = Rejection {
    stage: "query",
    reason: "invalid_request",
};
const INVALID_TICKET: Rejection = Rejection {
    stage: "ticket",
    reason: "invalid_ticket",
};
const INVALID_PROOF: Rejection = Rejection {
    stage: "proof",
    reason: "invalid_proof",
};

struct Query {
    room_id: String,
    peer_id: String,
    role: RelayPeerRole,
}

fn is_lowercase_hex_32(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Exactly `room_id`, `peer_id` and `role`, once each, in any order. The peer
/// namespace follows the role. The vectors contain no percent-encoding.
fn parse_query(query: &str) -> Result<Query, Rejection> {
    let mut room_id = None;
    let mut peer_id = None;
    let mut role = None;
    let pairs: Vec<&str> = query.split('&').filter(|pair| !pair.is_empty()).collect();
    if pairs.len() != 3 {
        return Err(INVALID_REQUEST);
    }
    for pair in pairs {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let slot = match name {
            "room_id" => &mut room_id,
            "peer_id" => &mut peer_id,
            "role" => &mut role,
            _ => return Err(INVALID_REQUEST),
        };
        if slot.replace(value.to_owned()).is_some() {
            return Err(INVALID_REQUEST);
        }
    }
    let (Some(room_id), Some(peer_id), Some(role)) = (room_id, peer_id, role) else {
        return Err(INVALID_REQUEST);
    };
    let (role, peer_prefix) = match role.as_str() {
        "agent" => (RelayPeerRole::Agent, "hp_"),
        "client" => (RelayPeerRole::Client, "lp_"),
        _ => return Err(INVALID_REQUEST),
    };
    let room_ok = room_id
        .strip_prefix("rr_")
        .and_then(b64u_decode)
        .is_some_and(|bytes| bytes.len() == 16);
    let peer_ok = peer_id
        .strip_prefix(peer_prefix)
        .is_some_and(is_lowercase_hex_32);
    if !room_ok || !peer_ok {
        return Err(INVALID_REQUEST);
    }
    Ok(Query {
        room_id,
        peer_id,
        role,
    })
}

fn role_str(role: RelayPeerRole) -> &'static str {
    match role {
        RelayPeerRole::Agent => "agent",
        RelayPeerRole::Client => "client",
    }
}

fn proof_input(claims: &RelayCapabilityTicketClaimsV3) -> String {
    [
        PROOF_DOMAIN,
        &claims.ticket_id,
        &claims.nonce,
        &claims.room_id,
        &claims.subject_peer_id,
        role_str(claims.role),
    ]
    .join("\n")
}

/// Issuer signature, canonical JCS payload, exact claim shape, time window,
/// issuer/audience, and query == claims.
fn verify_ticket(
    section: &Value,
    token: &str,
    query: &Query,
    at_ms: u64,
) -> Result<RelayCapabilityTicketClaimsV3, Rejection> {
    let body = token.strip_prefix(TOKEN_PREFIX).ok_or(INVALID_TICKET)?;
    let (payload_b64u, signature_b64u) = body.split_once('.').ok_or(INVALID_TICKET)?;
    if signature_b64u.contains('.') {
        return Err(INVALID_TICKET);
    }
    let payload = b64u_decode(payload_b64u).ok_or(INVALID_TICKET)?;
    let signature = b64u_decode(signature_b64u).ok_or(INVALID_TICKET)?;
    if signature.len() != 64 {
        return Err(INVALID_TICKET);
    }

    let parsed: Value = serde_json::from_slice(&payload).map_err(|_| INVALID_TICKET)?;
    // serde_json's default map is ordered, so this prints JCS for RT3's
    // vocabulary (ASCII strings, integers, null).
    if serde_json::to_vec(&parsed).map_err(|_| INVALID_TICKET)? != payload {
        return Err(INVALID_TICKET);
    }
    let claims: RelayCapabilityTicketClaimsV3 =
        serde_json::from_value(parsed).map_err(|_| INVALID_TICKET)?;

    let keys: Vec<&Value> = section["keyring"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|key| key["issuer"] == claims.issuer && key["key_id"] == claims.key_id)
        .collect();
    let [key] = keys.as_slice() else {
        return Err(INVALID_TICKET);
    };
    let issuer_key = b64u_decode(str_of(key, "public_key_b64u")).ok_or(INVALID_TICKET)?;
    let mut signed = TICKET_DOMAIN.to_vec();
    signed.extend_from_slice(&payload);
    verify_ed25519(&issuer_key, &signed, &signature).map_err(|_| INVALID_TICKET)?;

    if claims.not_before_ms > at_ms || claims.issued_at_ms > at_ms || claims.expires_at_ms <= at_ms
    {
        return Err(INVALID_TICKET);
    }
    if claims.issuer != RELAY_CAPABILITY_TICKET_V3_ISSUER
        || claims.audience != RELAY_CAPABILITY_TICKET_V3_AUDIENCE
        || claims.room_id != query.room_id
        || claims.subject_peer_id != query.peer_id
        || claims.role != query.role
    {
        return Err(INVALID_TICKET);
    }
    Ok(claims)
}

fn verify_proof(claims: &RelayCapabilityTicketClaimsV3, header: &str) -> Result<(), Rejection> {
    let encoded = header.strip_prefix("v1.").ok_or(INVALID_PROOF)?;
    if encoded.is_empty() || encoded.contains('.') {
        return Err(INVALID_PROOF);
    }
    let signature = b64u_decode(encoded).ok_or(INVALID_PROOF)?;
    if signature.len() != 64 || claims.confirmation.algorithm != "Ed25519" {
        return Err(INVALID_PROOF);
    }
    let public_key = b64u_decode(&claims.confirmation.public_key_b64u).ok_or(INVALID_PROOF)?;
    if public_key.len() != 32 {
        return Err(INVALID_PROOF);
    }
    verify_ed25519(&public_key, proof_input(claims).as_bytes(), &signature)
        .map_err(|_| INVALID_PROOF)
}

/// The pre-upgrade checks in the relay's order: query shape, proof header
/// presence and size, the ticket, then the proof signature.
fn admit(
    section: &Value,
    token: &str,
    query: &str,
    proof: Option<&str>,
    at_ms: u64,
) -> Result<RelayCapabilityTicketClaimsV3, Rejection> {
    let query = parse_query(query)?;
    let proof = proof
        .filter(|proof| !proof.is_empty() && proof.len() <= PROOF_HEADER_MAX_LEN)
        .ok_or(INVALID_PROOF)?;
    let claims = verify_ticket(section, token, &query, at_ms)?;
    verify_proof(&claims, proof)?;
    Ok(claims)
}

// ---- keys and tickets ----------------------------------------------------

fn key_pkcs8(section: &Value, name: &str) -> Vec<u8> {
    decode_hex(str_of(&section["keys"][name], "private_key_pkcs8_hex")).unwrap()
}

#[test]
fn keys_are_consistent_in_every_published_form() {
    let document = document();
    let section = section(&document);
    let keys = section["keys"].as_object().unwrap();
    assert_eq!(
        keys.keys().map(String::as_str).collect::<Vec<_>>(),
        ["agent", "client", "issuer"]
    );
    for (name, key) in keys {
        let seed_hex = str_of(key, "seed_hex");
        let public_key = b64u_decode(str_of(key, "public_key_b64u")).unwrap();
        assert_eq!(seed_hex.len(), 64, "{name}");
        assert_eq!(
            str_of(key, "private_key_pkcs8_hex"),
            format!(
                "{PKCS8_V2_PREFIX}{seed_hex}812100{}",
                encode_hex(&public_key)
            ),
            "{name} PKCS#8 v2 layout"
        );
        let pkcs8 = key_pkcs8(section, name);
        assert_eq!(
            ed25519_public_key_from_pkcs8(&pkcs8).unwrap(),
            public_key,
            "{name}"
        );
    }

    // The issuer is the file's top-level ticket key, and the only keyring entry.
    assert_eq!(
        str_of(&section["keys"]["issuer"], "private_key_pkcs8_hex"),
        str_of(&document, "private_key_pkcs8_hex")
    );
    let keyring = section["keyring"].as_array().unwrap();
    assert_eq!(keyring.len(), 1);
    assert_eq!(
        str_of(&keyring[0], "public_key_b64u"),
        str_of(&document, "public_key_b64u")
    );
    assert_eq!(
        str_of(&keyring[0], "key_id"),
        str_of(&document["claims"], "key_id")
    );
    assert_ne!(
        str_of(&section["keys"]["client"], "public_key_b64u"),
        str_of(&section["keys"]["issuer"], "public_key_b64u"),
        "the client case must catch a verifier that checks the proof with the issuer key"
    );
}

#[test]
fn tickets_are_signed_canonical_and_self_consistent() {
    let document = document();
    let section = section(&document);
    assert_eq!(str_of(section, "proof_domain_utf8"), PROOF_DOMAIN);
    assert_eq!(
        str_of(section, "proof_header_name"),
        "X-Universals-Relay-Proof"
    );
    assert_eq!(str_of(section, "proof_header_prefix"), "v1.");
    assert_eq!(
        str_of(section, "authorization_header_prefix"),
        "RelayTicket "
    );
    assert_eq!(str_of(section, "websocket_path"), "/link/v1/relay");

    let tickets = section["tickets"].as_object().unwrap();
    assert_eq!(
        tickets.keys().map(String::as_str).collect::<Vec<_>>(),
        ["agent", "client"]
    );
    for (name, ticket) in tickets {
        let claims: RelayCapabilityTicketClaimsV3 =
            serde_json::from_value(ticket["claims"].clone()).expect("claims decode");
        assert_eq!(ticket["proof_signing_key"], *name);

        // Token = prefix . b64u(JCS claims) . b64u(issuer signature).
        let payload = str_of(ticket, "canonical_payload_utf8");
        let token = str_of(ticket, "token");
        let (payload_b64u, _) = token
            .strip_prefix(TOKEN_PREFIX)
            .unwrap()
            .split_once('.')
            .unwrap();
        assert_eq!(b64u_decode(payload_b64u).unwrap(), payload.as_bytes());
        assert_eq!(
            serde_json::to_string(&ticket["claims"]).unwrap(),
            payload,
            "{name} payload is the JCS form of its claims"
        );

        // Query and Hello are the claims' routing identity.
        let role = role_str(claims.role);
        assert_eq!(
            str_of(ticket, "query"),
            format!(
                "room_id={}&peer_id={}&role={role}",
                claims.room_id, claims.subject_peer_id
            )
        );
        let hello: RelayClientMessage =
            serde_json::from_value(ticket["hello"].clone()).expect("Hello decodes");
        let RelayClientMessage::Hello {
            device_id,
            peer_role,
            ..
        } = hello
        else {
            panic!("{name} hello is not a Hello");
        };
        assert_eq!(device_id, claims.subject_peer_id);
        assert_eq!(peer_role, claims.role);

        // Exact proof input, byte for byte, and the deterministic header.
        let input = proof_input(&claims);
        assert_eq!(str_of(ticket, "proof_input_utf8"), input);
        assert!(!input.ends_with('\n'));
        assert_eq!(
            str_of(ticket, "proof_input_hex"),
            encode_hex(input.as_bytes())
        );
        let signature = sign_ed25519(&key_pkcs8(section, name), input.as_bytes()).unwrap();
        assert_eq!(
            str_of(ticket, "proof_header"),
            format!("v1.{}", b64u_encode(&signature))
        );
        assert_eq!(
            claims.confirmation.public_key_b64u,
            str_of(&section["keys"][name.as_str()], "public_key_b64u")
        );

        // The claims are an admission the crate itself accepts.
        let admission = RelaySessionAdmissionV1 {
            schema: RELAY_SESSION_ADMISSION_SCHEMA_V1,
            authorization: RelayCapabilityTicketAuthorizationV3 {
                kind: claims.authorization.kind,
                id: claims.authorization.id.clone(),
                version: claims.authorization.version,
            },
            binding_id: None,
            target: claims.target.clone(),
            capabilities: claims.capabilities.clone(),
            expires_at_ms: claims.expires_at_ms,
            peer_confirmation_public_key_b64u: Some(claims.confirmation.public_key_b64u.clone()),
        };
        admission
            .validate_at(claims.issued_at_ms)
            .unwrap_or_else(|error| panic!("{name} claims are not a valid admission: {error}"));
    }

    assert_eq!(
        str_of(&tickets["agent"], "proof_header"),
        HUB_PINNED_AGENT_PROOF
    );
}

// ---- cases ---------------------------------------------------------------

fn expected(case: &Value) -> Result<(), Rejection> {
    let expect = &case["expect"];
    match str_of(expect, "verdict") {
        "accept" => {
            assert!(expect["stage"].is_null() && expect["reason"].is_null());
            assert!(expect["http_status"].is_null());
            Ok(())
        }
        "reject" => {
            let rejection = match (str_of(expect, "stage"), str_of(expect, "reason")) {
                ("query", "invalid_request") => INVALID_REQUEST,
                ("ticket", "invalid_ticket") => INVALID_TICKET,
                ("proof", "invalid_proof") => INVALID_PROOF,
                other => panic!("unknown stage/reason {other:?}"),
            };
            let status = if rejection.reason == "invalid_request" {
                400
            } else {
                401
            };
            assert_eq!(expect["http_status"], status);
            Err(rejection)
        }
        other => panic!("unknown verdict {other}"),
    }
}

fn run_upgrade_cases(list: &str) -> usize {
    let document = document();
    let section = section(&document);
    let cases = section[list].as_array().unwrap();
    let mut names = std::collections::BTreeSet::new();
    for case in cases {
        let name = str_of(case, "name");
        assert!(names.insert(name), "duplicate case {name}");
        let ticket = &section["tickets"][str_of(case, "ticket")];
        let proof = case["proof"].as_str();

        // A header made by signing records how it was made; re-derive it.
        if let Some(key) = case["proof_signing_key"].as_str() {
            let input = str_of(case, "proof_input_utf8");
            let signature = sign_ed25519(&key_pkcs8(section, key), input.as_bytes()).unwrap();
            assert_eq!(
                proof,
                Some(format!("v1.{}", b64u_encode(&signature)).as_str()),
                "{name}"
            );
        } else {
            assert!(case["proof_input_utf8"].is_null(), "{name}");
        }

        let at_ms = case["at_ms"].as_u64().unwrap();
        let verdict = admit(
            section,
            str_of(ticket, "token"),
            str_of(case, "query"),
            proof,
            at_ms,
        )
        .map(|_| ());
        assert_eq!(verdict, expected(case), "{list}/{name}");
    }
    cases.len()
}

#[test]
fn proof_cases_reach_their_expected_verdicts() {
    assert_eq!(run_upgrade_cases("proof_cases"), 30);
}

#[test]
fn query_cases_reach_their_expected_verdicts() {
    assert_eq!(run_upgrade_cases("query_cases"), 18);
}

#[test]
fn hello_cases_reach_their_expected_verdicts() {
    let document = document();
    let section = section(&document);
    let cases = section["hello_cases"].as_array().unwrap();
    for case in cases {
        let name = str_of(case, "name");
        let ticket = &section["tickets"][str_of(case, "ticket")];
        // Admission already proved query == claims, so the connection identity
        // is the claims' subject and role.
        let claims = admit(
            section,
            str_of(ticket, "token"),
            str_of(ticket, "query"),
            ticket["proof_header"].as_str(),
            ticket["claims"]["issued_at_ms"].as_u64().unwrap(),
        )
        .expect("the ticket itself is admitted");

        let message: RelayClientMessage =
            serde_json::from_value(case["hello"].clone()).expect("Hello decodes");
        let RelayClientMessage::Hello {
            device_id,
            peer_role,
            ..
        } = message
        else {
            panic!("{name} is not a Hello");
        };
        let verdict = if device_id != claims.subject_peer_id {
            Err("hello_device_id_mismatch")
        } else if peer_role != claims.role {
            Err("hello_peer_role_mismatch")
        } else {
            Ok(())
        };

        let expect = &case["expect"];
        match verdict {
            Ok(()) => {
                assert_eq!(expect["verdict"], "accept", "{name}");
                assert!(expect["reason"].is_null() && expect["close_code"].is_null());
            }
            Err(reason) => {
                assert_eq!(expect["verdict"], "reject", "{name}");
                assert_eq!(expect["reason"], reason, "{name}");
                assert_eq!(expect["close_code"], 1008, "{name}");
            }
        }
    }
    assert_eq!(cases.len(), 8);
}
