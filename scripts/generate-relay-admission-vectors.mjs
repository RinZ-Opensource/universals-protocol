#!/usr/bin/env node
// Generates the `ws_admission` section of vectors/proto/relay_ticket_v3.json:
// the RT3 WebSocket upgrade proof (`X-Universals-Relay-Proof`) and the
// query / Hello / claims consistency cases.
//
//   node scripts/generate-relay-admission-vectors.mjs          rewrite the file
//   node scripts/generate-relay-admission-vectors.mjs --check  fail if it is stale
//
// Every other top-level key of the file is read and written back unchanged.
// Everything here is deterministic: fixed seeds, fixed claims, and Ed25519,
// whose signatures are deterministic. Running it twice produces the same bytes.
// It needs Node 18+ and nothing else.
//
// The expected verdicts encode the order in which a relay verifier checks an
// upgrade (RELAY_AUTHORITY.md §6.2): query shape, then the ticket (issuer
// signature, time, and query == claims), then the proof. The first failing
// stage decides the reason. Authority, replay and pairing checks come after
// and are out of scope for these vectors.

import { createPrivateKey, createPublicKey, sign } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const VECTOR_PATH = fileURLToPath(
  new URL("../vectors/proto/relay_ticket_v3.json", import.meta.url),
);

const TICKET_DOMAIN = "universals-relay-ticket-v3\u0000";
const PROOF_DOMAIN = "universals-relay-ws-proof-v1";

// ---- keys -----------------------------------------------------------------

const PKCS8_V1_PREFIX = "302e020100300506032b657004220420";
const PKCS8_V2_PREFIX = "3051020101300506032b657004220420";

function key(seedHex) {
  const seed = Buffer.from(seedHex, "hex");
  const privateKey = createPrivateKey({
    key: Buffer.concat([Buffer.from(PKCS8_V1_PREFIX, "hex"), seed]),
    format: "der",
    type: "pkcs8",
  });
  const publicKeyB64u = createPublicKey(privateKey).export({ format: "jwk" }).x;
  const publicKeyHex = Buffer.from(publicKeyB64u, "base64url").toString("hex");
  return {
    privateKey,
    json: {
      seed_hex: seedHex,
      // PKCS#8 v2 (RFC 8410 OneAsymmetricKey with the public key): what ring's
      // Ed25519KeyPair::from_pkcs8 and WebCrypto importKey("pkcs8") accept.
      private_key_pkcs8_hex: `${PKCS8_V2_PREFIX}${seedHex}812100${publicKeyHex}`,
      public_key_b64u: publicKeyB64u,
    },
  };
}

function seq(start) {
  return Buffer.from(Array.from({ length: 32 }, (_, i) => start + i)).toString("hex");
}

const document = JSON.parse(readFileSync(VECTOR_PATH, "utf8"));
// The issuer key is the file's existing top-level key. The agent peer reuses
// it on purpose: with the agent ticket fields below it reproduces the proof the
// Hub already pins in src-tauri/src/agent/relay_auth.rs.
const issuerSeed = document.private_key_pkcs8_hex.slice(PKCS8_V2_PREFIX.length, PKCS8_V2_PREFIX.length + 64);
const issuer = key(issuerSeed);
if (issuer.json.private_key_pkcs8_hex !== document.private_key_pkcs8_hex) {
  throw new Error("issuer key does not round-trip");
}
const keys = {
  issuer,
  agent: key(issuerSeed),
  client: key(seq(0x40)),
};

// ---- tickets --------------------------------------------------------------

const HUB_ID = "hub_AAECAwQFBgcICQoLDA0ODw";
const ROOM_ID = "rr_AAECAwQFBgcICQoLDA0ODw";
const OTHER_ROOM_ID = "rr_EBESExQVFhcYGRobHB0eHw";
const AGENT_PEER_ID = "hp_00000000000000000000000000000000";
const CLIENT_PEER_ID = "lp_00000000000000000000000000000001";
const OTHER_CLIENT_PEER_ID = "lp_00000000000000000000000000000002";
const OTHER_TICKET_ID = "rtk_8PHy8_T19vf4-fr7_P3-_w";
const OTHER_NONCE = "4OHi4-Tl5ufo6err7O3u7w";
const ISSUED_AT_MS = 1800000000000;
const NOT_BEFORE_MS = 1799999995000;
const EXPIRES_AT_MS = 1800000090000;

function claims({ ticketId, nonce, peerId, role, targetPeerId, capabilities, authorization, confirmation }) {
  return {
    type: "universals.relay_capability",
    version: 3,
    ticket_id: ticketId,
    key_id: document.claims.key_id,
    issuer: "urn:universals:cloud",
    audience: "urn:universals:relay",
    subject_peer_id: peerId,
    room_id: ROOM_ID,
    role,
    target_peer_id: targetPeerId,
    capabilities,
    target: { kind: "hub", hub_id: HUB_ID, cabinet_id: null, reader_endpoint_id: null },
    authorization,
    issued_at_ms: ISSUED_AT_MS,
    not_before_ms: NOT_BEFORE_MS,
    expires_at_ms: EXPIRES_AT_MS,
    nonce,
    confirmation: { algorithm: "Ed25519", public_key_b64u: confirmation.json.public_key_b64u },
  };
}

// RFC 8785 JCS for this vocabulary: ASCII strings, safe integers, null, arrays
// and objects. Sorting keys and printing compactly is exact JCS for it.
function jcs(value) {
  if (Array.isArray(value)) return `[${value.map(jcs).join(",")}]`;
  if (value !== null && typeof value === "object") {
    return `{${Object.keys(value)
      .sort()
      .map((name) => `${JSON.stringify(name)}:${jcs(value[name])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

function proofInput(c) {
  return [PROOF_DOMAIN, c.ticket_id, c.nonce, c.room_id, c.subject_peer_id, c.role].join("\n");
}

function signProof(keyName, inputUtf8) {
  return `v1.${sign(null, Buffer.from(inputUtf8, "utf8"), keys[keyName].privateKey).toString("base64url")}`;
}

function query(c) {
  return `room_id=${c.room_id}&peer_id=${c.subject_peer_id}&role=${c.role}`;
}

function hello(peerId, role, displayName, preferredPeer) {
  return {
    Hello: {
      device_id: peerId,
      display_name: displayName,
      peer_role: role,
      supported_versions: { min: { major: 1, minor: 0 }, max: { major: 1, minor: 0 } },
      preferred_peer_device_id: preferredPeer,
    },
  };
}

function ticket(c, peerKey, helloMessage) {
  const payload = jcs(c);
  const signature = sign(
    null,
    Buffer.from(TICKET_DOMAIN + payload, "utf8"),
    keys.issuer.privateKey,
  ).toString("base64url");
  const input = proofInput(c);
  return {
    claims: c,
    canonical_payload_utf8: payload,
    token: `universals-rt3.${Buffer.from(payload, "utf8").toString("base64url")}.${signature}`,
    query: query(c),
    proof_signing_key: peerKey,
    proof_input_utf8: input,
    proof_input_hex: Buffer.from(input, "utf8").toString("hex"),
    proof_header: signProof(peerKey, input),
    hello: helloMessage,
  };
}

const tickets = {
  // A Hub Agent waiting in its room (what the Hub signs).
  agent: ticket(
    claims({
      ticketId: "rtk_AAECAwQFBgcICQoLDA0ODw",
      nonce: "EBESExQVFhcYGRobHB0eHw",
      peerId: AGENT_PEER_ID,
      role: "agent",
      targetPeerId: null,
      capabilities: ["relay.connect", "relay.e2e.forward", "relay.offer.publish", "relay.session.accept"],
      authorization: { kind: "hub_agent", id: AGENT_PEER_ID, version: 1 },
      confirmation: keys.agent,
    }),
    "agent",
    hello(AGENT_PEER_ID, "agent", "Universals Hub", null),
  ),
  // A Link Viewer targeting that Agent (what Link signs).
  client: ticket(
    claims({
      ticketId: "rtk_ICEiIyQlJicoKSorLC0uLw",
      nonce: "MDEyMzQ1Njc4OTo7PD0-Pw",
      peerId: CLIENT_PEER_ID,
      role: "client",
      targetPeerId: AGENT_PEER_ID,
      capabilities: ["inventory.read", "relay.connect", "relay.e2e.forward", "relay.session.initiate", "telemetry.read"],
      authorization: { kind: "viewer_grant", id: "000102030405060708090a0b0c0d0e0f", version: 1 },
      confirmation: keys.client,
    }),
    "client",
    hello(CLIENT_PEER_ID, "client", "Universals Link", AGENT_PEER_ID),
  ),
};

// ---- verdicts -------------------------------------------------------------

const ACCEPT = { verdict: "accept", stage: null, reason: null, http_status: null };
const reject = (stage, reason, http_status) => ({ verdict: "reject", stage, reason, http_status });
const INVALID_REQUEST = reject("query", "invalid_request", 400);
const INVALID_TICKET = reject("ticket", "invalid_ticket", 401);
const INVALID_PROOF = reject("proof", "invalid_proof", 401);

function upgradeCase(name, description, ticketName, overrides, expect) {
  const t = tickets[ticketName];
  return {
    name,
    description,
    ticket: ticketName,
    query: overrides.query ?? t.query,
    proof_signing_key: overrides.proof_signing_key ?? null,
    proof_input_utf8: overrides.proof_input_utf8 ?? null,
    proof: overrides.proof === undefined ? t.proof_header : overrides.proof,
    at_ms: overrides.at_ms ?? ISSUED_AT_MS,
    expect,
  };
}

// A proof header signed by `keyName` over `input`; the case records how it was made.
function signed(keyName, input) {
  return { proof_signing_key: keyName, proof_input_utf8: input, proof: signProof(keyName, input) };
}

const c = tickets.client.claims;
const clientProof = tickets.client.proof_header;
const clientSignatureB64u = clientProof.slice(3);
const clientSignature = Buffer.from(clientSignatureB64u, "base64url");
const lines = (overrides) =>
  [
    PROOF_DOMAIN,
    overrides.ticket_id ?? c.ticket_id,
    overrides.nonce ?? c.nonce,
    overrides.room_id ?? c.room_id,
    overrides.peer_id ?? c.subject_peer_id,
    overrides.role ?? c.role,
  ].join("\n");

// The final character of an 86-char base64url Ed25519 signature carries 2 data
// bits and 4 zero bits. Setting one of the zero bits keeps a lenient decoder's
// output identical, so only a strict decoder rejects it.
const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const lastValue = ALPHABET.indexOf(clientSignatureB64u.at(-1));
const nonCanonicalTail = `${clientSignatureB64u.slice(0, -1)}${ALPHABET[lastValue | 0b0001]}`;
if (nonCanonicalTail === clientSignatureB64u) throw new Error("tail bit already set");
const flipped = Buffer.from(clientSignature);
flipped[0] ^= 0x01;
// The standard-alphabet case only differs if the signature has '-' or '_'.
if (!/[-_]/.test(clientSignatureB64u)) throw new Error("client proof has no url-safe characters");

const proofCases = [
  upgradeCase("client_valid", "Link Viewer proof over its own ticket.", "client", {}, ACCEPT),
  upgradeCase("agent_valid", "Hub Agent proof over its own ticket; equals the Hub's pinned proof.", "agent", {}, ACCEPT),
  upgradeCase("client_valid_last_millisecond", "Accepted at expires_at_ms - 1.", "client", { at_ms: EXPIRES_AT_MS - 1 }, ACCEPT),
  upgradeCase("expired_at_expiry", "A valid proof cannot rescue a ticket at expires_at_ms; the ticket stage fails first.", "client", { at_ms: EXPIRES_AT_MS }, INVALID_TICKET),
  upgradeCase("expired_long_after", "A valid proof over a ticket that expired an hour ago.", "client", { at_ms: EXPIRES_AT_MS + 3600000 }, INVALID_TICKET),
  upgradeCase("expired_and_wrong_key", "Both the ticket and the proof are bad; the ticket is checked first.", "client", { at_ms: EXPIRES_AT_MS, ...signed("agent", tickets.client.proof_input_utf8) }, INVALID_TICKET),
  upgradeCase("wrong_key_client_ticket", "Correct input signed by another peer's key (the agent's).", "client", signed("agent", tickets.client.proof_input_utf8), INVALID_PROOF),
  upgradeCase("wrong_key_agent_ticket", "Correct agent input signed by the client's key.", "agent", signed("client", tickets.agent.proof_input_utf8), INVALID_PROOF),
  upgradeCase("proof_of_another_ticket", "The agent's valid proof presented with the client ticket.", "client", { proof: tickets.agent.proof_header }, INVALID_PROOF),
  upgradeCase("wrong_ticket_id", "Signed by the right key for a different ticket_id.", "client", signed("client", lines({ ticket_id: OTHER_TICKET_ID })), INVALID_PROOF),
  upgradeCase("wrong_nonce", "Signed by the right key with a different nonce.", "client", signed("client", lines({ nonce: OTHER_NONCE })), INVALID_PROOF),
  upgradeCase("tampered_room_id", "Signed over a different room_id than the ticket's.", "client", signed("client", lines({ room_id: OTHER_ROOM_ID })), INVALID_PROOF),
  upgradeCase("tampered_peer_id", "Signed over a different peer_id than the ticket's.", "client", signed("client", lines({ peer_id: OTHER_CLIENT_PEER_ID })), INVALID_PROOF),
  upgradeCase("tampered_role", "Signed over role=agent for a client ticket.", "client", signed("client", lines({ role: "agent" })), INVALID_PROOF),
  upgradeCase("trailing_lf", "The input has a trailing LF; the exact input has none.", "client", signed("client", `${tickets.client.proof_input_utf8}\n`), INVALID_PROOF),
  upgradeCase("crlf_separators", "Lines joined by CRLF instead of LF.", "client", signed("client", tickets.client.proof_input_utf8.replaceAll("\n", "\r\n")), INVALID_PROOF),
  upgradeCase("missing_domain_line", "Input without the universals-relay-ws-proof-v1 line.", "client", signed("client", tickets.client.proof_input_utf8.slice(PROOF_DOMAIN.length + 1)), INVALID_PROOF),
  upgradeCase("ticket_domain", "Input uses the ticket domain instead of the proof domain.", "client", signed("client", tickets.client.proof_input_utf8.replace(PROOF_DOMAIN, "universals-relay-ticket-v3")), INVALID_PROOF),
  upgradeCase("header_missing", "No X-Universals-Relay-Proof header.", "client", { proof: null }, INVALID_PROOF),
  upgradeCase("header_empty", "An empty header value.", "client", { proof: "" }, INVALID_PROOF),
  upgradeCase("header_without_version", "The bare signature without the v1. prefix.", "client", { proof: clientSignatureB64u }, INVALID_PROOF),
  upgradeCase("header_wrong_version", "A v2. prefix.", "client", { proof: `v2.${clientSignatureB64u}` }, INVALID_PROOF),
  upgradeCase("header_uppercase_version", "A V1. prefix; the prefix is case-sensitive.", "client", { proof: `V1.${clientSignatureB64u}` }, INVALID_PROOF),
  upgradeCase("header_extra_segment", "A third dot-separated segment.", "client", { proof: `${clientProof}.x` }, INVALID_PROOF),
  upgradeCase("header_padded", "Padded base64url.", "client", { proof: `${clientProof}==` }, INVALID_PROOF),
  upgradeCase("header_standard_alphabet", "Standard base64 alphabet (+ and /) instead of base64url.", "client", { proof: `v1.${clientSignatureB64u.replaceAll("-", "+").replaceAll("_", "/")}` }, INVALID_PROOF),
  upgradeCase("header_non_canonical_tail", "Same bytes to a lenient decoder, but a non-zero trailing bit; strict decoding rejects it.", "client", { proof: `v1.${nonCanonicalTail}` }, INVALID_PROOF),
  upgradeCase("header_truncated", "A 63-byte signature.", "client", { proof: `v1.${clientSignature.subarray(0, 63).toString("base64url")}` }, INVALID_PROOF),
  upgradeCase("header_bit_flip", "The valid signature with one bit flipped.", "client", { proof: `v1.${flipped.toString("base64url")}` }, INVALID_PROOF),
  upgradeCase("header_oversized", "A header longer than 256 characters.", "client", { proof: `v1.${"A".repeat(300)}` }, INVALID_PROOF),
];

const queryCases = [
  upgradeCase("client_exact", "room_id, peer_id and role equal the claims.", "client", {}, ACCEPT),
  upgradeCase("client_reordered", "Field order does not matter.", "client", { query: `role=client&peer_id=${CLIENT_PEER_ID}&room_id=${ROOM_ID}` }, ACCEPT),
  upgradeCase("agent_exact", "The agent's query equals its claims.", "agent", {}, ACCEPT),
  upgradeCase("wrong_room_id", "A well-formed room_id that is not the ticket's.", "client", { query: `room_id=${OTHER_ROOM_ID}&peer_id=${CLIENT_PEER_ID}&role=client` }, INVALID_TICKET),
  upgradeCase("wrong_peer_id", "A well-formed lp_ peer that is not the ticket subject.", "client", { query: `room_id=${ROOM_ID}&peer_id=${OTHER_CLIENT_PEER_ID}&role=client` }, INVALID_TICKET),
  upgradeCase("client_ticket_as_agent", "A client ticket presented with the agent's peer and role.", "client", { query: `room_id=${ROOM_ID}&peer_id=${AGENT_PEER_ID}&role=agent` }, INVALID_TICKET),
  upgradeCase("agent_ticket_as_client", "An agent ticket presented with a client's peer and role.", "agent", { query: `room_id=${ROOM_ID}&peer_id=${CLIENT_PEER_ID}&role=client` }, INVALID_TICKET),
  upgradeCase("role_only_mismatch_client", "role=agent with an lp_ peer: the peer namespace must match the role, so the query is malformed.", "client", { query: `room_id=${ROOM_ID}&peer_id=${CLIENT_PEER_ID}&role=agent` }, INVALID_REQUEST),
  upgradeCase("role_only_mismatch_agent", "role=client with an hp_ peer.", "agent", { query: `room_id=${ROOM_ID}&peer_id=${AGENT_PEER_ID}&role=client` }, INVALID_REQUEST),
  upgradeCase("missing_role", "Only two routing fields.", "client", { query: `room_id=${ROOM_ID}&peer_id=${CLIENT_PEER_ID}` }, INVALID_REQUEST),
  upgradeCase("missing_room_id", "Only two routing fields.", "client", { query: `peer_id=${CLIENT_PEER_ID}&role=client` }, INVALID_REQUEST),
  upgradeCase("unknown_role", "role must be agent or client.", "client", { query: `room_id=${ROOM_ID}&peer_id=${CLIENT_PEER_ID}&role=viewer` }, INVALID_REQUEST),
  upgradeCase("extra_field", "A fourth query field.", "client", { query: `${tickets.client.query}&machine=hub_AAECAwQFBgcICQoLDA0ODw` }, INVALID_REQUEST),
  upgradeCase("duplicate_room_id", "room_id given twice, once with the right value.", "client", { query: `room_id=${ROOM_ID}&room_id=${ROOM_ID}&peer_id=${CLIENT_PEER_ID}&role=client` }, INVALID_REQUEST),
  upgradeCase("legacy_machine_device", "The legacy machine/device/role query is never an alias.", "client", { query: `machine=${ROOM_ID}&device=${CLIENT_PEER_ID}&role=client` }, INVALID_REQUEST),
  upgradeCase("room_id_not_opaque", "room_id must be rr_ plus base64url of 16 bytes.", "client", { query: `room_id=rr_vector&peer_id=${CLIENT_PEER_ID}&role=client` }, INVALID_REQUEST),
  upgradeCase("peer_id_uppercase_hex", "peer_id hex must be lowercase.", "client", { query: `room_id=${ROOM_ID}&peer_id=lp_0000000000000000000000000000000A&role=client` }, INVALID_REQUEST),
  upgradeCase("empty_query", "No routing fields at all.", "client", { query: "" }, INVALID_REQUEST),
];

function helloCase(name, description, ticketName, message, expect) {
  return { name, description, ticket: ticketName, hello: message, expect };
}

const HELLO_ACCEPT = { verdict: "accept", reason: null, close_code: null };
const helloReject = (reason) => ({ verdict: "reject", reason, close_code: 1008 });

const helloCases = [
  helloCase("client_matches", "device_id and peer_role equal the admitted peer_id and role.", "client", tickets.client.hello, HELLO_ACCEPT),
  helloCase("agent_matches", "The Agent's Hello.", "agent", tickets.agent.hello, HELLO_ACCEPT),
  helloCase("client_other_device_id", "Hello names a different lp_ peer.", "client", hello(OTHER_CLIENT_PEER_ID, "client", "Universals Link", AGENT_PEER_ID), helloReject("hello_device_id_mismatch")),
  helloCase("client_claims_target_peer", "Hello claims the target Agent's peer id.", "client", hello(AGENT_PEER_ID, "client", "Universals Link", AGENT_PEER_ID), helloReject("hello_device_id_mismatch")),
  helloCase("client_legacy_device_id", "A pre-RT3 Link device id is not the peer id.", "client", hello("universals-link:00000000000000000000000000000001", "client", "Universals Link", AGENT_PEER_ID), helloReject("hello_device_id_mismatch")),
  helloCase("client_rewrites_role", "Hello cannot rewrite the role.", "client", hello(CLIENT_PEER_ID, "agent", "Universals Link", AGENT_PEER_ID), helloReject("hello_peer_role_mismatch")),
  helloCase("agent_rewrites_role", "Hello cannot rewrite the role.", "agent", hello(AGENT_PEER_ID, "client", "Universals Hub", null), helloReject("hello_peer_role_mismatch")),
  helloCase("client_both_mismatch", "device_id is checked before peer_role.", "client", hello(OTHER_CLIENT_PEER_ID, "agent", "Universals Link", AGENT_PEER_ID), helloReject("hello_device_id_mismatch")),
];

// ---- write ----------------------------------------------------------------

const peerKeys = Object.fromEntries(
  Object.entries(keys).map(([name, value]) => [name, value.json]),
);

document.ws_admission = {
  proof_domain_utf8: PROOF_DOMAIN,
  proof_header_name: "X-Universals-Relay-Proof",
  proof_header_prefix: "v1.",
  authorization_header_prefix: "RelayTicket ",
  websocket_path: "/link/v1/relay",
  keyring: [
    {
      issuer: "urn:universals:cloud",
      key_id: document.claims.key_id,
      public_key_b64u: keys.issuer.json.public_key_b64u,
      status: "active",
    },
  ],
  keys: peerKeys,
  tickets,
  proof_cases: proofCases,
  query_cases: queryCases,
  hello_cases: helloCases,
};

const output = `${JSON.stringify(document, null, 2)}\n`;
if (process.argv.includes("--check")) {
  if (readFileSync(VECTOR_PATH, "utf8") !== output) {
    console.error("vectors/proto/relay_ticket_v3.json is stale; run scripts/generate-relay-admission-vectors.mjs");
    process.exit(1);
  }
  console.log("relay_ticket_v3.json ws_admission is up to date");
} else {
  writeFileSync(VECTOR_PATH, output);
  console.log("wrote vectors/proto/relay_ticket_v3.json");
}
