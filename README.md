# universals-protocol

The shared wire between Universals components: relay sessions, capability
tickets, admission, and the session cryptography that protects them.

This repository exists because the same protocol is implemented three times —
once in Rust for the Hub, and twice in TypeScript for the Cloud Worker and for
Link. Those ports must agree byte for byte, so the definition cannot live
inside any one of them.

## Layout

| Path | Contents |
|---|---|
| `rust/universals-proto` | Serde wire types, capability tickets, admission, ID validators, optional NDJSON framing |
| `rust/universals-crypto` | Identity, handshake signing, X25519 agreement, sealed messages |
| `vectors/` | Language-neutral golden vectors — **authoritative** |
| `package.json` | Exposes the vectors to TypeScript consumers as `@universals/protocol` |

A TypeScript port of the wire *types* is not here yet. It is deliberately
deferred: `RelayDataMessage` is still typed in terms of the device vocabulary
described under "Provisional surface" below, and porting types that are
scheduled to change would create a third copy to keep in step. The vectors do
not have that problem, so they ship now.

## Vectors are the contract

`vectors/` is the source of truth, not the Rust crates. The Rust tests read
those files through `include_str!` and every other port must validate against
the same bytes. A change that updates a Rust type without updating the vectors,
or that updates the vectors without re-checking every port, is a break.

The crates re-export the vector bytes so a consumer never has to reach across
the filesystem for them — a consumer pinned to a Git revision has no checkout of
this repository to read:

- `universals_proto::RELAY_MESSAGE_VECTORS_JSON`
- `universals_proto::RELAY_TICKET_V3_VECTORS_JSON`
- `universals_crypto::CRYPTO_VECTORS_JSON`

TypeScript consumers get the same bytes from the package rather than keeping a
copy of their own:

```ts
import cryptoVectors from "@universals/protocol/vectors/crypto";
import relayMessages from "@universals/protocol/vectors/relay-messages";
import relayTicketV3 from "@universals/protocol/vectors/relay-ticket-v3";
```

Install it straight from this repository — it is not on a registry:

```text
npm install github:RinZ-Opensource/universals-protocol
```

A consumer that vendors its own copy instead has nothing enforcing agreement,
and the copies drift silently the first time a vector changes.

### RT3 WebSocket admission

`relay_ticket_v3.json` also carries a `ws_admission` section, so the Hub, Link
and Cloud check the WebSocket upgrade against the same bytes, not only the
ticket token. The top-level keys of the file are unchanged.

| Key | Contents |
|---|---|
| `keys` | Ed25519 keys as `seed_hex` (Link), PKCS#8 v2 `private_key_pkcs8_hex` (ring, WebCrypto) and `public_key_b64u`. `issuer` is the file's top-level ticket key; `agent` reuses it; `client` is separate. |
| `keyring` | The one verification key a relay needs for these tickets. |
| `tickets.agent`, `tickets.client` | A Hub Agent ticket and a Link Viewer ticket in one room, each with its `claims`, `canonical_payload_utf8`, `token`, upgrade `query`, the exact `proof_input_utf8` / `proof_input_hex`, the expected `X-Universals-Relay-Proof` value `proof_header`, and the matching `hello`. |
| `proof_cases` | 30 upgrades that vary the proof header or the time. |
| `query_cases` | 18 upgrades that vary the `room_id` / `peer_id` / `role` query. |
| `hello_cases` | 8 `Hello` messages checked against the admitted identity. |

The proof is `v1.` plus the unpadded base64url Ed25519 signature, by the
ticket's confirmation key, over these lines joined by LF with no trailing LF:
`universals-relay-ws-proof-v1`, `ticket_id`, `nonce`, `room_id`,
`subject_peer_id`, `role`.

Each upgrade case gives `ticket`, the raw `query` (no percent-encoding), the
`proof` header (`null` when absent) and `at_ms`. When the header was made by
signing, `proof_signing_key` and `proof_input_utf8` say how. `expect` is
`accept`, or `reject` with the relay's wire `reason` and `http_status`. The
verdict is the first stage that fails, in the relay's order:

1. `query`: exactly `room_id`, `peer_id` and `role`, once each; `role` is
   `agent` or `client`; `room_id` is `rr_` plus base64url of 16 bytes;
   `peer_id` is `hp_` (agent) or `lp_` (client) plus 32 lowercase hex.
   Failure is `invalid_request` / 400.
2. The proof header must be present and at most 256 characters, else
   `invalid_proof` / 401. This step is the Cloud relay's current order and
   limit, not a contract rule: RELAY_AUTHORITY.md §6.2 puts the ticket first
   and sets no length. No case depends on it, because no case combines a
   missing or oversized header with a bad ticket.
3. `ticket`: issuer signature, exact claims, `issued_at_ms <= at_ms <
   expires_at_ms`, and query equal to the claims. Failure is `invalid_ticket` /
   401, even when the proof is valid.
4. `proof`: strict unpadded base64url (padding, the standard alphabet and
   non-zero trailing bits are rejected), 64 bytes, verified with the
   confirmation key. Failure is `invalid_proof` / 401.

`accept` means these checks pass. Authority, replay and pairing checks come
after and are not covered here.

A Hello case is accepted when `device_id` equals the admitted `peer_id` and
`peer_role` equals the admitted `role`, compared in that order. The relay has
no wire code for a mismatch: it sends an `Error` and closes with 1008. The
reasons `hello_device_id_mismatch` and `hello_peer_role_mismatch` are labels
defined by these vectors.

The section is generated, and the generator also checks it:

```text
node scripts/generate-relay-admission-vectors.mjs          # rewrite
node scripts/generate-relay-admission-vectors.mjs --check  # fail if stale
```

`rust/universals-proto/tests/ws_admission_vectors.rs` checks every case with a
reference verifier built on the crate's wire types and `universals-crypto`.
The crate does not itself implement the proof, the ticket verifier, the query
parser or the Hello check.

## Provenance

Both crates were extracted from the `UniversalsIO` repository, which is being
retired. They were relicensed to Apache-2.0 there by the sole copyright holder
before extraction; the Windows shared-memory and controller fast-path modules
did not come across and stay retired with that project.

The extraction was mechanical. In particular it did **not** remove the device
vocabulary that `RelayDataMessage` is still typed in terms of — see the crate
documentation in `rust/universals-proto/src/lib.rs` under "Provisional
surface". Replacing that is a wire change scheduled for the presentation
contract, not something this move accomplished.

## Consuming it

While this repository is unpublished, consumers use a sibling path dependency,
which means a clean clone of a consumer alone will not build. Pinning an
immutable Git revision here is a precondition for any consumer's production
gate.

## Build

```text
cd rust
cargo fmt --all --check
cargo test --workspace --all-features
cd ..
node scripts/generate-relay-admission-vectors.mjs --check
```

## License

Apache-2.0. See `LICENSE-APACHE`.
