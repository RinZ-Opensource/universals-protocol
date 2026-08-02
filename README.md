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
```

## License

Apache-2.0. See `LICENSE-APACHE`.
