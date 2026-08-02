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
| `ts/` | TypeScript port (not yet populated) |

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
