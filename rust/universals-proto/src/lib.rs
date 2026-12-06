// SPDX-License-Identifier: Apache-2.0
//! Universals relay, session, and capability-ticket wire types.
//!
//! This crate is the single source of truth for the wire shared by the Hub
//! (Rust), the Cloud Worker (TypeScript), and Link (TypeScript). The
//! language-neutral golden vectors under `vectors/` at the repository root are
//! authoritative; every port must agree with them byte for byte.
//!
//! Feature flags:
//! - `framing`: async NDJSON `write_frame`/`read_frame` helpers (pulls in
//!   tokio). Off by default so a consumer that only needs the serde wire types
//!   takes no async runtime dependency.
//!
//! # Provisional surface
//!
//! The crate still carries the UniversalsIO device vocabulary — `Credential`,
//! `ReaderDevice`, `HealthState`, `RemoteReaderRequest`/`RemoteReaderResponse`,
//! the `*_PIPE_NAME` constants, and the controller/DLL/inputd request and
//! response enums. That is not an oversight, and it is not because a consumer
//! imports them directly: `RelayDataMessage`, the encrypted relay payload
//! itself, is *typed in terms of them*. Its `CredentialUpdate`, `ReaderOnline`,
//! `ReaderOffline`, `BackendHeartbeat`, `ReaderRpcRequest`, and
//! `ReaderRpcResponse` variants cannot be expressed without them.
//!
//! Replacing that vocabulary is a wire change, not a refactor. It happens when
//! the exact presentation contract lands and `RelayDataMessage` carries a
//! versioned presentation request and receipt instead of a generic credential
//! passthrough. Until then these types stay, and UniversalsIO's retirement does
//! not remove them.
//!
//! Do not build new consumers on the provisional surface.

use std::cmp::min;
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use thiserror::Error;
#[cfg(feature = "framing")]
use tokio::io::{AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};

/// The language-neutral golden vectors for the relay message wire.
///
/// Exposed so a consumer validates against the same bytes this crate does,
/// rather than reaching across the filesystem for `vectors/`. A consumer
/// pinned to a Git revision has no sibling checkout to read.
pub const RELAY_MESSAGE_VECTORS_JSON: &str =
    include_str!("../../../vectors/proto/relay_messages.json");

/// The language-neutral golden vectors for the v3 capability ticket.
pub const RELAY_TICKET_V3_VECTORS_JSON: &str =
    include_str!("../../../vectors/proto/relay_ticket_v3.json");

pub const DLL_PIPE_NAME: &str = "usio-agent";
pub const READERD_PIPE_NAME: &str = "usio-readerd";
pub const CONTROLLER_PIPE_NAME: &str = "usio-controller";
pub const INPUTD_PIPE_NAME: &str = "usio-inputd";
pub const PUBLIC_ADMIN_PERMISSION: &str = "public_admin";
pub const DEFAULT_PROTOCOL_VERSION: Version = Version { major: 1, minor: 0 };
pub const DEFAULT_PROTOCOL_RANGE: VersionRange = VersionRange {
    min: Version { major: 1, minor: 0 },
    max: Version { major: 1, minor: 0 },
};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    pub major: u16,
    pub minor: u16,
}

impl Version {
    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }

    pub fn aime_api_u16(self) -> u16 {
        (self.major << 8) | self.minor
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct VersionRange {
    pub min: Version,
    pub max: Version,
}

impl VersionRange {
    pub const fn single(version: Version) -> Self {
        Self {
            min: version,
            max: version,
        }
    }
}

pub fn negotiate_version(local: VersionRange, remote: VersionRange) -> Option<Version> {
    let candidate = Version {
        major: min(local.max.major, remote.max.major),
        minor: if local.max.major == remote.max.major {
            min(local.max.minor, remote.max.minor)
        } else if local.max.major < remote.max.major {
            local.max.minor
        } else {
            remote.max.minor
        },
    };

    if candidate >= local.min && candidate >= remote.min {
        Some(candidate)
    } else {
        None
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Credential {
    AccessCode20(String),
    FelicaIdm(Vec<u8>),
    MifareUid(Vec<u8>),
    VirtualCard {
        id: String,
        metadata: BTreeMap<String, String>,
    },
    DerivedCredential {
        kind: String,
        value: String,
        metadata: BTreeMap<String, String>,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum SourceCategory {
    RemoteSession,
    PhysicalReader,
    ManualImport,
    CachedVirtual,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CredentialSource {
    pub source_id: String,
    pub category: SourceCategory,
    pub display_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PresentableCredential {
    pub credential: Credential,
    pub source: CredentialSource,
    pub observed_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArbitrationDecision {
    pub selected: Option<PresentableCredential>,
    pub reason: String,
    pub considered_sources: Vec<String>,
    pub generated_at_ms: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum HealthState {
    Healthy,
    Degraded,
    Starting,
    Stopped,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum RelayConnectionState {
    Disabled,
    Disconnected,
    Connecting,
    Connected,
    Degraded,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RelayTrustMode {
    #[default]
    Resident,
    Temporary,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RelayNetworkMode {
    #[default]
    Private,
    Public,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RelayPeerRole {
    #[default]
    Agent,
    Client,
}

pub const RELAY_CAPABILITY_TICKET_V3_TYPE: &str = "universals.relay_capability";
pub const RELAY_CAPABILITY_TICKET_V3_VERSION: u8 = 3;
pub const RELAY_CAPABILITY_TICKET_V3_ISSUER: &str = "urn:universals:cloud";
pub const RELAY_CAPABILITY_TICKET_V3_AUDIENCE: &str = "urn:universals:relay";
pub const RELAY_SESSION_ADMISSION_SCHEMA_V1: u8 = 1;
pub const RELAY_CUSTOMER_TAP_PRESENT_CAPABILITY: &str = "customer.tap.present";
/// Repeatable card presentation by an Owner on their own Hub. Only a
/// `relationship` authorization may carry it.
pub const RELAY_OWNER_TAP_PRESENT_CAPABILITY: &str = "owner.tap.present";
/// Sorted by byte order: validation binary-searches it.
pub const RELAY_CAPABILITY_TICKET_V3_B1_CAPABILITIES: &[&str] = &[
    "customer.tap.present",
    "inventory.read",
    "owner.tap.present",
    "relay.connect",
    "relay.e2e.forward",
    "relay.offer.publish",
    "relay.session.accept",
    "relay.session.initiate",
    "telemetry.read",
];

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RelayCapabilityTicketTargetKindV3 {
    Hub,
    Cabinet,
    ReaderEndpoint,
}

/// Resource ceiling carried by a relay admission ticket. A relay ticket never
/// grants authority by itself; the Hub intersects these fields and the ticket's
/// capabilities with the current relationship and local policy.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RelayCapabilityTicketTargetV3 {
    pub kind: RelayCapabilityTicketTargetKindV3,
    pub hub_id: String,
    pub cabinet_id: Option<String>,
    pub reader_endpoint_id: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RelayCapabilityTicketAuthorizationKindV3 {
    HubAgent,
    ViewerGrant,
    Relationship,
    CustomerSession,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RelayCapabilityTicketAuthorizationV3 {
    pub kind: RelayCapabilityTicketAuthorizationKindV3,
    pub id: String,
    pub version: u64,
}

/// Proof-of-possession key bound to a relay admission ticket.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RelayCapabilityTicketConfirmationV3 {
    pub algorithm: String,
    pub public_key_b64u: String,
}

/// Signed Cloud-issued capability ceiling for one relay WebSocket admission.
///
/// The exact field names and explicit `null` resource members are part of the
/// cross-language Rust/TypeScript wire contract.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RelayCapabilityTicketClaimsV3 {
    #[serde(rename = "type")]
    pub ticket_type: String,
    pub version: u8,
    pub ticket_id: String,
    pub key_id: String,
    pub issuer: String,
    pub audience: String,
    pub subject_peer_id: String,
    pub room_id: String,
    pub role: RelayPeerRole,
    pub target_peer_id: Option<String>,
    pub capabilities: Vec<String>,
    pub target: RelayCapabilityTicketTargetV3,
    pub authorization: RelayCapabilityTicketAuthorizationV3,
    pub issued_at_ms: u64,
    pub not_before_ms: u64,
    pub expires_at_ms: u64,
    pub nonce: String,
    pub confirmation: RelayCapabilityTicketConfirmationV3,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RelayRelationship {
    #[serde(alias = "peer_id")]
    pub peer_device_id: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_public_key_hex: Option<String>,
    #[serde(default)]
    pub trust_mode: RelayTrustMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub permissions: BTreeMap<String, String>,
    #[serde(
        default,
        alias = "paired_at_ms",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_bound_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RelayCryptoStatus {
    pub enabled: bool,
    pub ready: bool,
    pub suite: Option<String>,
    pub key_id: Option<String>,
    pub rotates_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RelayStatus {
    pub connection: RelayConnectionState,
    pub device_id: String,
    #[serde(default)]
    pub peer_role: RelayPeerRole,
    pub identity_public_key_hex: Option<String>,
    pub active_session_id: Option<String>,
    pub active_peer: Option<String>,
    #[serde(default)]
    pub relationships: Vec<RelayRelationship>,
    pub crypto: RelayCryptoStatus,
    pub last_handshake_ms: Option<u64>,
    pub last_activity_ms: Option<u64>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BindingOffer {
    pub binding_id: String,
    pub agent_device_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub relay_service_url: String,
    #[serde(default)]
    pub agent_peer_role: RelayPeerRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_peer_device_id: Option<String>,
    pub agent_identity_public_key_hex: Option<String>,
    pub invite_token: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackendHealth {
    pub backend_name: String,
    pub status: HealthState,
    pub readers_online: u32,
    pub last_event_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ControllerKind {
    Generic,
    Mu3,
    Chuni,
    Mai2,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ControllerDevice {
    pub backend_name: String,
    pub device_id: String,
    pub display_name: String,
    pub kind: ControllerKind,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ControllerTouchPoint {
    pub touch_id: u8,
    pub x: u16,
    pub y: u16,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ControllerInputSnapshot {
    pub sequence_no: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub buttons: BTreeMap<String, bool>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub analog: BTreeMap<String, i32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub touch_points: Vec<ControllerTouchPoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coin_counter: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
    pub observed_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ControllerEvent {
    DeviceOnline {
        device: ControllerDevice,
    },
    DeviceOffline {
        device: ControllerDevice,
        reason: String,
    },
    InputSnapshot {
        device: ControllerDevice,
        snapshot: ControllerInputSnapshot,
    },
    InputDelta {
        device: ControllerDevice,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        changed_buttons: BTreeMap<String, bool>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        changed_analog: BTreeMap<String, i32>,
        at_ms: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ControllerOutputCommand {
    pub request_id: String,
    pub target: ControllerDevice,
    pub channel: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub payload: Vec<u8>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
    pub issued_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ControllerBackendHealth {
    pub backend_name: String,
    pub status: HealthState,
    pub devices_online: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kinds: Vec<ControllerKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_event_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ControllerDeviceState {
    pub device: ControllerDevice,
    pub status: HealthState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_input_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_snapshot: Option<ControllerInputSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentHealth {
    pub status: HealthState,
    pub message: String,
    pub agent_version: String,
    pub negotiated_protocol: Version,
    pub relay: RelayStatus,
    pub visible_credential: Option<PresentableCredential>,
    pub connected_backends: Vec<BackendHealth>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub connected_controller_backends: Vec<ControllerBackendHealth>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub controllers: Vec<ControllerDeviceState>,
    pub last_host_poll_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum BootstrapState {
    Ready,
    LaunchRequested,
    InstallRequired,
    VersionMismatch,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootstrapStatus {
    pub state: BootstrapState,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReaderDevice {
    pub backend_name: String,
    pub device_id: String,
    pub display_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ReaderEvent {
    ReaderOnline {
        reader: ReaderDevice,
    },
    ReaderOffline {
        reader: ReaderDevice,
        reason: String,
    },
    CredentialObserved {
        backend_name: String,
        reader_id: String,
        credential: Credential,
        observed_at_ms: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DllRequest {
    Hello {
        supported_versions: VersionRange,
        dll_version: String,
    },
    GetCurrentCredential,
    GetAimeId,
    GetFelicaId,
    GetMifareUid,
    MifareSelect {
        uid: Vec<u8>,
    },
    MifareSetKey {
        key_type: u8,
        key: Vec<u8>,
    },
    MifareAuthenticate {
        key_type: u8,
        payload: Vec<u8>,
    },
    MifareReadBlock {
        uid: Vec<u8>,
        block_no: u8,
    },
    FelicaTransact {
        request: Vec<u8>,
    },
    RadioOn,
    RadioOff,
    ToUpdateMode,
    SendHexData {
        payload: Vec<u8>,
    },
    NotifyHostPollTick {
        tick_count: u64,
    },
    QueryHealth,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DllResponse {
    Hello {
        negotiated_version: Version,
        agent_version: String,
    },
    CurrentCredential {
        decision: ArbitrationDecision,
    },
    AimeId {
        luid: Option<Vec<u8>>,
    },
    FelicaId {
        idm: Option<Vec<u8>>,
    },
    MifareUid {
        uid: Option<Vec<u8>>,
    },
    MifareSelect {
        selected: bool,
    },
    MifareSetKey {
        accepted: bool,
    },
    MifareAuthenticate {
        authenticated: bool,
    },
    MifareReadBlock {
        block: Option<Vec<u8>>,
    },
    FelicaTransaction {
        response: Option<Vec<u8>>,
    },
    HexDataStatus {
        status: u8,
    },
    Ack,
    Health {
        health: Box<AgentHealth>,
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum RemoteReaderRequest {
    GetAimeId,
    GetFelicaId,
    GetMifareUid,
    MifareSelect { uid: Vec<u8> },
    MifareSetKey { key_type: u8, key: Vec<u8> },
    MifareAuthenticate { key_type: u8, payload: Vec<u8> },
    MifareReadBlock { uid: Vec<u8>, block_no: u8 },
    FelicaTransact { request: Vec<u8> },
    RadioOn,
    RadioOff,
    ToUpdateMode,
    SendHexData { payload: Vec<u8> },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum RemoteReaderResponse {
    AimeId { luid: Option<Vec<u8>> },
    FelicaId { idm: Option<Vec<u8>> },
    MifareUid { uid: Option<Vec<u8>> },
    MifareSelect { selected: bool },
    MifareSetKey { accepted: bool },
    MifareAuthenticate { authenticated: bool },
    MifareReadBlock { block: Option<Vec<u8>> },
    FelicaTransaction { response: Option<Vec<u8>> },
    HexDataStatus { status: u8 },
    Ack,
    Error { message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ReaderdCommand {
    RegisterBackend {
        backend_name: String,
        capabilities: Vec<String>,
    },
    ReaderEvent(ReaderEvent),
    Heartbeat {
        backend_name: String,
        status: HealthState,
        readers_online: u32,
        at_ms: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ReaderdResponse {
    Ack,
    Error { message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ControllerRpcRequest {
    QueryState {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        backend_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device_id: Option<String>,
    },
    SubmitOutput {
        command: ControllerOutputCommand,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ControllerRpcResponse {
    State {
        backends: Vec<ControllerBackendHealth>,
        devices: Vec<ControllerDeviceState>,
    },
    OutputAccepted {
        request_id: String,
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum InputdCommand {
    RegisterBackend {
        backend_name: String,
        kinds: Vec<ControllerKind>,
        capabilities: Vec<String>,
    },
    ControllerEvent(ControllerEvent),
    Heartbeat {
        backend_name: String,
        status: HealthState,
        devices_online: u32,
        at_ms: u64,
    },
    PollOutputCommands {
        backend_name: String,
        max_items: u32,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum InputdResponse {
    Ack,
    OutputCommands {
        commands: Vec<ControllerOutputCommand>,
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum RelayControlMessage {
    Hello {
        device_id: String,
        protocol: Version,
    },
    PairRequest {
        device_id: String,
        display_name: String,
    },
    PairAccept {
        session_id: String,
        peer_id: String,
    },
    KeepAlive {
        session_id: String,
        at_ms: u64,
    },
    Disconnect {
        session_id: String,
        reason: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedRelayPayload {
    pub session_id: String,
    pub key_id: String,
    pub counter: u64,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub aad_context: String,
    pub sent_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RelayRelationshipGrant {
    pub trust_mode: RelayTrustMode,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub permissions: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RelayHandshakeMessage {
    pub session_id: String,
    pub sender_device_id: String,
    #[serde(default)]
    pub sender_peer_role: RelayPeerRole,
    pub identity_public_key: Vec<u8>,
    pub ephemeral_public_key: Vec<u8>,
    pub binding_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relationship_grant: Option<RelayRelationshipGrant>,
    pub signature: Vec<u8>,
    pub sent_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum RelayDataMessage {
    CredentialUpdate {
        credential: Credential,
        observed_at_ms: u64,
        source_display_name: String,
    },
    ReaderOnline {
        reader: ReaderDevice,
        observed_at_ms: u64,
    },
    ReaderOffline {
        reader: ReaderDevice,
        reason: String,
        observed_at_ms: u64,
    },
    BackendHeartbeat {
        backend_name: String,
        status: HealthState,
        readers_online: u32,
        observed_at_ms: u64,
    },
    RekeyRequest {
        rekey_id: String,
        ephemeral_public_key: Vec<u8>,
        requested_at_ms: u64,
    },
    RekeyResponse {
        rekey_id: String,
        ephemeral_public_key: Vec<u8>,
        accepted_at_ms: u64,
    },
    ReaderRpcRequest {
        request_id: String,
        request: RemoteReaderRequest,
    },
    ReaderRpcResponse {
        request_id: String,
        response: RemoteReaderResponse,
    },
}

/// Cloud-resolved authorization context attached to a relay session.
///
/// This is deliberately a small, unsigned projection of the RT3 admission
/// decision. It lets the Hub enforce the current authorization/resource
/// ceiling after the relay has consumed the one-shot ticket without copying
/// the bearer token or proof material into `PairAccepted`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct RelaySessionAdmissionV1 {
    pub schema: u8,
    pub authorization: RelayCapabilityTicketAuthorizationV3,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_id: Option<String>,
    pub target: RelayCapabilityTicketTargetV3,
    pub capabilities: Vec<String>,
    pub expires_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_confirmation_public_key_b64u: Option<String>,
}

impl RelaySessionAdmissionV1 {
    /// Checks the authorization/resource invariants that are security-relevant
    /// after relay admission. Deserialization remains backward compatible;
    /// consumers must call this before using an attached context as authority.
    pub fn validate(&self) -> Result<()> {
        if self.schema != RELAY_SESSION_ADMISSION_SCHEMA_V1 {
            return Err(anyhow!(
                "unsupported relay session admission schema: {}",
                self.schema
            ));
        }
        validate_relay_session_authorization_id(&self.authorization)?;
        if self.authorization.version == 0 {
            return Err(anyhow!(
                "relay session authorization version must be greater than zero"
            ));
        }
        if self.target.hub_id.trim().is_empty() {
            return Err(anyhow!("relay session target hub_id must not be empty"));
        }
        if self.expires_at_ms == 0 {
            return Err(anyhow!(
                "relay session admission expires_at_ms must be greater than zero"
            ));
        }

        validate_relay_session_target(&self.target)?;

        if let Some(binding_id) = &self.binding_id {
            if !is_namespaced_opaque_id_16(binding_id, "bo_") {
                return Err(anyhow!(
                    "relay session binding_id must use bo_ followed by canonical base64url for 16 bytes"
                ));
            }
        }
        if let Some(public_key) = &self.peer_confirmation_public_key_b64u {
            if !is_unpadded_ed25519_public_key_b64u(public_key) {
                return Err(anyhow!(
                    "relay session peer confirmation key must be an unpadded base64url Ed25519 public key"
                ));
            }
        }
        validate_relay_session_capabilities(&self.capabilities, self.authorization.kind)?;

        match self.authorization.kind {
            RelayCapabilityTicketAuthorizationKindV3::CustomerSession => {
                if self.binding_id.is_none() {
                    return Err(anyhow!("customer session admission requires a binding_id"));
                }
                if self.target.kind != RelayCapabilityTicketTargetKindV3::ReaderEndpoint
                    || self.target.reader_endpoint_id.is_none()
                {
                    return Err(anyhow!(
                        "customer session admission must target one reader endpoint"
                    ));
                }
                if self.peer_confirmation_public_key_b64u.is_none() {
                    return Err(anyhow!(
                        "customer session admission requires a peer confirmation public key"
                    ));
                }
                if !self
                    .capabilities
                    .iter()
                    .any(|capability| capability == RELAY_CUSTOMER_TAP_PRESENT_CAPABILITY)
                {
                    return Err(anyhow!(
                        "customer session admission requires customer.tap.present"
                    ));
                }
            }
            RelayCapabilityTicketAuthorizationKindV3::Relationship => {
                if self
                    .capabilities
                    .iter()
                    .any(|capability| capability == RELAY_OWNER_TAP_PRESENT_CAPABILITY)
                {
                    if self.binding_id.is_some() {
                        return Err(anyhow!(
                            "owner relationship admission must not carry a binding_id"
                        ));
                    }
                    if self.peer_confirmation_public_key_b64u.is_none() {
                        return Err(anyhow!(
                            "owner relationship admission requires a peer confirmation public key"
                        ));
                    }
                }
            }
            RelayCapabilityTicketAuthorizationKindV3::ViewerGrant
            | RelayCapabilityTicketAuthorizationKindV3::HubAgent => {}
        }

        Ok(())
    }

    /// Performs structural validation and rejects an admission that is no
    /// longer active at the supplied Unix epoch millisecond timestamp.
    pub fn validate_at(&self, at_ms: u64) -> Result<()> {
        self.validate()?;
        if self.expires_at_ms <= at_ms {
            return Err(anyhow!("relay session admission has expired"));
        }
        Ok(())
    }
}

fn validate_relay_session_target(target: &RelayCapabilityTicketTargetV3) -> Result<()> {
    if !is_namespaced_opaque_id_16(&target.hub_id, "hub_") {
        return Err(anyhow!(
            "relay session target hub_id must use hub_ followed by canonical base64url for 16 bytes"
        ));
    }
    match target.kind {
        RelayCapabilityTicketTargetKindV3::Hub => {
            if target.cabinet_id.is_some() || target.reader_endpoint_id.is_some() {
                return Err(anyhow!(
                    "hub relay session target must not include cabinet_id or reader_endpoint_id"
                ));
            }
        }
        RelayCapabilityTicketTargetKindV3::Cabinet => {
            if target
                .cabinet_id
                .as_deref()
                .is_none_or(|cabinet_id| !is_bounded_namespaced_id(cabinet_id, "cab_"))
                || target.reader_endpoint_id.is_some()
            {
                return Err(anyhow!(
                    "cabinet relay session target requires one cabinet_id and no reader_endpoint_id"
                ));
            }
        }
        RelayCapabilityTicketTargetKindV3::ReaderEndpoint => {
            if target
                .cabinet_id
                .as_deref()
                .is_none_or(|cabinet_id| !is_bounded_namespaced_id(cabinet_id, "cab_"))
                || target
                    .reader_endpoint_id
                    .as_deref()
                    .is_none_or(|reader_endpoint_id| {
                        !is_bounded_namespaced_id(reader_endpoint_id, "re_")
                    })
            {
                return Err(anyhow!(
                    "reader endpoint relay session target requires one cabinet_id and one reader_endpoint_id"
                ));
            }
        }
    }
    Ok(())
}

fn validate_relay_session_authorization_id(
    authorization: &RelayCapabilityTicketAuthorizationV3,
) -> Result<()> {
    let valid = match authorization.kind {
        RelayCapabilityTicketAuthorizationKindV3::HubAgent => {
            is_prefixed_lowercase_hex_32(&authorization.id, "hp_")
        }
        RelayCapabilityTicketAuthorizationKindV3::ViewerGrant => {
            is_lowercase_hex_32(&authorization.id)
        }
        RelayCapabilityTicketAuthorizationKindV3::Relationship => {
            is_bounded_namespaced_id(&authorization.id, "rel_")
        }
        RelayCapabilityTicketAuthorizationKindV3::CustomerSession => {
            is_namespaced_opaque_id_16(&authorization.id, "cs_")
        }
    };
    if valid {
        return Ok(());
    }

    let expected = match authorization.kind {
        RelayCapabilityTicketAuthorizationKindV3::HubAgent => {
            "hp_ followed by 32 lowercase hex chars"
        }
        RelayCapabilityTicketAuthorizationKindV3::ViewerGrant => "32 lowercase hex chars",
        RelayCapabilityTicketAuthorizationKindV3::Relationship => {
            "rel_ followed by 1 to 96 canonical identifier chars"
        }
        RelayCapabilityTicketAuthorizationKindV3::CustomerSession => {
            "cs_ followed by canonical base64url for 16 bytes"
        }
    };
    Err(anyhow!(
        "relay session authorization id for {:?} must use {}",
        authorization.kind,
        expected
    ))
}

fn validate_relay_session_capabilities(
    capabilities: &[String],
    authorization_kind: RelayCapabilityTicketAuthorizationKindV3,
) -> Result<()> {
    if capabilities.is_empty()
        || capabilities.len() > RELAY_CAPABILITY_TICKET_V3_B1_CAPABILITIES.len()
    {
        return Err(anyhow!(
            "relay session admission capabilities count is invalid"
        ));
    }

    let allowed = relay_session_authorization_capabilities(authorization_kind);
    let mut previous: Option<&str> = None;
    for capability in capabilities {
        if RELAY_CAPABILITY_TICKET_V3_B1_CAPABILITIES
            .binary_search(&capability.as_str())
            .is_err()
        {
            return Err(anyhow!(
                "relay session admission capability is outside the B1 allowlist"
            ));
        }
        if !allowed.contains(&capability.as_str()) {
            return Err(anyhow!(
                "relay session admission capability is forbidden for its authorization kind"
            ));
        }
        if previous.is_some_and(|previous| previous >= capability.as_str()) {
            return Err(anyhow!(
                "relay session admission capabilities must be sorted and unique"
            ));
        }
        previous = Some(capability);
    }
    if capabilities
        .binary_search_by(|capability| capability.as_str().cmp("relay.connect"))
        .is_err()
    {
        return Err(anyhow!(
            "relay session admission must include relay.connect"
        ));
    }
    Ok(())
}

fn relay_session_authorization_capabilities(
    kind: RelayCapabilityTicketAuthorizationKindV3,
) -> &'static [&'static str] {
    match kind {
        RelayCapabilityTicketAuthorizationKindV3::HubAgent => &[
            "relay.connect",
            "relay.e2e.forward",
            "relay.offer.publish",
            "relay.session.accept",
        ],
        RelayCapabilityTicketAuthorizationKindV3::ViewerGrant => &[
            "inventory.read",
            "relay.connect",
            "relay.e2e.forward",
            "relay.session.initiate",
            "telemetry.read",
        ],
        // An Owner: the Viewer read set plus repeatable presentation on the
        // Owner's own Hub. Never configuration writes or Customer taps.
        RelayCapabilityTicketAuthorizationKindV3::Relationship => &[
            "inventory.read",
            "owner.tap.present",
            "relay.connect",
            "relay.e2e.forward",
            "relay.session.initiate",
            "telemetry.read",
        ],
        RelayCapabilityTicketAuthorizationKindV3::CustomerSession => &[
            "customer.tap.present",
            "relay.connect",
            "relay.e2e.forward",
            "relay.session.initiate",
        ],
    }
}

fn is_unpadded_ed25519_public_key_b64u(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        && base64url_value(value.as_bytes()[42]).is_some_and(|value| value & 0b11 == 0)
}

fn is_namespaced_opaque_id_16(value: &str, prefix: &str) -> bool {
    let Some(suffix) = value.strip_prefix(prefix) else {
        return false;
    };
    suffix.len() == 22
        && suffix.bytes().all(is_base64url_byte)
        && base64url_value(suffix.as_bytes()[21]).is_some_and(|value| value & 0b1111 == 0)
}

fn is_bounded_namespaced_id(value: &str, prefix: &str) -> bool {
    let Some(suffix) = value.strip_prefix(prefix) else {
        return false;
    };
    (1..=96).contains(&suffix.len()) && suffix.bytes().all(is_base64url_byte)
}

/// Validates the canonical cabinet resource-id shape used by relay admission
/// and the readerd LAN bridge.
pub fn validate_relay_cabinet_id(value: &str) -> Result<()> {
    if is_bounded_namespaced_id(value, "cab_") {
        Ok(())
    } else {
        Err(anyhow!(
            "cabinet_id must use cab_ followed by 1 to 96 canonical identifier chars"
        ))
    }
}

/// Validates the canonical reader-endpoint resource-id shape used by relay
/// admission and the readerd LAN bridge.
pub fn validate_relay_reader_endpoint_id(value: &str) -> Result<()> {
    if is_bounded_namespaced_id(value, "re_") {
        Ok(())
    } else {
        Err(anyhow!(
            "reader_endpoint_id must use re_ followed by 1 to 96 canonical identifier chars"
        ))
    }
}

fn is_prefixed_lowercase_hex_32(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(is_lowercase_hex_32)
}

fn is_lowercase_hex_32(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn is_base64url_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
}

fn base64url_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RelaySessionDescriptor {
    pub session_id: String,
    pub initiator_device_id: String,
    pub responder_device_id: String,
    pub established_at_ms: u64,
    pub last_activity_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission: Option<RelaySessionAdmissionV1>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RelayConnectedDevice {
    pub device_id: String,
    pub display_name: String,
    #[serde(default)]
    pub peer_role: RelayPeerRole,
    pub connected_at_ms: u64,
    pub last_seen_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RelaySnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_peer: Option<RelayConnectedDevice>,
    pub connected_devices: Vec<RelayConnectedDevice>,
    pub sessions: Vec<RelaySessionDescriptor>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum RelayClientMessage {
    Hello {
        device_id: String,
        display_name: String,
        peer_role: RelayPeerRole,
        supported_versions: VersionRange,
        preferred_peer_device_id: Option<String>,
    },
    PairRequest {
        peer_device_id: String,
    },
    KeepAlive {
        session_id: Option<String>,
    },
    Disconnect {
        session_id: String,
        reason: String,
    },
    Handshake {
        handshake: RelayHandshakeMessage,
    },
    EncryptedPayload {
        payload: EncryptedRelayPayload,
    },
    QueryStatus,
    SetBindingOffer {
        offer: Option<BindingOffer>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum RelayServerMessage {
    HelloAck {
        negotiated_version: Version,
        snapshot: RelaySnapshot,
    },
    PairAccepted {
        session: RelaySessionDescriptor,
    },
    SessionClosed {
        session_id: String,
        reason: String,
    },
    Handshake {
        handshake: RelayHandshakeMessage,
    },
    EncryptedPayload {
        payload: EncryptedRelayPayload,
    },
    Status {
        snapshot: RelaySnapshot,
    },
    Ack,
    Error {
        message: String,
    },
}

#[derive(Debug, Error)]
pub enum WireError {
    #[error("stream closed")]
    Closed,
}

pub fn pipe_path(pipe_name: &str) -> String {
    format!(r"\\.\pipe\{pipe_name}")
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn encode_binding_offer_payload(offer: &BindingOffer) -> Result<String> {
    let bytes = serde_json::to_vec(offer).context("failed to serialize binding offer")?;
    Ok(encode_hex(&bytes))
}

pub fn decode_binding_offer_payload(payload: &str) -> Result<BindingOffer> {
    let bytes = decode_hex(payload).map_err(|error| anyhow!(error))?;
    serde_json::from_slice(&bytes).context("failed to deserialize binding offer payload")
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(LUT[(byte >> 4) as usize] as char);
        out.push(LUT[(byte & 0x0f) as usize] as char);
    }
    out
}

pub fn decode_hex(hex: &str) -> std::result::Result<Vec<u8>, &'static str> {
    if !hex.len().is_multiple_of(2) {
        return Err("hex input must contain an even number of digits");
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for chunk in hex.as_bytes().chunks_exact(2) {
        out.push((hex_nibble(chunk[0])? << 4) | hex_nibble(chunk[1])?);
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> std::result::Result<u8, &'static str> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err("hex input contains a non-hexadecimal digit"),
    }
}

#[cfg(feature = "framing")]
pub async fn write_frame<W, T>(writer: &mut W, value: &T) -> Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let mut line = serde_json::to_vec(value)?;
    line.push(b'\n');
    writer.write_all(&line).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(feature = "framing")]
pub async fn read_frame<R, T>(reader: &mut R) -> Result<Option<T>>
where
    R: tokio::io::AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut buf_reader = BufReader::new(reader);
    let mut line = String::new();
    let read = buf_reader.read_line(&mut line).await?;

    if read == 0 {
        return Ok(None);
    }

    let value = serde_json::from_str(&line).context("failed to deserialize frame")?;
    Ok(Some(value))
}

#[cfg(feature = "framing")]
pub async fn read_frame_with_buf<R, T>(reader: &mut BufReader<R>) -> Result<Option<T>>
where
    R: tokio::io::AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut line = String::new();
    let read = reader.read_line(&mut line).await?;

    if read == 0 {
        return Ok(None);
    }

    let value = serde_json::from_str(&line).context("failed to deserialize frame")?;
    Ok(Some(value))
}

pub fn encode_json_message<T>(value: &T) -> Result<String>
where
    T: Serialize,
{
    serde_json::to_string(value).context("failed to serialize message")
}

pub fn decode_json_message<T>(payload: &str) -> Result<T>
where
    T: DeserializeOwned,
{
    serde_json::from_str(payload).context("failed to deserialize message")
}

pub fn relay_http_base_url(service_url: &str) -> Result<String> {
    let trimmed = service_url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(anyhow!("relay service URL cannot be empty"));
    }

    if let Some(rest) = trimmed.strip_prefix("http://") {
        return Ok(format!("http://{rest}"));
    }
    if let Some(rest) = trimmed.strip_prefix("https://") {
        return Ok(format!("https://{rest}"));
    }
    if let Some(rest) = trimmed.strip_prefix("ws://") {
        return Ok(format!("http://{rest}"));
    }
    if let Some(rest) = trimmed.strip_prefix("wss://") {
        return Ok(format!("https://{rest}"));
    }

    Ok(format!("http://{trimmed}"))
}

pub fn relay_websocket_url(service_url: &str) -> Result<String> {
    let base = relay_http_base_url(service_url)?;
    let ws_base = if let Some(rest) = base.strip_prefix("http://") {
        format!("ws://{rest}")
    } else if let Some(rest) = base.strip_prefix("https://") {
        format!("wss://{rest}")
    } else {
        return Err(anyhow!("unsupported relay service URL: {service_url}"));
    };

    if ws_base.ends_with("/ws") {
        return Ok(ws_base);
    }
    let authority_offset = ws_base.find("://").map(|idx| idx + 3).unwrap_or(0);
    if ws_base[authority_offset..].contains('/') {
        return Ok(ws_base);
    }

    Ok(format!("{ws_base}/ws"))
}

pub fn expect_version(response: &DllResponse) -> Result<Version> {
    match response {
        DllResponse::Hello {
            negotiated_version, ..
        } => Ok(*negotiated_version),
        DllResponse::Error { message } => Err(anyhow!(message.clone())),
        other => Err(anyhow!("unexpected DLL response: {other:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RELAY_TICKET_V3_VECTOR: &str = RELAY_TICKET_V3_VECTORS_JSON;

    fn opaque_id(prefix: &str, fill: char) -> String {
        format!("{prefix}{}A", fill.to_string().repeat(21))
    }

    fn customer_session_admission() -> RelaySessionAdmissionV1 {
        RelaySessionAdmissionV1 {
            schema: RELAY_SESSION_ADMISSION_SCHEMA_V1,
            authorization: RelayCapabilityTicketAuthorizationV3 {
                kind: RelayCapabilityTicketAuthorizationKindV3::CustomerSession,
                id: opaque_id("cs_", 'C'),
                version: 7,
            },
            binding_id: Some(opaque_id("bo_", 'B')),
            target: RelayCapabilityTicketTargetV3 {
                kind: RelayCapabilityTicketTargetKindV3::ReaderEndpoint,
                hub_id: opaque_id("hub_", 'H'),
                cabinet_id: Some("cab_vector".to_string()),
                reader_endpoint_id: Some("re_card_a".to_string()),
            },
            capabilities: vec![
                RELAY_CUSTOMER_TAP_PRESENT_CAPABILITY.to_string(),
                "relay.connect".to_string(),
                "relay.e2e.forward".to_string(),
                "relay.session.initiate".to_string(),
            ],
            expires_at_ms: 1_750_000_060_000,
            peer_confirmation_public_key_b64u: Some("A".repeat(43)),
        }
    }

    fn hub_scoped_admission(
        kind: RelayCapabilityTicketAuthorizationKindV3,
        id: String,
        capabilities: &[&str],
    ) -> RelaySessionAdmissionV1 {
        let mut admission = customer_session_admission();
        admission.authorization.kind = kind;
        admission.authorization.id = id;
        admission.binding_id = None;
        admission.target.kind = RelayCapabilityTicketTargetKindV3::Hub;
        admission.target.cabinet_id = None;
        admission.target.reader_endpoint_id = None;
        admission.capabilities = capabilities
            .iter()
            .map(|capability| (*capability).to_string())
            .collect();
        admission.peer_confirmation_public_key_b64u = None;
        admission
    }

    #[test]
    fn version_negotiation_picks_highest_shared_version() {
        let local = VersionRange {
            min: Version::new(1, 0),
            max: Version::new(1, 2),
        };
        let remote = VersionRange {
            min: Version::new(1, 0),
            max: Version::new(1, 1),
        };

        assert_eq!(negotiate_version(local, remote), Some(Version::new(1, 1)));
    }

    #[test]
    fn relay_capability_ticket_v3_vector_has_exact_claim_shape() {
        let document: serde_json::Value =
            serde_json::from_str(RELAY_TICKET_V3_VECTOR).expect("relay ticket vector should parse");
        let claims =
            serde_json::from_value::<RelayCapabilityTicketClaimsV3>(document["claims"].clone())
                .expect("relay ticket claims should decode");

        assert_eq!(claims.ticket_type, RELAY_CAPABILITY_TICKET_V3_TYPE);
        assert_eq!(claims.version, RELAY_CAPABILITY_TICKET_V3_VERSION);
        assert_eq!(claims.issuer, RELAY_CAPABILITY_TICKET_V3_ISSUER);
        assert_eq!(claims.audience, RELAY_CAPABILITY_TICKET_V3_AUDIENCE);
        assert_eq!(claims.role, RelayPeerRole::Client);
        assert_eq!(claims.target_peer_id.as_deref(), Some("hp_vector"));
        assert_eq!(claims.target.kind, RelayCapabilityTicketTargetKindV3::Hub);
        assert_eq!(
            claims.authorization.kind,
            RelayCapabilityTicketAuthorizationKindV3::ViewerGrant
        );
        assert_eq!(claims.target.cabinet_id, None);
        assert_eq!(claims.target.reader_endpoint_id, None);
        assert_eq!(
            serde_json::to_value(&claims).expect("claims should encode"),
            document["claims"]
        );
    }

    #[test]
    fn relay_session_admission_round_trips_and_legacy_shape_stays_unchanged() {
        let admission = customer_session_admission();
        admission.validate().expect("admission should be valid");
        admission
            .validate_at(admission.expires_at_ms - 1)
            .expect("admission should be active before its expiry");
        assert!(admission
            .validate_at(admission.expires_at_ms)
            .unwrap_err()
            .to_string()
            .contains("expired"));

        let session = RelaySessionDescriptor {
            session_id: "sess-context".to_string(),
            initiator_device_id: "lp_vector".to_string(),
            responder_device_id: "hp_vector".to_string(),
            established_at_ms: 1_750_000_000_000,
            last_activity_ms: 1_750_000_000_001,
            admission: Some(admission),
        };
        let encoded = serde_json::to_value(&session).expect("session should encode");
        assert_eq!(encoded["admission"]["schema"], 1);
        assert_eq!(
            encoded["admission"]["authorization"]["kind"],
            "customer_session"
        );
        assert_eq!(encoded["admission"]["target"]["kind"], "reader_endpoint");
        assert_eq!(
            serde_json::from_value::<RelaySessionDescriptor>(encoded)
                .expect("session should decode"),
            session
        );

        let legacy = serde_json::json!({
            "session_id": "sess-legacy",
            "initiator_device_id": "agent-1",
            "responder_device_id": "client-1",
            "established_at_ms": 100,
            "last_activity_ms": 200
        });
        let decoded = serde_json::from_value::<RelaySessionDescriptor>(legacy.clone())
            .expect("legacy session should decode");
        assert_eq!(decoded.admission, None);
        assert_eq!(
            serde_json::to_value(decoded).expect("legacy session should encode"),
            legacy
        );
    }

    #[test]
    fn relay_session_admission_rejects_incomplete_customer_authority() {
        let mut admission = customer_session_admission();
        admission.binding_id = None;
        assert!(admission
            .validate()
            .unwrap_err()
            .to_string()
            .contains("binding_id"));

        let mut admission = customer_session_admission();
        admission.target.cabinet_id = None;
        assert!(admission
            .validate()
            .unwrap_err()
            .to_string()
            .contains("cabinet_id"));

        let mut admission = customer_session_admission();
        admission.peer_confirmation_public_key_b64u = None;
        assert!(admission
            .validate()
            .unwrap_err()
            .to_string()
            .contains("confirmation public key"));

        let mut admission = customer_session_admission();
        admission.peer_confirmation_public_key_b64u = Some(format!("{}B", "A".repeat(42)));
        assert!(admission
            .validate()
            .unwrap_err()
            .to_string()
            .contains("base64url Ed25519"));

        let mut admission = customer_session_admission();
        admission
            .capabilities
            .retain(|capability| capability != RELAY_CUSTOMER_TAP_PRESENT_CAPABILITY);
        assert!(admission
            .validate()
            .unwrap_err()
            .to_string()
            .contains("customer.tap.present"));
    }

    #[test]
    fn b1_capabilities_stay_sorted_and_unique_for_binary_search() {
        assert!(RELAY_CAPABILITY_TICKET_V3_B1_CAPABILITIES
            .windows(2)
            .all(|pair| pair[0] < pair[1]));
        assert!(RELAY_CAPABILITY_TICKET_V3_B1_CAPABILITIES
            .binary_search(&RELAY_OWNER_TAP_PRESENT_CAPABILITY)
            .is_ok());
    }

    fn owner_admission() -> RelaySessionAdmissionV1 {
        let mut admission = hub_scoped_admission(
            RelayCapabilityTicketAuthorizationKindV3::Relationship,
            opaque_id("rel_", 'O'),
            &[
                "owner.tap.present",
                "relay.connect",
                "relay.e2e.forward",
                "relay.session.initiate",
            ],
        );
        admission.peer_confirmation_public_key_b64u =
            customer_session_admission().peer_confirmation_public_key_b64u;
        admission
    }

    #[test]
    fn owner_relationship_admission_carries_owner_tap_with_a_key_and_no_binding() {
        owner_admission()
            .validate()
            .expect("owner relationship admission should pass");

        let mut missing_key = owner_admission();
        missing_key.peer_confirmation_public_key_b64u = None;
        assert!(missing_key
            .validate()
            .unwrap_err()
            .to_string()
            .contains("peer confirmation public key"));

        let mut with_binding = owner_admission();
        with_binding.binding_id = Some(opaque_id("bo_", 'B'));
        assert!(with_binding
            .validate()
            .unwrap_err()
            .to_string()
            .contains("binding_id"));

        // A read-only relationship admission still needs no key.
        hub_scoped_admission(
            RelayCapabilityTicketAuthorizationKindV3::Relationship,
            opaque_id("rel_", 'R'),
            &["inventory.read", "relay.connect"],
        )
        .validate()
        .expect("read-only relationship admission should pass");
    }

    #[test]
    fn only_a_relationship_may_carry_owner_tap_and_it_never_carries_customer_tap() {
        let mut customer_tap = owner_admission();
        customer_tap.capabilities = vec![
            "customer.tap.present".to_string(),
            "relay.connect".to_string(),
        ];
        assert!(customer_tap
            .validate()
            .unwrap_err()
            .to_string()
            .contains("forbidden for its authorization kind"));

        let mut viewer = owner_admission();
        viewer.authorization.kind = RelayCapabilityTicketAuthorizationKindV3::ViewerGrant;
        viewer.authorization.id = "1".repeat(32);
        assert!(viewer
            .validate()
            .unwrap_err()
            .to_string()
            .contains("forbidden for its authorization kind"));

        let mut customer = customer_session_admission();
        customer.capabilities = vec![
            "customer.tap.present".to_string(),
            "owner.tap.present".to_string(),
            "relay.connect".to_string(),
        ];
        assert!(customer
            .validate()
            .unwrap_err()
            .to_string()
            .contains("forbidden for its authorization kind"));
    }

    #[test]
    fn relay_session_admission_enforces_authority_id_namespaces() {
        let viewer = hub_scoped_admission(
            RelayCapabilityTicketAuthorizationKindV3::ViewerGrant,
            "1".repeat(32),
            &["inventory.read", "relay.connect"],
        );
        viewer
            .validate()
            .expect("canonical viewer grant should pass");

        let hub_agent = hub_scoped_admission(
            RelayCapabilityTicketAuthorizationKindV3::HubAgent,
            format!("hp_{}", "a".repeat(32)),
            &["relay.connect", "relay.e2e.forward", "relay.session.accept"],
        );
        hub_agent
            .validate()
            .expect("canonical Hub agent should pass");

        let relationship = hub_scoped_admission(
            RelayCapabilityTicketAuthorizationKindV3::Relationship,
            "rel_owner_1".to_string(),
            &["inventory.read", "relay.connect"],
        );
        relationship
            .validate()
            .expect("bounded relationship namespace should pass");

        let mut invalid = customer_session_admission();
        invalid.target.hub_id = opaque_id("cs_", 'H');
        assert!(invalid
            .validate()
            .unwrap_err()
            .to_string()
            .contains("target hub_id"));

        let mut invalid = customer_session_admission();
        invalid.target.hub_id = format!("hub_{}B", "A".repeat(21));
        assert!(invalid
            .validate()
            .unwrap_err()
            .to_string()
            .contains("target hub_id"));

        let mut invalid = customer_session_admission();
        invalid.authorization.id = opaque_id("bo_", 'C');
        assert!(invalid
            .validate()
            .unwrap_err()
            .to_string()
            .contains("authorization id"));

        let mut invalid = customer_session_admission();
        invalid.binding_id = Some(opaque_id("cs_", 'B'));
        assert!(invalid
            .validate()
            .unwrap_err()
            .to_string()
            .contains("binding_id"));

        let invalid = hub_scoped_admission(
            RelayCapabilityTicketAuthorizationKindV3::ViewerGrant,
            format!("hp_{}", "1".repeat(32)),
            &["inventory.read", "relay.connect"],
        );
        assert!(invalid
            .validate()
            .unwrap_err()
            .to_string()
            .contains("authorization id"));

        let invalid = hub_scoped_admission(
            RelayCapabilityTicketAuthorizationKindV3::ViewerGrant,
            "A".repeat(32),
            &["inventory.read", "relay.connect"],
        );
        assert!(invalid
            .validate()
            .unwrap_err()
            .to_string()
            .contains("lowercase hex"));

        let invalid = hub_scoped_admission(
            RelayCapabilityTicketAuthorizationKindV3::HubAgent,
            format!("lp_{}", "a".repeat(32)),
            &["relay.connect", "relay.e2e.forward", "relay.session.accept"],
        );
        assert!(invalid
            .validate()
            .unwrap_err()
            .to_string()
            .contains("authorization id"));

        let invalid = hub_scoped_admission(
            RelayCapabilityTicketAuthorizationKindV3::Relationship,
            opaque_id("cs_", 'R'),
            &["inventory.read", "relay.connect"],
        );
        assert!(invalid
            .validate()
            .unwrap_err()
            .to_string()
            .contains("authorization id"));
    }

    #[test]
    fn relay_session_admission_enforces_target_component_namespaces() {
        let mut invalid = customer_session_admission();
        invalid.target.cabinet_id = Some("cab_bad.dot".to_string());
        assert!(invalid
            .validate()
            .unwrap_err()
            .to_string()
            .contains("cabinet_id"));

        let mut invalid = customer_session_admission();
        invalid.target.reader_endpoint_id = Some("cab_card_a".to_string());
        assert!(invalid
            .validate()
            .unwrap_err()
            .to_string()
            .contains("reader_endpoint_id"));

        let mut invalid = customer_session_admission();
        invalid.target.reader_endpoint_id = Some(format!("re_{}", "a".repeat(97)));
        assert!(invalid
            .validate()
            .unwrap_err()
            .to_string()
            .contains("reader_endpoint_id"));
    }

    #[test]
    fn relay_resource_id_validators_share_the_admission_namespace_rules() {
        validate_relay_cabinet_id("cab_vector").unwrap();
        validate_relay_reader_endpoint_id("re_card_a").unwrap();

        assert!(validate_relay_cabinet_id("cab_bad.dot").is_err());
        assert!(validate_relay_cabinet_id("re_vector").is_err());
        assert!(validate_relay_reader_endpoint_id("re_").is_err());
        assert!(validate_relay_reader_endpoint_id(&format!("re_{}", "a".repeat(97))).is_err());
    }

    #[test]
    fn relay_session_admission_rejects_capability_escalation_or_noncanonical_sets() {
        let mut viewer = customer_session_admission();
        viewer.authorization.kind = RelayCapabilityTicketAuthorizationKindV3::ViewerGrant;
        viewer.authorization.id = "1".repeat(32);
        viewer.binding_id = None;
        viewer.target.kind = RelayCapabilityTicketTargetKindV3::Hub;
        viewer.target.cabinet_id = None;
        viewer.target.reader_endpoint_id = None;
        viewer.peer_confirmation_public_key_b64u = None;
        viewer.capabilities = vec![
            RELAY_CUSTOMER_TAP_PRESENT_CAPABILITY.to_string(),
            "relay.connect".to_string(),
        ];
        assert!(viewer
            .validate()
            .unwrap_err()
            .to_string()
            .contains("forbidden"));

        viewer.capabilities = vec!["future.read".to_string(), "relay.connect".to_string()];
        assert!(viewer
            .validate()
            .unwrap_err()
            .to_string()
            .contains("B1 allowlist"));

        viewer.capabilities = vec!["relay.connect".to_string(), "inventory.read".to_string()];
        assert!(viewer
            .validate()
            .unwrap_err()
            .to_string()
            .contains("sorted and unique"));

        viewer.capabilities = vec!["relay.connect".to_string(), "relay.connect".to_string()];
        assert!(viewer
            .validate()
            .unwrap_err()
            .to_string()
            .contains("sorted and unique"));

        viewer.capabilities = vec!["inventory.read".to_string()];
        assert!(viewer
            .validate()
            .unwrap_err()
            .to_string()
            .contains("relay.connect"));

        viewer.authorization.kind = RelayCapabilityTicketAuthorizationKindV3::HubAgent;
        viewer.authorization.id = format!("hp_{}", "a".repeat(32));
        viewer.capabilities = vec!["relay.connect".to_string(), "telemetry.read".to_string()];
        assert!(viewer
            .validate()
            .unwrap_err()
            .to_string()
            .contains("forbidden"));
    }

    #[test]
    fn version_negotiation_rejects_non_overlapping_ranges() {
        let local = VersionRange {
            min: Version::new(1, 1),
            max: Version::new(1, 2),
        };
        let remote = VersionRange {
            min: Version::new(1, 0),
            max: Version::new(1, 0),
        };

        assert_eq!(negotiate_version(local, remote), None);
    }

    #[test]
    fn binding_offer_payload_round_trips() {
        let offer = BindingOffer {
            binding_id: "bind-123".to_string(),
            agent_device_id: "usio-agent@test".to_string(),
            display_name: Some("QA Agent".to_string()),
            relay_service_url: "127.0.0.1:21510".to_string(),
            agent_peer_role: RelayPeerRole::Agent,
            expected_peer_device_id: None,
            agent_identity_public_key_hex: Some("abcd".to_string()),
            invite_token: "bind-token".to_string(),
            issued_at_ms: 100,
            expires_at_ms: 200,
        };

        let payload = encode_binding_offer_payload(&offer).expect("payload should encode");
        let decoded = decode_binding_offer_payload(&payload).expect("payload should decode");
        assert_eq!(decoded, offer);
    }

    #[test]
    fn binding_offer_payload_without_display_name_still_decodes() {
        let legacy_json = r#"{"binding_id":"bind-123","agent_device_id":"usio-agent@test","relay_service_url":"127.0.0.1:21510","agent_peer_role":"agent","expected_peer_device_id":null,"agent_identity_public_key_hex":"abcd","invite_token":"bind-token","issued_at_ms":100,"expires_at_ms":200}"#;
        let payload = encode_hex(legacy_json.as_bytes());
        let decoded = decode_binding_offer_payload(&payload).expect("legacy payload should decode");
        assert_eq!(decoded.display_name, None);
        assert_eq!(decoded.agent_device_id, "usio-agent@test");
    }

    #[test]
    fn controller_snapshot_round_trips_through_json() {
        let snapshot = ControllerInputSnapshot {
            sequence_no: 7,
            buttons: [("service".to_string(), true)].into_iter().collect(),
            analog: [("lever".to_string(), -42)].into_iter().collect(),
            touch_points: vec![ControllerTouchPoint {
                touch_id: 1,
                x: 320,
                y: 240,
                active: true,
            }],
            coin_counter: Some(12),
            metadata: [("profile".to_string(), "stub".to_string())]
                .into_iter()
                .collect(),
            observed_at_ms: 1234,
        };

        let encoded = serde_json::to_string(&snapshot).expect("snapshot should encode");
        let decoded = serde_json::from_str::<ControllerInputSnapshot>(&encoded)
            .expect("snapshot should decode");
        assert_eq!(decoded, snapshot);
    }

    /// Cross-language wire conformance vectors. Each entry must deserialize into
    /// its typed message and re-serialize to a byte-identical JSON value (order
    /// aside). Link's TS port validates against the same fixture, so any drift in
    /// the wire shape breaks this test. The fixture is the source of truth.
    const RELAY_VECTORS: &str = RELAY_MESSAGE_VECTORS_JSON;

    fn assert_roundtrip<T>(section: &serde_json::Value, name: &str)
    where
        T: serde::Serialize + serde::de::DeserializeOwned,
    {
        let canonical = &section[name];
        assert!(
            !canonical.is_null(),
            "vector `{name}` missing from fixture section"
        );
        let value: T = serde_json::from_value(canonical.clone())
            .unwrap_or_else(|e| panic!("vector `{name}` failed to deserialize: {e}"));
        let reserialized = serde_json::to_value(&value)
            .unwrap_or_else(|e| panic!("vector `{name}` failed to serialize: {e}"));
        assert_eq!(
            &reserialized, canonical,
            "vector `{name}` is not canonical (serde output differs from fixture)"
        );
    }

    #[test]
    fn relay_message_vectors_round_trip() {
        let doc: serde_json::Value =
            serde_json::from_str(RELAY_VECTORS).expect("relay vectors parse");

        let client = &doc["client_messages"];
        for name in [
            "Hello",
            "PairRequest",
            "KeepAlive",
            "Disconnect",
            "Handshake",
            "EncryptedPayload",
            "QueryStatus",
            "SetBindingOffer",
        ] {
            assert_roundtrip::<RelayClientMessage>(client, name);
        }

        let server = &doc["server_messages"];
        for name in [
            "HelloAck",
            "PairAccepted",
            "SessionClosed",
            "Handshake",
            "EncryptedPayload",
            "Status",
            "Ack",
            "Error",
        ] {
            assert_roundtrip::<RelayServerMessage>(server, name);
        }

        let data = &doc["data_messages"];
        for name in [
            "CredentialUpdate",
            "ReaderOnline",
            "ReaderOffline",
            "BackendHeartbeat",
            "RekeyRequest",
            "RekeyResponse",
            "ReaderRpcRequest",
            "ReaderRpcResponse",
        ] {
            assert_roundtrip::<RelayDataMessage>(data, name);
        }
    }

    #[test]
    fn handshake_preimage_vector_matches_documented_algorithm() {
        let doc: serde_json::Value =
            serde_json::from_str(RELAY_VECTORS).expect("relay vectors parse");
        let hp = &doc["contracts"]["handshake_preimage"];

        let session_id = hp["session_id"].as_str().unwrap();
        let sender_device_id = hp["sender_device_id"].as_str().unwrap();
        let identity: Vec<u8> = hp["identity_public_key"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().unwrap() as u8)
            .collect();
        let ephemeral: Vec<u8> = hp["ephemeral_public_key"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().unwrap() as u8)
            .collect();

        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"usio-relay-handshake-v1\0");
        bytes.extend_from_slice(session_id.as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(sender_device_id.as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(&identity);
        bytes.push(0);
        bytes.extend_from_slice(&ephemeral);

        assert_eq!(encode_hex(&bytes), hp["preimage_hex"].as_str().unwrap());
    }

    #[test]
    fn controller_state_response_accepts_missing_optional_snapshot_fields() {
        let json = r#"{"State":{"backends":[{"backend_name":"stub","status":"Healthy","devices_online":1,"kinds":["generic"],"last_event_ms":10}],"devices":[{"device":{"backend_name":"stub","device_id":"stub-0","display_name":"Stub","kind":"generic"},"status":"Healthy"}]}}"#;
        let decoded = serde_json::from_str::<ControllerRpcResponse>(json)
            .expect("controller state response should decode");

        match decoded {
            ControllerRpcResponse::State { backends, devices } => {
                assert_eq!(backends.len(), 1);
                assert_eq!(devices.len(), 1);
                assert_eq!(devices[0].last_snapshot, None);
                assert_eq!(devices[0].last_input_ms, None);
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }
}
