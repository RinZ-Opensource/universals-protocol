// SPDX-License-Identifier: Apache-2.0
//! Trait-based crypto abstractions for relay and E2EE support.
//!
//! This crate deliberately avoids ad hoc cryptography. The current implementation provides:
//! - a safe unsupported stub
//! - a standards-based preshared-key provider using HKDF-SHA256 + AES-256-GCM via `ring`

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Result};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::agreement::{agree_ephemeral, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use ring::hkdf::{KeyType, Salt, HKDF_SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{
    Ed25519KeyPair, KeyPair, UnparsedPublicKey as UnparsedSignatureKey, ED25519,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// The language-neutral golden vectors for the session cryptography.
///
/// Exposed for the same reason as the wire vectors: a consumer pinned to a Git
/// revision has no sibling checkout to read them from.
pub const CRYPTO_VECTORS_JSON: &str = include_str!("../../../vectors/crypto/crypto_vectors.json");

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum IdentityAlgorithm {
    Ed25519,
    X25519Static,
    Preshared,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum CipherSuite {
    X25519ChaCha20Poly1305,
    P256Aes256Gcm,
    HkdfSha256Aes256Gcm,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CryptoSuite {
    pub identity: IdentityAlgorithm,
    pub cipher: CipherSuite,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceIdentity {
    pub device_id: String,
    pub public_identity: Vec<u8>,
    pub algorithm: IdentityAlgorithm,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionKeyHandle {
    pub key_id: String,
    pub suite: CryptoSuite,
    pub created_at_ms: u64,
    pub rotates_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SealedMessage {
    pub key_id: String,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerIdentity {
    pub peer_id: String,
    pub public_identity: Vec<u8>,
    pub algorithm: IdentityAlgorithm,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionParameters {
    pub suite: CryptoSuite,
    pub peer: PeerIdentity,
    pub session_id: String,
    pub key_context: Option<String>,
    pub requested_rotation_ms: Option<u64>,
}

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("cryptography is not configured in this build")]
    Unsupported,
    #[error("invalid shared secret material")]
    InvalidSharedSecret,
    #[error("unknown session key")]
    UnknownKey,
    #[error("invalid nonce length")]
    InvalidNonce,
}

pub trait CryptoProvider: Send + Sync {
    fn supported_suites(&self) -> &[CryptoSuite];
    fn device_identity(&self) -> Result<DeviceIdentity>;
    fn create_session_key(&self, params: &SessionParameters) -> Result<SessionKeyHandle>;
    fn seal(&self, key: &SessionKeyHandle, plaintext: &[u8], aad: &[u8]) -> Result<SealedMessage>;
    fn open(&self, key: &SessionKeyHandle, message: &SealedMessage, aad: &[u8]) -> Result<Vec<u8>>;
}

pub struct X25519EphemeralKey {
    pub private_key: EphemeralPrivateKey,
    pub public_key: Vec<u8>,
}

#[derive(Debug, Default)]
pub struct StubCryptoProvider;

impl CryptoProvider for StubCryptoProvider {
    fn supported_suites(&self) -> &[CryptoSuite] {
        &[]
    }

    fn device_identity(&self) -> Result<DeviceIdentity> {
        Err(CryptoError::Unsupported.into())
    }

    fn create_session_key(&self, _params: &SessionParameters) -> Result<SessionKeyHandle> {
        Err(CryptoError::Unsupported.into())
    }

    fn seal(
        &self,
        _key: &SessionKeyHandle,
        _plaintext: &[u8],
        _aad: &[u8],
    ) -> Result<SealedMessage> {
        Err(CryptoError::Unsupported.into())
    }

    fn open(
        &self,
        _key: &SessionKeyHandle,
        _message: &SealedMessage,
        _aad: &[u8],
    ) -> Result<Vec<u8>> {
        Err(CryptoError::Unsupported.into())
    }
}

const PSK_SUITE: CryptoSuite = CryptoSuite {
    identity: IdentityAlgorithm::Preshared,
    cipher: CipherSuite::HkdfSha256Aes256Gcm,
};

pub struct PresharedCryptoProvider {
    device_id: String,
    shared_secret: [u8; 32],
    keys: Mutex<HashMap<String, [u8; 32]>>,
    rng: SystemRandom,
}

impl PresharedCryptoProvider {
    pub fn new(device_id: impl Into<String>, shared_secret: [u8; 32]) -> Self {
        Self {
            device_id: device_id.into(),
            shared_secret,
            keys: Mutex::new(HashMap::new()),
            rng: SystemRandom::new(),
        }
    }
}

impl CryptoProvider for PresharedCryptoProvider {
    fn supported_suites(&self) -> &[CryptoSuite] {
        std::slice::from_ref(&PSK_SUITE)
    }

    fn device_identity(&self) -> Result<DeviceIdentity> {
        Ok(DeviceIdentity {
            device_id: self.device_id.clone(),
            public_identity: self.device_id.as_bytes().to_vec(),
            algorithm: IdentityAlgorithm::Preshared,
        })
    }

    fn create_session_key(&self, params: &SessionParameters) -> Result<SessionKeyHandle> {
        if params.peer.peer_id.is_empty() || params.session_id.is_empty() {
            return Err(CryptoError::InvalidSharedSecret.into());
        }

        let lower = self.device_id.as_str().min(params.peer.peer_id.as_str());
        let upper = self.device_id.as_str().max(params.peer.peer_id.as_str());
        let context = format!(
            "usio-relay-session-v1:{lower}:{upper}:{}:{}",
            params.session_id,
            params.key_context.as_deref().unwrap_or("initial")
        );
        let salt = Salt::new(HKDF_SHA256, &self.shared_secret);
        let prk = salt.extract(&[]);
        let binding = [context.as_bytes()];
        let okm = prk
            .expand(&binding, Aes256KeyLen)
            .map_err(|_| anyhow!(CryptoError::InvalidSharedSecret))?;
        let mut key_bytes = [0u8; 32];
        okm.fill(&mut key_bytes)
            .map_err(|_| anyhow!(CryptoError::InvalidSharedSecret))?;

        let key_id = format!(
            "psk:{}:{}",
            params.session_id,
            params.key_context.as_deref().unwrap_or("initial")
        );
        self.keys
            .lock()
            .expect("crypto key mutex poisoned")
            .insert(key_id.clone(), key_bytes);

        Ok(SessionKeyHandle {
            key_id,
            suite: params.suite.clone(),
            created_at_ms: now_ms(),
            rotates_at_ms: params
                .requested_rotation_ms
                .map(|interval| now_ms().saturating_add(interval)),
        })
    }

    fn seal(&self, key: &SessionKeyHandle, plaintext: &[u8], aad: &[u8]) -> Result<SealedMessage> {
        let key_bytes = self.lookup_key(&key.key_id)?;
        let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
            .map_err(|_| anyhow!(CryptoError::InvalidSharedSecret))?;
        let aead_key = LessSafeKey::new(unbound);
        let mut nonce_bytes = [0u8; 12];
        self.rng
            .fill(&mut nonce_bytes)
            .map_err(|_| anyhow!(CryptoError::InvalidSharedSecret))?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut ciphertext = plaintext.to_vec();
        aead_key
            .seal_in_place_append_tag(nonce, Aad::from(aad), &mut ciphertext)
            .map_err(|_| anyhow!(CryptoError::InvalidSharedSecret))?;

        Ok(SealedMessage {
            key_id: key.key_id.clone(),
            nonce: nonce_bytes.to_vec(),
            ciphertext,
        })
    }

    fn open(&self, key: &SessionKeyHandle, message: &SealedMessage, aad: &[u8]) -> Result<Vec<u8>> {
        let key_bytes = self.lookup_key(&key.key_id)?;
        if message.nonce.len() != 12 {
            return Err(CryptoError::InvalidNonce.into());
        }

        let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
            .map_err(|_| anyhow!(CryptoError::InvalidSharedSecret))?;
        let aead_key = LessSafeKey::new(unbound);
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&message.nonce);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut buffer = message.ciphertext.clone();
        let plaintext = aead_key
            .open_in_place(nonce, Aad::from(aad), &mut buffer)
            .map_err(|_| anyhow!(CryptoError::InvalidSharedSecret))?;
        Ok(plaintext.to_vec())
    }
}

impl PresharedCryptoProvider {
    fn lookup_key(&self, key_id: &str) -> Result<[u8; 32]> {
        self.keys
            .lock()
            .expect("crypto key mutex poisoned")
            .get(key_id)
            .copied()
            .ok_or_else(|| CryptoError::UnknownKey.into())
    }
}

struct Aes256KeyLen;

impl KeyType for Aes256KeyLen {
    fn len(&self) -> usize {
        32
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn generate_ed25519_pkcs8() -> Result<Vec<u8>> {
    let rng = SystemRandom::new();
    let document = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| anyhow!(CryptoError::InvalidSharedSecret))?;
    Ok(document.as_ref().to_vec())
}

pub fn ed25519_public_key_from_pkcs8(pkcs8: &[u8]) -> Result<Vec<u8>> {
    let keypair =
        Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| anyhow!(CryptoError::InvalidSharedSecret))?;
    Ok(keypair.public_key().as_ref().to_vec())
}

pub fn sign_ed25519(pkcs8: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    let keypair =
        Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| anyhow!(CryptoError::InvalidSharedSecret))?;
    Ok(keypair.sign(message).as_ref().to_vec())
}

pub fn verify_ed25519(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    let verifier = UnparsedSignatureKey::new(&ED25519, public_key);
    verifier
        .verify(message, signature)
        .map_err(|_| anyhow!(CryptoError::InvalidSharedSecret))
}

pub fn generate_x25519_ephemeral() -> Result<X25519EphemeralKey> {
    let rng = SystemRandom::new();
    let private_key = EphemeralPrivateKey::generate(&X25519, &rng)
        .map_err(|_| anyhow!(CryptoError::InvalidSharedSecret))?;
    let public_key = private_key
        .compute_public_key()
        .map_err(|_| anyhow!(CryptoError::InvalidSharedSecret))?;
    Ok(X25519EphemeralKey {
        private_key,
        public_key: public_key.as_ref().to_vec(),
    })
}

pub fn agree_x25519(private_key: EphemeralPrivateKey, peer_public_key: &[u8]) -> Result<[u8; 32]> {
    let peer = UnparsedPublicKey::new(&X25519, peer_public_key);
    agree_ephemeral(private_key, &peer, |material| {
        let mut shared = [0u8; 32];
        if material.len() != shared.len() {
            return Err(());
        }
        shared.copy_from_slice(material);
        Ok(shared)
    })
    .map_err(|_| anyhow!(CryptoError::InvalidSharedSecret))?
    .map_err(|_| anyhow!(CryptoError::InvalidSharedSecret))
}

/// Cross-language conformance vectors validated by both this crate and Link's
/// TypeScript port. The fixture at `vectors/crypto_vectors.json` is the source
/// of truth; these tests prove the Rust primitives match it exactly.
#[cfg(test)]
mod conformance {
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
    use ring::hkdf::{KeyType, Salt, HKDF_SHA256};
    use serde_json::Value;

    use super::{
        ed25519_public_key_from_pkcs8, sign_ed25519, verify_ed25519, CipherSuite, CryptoProvider,
        CryptoSuite, IdentityAlgorithm, PeerIdentity, PresharedCryptoProvider, SessionParameters,
    };

    const VECTORS: &str = crate::CRYPTO_VECTORS_JSON;

    struct Len32;
    impl KeyType for Len32 {
        fn len(&self) -> usize {
            32
        }
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
            .collect()
    }

    fn doc() -> Value {
        serde_json::from_str(VECTORS).expect("vectors parse")
    }

    #[test]
    fn aes_256_gcm_seal_open_vector() {
        let v = doc();
        let g = &v["aes_256_gcm"];
        let key = unhex(g["key"].as_str().unwrap());
        let nonce = unhex(g["nonce"].as_str().unwrap());
        let pt = g["plaintext_utf8"].as_str().unwrap().as_bytes();
        let aad = g["aad_utf8"].as_str().unwrap().as_bytes();
        let ct = unhex(g["ciphertext"].as_str().unwrap());

        // Open the fixture ciphertext -> plaintext.
        let unbound = UnboundKey::new(&AES_256_GCM, &key).unwrap();
        let aead = LessSafeKey::new(unbound);
        let mut nb = [0u8; 12];
        nb.copy_from_slice(&nonce);
        let mut buf = ct.clone();
        let opened = aead
            .open_in_place(Nonce::assume_unique_for_key(nb), Aad::from(aad), &mut buf)
            .expect("ciphertext opens");
        assert_eq!(opened, pt);

        // Re-seal plaintext -> exact fixture ciphertext (ring AEAD is deterministic
        // for a fixed key/nonce/aad, which is the cross-language contract).
        let unbound = UnboundKey::new(&AES_256_GCM, &key).unwrap();
        let aead = LessSafeKey::new(unbound);
        let mut resealed = pt.to_vec();
        aead.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nb),
            Aad::from(aad),
            &mut resealed,
        )
        .unwrap();
        assert_eq!(resealed, ct);
    }

    #[test]
    fn hkdf_sha256_derivation_vector() {
        let v = doc();
        let g = &v["hkdf_sha256"];
        let secret = unhex(g["salt"].as_str().unwrap());
        let ikm = unhex(g["ikm"].as_str().unwrap());
        let info = g["info"].as_str().unwrap();
        let expected = unhex(g["okm"].as_str().unwrap());

        // Matches PresharedCryptoProvider: preshared secret is the HKDF salt,
        // the IKM is empty, and the session context is the expand `info`.
        let salt = Salt::new(HKDF_SHA256, &secret);
        let prk = salt.extract(&ikm);
        let binding = [info.as_bytes()];
        let okm = prk.expand(&binding, Len32).unwrap();
        let mut derived = [0u8; 32];
        okm.fill(&mut derived).unwrap();
        assert_eq!(derived.to_vec(), expected, "HKDF okm mismatch");

        // The PresharedCryptoProvider must derive this exact key for the matching
        // parameters. We can't read its private key, so prove equality end-to-end:
        // seal with the provider, then open with the fixture-derived key.
        let mut secret_bytes = [0u8; 32];
        secret_bytes.copy_from_slice(&secret);
        let provider = PresharedCryptoProvider::new("device-a", secret_bytes);
        let handle = provider
            .create_session_key(&SessionParameters {
                suite: CryptoSuite {
                    identity: IdentityAlgorithm::Preshared,
                    cipher: CipherSuite::HkdfSha256Aes256Gcm,
                },
                peer: PeerIdentity {
                    peer_id: "device-b".to_string(),
                    public_identity: b"device-b".to_vec(),
                    algorithm: IdentityAlgorithm::Preshared,
                },
                session_id: "session:test".to_string(),
                key_context: None,
                requested_rotation_ms: None,
            })
            .unwrap();
        assert_eq!(handle.key_id, "psk:session:test:initial");

        let sealed = provider.seal(&handle, b"payload", b"ctx").unwrap();
        let unbound = UnboundKey::new(&AES_256_GCM, &derived).unwrap();
        let aead = LessSafeKey::new(unbound);
        let mut nb = [0u8; 12];
        nb.copy_from_slice(&sealed.nonce);
        let mut buf = sealed.ciphertext.clone();
        let opened = aead
            .open_in_place(
                Nonce::assume_unique_for_key(nb),
                Aad::from(&b"ctx"[..]),
                &mut buf,
            )
            .expect("provider key equals fixture-derived key");
        assert_eq!(opened, b"payload");
    }

    #[test]
    fn ed25519_sign_verify_vector() {
        let v = doc();
        let g = &v["ed25519"];
        let pkcs8 = unhex(g["pkcs8"].as_str().unwrap());
        let public_key = unhex(g["public_key"].as_str().unwrap());
        let msg = g["message_utf8"].as_str().unwrap().as_bytes();
        let sig = unhex(g["signature"].as_str().unwrap());

        assert_eq!(ed25519_public_key_from_pkcs8(&pkcs8).unwrap(), public_key);
        assert_eq!(
            sign_ed25519(&pkcs8, msg).unwrap(),
            sig,
            "signature mismatch"
        );
        verify_ed25519(&public_key, msg, &sig).expect("signature verifies");

        // Tampered message must not verify.
        assert!(verify_ed25519(&public_key, b"tampered", &sig).is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CipherSuite, CryptoProvider, CryptoSuite, IdentityAlgorithm, PeerIdentity,
        PresharedCryptoProvider, SessionParameters,
    };

    #[test]
    fn preshared_provider_seals_and_opens_messages() {
        let provider = PresharedCryptoProvider::new("device-a", [0x11; 32]);
        let key = provider
            .create_session_key(&SessionParameters {
                suite: CryptoSuite {
                    identity: IdentityAlgorithm::Preshared,
                    cipher: CipherSuite::HkdfSha256Aes256Gcm,
                },
                peer: PeerIdentity {
                    peer_id: "device-b".to_string(),
                    public_identity: b"device-b".to_vec(),
                    algorithm: IdentityAlgorithm::Preshared,
                },
                session_id: "session:test".to_string(),
                key_context: None,
                requested_rotation_ms: Some(1000),
            })
            .expect("key derivation should work");

        let sealed = provider
            .seal(&key, b"hello world", b"aad")
            .expect("message should seal");
        let opened = provider
            .open(&key, &sealed, b"aad")
            .expect("message should open");

        assert_eq!(opened, b"hello world");
    }

    #[test]
    fn session_key_context_changes_key_identity() {
        let provider = PresharedCryptoProvider::new("device-a", [0x22; 32]);
        let base = provider
            .create_session_key(&SessionParameters {
                suite: CryptoSuite {
                    identity: IdentityAlgorithm::Ed25519,
                    cipher: CipherSuite::HkdfSha256Aes256Gcm,
                },
                peer: PeerIdentity {
                    peer_id: "device-b".to_string(),
                    public_identity: b"device-b".to_vec(),
                    algorithm: IdentityAlgorithm::Ed25519,
                },
                session_id: "session:test".to_string(),
                key_context: None,
                requested_rotation_ms: Some(1000),
            })
            .expect("base key should derive");
        let rotated = provider
            .create_session_key(&SessionParameters {
                suite: CryptoSuite {
                    identity: IdentityAlgorithm::Ed25519,
                    cipher: CipherSuite::HkdfSha256Aes256Gcm,
                },
                peer: PeerIdentity {
                    peer_id: "device-b".to_string(),
                    public_identity: b"device-b".to_vec(),
                    algorithm: IdentityAlgorithm::Ed25519,
                },
                session_id: "session:test".to_string(),
                key_context: Some("rekey-1".to_string()),
                requested_rotation_ms: Some(1000),
            })
            .expect("rotated key should derive");

        assert_ne!(base.key_id, rotated.key_id);
    }
}
