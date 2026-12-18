use std::convert::{TryFrom, TryInto};

use base64_21::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chacha20poly1305::{
    aead::{Aead, Payload},
    KeyInit, XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use rand_chacha::{
    rand_core::{OsRng, RngCore, SeedableRng},
    ChaCha20Rng,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};
use x_wing::{
    DecapsulationKeyRejectNonContrib, Decapsulator, EncapsulationKey, KeyExport, TryDecapsulate,
    CIPHERTEXT_SIZE as XWING_CIPHERTEXT_SIZE,
    ENCAPSULATION_KEY_SIZE as XWING_ENCAPSULATION_KEY_SIZE,
    ENCAPSULATION_RANDOMNESS_SIZE as XWING_ENCAPSULATION_RANDOMNESS_SIZE,
};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    error::Error,
    ssi::{
        did::{Document, VerificationMethod, VerificationMethodMap},
        jwk::{Base64urlUInt, OctetParams, Params},
    },
    DID_METHODS, JWK,
};

/// Private JOSE key-management algorithm identifier for X-Wing + XChaCha20-Poly1305 key wrap.
///
/// Key wrapping uses NIST SP 800-56A Concat KDF (`SHA-256`, 256-bit output) over the 32-byte
/// X-Wing shared secret with `AlgorithmID = "LC-XWING-XC20PKW"` and empty `apu`/`apv`.
/// This is domain-separated from legacy `"ECDH-ES+XC20PKW"` and safe because X-Wing's own
/// SHA3-256 combiner already binds `ss_M || ss_X || ct_X || pk_X || "\.//^\"`.
pub const XWING_JWE_ALG: &str = "LC-XWING-XC20PKW";

/// Legacy JOSE key-management algorithm identifier for X25519 ECDH-ES + XChaCha20-Poly1305 key wrap.
pub const LEGACY_X25519_JWE_ALG: &str = "ECDH-ES+XC20PKW";

/// Content encryption algorithm identifier (XChaCha20-Poly1305).
pub const JWE_CONTENT_ENC: &str = "XC20P";

/// Private JWK OKP curve identifier for LearnCard X-Wing keys.
///
/// Uses a LearnCard-private curve name (`"LC-X-Wing"`) rather than an unstandardized public
/// name to avoid colliding with future IETF JOSE `AKP` / HPKE registrations.
pub const XWING_JWK_CRV: &str = "LC-X-Wing";

/// Private DID verification-method type for LearnCard X-Wing key-agreement entries.
pub const XWING_VM_TYPE: &str = "LearnCardXWingKeyAgreementKey2026";

/// HKDF-SHA256 info label for deriving a 32-byte X-Wing seed from a 32-byte LearnCard/Ed25519 seed.
pub const XWING_HKDF_INFO: &[u8] = b"learncard/v1/x-wing";

/// Typed decryption failures for [`JWE::decrypt`].
///
/// Callers (especially lazy re-encryption) must only act after `Ok(_)`, never on any error.
/// `ContentAuthFailed` is a hard error indicating tampering after a valid CEK unwrap and must
/// never be masked as `NoMatchingRecipient`.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum JweDecryptError {
    #[error("JWE_MALFORMED: {0}")]
    Malformed(&'static str),
    #[error("JWE_NO_MATCHING_RECIPIENT: no provided key could unwrap a recipient CEK")]
    NoMatchingRecipient,
    #[error("JWE_CONTENT_AUTH_FAILED: CEK unwrapped but content AEAD authentication failed")]
    ContentAuthFailed,
}

#[derive(Serialize, Deserialize)]
struct ProtectedHeader {
    enc: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct RecipientHeader {
    pub alg: String,
    pub iv: String,
    pub tag: String,
    /// Present on legacy `ECDH-ES+XC20PKW` recipients AND emitted as a 32-byte compatibility field
    /// (carrying the X25519 `ct_X` suffix of `ek`) on `LC-XWING-XC20PKW` recipients so deployed
    /// parsers with a required `epk` field can still deserialize mixed-recipient JWEs and skip to
    /// their own recipient entry. Ignored on decrypt for `LC-XWING-XC20PKW`.
    /// Lenient on input: a structurally invalid epk (for example an empty object) parses as
    /// None instead of failing the whole JWE, so one bad compatibility field cannot block
    /// decryption through another recipient. Legacy entries without a usable epk are skipped.
    #[serde(
        default,
        deserialize_with = "deserialize_lenient_epk",
        skip_serializing_if = "Option::is_none"
    )]
    pub epk: Option<EphemeralPublicKey>,
    /// Legacy ECDH-ES PartyUInfo / PartyVInfo (RFC 7518 section 4.6), base64url.
    /// Honored for ECDH-ES+XC20PKW; must be absent or empty for LC-XWING-XC20PKW.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apu: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apv: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ek: Option<String>,
    /// Optional on input (RFC 7516 section 4.1.6); the decryptor never uses it.
    #[serde(default)]
    pub kid: String,
}

fn deserialize_lenient_epk<'de, D>(deserializer: D) -> Result<Option<EphemeralPublicKey>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(value.and_then(|v| serde_json::from_value::<EphemeralPublicKey>(v).ok()))
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct EphemeralPublicKey {
    pub kty: String,
    pub crv: String,
    pub x: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct JWE {
    #[serde(rename = "protected")]
    pub protected_header: String,
    pub iv: String,
    pub ciphertext: String,
    pub tag: String,
    pub recipients: Vec<RecipientInfo>,
    /// External AAD (RFC 7516). LearnCard's profile never produces it and this implementation
    /// does not authenticate it, so decryption rejects any JWE that carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aad: Option<String>,
    /// Shared unprotected header. Parsed only so decryption can reject header parameters that
    /// conflict with the protected header or the per-recipient headers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unprotected: Option<serde_json::Value>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RecipientInfo {
    pub encrypted_key: String,
    pub header: RecipientHeader,
}

/// Explicit public JWK recipient for direct encryption without DID resolution.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RecipientKey {
    pub jwk: JWK,
    #[serde(default)]
    pub kid: Option<String>,
}

/// Returns the compact RFC 7638 JWK Thumbprint URN (`urn:ietf:params:oauth:jwk-thumbprint:sha-256:...`)
/// used as default `kid` for direct public-JWK encryption (~85 bytes vs ~1.7 KB for `did:jwk`).
pub fn jwk_thumbprint_urn(jwk: &JWK) -> Result<String, Error> {
    let thumbprint = jwk.to_public().thumbprint()?;

    Ok(format!(
        "urn:ietf:params:oauth:jwk-thumbprint:sha-256:{}",
        thumbprint
    ))
}

/// Derives the 32-byte X-Wing decapsulation seed from a 32-byte LearnCard/Ed25519 seed
/// via HKDF-SHA256 with empty salt and info `"learncard/v1/x-wing"`.
pub fn derive_xwing_seed_from_seed(seed: &[u8]) -> Result<[u8; 32], Error> {
    if seed.len() != 32 {
        return Err(Error::JWK(crate::ssi::jwk::Error::InvalidKeyLength(
            seed.len(),
        )));
    }

    let hk = Hkdf::<Sha256>::new(None, seed);
    let mut xwing_seed = [0u8; 32];

    hk.expand(XWING_HKDF_INFO, &mut xwing_seed)
        .map_err(|_| Error::JWK(crate::ssi::jwk::Error::InvalidKeyLength(32)))?;

    Ok(xwing_seed)
}

/// Derives a canonical X-Wing OKP JWK from a 32-byte LearnCard/Ed25519 seed.
///
/// Uses [`DecapsulationKeyRejectNonContrib`], which rejects non-contributory X25519 shared
/// secrets (stricter than draft-06's default, harmless for honest senders including noble).
pub fn derive_xwing_jwk_from_seed(seed: &[u8]) -> Result<JWK, Error> {
    let mut xwing_seed = derive_xwing_seed_from_seed(seed)?;
    let dk = DecapsulationKeyRejectNonContrib::from(xwing_seed);
    let ek_bytes = dk.encapsulation_key().to_bytes();

    let jwk = JWK::from(Params::OKP(OctetParams {
        curve: XWING_JWK_CRV.to_string(),
        public_key: Base64urlUInt(ek_bytes.as_slice().to_vec()),
        private_key: Some(Base64urlUInt(xwing_seed.to_vec())),
    }));

    xwing_seed.zeroize();

    Ok(jwk)
}

/// Derives a canonical X-Wing OKP JWK from an Ed25519 JWK (via HKDF `"learncard/v1/x-wing"`)
/// or validates/recomputes the public key of an existing X-Wing JWK.
pub fn derive_xwing_jwk_from_jwk(jwk: &JWK) -> Result<JWK, Error> {
    match &jwk.params {
        Params::OKP(okp) if okp.curve == "Ed25519" => {
            let private = okp
                .private_key
                .as_ref()
                .ok_or(Error::JWK(crate::ssi::jwk::Error::MissingPrivateKey))?;

            derive_xwing_jwk_from_seed(&private.0)
        }
        Params::OKP(okp) if okp.curve == XWING_JWK_CRV => {
            let private = okp
                .private_key
                .as_ref()
                .ok_or(Error::JWK(crate::ssi::jwk::Error::MissingPrivateKey))?;

            let mut xwing_seed: [u8; 32] = private.0.as_slice().try_into().map_err(|_| {
                Error::JWK(crate::ssi::jwk::Error::InvalidKeyLength(private.0.len()))
            })?;

            let dk = DecapsulationKeyRejectNonContrib::from(xwing_seed);
            let ek_bytes = dk.encapsulation_key().to_bytes();

            let canonical = JWK::from(Params::OKP(OctetParams {
                curve: XWING_JWK_CRV.to_string(),
                public_key: Base64urlUInt(ek_bytes.as_slice().to_vec()),
                private_key: Some(Base64urlUInt(xwing_seed.to_vec())),
            }));

            xwing_seed.zeroize();

            Ok(canonical)
        }
        _ => Err(Error::JWK(crate::ssi::jwk::Error::KeyTypeNotImplemented)),
    }
}

enum ResolvedRecipientKey {
    XWing(EncapsulationKey, String),
    X25519(X25519Public, String),
}

impl JWE {
    /// Encrypts content to multiple recipient DIDs using XChaCha20-Poly1305 (`XC20P`).
    ///
    /// For each resolved DID document, if one or more valid X-Wing `keyAgreement` keys are
    /// present, encrypts exclusively to those X-Wing keys (`LC-XWING-XC20PKW`). Otherwise falls
    /// back to valid X25519 `keyAgreement` keys (`ECDH-ES+XC20PKW`).
    pub async fn encrypt(content: &[u8], recipients: &[String]) -> Result<Self, Error> {
        Self::encrypt_to_keys_and_dids(content, &[], recipients, false).await
    }

    /// Exact-recipients variant of [`JWE::encrypt`]: fails if any requested recipient DID cannot
    /// be resolved or yields no usable key-agreement key. Required for re-encryption and exact
    /// recipient contracts so transient DID-resolution outages never silently drop a recipient.
    pub async fn encrypt_exact(content: &[u8], recipients: &[String]) -> Result<Self, Error> {
        Self::encrypt_to_keys_and_dids(content, &[], recipients, true).await
    }

    /// Encrypts content directly to explicit public JWKs (`LC-X-Wing` or `X25519`) with no DID
    /// resolution. Uses each key's explicit `kid` or falls back to its RFC 7638 JWK Thumbprint URN.
    pub fn encrypt_to_keys(content: &[u8], recipient_keys: &[RecipientKey]) -> Result<Self, Error> {
        if recipient_keys.is_empty() {
            return Err(Error::UnableToGetVerificationMethod);
        }

        let resolved = resolve_explicit_keys(recipient_keys)?;

        encrypt_to_resolved_keys(content, &resolved, true)
    }

    /// Encrypts content to a combination of explicit public JWKs and resolved recipient DIDs.
    ///
    /// Explicit keys are always validated strictly (any invalid key returns an error). When
    /// `exact` is `true`, every recipient DID must also resolve and yield at least one usable key.
    pub async fn encrypt_to_keys_and_dids(
        content: &[u8],
        recipient_keys: &[RecipientKey],
        recipients: &[String],
        exact: bool,
    ) -> Result<Self, Error> {
        let mut resolved = resolve_explicit_keys(recipient_keys)?;
        let resolver = DID_METHODS.to_resolver();

        for recipient_did in recipients {
            let (res_meta, doc, _) = resolver.resolve(recipient_did, &Default::default()).await;

            if res_meta.error.is_some() {
                if exact {
                    return Err(Error::UnableToGetVerificationMethod);
                }

                continue;
            }

            let Some(doc) = doc else {
                if exact {
                    return Err(Error::UnableToGetVerificationMethod);
                }

                continue;
            };

            // A resolver response must describe the DID that was asked for (did:web resolution
            // step 7). Compare without any fragment on the request.
            let requested_did = recipient_did
                .split('#')
                .next()
                .unwrap_or(recipient_did.as_str());
            if doc.id.trim_end_matches('/') != requested_did.trim_end_matches('/') {
                if exact {
                    return Err(Error::UnableToGetVerificationMethod);
                }

                continue;
            }

            let doc_keys = select_keys_from_document(&doc);

            if doc_keys.is_empty() {
                if exact {
                    return Err(Error::UnableToGetVerificationMethod);
                }

                continue;
            }

            resolved.extend(doc_keys);
        }

        encrypt_to_resolved_keys(content, &resolved, exact)
    }

    /// Encrypts content directly to resolved DID documents using the same X-Wing-preferred,
    /// X25519-fallback key-agreement selection rule as [`JWE::encrypt`].
    pub fn encrypt_to_documents(
        content: &[u8],
        docs: &[Document],
        exact: bool,
    ) -> Result<Self, Error> {
        let mut resolved = Vec::new();

        for doc in docs {
            let doc_keys = select_keys_from_document(doc);

            if doc_keys.is_empty() {
                if exact {
                    return Err(Error::UnableToGetVerificationMethod);
                }

                continue;
            }

            resolved.extend(doc_keys);
        }

        encrypt_to_resolved_keys(content, &resolved, exact)
    }

    /// Decrypts the JWE using any matching JWK from `jwks`.
    ///
    /// Dispatches strictly on each recipient's `header.alg`:
    /// - `"LC-XWING-XC20PKW"`: decapsulates `header.ek` (ignoring compatibility `header.epk`)
    ///   using an X-Wing JWK or an Ed25519 JWK (deriving the X-Wing key via HKDF
    ///   `"learncard/v1/x-wing"`), rejecting non-contributory X25519 shares.
    /// - `"ECDH-ES+XC20PKW"`: performs X25519 ECDH against `header.epk` (rejecting any `ek`)
    ///   using an Ed25519 JWK (SHA-512 + clamp) or an X25519 JWK, rejecting non-contributory
    ///   shares.
    pub fn decrypt(&self, jwks: &[JWK]) -> Result<Vec<u8>, JweDecryptError> {
        if self.aad.is_some() {
            return Err(JweDecryptError::Malformed("external aad is not supported"));
        }

        let protected_bytes = URL_SAFE_NO_PAD
            .decode(&self.protected_header)
            .map_err(|_| JweDecryptError::Malformed("invalid protected header base64url"))?;
        // Parse as a JSON object (not a struct) so arrays are rejected and every header
        // parameter is visible for validation.
        let protected: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&protected_bytes).map_err(|_| {
                JweDecryptError::Malformed("protected header must be a JSON object")
            })?;

        if protected.get("enc").and_then(|v| v.as_str()) != Some(JWE_CONTENT_ENC) {
            return Err(JweDecryptError::Malformed("unsupported content enc"));
        }

        // RFC 7516 section 4.1.13: unknown critical extensions must be rejected.
        if protected.contains_key("crit") {
            return Err(JweDecryptError::Malformed(
                "unsupported critical header parameter",
            ));
        }

        if protected.contains_key("zip") {
            return Err(JweDecryptError::Malformed("compression is not supported"));
        }

        // Key management is per recipient in this profile; a top-level alg would conflict.
        if protected.contains_key("alg") {
            return Err(JweDecryptError::Malformed(
                "alg is not allowed in the protected header",
            ));
        }

        if let Some(unprotected) = self.unprotected.as_ref() {
            let unprotected = unprotected.as_object().ok_or(JweDecryptError::Malformed(
                "unprotected header must be a JSON object",
            ))?;

            // RFC 7516 section 5.2: header parameter names must not appear more than once
            // across the protected, shared unprotected, and per-recipient headers.
            if unprotected.keys().any(|k| protected.contains_key(k)) {
                return Err(JweDecryptError::Malformed(
                    "duplicate header parameter in unprotected header",
                ));
            }

            if unprotected.contains_key("crit") || unprotected.contains_key("enc") {
                return Err(JweDecryptError::Malformed(
                    "unsupported unprotected header parameter",
                ));
            }
        }

        let content_iv_bytes = URL_SAFE_NO_PAD
            .decode(&self.iv)
            .map_err(|_| JweDecryptError::Malformed("invalid content iv base64url"))?;
        let content_iv: [u8; 24] = content_iv_bytes
            .try_into()
            .map_err(|_| JweDecryptError::Malformed("content iv must be 24 bytes"))?;
        let content_nonce = XNonce::from(content_iv);

        let content_tag = URL_SAFE_NO_PAD
            .decode(&self.tag)
            .map_err(|_| JweDecryptError::Malformed("invalid content tag base64url"))?;

        if content_tag.len() != 16 {
            return Err(JweDecryptError::Malformed("content tag must be 16 bytes"));
        }

        let mut ciphertext_with_tag = URL_SAFE_NO_PAD
            .decode(&self.ciphertext)
            .map_err(|_| JweDecryptError::Malformed("invalid ciphertext base64url"))?;
        ciphertext_with_tag.extend_from_slice(&content_tag);

        if self.recipients.is_empty() {
            return Err(JweDecryptError::Malformed("empty recipients list"));
        }

        for jwk in jwks {
            for recipient in &self.recipients {
                let Some(mut cek) = unwrap_cek_for_recipient(jwk, recipient) else {
                    continue;
                };

                if cek.len() != 32 {
                    cek.zeroize();
                    return Err(JweDecryptError::Malformed("unwrapped CEK must be 32 bytes"));
                }

                let Ok(content_cipher) = XChaCha20Poly1305::new_from_slice(&cek) else {
                    cek.zeroize();
                    return Err(JweDecryptError::Malformed("invalid CEK"));
                };

                let payload = Payload {
                    msg: ciphertext_with_tag.as_slice(),
                    aad: self.protected_header.as_bytes(),
                };

                let decrypted = content_cipher.decrypt(&content_nonce, payload);
                cek.zeroize();

                return match decrypted {
                    Ok(plaintext) => Ok(plaintext),
                    // Hard error: CEK unwrap succeeded (authenticated with KEK), so content AEAD
                    // failure means the ciphertext, tag, iv, or protected header was tampered with.
                    Err(_) => Err(JweDecryptError::ContentAuthFailed),
                };
            }
        }

        Err(JweDecryptError::NoMatchingRecipient)
    }
}

fn resolve_explicit_keys(
    recipient_keys: &[RecipientKey],
) -> Result<Vec<ResolvedRecipientKey>, Error> {
    let mut resolved = Vec::with_capacity(recipient_keys.len());

    for entry in recipient_keys {
        let kid = match entry.kid.as_deref() {
            Some(kid) if !kid.is_empty() => kid.to_string(),
            _ => jwk_thumbprint_urn(&entry.jwk)?,
        };

        if let Some(ek) = extract_xwing_public_key_from_jwk(&entry.jwk) {
            resolved.push(ResolvedRecipientKey::XWing(ek, kid));
        } else if let Some(pk) = extract_x25519_public_key_from_jwk(&entry.jwk) {
            if !is_contributory_x25519_public(&pk) {
                return Err(Error::JWK(crate::ssi::jwk::Error::KeyTypeNotImplemented));
            }

            resolved.push(ResolvedRecipientKey::X25519(pk, kid));
        } else {
            return Err(Error::JWK(crate::ssi::jwk::Error::KeyTypeNotImplemented));
        }
    }

    Ok(resolved)
}

fn select_keys_from_document(doc: &Document) -> Vec<ResolvedRecipientKey> {
    let Some(key_agreements) = doc.key_agreement.as_ref() else {
        return Vec::new();
    };

    let mut xwing_keys: Vec<ResolvedRecipientKey> = Vec::new();
    let mut x25519_keys: Vec<ResolvedRecipientKey> = Vec::new();
    let mut invalid_xwing_advertised = false;

    for key_agreement in key_agreements {
        let Some((vm, kid)) = resolve_verification_method(doc, key_agreement) else {
            continue;
        };

        if let Some(ek) = extract_xwing_public_key(vm) {
            xwing_keys.push(ResolvedRecipientKey::XWing(ek, kid));
        } else if advertises_xwing_key(vm) {
            // The document advertises a post-quantum key that failed validation. Do not
            // silently downgrade this recipient to classical X25519.
            invalid_xwing_advertised = true;
        } else if let Some(pk) = extract_x25519_public_key(vm) {
            x25519_keys.push(ResolvedRecipientKey::X25519(pk, kid));
        }
    }

    if !xwing_keys.is_empty() {
        xwing_keys
    } else if invalid_xwing_advertised {
        Vec::new()
    } else {
        x25519_keys
    }
}

/// True when a verification method claims to carry an LC-X-Wing key, whether or not that key
/// material is valid.
fn advertises_xwing_key(vm: &VerificationMethodMap) -> bool {
    vm.type_ == XWING_VM_TYPE
        || vm.public_key_jwk.as_ref().is_some_and(
            |jwk| matches!(&jwk.params, Params::OKP(okp) if okp.curve == XWING_JWK_CRV),
        )
}

fn encrypt_to_resolved_keys(
    content: &[u8],
    keys: &[ResolvedRecipientKey],
    exact: bool,
) -> Result<JWE, Error> {
    if keys.is_empty() {
        return Err(Error::UnableToGetVerificationMethod);
    }

    let mut rng = ChaCha20Rng::from_rng(OsRng).map_err(|_| Error::UnableToGenerateDID)?;

    let mut iv = [0u8; 24];
    rng.fill_bytes(&mut iv);

    let protected = ProtectedHeader {
        enc: JWE_CONTENT_ENC.to_string(),
    };
    let protected_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_string(&protected)?.as_bytes());

    let mut cek = [0u8; 32];
    rng.fill_bytes(&mut cek);

    let mut recipient_infos = Vec::with_capacity(keys.len());

    for key in keys {
        match key {
            ResolvedRecipientKey::XWing(ek, kid) => {
                let info = wrap_cek_xwing(&mut rng, &cek, ek, kid.clone())?;
                recipient_infos.push(info);
            }
            ResolvedRecipientKey::X25519(pk, kid) => {
                if let Some(info) = wrap_cek_x25519(&mut rng, &cek, pk, kid.clone())? {
                    recipient_infos.push(info);
                } else if exact {
                    cek.zeroize();
                    return Err(Error::UnableToGetVerificationMethod);
                }
            }
        }
    }

    if recipient_infos.is_empty() {
        cek.zeroize();
        return Err(Error::UnableToGetVerificationMethod);
    }

    let cipher = XChaCha20Poly1305::new_from_slice(&cek).map_err(|_| {
        cek.zeroize();
        Error::JWK(crate::ssi::jwk::Error::InvalidKeyLength(cek.len()))
    })?;

    let nonce = XNonce::from(iv);
    let payload = Payload {
        msg: content,
        aad: protected_b64.as_bytes(),
    };

    let encrypted_res = cipher.encrypt(&nonce, payload);
    cek.zeroize();

    let mut encrypted = encrypted_res.map_err(|_| Error::UnableToGenerateDID)?;
    let tag = encrypted.split_off(encrypted.len() - 16);

    Ok(JWE {
        protected_header: protected_b64,
        iv: URL_SAFE_NO_PAD.encode(iv),
        ciphertext: URL_SAFE_NO_PAD.encode(encrypted),
        tag: URL_SAFE_NO_PAD.encode(tag),
        recipients: recipient_infos,
        aad: None,
        unprotected: None,
    })
}

fn wrap_cek_xwing(
    rng: &mut ChaCha20Rng,
    cek: &[u8; 32],
    ek: &EncapsulationKey,
    kid: String,
) -> Result<RecipientInfo, Error> {
    let mut encap_rand = [0u8; XWING_ENCAPSULATION_RANDOMNESS_SIZE];
    rng.fill_bytes(&mut encap_rand);

    let (ct, mut shared_secret) = ek.encapsulate_deterministic(&encap_rand.into());
    encap_rand.zeroize();

    let mut kek = concat_kdf(shared_secret.as_slice(), XWING_JWE_ALG, &[], &[]);
    shared_secret.zeroize();

    let wrapped = wrap_cek_with_kek(rng, cek, &kek);
    kek.zeroize();

    let (recipient_iv, encrypted_key, tag) = wrapped?;
    let ct_bytes = ct.as_slice();
    // Emit ct_X (the 32-byte X25519 suffix of the X-Wing ciphertext) as a structurally valid
    // compatibility `epk` so legacy parsers that require `epk` with 32-byte `x` can deserialize
    // mixed-recipient JWEs, fail AEAD on this entry, and continue to their own X25519 entry.
    let compat_epk = EphemeralPublicKey {
        kty: "OKP".to_string(),
        crv: "X25519".to_string(),
        x: URL_SAFE_NO_PAD.encode(&ct_bytes[1088..1120]),
    };

    Ok(RecipientInfo {
        encrypted_key: URL_SAFE_NO_PAD.encode(encrypted_key),
        header: RecipientHeader {
            alg: XWING_JWE_ALG.to_string(),
            iv: URL_SAFE_NO_PAD.encode(recipient_iv),
            tag: URL_SAFE_NO_PAD.encode(tag),
            epk: Some(compat_epk),
            ek: Some(URL_SAFE_NO_PAD.encode(ct_bytes)),
            kid,
            apu: None,
            apv: None,
        },
    })
}

fn wrap_cek_x25519(
    rng: &mut ChaCha20Rng,
    cek: &[u8; 32],
    receiver_public: &X25519Public,
    kid: String,
) -> Result<Option<RecipientInfo>, Error> {
    let ephemeral_secret = StaticSecret::random_from_rng(&mut *rng);
    let ephemeral_public = X25519Public::from(&ephemeral_secret);
    let shared_secret = ephemeral_secret.diffie_hellman(receiver_public);

    if !shared_secret.was_contributory() {
        return Ok(None);
    }

    let mut kek = concat_kdf(shared_secret.as_bytes(), LEGACY_X25519_JWE_ALG, &[], &[]);
    let wrapped = wrap_cek_with_kek(rng, cek, &kek);
    kek.zeroize();

    let (recipient_iv, encrypted_key, tag) = wrapped?;

    Ok(Some(RecipientInfo {
        encrypted_key: URL_SAFE_NO_PAD.encode(encrypted_key),
        header: RecipientHeader {
            alg: LEGACY_X25519_JWE_ALG.to_string(),
            iv: URL_SAFE_NO_PAD.encode(recipient_iv),
            tag: URL_SAFE_NO_PAD.encode(tag),
            epk: Some(EphemeralPublicKey {
                kty: "OKP".to_string(),
                crv: "X25519".to_string(),
                x: URL_SAFE_NO_PAD.encode(ephemeral_public.as_bytes()),
            }),
            ek: None,
            kid,
            apu: None,
            apv: None,
        },
    }))
}

fn wrap_cek_with_kek(
    rng: &mut ChaCha20Rng,
    cek: &[u8; 32],
    kek: &[u8],
) -> Result<([u8; 24], Vec<u8>, Vec<u8>), Error> {
    let cipher = XChaCha20Poly1305::new_from_slice(kek)
        .map_err(|_| Error::JWK(crate::ssi::jwk::Error::InvalidKeyLength(kek.len())))?;

    let mut recipient_iv = [0u8; 24];
    rng.fill_bytes(&mut recipient_iv);

    let nonce = XNonce::from(recipient_iv);
    let mut encrypted_key = cipher
        .encrypt(&nonce, &cek[..])
        .map_err(|_| Error::UnableToGenerateDID)?;

    let tag = encrypted_key.split_off(encrypted_key.len() - 16);

    Ok((recipient_iv, encrypted_key, tag))
}

fn unwrap_cek_for_recipient(jwk: &JWK, recipient: &RecipientInfo) -> Option<Vec<u8>> {
    let mut kek = match recipient.header.alg.as_str() {
        XWING_JWE_ALG => {
            // Compatibility `epk` is intentionally ignored on X-Wing entries; only `ek` is used.
            let ek_b64 = recipient.header.ek.as_deref()?;
            let ek_bytes = URL_SAFE_NO_PAD.decode(ek_b64).ok()?;
            let ct_arr: [u8; XWING_CIPHERTEXT_SIZE] = ek_bytes.try_into().ok()?;
            let ct = x_wing::Ciphertext::from(ct_arr);

            let dk = jwk_to_xwing_decapsulation_key(jwk)?;
            let mut shared_secret = dk.try_decapsulate(&ct).ok()?;
            // The private X-Wing profile fixes party info to empty; refuse entries that claim otherwise.
            if recipient
                .header
                .apu
                .as_deref()
                .is_some_and(|v| !v.is_empty())
                || recipient
                    .header
                    .apv
                    .as_deref()
                    .is_some_and(|v| !v.is_empty())
            {
                return None;
            }

            let kek = concat_kdf(shared_secret.as_slice(), XWING_JWE_ALG, &[], &[]);
            shared_secret.zeroize();

            kek
        }
        LEGACY_X25519_JWE_ALG => {
            // Never allow an X-Wing `ek` field to be interpreted under the legacy X25519 algorithm.
            if recipient.header.ek.is_some() {
                return None;
            }

            let epk = recipient.header.epk.as_ref()?;
            if epk.kty != "OKP" || epk.crv != "X25519" {
                return None;
            }

            let epk_bytes = URL_SAFE_NO_PAD.decode(&epk.x).ok()?;
            let epk_arr: [u8; 32] = epk_bytes.try_into().ok()?;
            let ephemeral_public = X25519Public::from(epk_arr);

            let x25519_key = jwk_to_x25519_secret(jwk)?;
            let shared_secret = x25519_key.diffie_hellman(&ephemeral_public);

            if !shared_secret.was_contributory() {
                return None;
            }

            let apu = decode_party_info(recipient.header.apu.as_deref())?;
            let apv = decode_party_info(recipient.header.apv.as_deref())?;

            concat_kdf(shared_secret.as_bytes(), LEGACY_X25519_JWE_ALG, &apu, &apv)
        }
        _ => return None,
    };

    let recipient_iv_bytes = match URL_SAFE_NO_PAD.decode(&recipient.header.iv) {
        Ok(bytes) => bytes,
        Err(_) => {
            kek.zeroize();
            return None;
        }
    };

    let Ok(recipient_iv) = <[u8; 24]>::try_from(recipient_iv_bytes.as_slice()) else {
        kek.zeroize();
        return None;
    };

    let recipient_tag = match URL_SAFE_NO_PAD.decode(&recipient.header.tag) {
        Ok(tag) if tag.len() == 16 => tag,
        _ => {
            kek.zeroize();
            return None;
        }
    };

    let mut encrypted_key_with_tag = match URL_SAFE_NO_PAD.decode(&recipient.encrypted_key) {
        Ok(bytes) => bytes,
        Err(_) => {
            kek.zeroize();
            return None;
        }
    };

    encrypted_key_with_tag.extend_from_slice(&recipient_tag);

    let cipher = match XChaCha20Poly1305::new_from_slice(&kek) {
        Ok(c) => c,
        Err(_) => {
            kek.zeroize();
            return None;
        }
    };

    let nonce = XNonce::from(recipient_iv);
    let cek = cipher
        .decrypt(&nonce, encrypted_key_with_tag.as_slice())
        .ok();
    kek.zeroize();

    cek
}

fn jwk_to_xwing_decapsulation_key(jwk: &JWK) -> Option<DecapsulationKeyRejectNonContrib> {
    match &jwk.params {
        Params::OKP(params) if params.curve == XWING_JWK_CRV => {
            let private = params.private_key.as_ref()?;
            let mut xwing_seed: [u8; 32] = private.0.as_slice().try_into().ok()?;
            let dk = DecapsulationKeyRejectNonContrib::from(xwing_seed);
            xwing_seed.zeroize();
            Some(dk)
        }
        Params::OKP(params) if params.curve == "Ed25519" => {
            let private = params.private_key.as_ref()?;
            let mut xwing_seed = derive_xwing_seed_from_seed(&private.0).ok()?;
            let dk = DecapsulationKeyRejectNonContrib::from(xwing_seed);
            xwing_seed.zeroize();
            Some(dk)
        }
        _ => None,
    }
}

fn jwk_to_x25519_secret(jwk: &JWK) -> Option<StaticSecret> {
    match &jwk.params {
        Params::OKP(params) if params.curve == "Ed25519" => {
            let private = params.private_key.as_ref()?;
            if private.0.len() != 32 {
                return None;
            }

            let mut hash = Sha512::digest(&private.0);
            let mut scalar_bytes = [0u8; 32];
            scalar_bytes.copy_from_slice(&hash[..32]);
            hash.zeroize();

            // Clamp the scalar per RFC 7748
            scalar_bytes[0] &= 248;
            scalar_bytes[31] &= 127;
            scalar_bytes[31] |= 64;

            let secret = StaticSecret::from(scalar_bytes);
            scalar_bytes.zeroize();
            Some(secret)
        }
        Params::OKP(params) if params.curve == "X25519" => {
            let private = params.private_key.as_ref()?;
            let mut scalar_bytes: [u8; 32] = private.0.as_slice().try_into().ok()?;
            let secret = StaticSecret::from(scalar_bytes);
            scalar_bytes.zeroize();
            Some(secret)
        }
        _ => None,
    }
}

fn resolve_vm_id(doc_id: &str, id: &str) -> String {
    if id.starts_with('#') {
        format!("{}{}", doc_id, id)
    } else {
        id.to_string()
    }
}

fn resolve_verification_method<'a>(
    doc: &'a Document,
    vm: &'a VerificationMethod,
) -> Option<(&'a VerificationMethodMap, String)> {
    match vm {
        VerificationMethod::Map(map) => Some((map, resolve_vm_id(&doc.id, &map.id))),
        VerificationMethod::DIDURL(didurl) => {
            let target = didurl.to_string();
            find_verification_method_by_id(doc, &target).map(|map| (map, target))
        }
        VerificationMethod::RelativeDIDURL(rel) => {
            let target = resolve_vm_id(&doc.id, &rel.to_string());
            find_verification_method_by_id(doc, &target).map(|map| (map, target))
        }
    }
}

fn find_verification_method_by_id<'a>(
    doc: &'a Document,
    target_id: &str,
) -> Option<&'a VerificationMethodMap> {
    let methods = doc.verification_method.as_ref()?;

    for method in methods {
        if let VerificationMethod::Map(map) = method {
            if resolve_vm_id(&doc.id, &map.id) == target_id {
                return Some(map);
            }
        }
    }

    None
}

fn extract_xwing_public_key_from_jwk(jwk: &JWK) -> Option<EncapsulationKey> {
    match &jwk.params {
        Params::OKP(okp) if okp.curve == XWING_JWK_CRV => {
            if okp.public_key.0.len() != XWING_ENCAPSULATION_KEY_SIZE {
                return None;
            }

            let ek = EncapsulationKey::try_from(okp.public_key.0.as_slice()).ok()?;

            if !xwing_public_key_is_contributory(&ek) {
                return None;
            }

            Some(ek)
        }
        _ => None,
    }
}

/// Returns false when the X25519 component (last 32 bytes) of an X-Wing encapsulation key is a
/// low-order point, which would make the classical shared secret all-zero for every sender.
/// Mirrors the non-contributory rejection already applied on decapsulation.
fn xwing_public_key_is_contributory(ek: &EncapsulationKey) -> bool {
    let bytes = ek.to_bytes();
    let Ok(pk_x) = <[u8; 32]>::try_from(&bytes[bytes.len() - 32..]) else {
        return false;
    };

    is_contributory_x25519_public(&X25519Public::from(pk_x))
}

/// Checks contributory behavior by Diffie-Hellman with a fixed non-zero scalar; for a
/// low-order public key the result is the all-zero shared secret regardless of the scalar.
fn is_contributory_x25519_public(public: &X25519Public) -> bool {
    let probe = StaticSecret::from([0x42u8; 32]);
    probe.diffie_hellman(public).was_contributory()
}

fn extract_x25519_public_key_from_jwk(jwk: &JWK) -> Option<X25519Public> {
    match &jwk.params {
        Params::OKP(okp) if okp.curve == "X25519" => {
            let arr: [u8; 32] = okp.public_key.0.as_slice().try_into().ok()?;
            Some(X25519Public::from(arr))
        }
        _ => None,
    }
}

fn extract_xwing_public_key(vm: &VerificationMethodMap) -> Option<EncapsulationKey> {
    let jwk = vm.public_key_jwk.as_ref()?;
    extract_xwing_public_key_from_jwk(jwk)
}

fn extract_x25519_public_key(vm: &VerificationMethodMap) -> Option<X25519Public> {
    let bytes = if let Some(pk_b58) = vm.public_key_base58.as_deref() {
        bs58::decode(pk_b58).into_vec().ok()?
    } else if let Some(jwk) = vm.public_key_jwk.as_ref() {
        return extract_x25519_public_key_from_jwk(jwk);
    } else if let Some(ps) = vm.property_set.as_ref() {
        let mb = ps.get("publicKeyMultibase").and_then(|v| v.as_str())?;
        decode_x25519_multibase(mb)?
    } else {
        return None;
    };

    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(X25519Public::from(arr))
}

fn decode_x25519_multibase(mb: &str) -> Option<Vec<u8>> {
    let mut chars = mb.chars();
    if chars.next()? != 'z' {
        return None;
    }

    let bytes = bs58::decode(&mb[1..]).into_vec().ok()?;

    if let Ok((code, remainder)) = unsigned_varint::decode::u64(&bytes) {
        if code == 0xEC && remainder.len() == 32 {
            return Some(remainder.to_vec());
        }
    }

    if bytes.len() == 32 {
        return Some(bytes);
    }

    None
}

/// NIST SP 800-56A Concat KDF with SHA-256 and 256-bit output, as used by JOSE ECDH-ES
/// (RFC 7518 section 4.6.2): SHA-256(counter || Z || len(alg) || alg || len(apu) || apu ||
/// len(apv) || apv || keydatalen). Fields are streamed into the hasher so the shared secret is
/// not copied into a heap buffer.
fn concat_kdf(secret: &[u8], alg: &str, apu: &[u8], apv: &[u8]) -> Zeroizing<Vec<u8>> {
    fn update_length_prefixed(hasher: &mut Sha256, input: &[u8]) {
        hasher.update((input.len() as u32).to_be_bytes());
        hasher.update(input);
    }

    let mut hasher = Sha256::new();
    hasher.update(1u32.to_be_bytes());
    hasher.update(secret);
    update_length_prefixed(&mut hasher, alg.as_bytes());
    update_length_prefixed(&mut hasher, apu);
    update_length_prefixed(&mut hasher, apv);
    hasher.update(256u32.to_be_bytes());

    Zeroizing::new(hasher.finalize().to_vec())
}

/// Decodes an optional base64url party-info parameter. Returns None if it is not valid base64url.
fn decode_party_info(value: Option<&str>) -> Option<Vec<u8>> {
    match value {
        None => Some(Vec::new()),
        Some(v) => URL_SAFE_NO_PAD.decode(v).ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssi::did::{Context, Contexts, RelativeDIDURL, DEFAULT_CONTEXT};
    use crate::Source;

    fn hex_decode(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0);
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn hex_encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    fn make_did_doc_with_keys(
        id: &str,
        key_agreement: Vec<VerificationMethod>,
        verification_method: Option<Vec<VerificationMethod>>,
    ) -> Document {
        Document {
            context: Contexts::One(Context::URI(DEFAULT_CONTEXT.into())),
            id: id.to_string(),
            verification_method,
            key_agreement: Some(key_agreement),
            ..Default::default()
        }
    }

    fn xwing_vm(did: &str, fragment: &str, xwing_jwk: &JWK) -> VerificationMethodMap {
        VerificationMethodMap {
            id: format!("{}#{}", did, fragment),
            type_: XWING_VM_TYPE.to_string(),
            controller: did.to_string(),
            public_key_jwk: Some(xwing_jwk.to_public()),
            ..Default::default()
        }
    }

    fn x25519_vm_from_ed25519(did: &str, fragment: &str, ed_jwk: &JWK) -> VerificationMethodMap {
        let secret = jwk_to_x25519_secret(ed_jwk).unwrap();
        let pubkey = X25519Public::from(&secret);

        VerificationMethodMap {
            id: format!("{}#{}", did, fragment),
            type_: "X25519KeyAgreementKey2019".to_string(),
            controller: did.to_string(),
            public_key_base58: Some(bs58::encode(pubkey.as_bytes()).into_string()),
            ..Default::default()
        }
    }

    /// Vendored copy of the deployed `origin/main` JWE parser and decryptor (where `epk` is a
    /// required field and a non-32-byte `epk.x` aborts the entire decrypt via `.ok()?`).
    mod legacy_origin_main {
        use super::*;

        #[derive(Deserialize)]
        struct LegacyRecipientHeader {
            #[allow(dead_code)]
            alg: String,
            iv: String,
            tag: String,
            epk: EphemeralPublicKey,
            #[allow(dead_code)]
            kid: String,
        }

        #[derive(Deserialize)]
        struct LegacyRecipientInfo {
            encrypted_key: String,
            header: LegacyRecipientHeader,
        }

        #[derive(Deserialize)]
        struct LegacyJwe {
            #[serde(rename = "protected")]
            protected_header: String,
            iv: String,
            ciphertext: String,
            tag: String,
            recipients: Vec<LegacyRecipientInfo>,
        }

        pub fn decrypt_with_origin_main_parser(jwe_json: &str, jwk: &JWK) -> Option<Vec<u8>> {
            let jwe: LegacyJwe = serde_json::from_str(jwe_json).ok()?;
            let x25519_key = jwk_to_x25519_secret(jwk)?;

            for recipient in &jwe.recipients {
                let epk_bytes = URL_SAFE_NO_PAD.decode(&recipient.header.epk.x).ok()?;
                // Exact `origin/main` behavior: non-32-byte epk aborts the entire decrypt.
                let ephemeral_public =
                    X25519Public::from(<[u8; 32]>::try_from(epk_bytes.as_slice()).ok()?);
                let shared_secret = x25519_key.diffie_hellman(&ephemeral_public);
                let kek = concat_kdf(shared_secret.as_bytes(), LEGACY_X25519_JWE_ALG, &[], &[]);
                let cipher = XChaCha20Poly1305::new_from_slice(&kek).ok()?;

                let recipient_iv = URL_SAFE_NO_PAD.decode(&recipient.header.iv).ok()?;
                let nonce = XNonce::from(<[u8; 24]>::try_from(recipient_iv.as_slice()).ok()?);
                let recipient_tag = URL_SAFE_NO_PAD.decode(&recipient.header.tag).ok()?;
                let mut encrypted_key_with_tag =
                    URL_SAFE_NO_PAD.decode(&recipient.encrypted_key).ok()?;
                encrypted_key_with_tag.extend_from_slice(&recipient_tag);

                let Ok(cek) = cipher.decrypt(&nonce, encrypted_key_with_tag.as_slice()) else {
                    continue;
                };

                let content_cipher = XChaCha20Poly1305::new_from_slice(&cek).ok()?;
                let content_iv = URL_SAFE_NO_PAD.decode(&jwe.iv).ok()?;
                let content_nonce = XNonce::from(<[u8; 24]>::try_from(content_iv.as_slice()).ok()?);
                let mut ct_with_tag = URL_SAFE_NO_PAD.decode(&jwe.ciphertext).ok()?;
                let content_tag = URL_SAFE_NO_PAD.decode(&jwe.tag).ok()?;
                ct_with_tag.extend_from_slice(&content_tag);

                if let Ok(plaintext) = content_cipher.decrypt(
                    &content_nonce,
                    Payload {
                        msg: ct_with_tag.as_slice(),
                        aad: jwe.protected_header.as_bytes(),
                    },
                ) {
                    return Some(plaintext);
                }
            }

            None
        }
    }

    #[test]
    fn official_draft06_xwing_kat_vectors() {
        // Vectors from draft-connolly-cfrg-xwing-kem (spec/test-vectors.json)
        // Verifying full SHA-256 digests of the 1,216B pk and 1,120B ct plus full 32B ss.
        let vectors = [
            (
                "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
                "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e235b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2",
                "d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384",
                "2e816deebcd76c5c80d0cd2d174478871658e8e2ff42bc9d4a6e486372e856bb", // SHA-256(pk)
                "17cd532d657e44c897ca6583e548a5424fc70bf54f99515a4d2bcf99e3469f33", // SHA-256(ct)
            ),
            (
                "badfd6dfaac359a5efbb7bcc4b59d538df9a04302e10c8bc1cbf1a0b3a5120ea",
                "17cda7cfad765f5623474d368ccca8af0007cd9f5e4c849f167a580b14aabdefaee7eef47cb0fca9767be1fda69419dfb927e9df07348b196691abaeb580b32d",
                "f2e86241c64d60f6649fbc6c5b7d17180b780a3f34355e64a85749949c45f150",
                "c42ba5f8430d7d2c83739338203819f090e8303ce9c8b02107c272bfa5376916",
                "1661ea86d608a1924ba30840cb0a65f13ae051e3aec9cf0f064efc0bc92f2154",
            ),
            (
                "ef58538b8d23f87732ea63b02b4fa0f4873360e2841928cd60dd4cee8cc0d4c9",
                "22a96188d032675c8ac850933c7aff1533b94c834adbb69c6115bad4692d8619f90b0cdf8a7b9c264029ac185b70b83f2801f2f4b3f70c593ea3aeeb613a7f1b",
                "953f7f4e8c5b5049bdc771d1dffada0dd961477d1a2ae0988baa7ea6898d893f",
                "6b080d6b84f095342092fa7a22423e58bd681397ad0ef00eac92bd254db4fa95",
                "d3ca5578500344b5896cffc4fd740c9311946b82951df155e6fd86a7966b43c6",
            ),
        ];

        for (seed_hex, eseed_hex, ss_hex, pk_sha256_hex, ct_sha256_hex) in vectors {
            let seed: [u8; 32] = hex_decode(seed_hex).try_into().unwrap();
            let eseed: [u8; 64] = hex_decode(eseed_hex).try_into().unwrap();
            let expected_ss: [u8; 32] = hex_decode(ss_hex).try_into().unwrap();

            let dk = DecapsulationKeyRejectNonContrib::from(seed);
            let ek = dk.encapsulation_key();
            let pk_bytes = ek.to_bytes();
            assert_eq!(pk_bytes.len(), XWING_ENCAPSULATION_KEY_SIZE);
            assert_eq!(
                hex_encode(&Sha256::digest(pk_bytes.as_slice())),
                pk_sha256_hex
            );

            let (ct, ss_enc) = ek.encapsulate_deterministic(&eseed.into());
            assert_eq!(ct.len(), XWING_CIPHERTEXT_SIZE);
            assert_eq!(hex_encode(&Sha256::digest(ct.as_slice())), ct_sha256_hex);
            assert_eq!(ss_enc.as_slice(), &expected_ss);

            let ss_dec = dk.try_decapsulate(&ct).unwrap();
            assert_eq!(ss_dec.as_slice(), &expected_ss);
        }
    }

    #[test]
    fn exact_mode_rejects_non_contributory_x25519_key() {
        let valid_xwing = derive_xwing_jwk_from_seed(&[0x11u8; 32])
            .unwrap()
            .to_public();
        let low_order_x25519 = JWK::from(Params::OKP(OctetParams {
            curve: "X25519".to_string(),
            public_key: Base64urlUInt(vec![0u8; 32]),
            private_key: None,
        }));

        let err = JWE::encrypt_to_keys(
            b"secret",
            &[
                RecipientKey {
                    jwk: valid_xwing,
                    kid: Some("did:web:good#xwing-1".to_string()),
                },
                RecipientKey {
                    jwk: low_order_x25519,
                    kid: Some("did:web:bad#x25519-1".to_string()),
                },
            ],
        );

        assert!(err.is_err());
    }

    #[test]
    fn pinned_hkdf_derivation_and_interop_vector() {
        // Shared Rust <-> TypeScript derivation & encapsulation vector (N2 + N3):
        // master_seed = [0x42; 32] -> HKDF-SHA256(salt=empty, info="learncard/v1/x-wing")
        let master_seed = [0x42u8; 32];
        let xwing_seed = derive_xwing_seed_from_seed(&master_seed).unwrap();
        let jwk = derive_xwing_jwk_from_seed(&master_seed).unwrap();
        let Params::OKP(okp) = &jwk.params else {
            panic!("expected OKP JWK");
        };

        assert_eq!(okp.curve, XWING_JWK_CRV);
        assert_eq!(okp.public_key.0.len(), XWING_ENCAPSULATION_KEY_SIZE);
        assert_eq!(okp.private_key.as_ref().unwrap().0.as_slice(), &xwing_seed);

        let pk_sha256 = hex_encode(&Sha256::digest(&okp.public_key.0));
        assert_eq!(
            hex_encode(&xwing_seed),
            "e467df3efeddeb03deb82d915a408134b9e4bfbe653cf5e3bd04be0c9bd6def7"
        );
        assert_eq!(
            pk_sha256,
            "185e1b24bc12e9f7cce813879df2d2b4af9765b89ab1713ae5396401ae873dfe"
        );

        let ek = EncapsulationKey::try_from(okp.public_key.0.as_slice()).unwrap();
        let eseed = [0x24u8; 64];
        let (ct, ss) = ek.encapsulate_deterministic(&eseed.into());
        assert_eq!(
            hex_encode(&Sha256::digest(ct.as_slice())),
            "5343983d6823b32d987c4c17a342db85fd5acc5e3a3c42ed5768a25cfd1dd95a"
        );
        assert_eq!(
            hex_encode(ss.as_slice()),
            "742b595d42b342d98f898174044ec4ba498745418be859e699c14288af431f3e"
        );

        let ed = JWK::generate_ed25519_from_bytes(&master_seed).unwrap();
        assert_eq!(derive_xwing_jwk_from_jwk(&ed).unwrap(), jwk);
        assert_eq!(derive_xwing_jwk_from_jwk(&jwk).unwrap(), jwk);
        assert!(derive_xwing_jwk_from_seed(&[0u8; 31]).is_err());
        assert!(derive_xwing_jwk_from_seed(&[0u8; 33]).is_err());
    }

    #[test]
    fn direct_encrypt_to_keys_uses_compact_thumbprint_urn_and_compat_epk() -> Result<(), Error> {
        let seed = [0x11u8; 32];
        let ed_jwk = JWK::generate_ed25519_from_bytes(&seed)?;
        let xwing_jwk = derive_xwing_jwk_from_seed(&seed)?;
        let other_ed = JWK::generate_ed25519_from_bytes(&[0x22u8; 32])?;

        let content = b"direct public JWK secret payload";
        let jwe = JWE::encrypt_to_keys(
            content,
            &[RecipientKey {
                jwk: xwing_jwk.to_public(),
                kid: None,
            }],
        )?;

        assert_eq!(jwe.recipients.len(), 1);
        let header = &jwe.recipients[0].header;
        assert_eq!(header.alg, XWING_JWE_ALG);
        assert!(header.ek.is_some());
        assert!(header.epk.is_some());
        assert_eq!(
            URL_SAFE_NO_PAD
                .decode(&header.epk.as_ref().unwrap().x)
                .unwrap()
                .len(),
            32
        );
        assert!(header
            .kid
            .starts_with("urn:ietf:params:oauth:jwk-thumbprint:sha-256:"));
        assert!(header.kid.len() < 120);

        assert_eq!(jwe.decrypt(&[xwing_jwk]).unwrap(), content);
        assert_eq!(jwe.decrypt(&[ed_jwk]).unwrap(), content);
        assert_eq!(
            jwe.decrypt(&[other_ed]),
            Err(JweDecryptError::NoMatchingRecipient)
        );

        Ok(())
    }

    #[tokio::test]
    async fn legacy_origin_main_decoder_reads_mixed_xwing_and_x25519_jwe() -> Result<(), Error> {
        let server_ed = JWK::generate_ed25519_from_bytes(&[0x51u8; 32])?;
        let server_xwing = derive_xwing_jwk_from_jwk(&server_ed)?;
        let user_ed = JWK::generate_ed25519_from_bytes(&[0x52u8; 32])?;
        let user_did = DID_METHODS
            .generate(&Source::KeyAndPattern(&user_ed, "key"))
            .ok_or(Error::UnableToGenerateDID)?;

        let content = b"learn-cloud record readable by deployed old clients";
        let jwe = JWE::encrypt_to_keys_and_dids(
            content,
            &[RecipientKey {
                jwk: server_xwing.to_public(),
                kid: Some("did:web:cloud.example#xwing-1".to_string()),
            }],
            &[user_did],
            true,
        )
        .await?;

        assert_eq!(jwe.recipients.len(), 2);
        assert_eq!(jwe.recipients[0].header.alg, XWING_JWE_ALG);
        assert_eq!(jwe.recipients[1].header.alg, LEGACY_X25519_JWE_ALG);

        // New decoder reads with either server (X-Wing) or user (X25519)
        assert_eq!(jwe.decrypt(&[server_ed]).unwrap(), content);
        assert_eq!(jwe.decrypt(&[user_ed.clone()]).unwrap(), content);

        // Deployed origin/main decoder (required epk, aborts on non-32B epk) reads with user key
        let jwe_json = serde_json::to_string(&jwe)?;
        let decrypted_by_old_client =
            legacy_origin_main::decrypt_with_origin_main_parser(&jwe_json, &user_ed);
        assert_eq!(decrypted_by_old_client.as_deref(), Some(content.as_slice()));

        Ok(())
    }

    #[tokio::test]
    async fn did_key_recipient_explicitly_stays_x25519() -> Result<(), Error> {
        let ed = JWK::generate_ed25519_from_bytes(&[0x59u8; 32])?;
        let did_key = DID_METHODS
            .generate(&Source::KeyAndPattern(&ed, "key"))
            .ok_or(Error::UnableToGenerateDID)?;

        let jwe = JWE::encrypt_exact(b"did:key stays classical", &[did_key]).await?;
        assert_eq!(jwe.recipients.len(), 1);
        assert_eq!(jwe.recipients[0].header.alg, LEGACY_X25519_JWE_ALG);
        assert!(jwe.recipients[0].header.ek.is_none());
        assert_eq!(jwe.decrypt(&[ed]).unwrap(), b"did:key stays classical");

        Ok(())
    }

    #[tokio::test]
    async fn encrypt_exact_fails_when_any_recipient_fails_resolution() -> Result<(), Error> {
        let ed = JWK::generate_ed25519_from_bytes(&[0x61u8; 32])?;
        let valid_did = DID_METHODS
            .generate(&Source::KeyAndPattern(&ed, "key"))
            .ok_or(Error::UnableToGenerateDID)?;
        let invalid_did = "did:unknown:does-not-exist".to_string();

        // Non-exact still skips unresolvable recipient when another succeeds
        let non_exact = JWE::encrypt(b"ok", &[valid_did.clone(), invalid_did.clone()]).await?;
        assert_eq!(non_exact.recipients.len(), 1);

        // Exact MUST error instead of silently dropping the unresolved recipient (B6)
        assert!(JWE::encrypt_exact(b"ok", &[valid_did, invalid_did])
            .await
            .is_err());

        Ok(())
    }

    #[test]
    fn prefers_xwing_exclusively_over_x25519_on_dual_key_doc() -> Result<(), Error> {
        let seed = [0x33u8; 32];
        let ed_jwk = JWK::generate_ed25519_from_bytes(&seed)?;
        let xwing_jwk = derive_xwing_jwk_from_seed(&seed)?;

        let did = "did:web:example.com:users:alice";
        let doc = make_did_doc_with_keys(
            did,
            vec![
                VerificationMethod::Map(x25519_vm_from_ed25519(did, "x25519-1", &ed_jwk)),
                VerificationMethod::Map(xwing_vm(did, "xwing-1", &xwing_jwk)),
            ],
            None,
        );

        let jwe = JWE::encrypt_to_documents(b"dual key secret", &[doc], true)?;
        assert_eq!(jwe.recipients.len(), 1);
        assert_eq!(jwe.recipients[0].header.alg, XWING_JWE_ALG);
        assert_eq!(jwe.recipients[0].header.kid, format!("{}#xwing-1", did));
        assert!(jwe.recipients[0].header.epk.is_some());
        assert_eq!(jwe.decrypt(&[ed_jwk]).unwrap(), b"dual key secret");

        Ok(())
    }

    #[test]
    fn resolves_relative_didurl_key_agreement_reference() -> Result<(), Error> {
        let seed = [0x44u8; 32];
        let xwing_jwk = derive_xwing_jwk_from_seed(&seed)?;
        let did = "did:web:example.com";
        let rel = RelativeDIDURL::try_from("#xwing-1".to_string()).unwrap();

        let doc = make_did_doc_with_keys(
            did,
            vec![VerificationMethod::RelativeDIDURL(rel)],
            Some(vec![VerificationMethod::Map(xwing_vm(
                did, "xwing-1", &xwing_jwk,
            ))]),
        );

        let jwe = JWE::encrypt_to_documents(b"relative ref", &[doc], true)?;
        assert_eq!(jwe.recipients.len(), 1);
        assert_eq!(jwe.recipients[0].header.alg, XWING_JWE_ALG);
        assert_eq!(jwe.recipients[0].header.kid, "did:web:example.com#xwing-1");
        assert_eq!(jwe.decrypt(&[xwing_jwk]).unwrap(), b"relative ref");

        Ok(())
    }

    #[test]
    fn xwing_ephemeral_keys_are_fresh_within_and_across_jwes() -> Result<(), Error> {
        let seed = [0x73u8; 32];
        let ed_jwk = JWK::generate_ed25519_from_bytes(&seed)?;
        let xwing_jwk = derive_xwing_jwk_from_seed(&seed)?;
        let pub_key = RecipientKey {
            jwk: xwing_jwk.to_public(),
            kid: None,
        };

        let mut seen_eks = std::collections::HashSet::new();
        let mut seen_ivs = std::collections::HashSet::new();
        let mut seen_content_ivs = std::collections::HashSet::new();

        for _ in 0..2 {
            let jwe =
                JWE::encrypt_to_keys(b"freshness check", &[pub_key.clone(), pub_key.clone()])?;
            assert_eq!(jwe.recipients.len(), 2);
            assert!(seen_content_ivs.insert(jwe.iv.clone()));

            for recipient in &jwe.recipients {
                let ek = recipient.header.ek.clone().unwrap();
                assert!(
                    seen_eks.insert(ek),
                    "each recipient encapsulation must produce a fresh X-Wing ciphertext"
                );
                assert!(
                    seen_ivs.insert(recipient.header.iv.clone()),
                    "each recipient wrap must use a fresh 24-byte IV"
                );
            }

            assert_eq!(jwe.decrypt(&[ed_jwk.clone()]).unwrap(), b"freshness check");
        }

        assert_eq!(seen_eks.len(), 4);
        assert_eq!(seen_ivs.len(), 4);
        assert_eq!(seen_content_ivs.len(), 2);

        Ok(())
    }

    #[test]
    fn tamper_algorithm_confusion_and_typed_decrypt_errors() -> Result<(), Error> {
        let seed = [0x88u8; 32];
        let ed_jwk = JWK::generate_ed25519_from_bytes(&seed)?;
        let xwing_jwk = derive_xwing_jwk_from_seed(&seed)?;

        let jwe = JWE::encrypt_to_keys(
            b"integrity check",
            &[RecipientKey {
                jwk: xwing_jwk.to_public(),
                kid: None,
            }],
        )?;

        // 1. Tamper ek (ML-KEM portion and X25519 portion) -> NoMatchingRecipient
        let mut bad_ek_mlkem = jwe.clone();
        let mut ek_bytes = URL_SAFE_NO_PAD
            .decode(bad_ek_mlkem.recipients[0].header.ek.as_ref().unwrap())
            .unwrap();
        ek_bytes[0] ^= 0x01;
        bad_ek_mlkem.recipients[0].header.ek = Some(URL_SAFE_NO_PAD.encode(&ek_bytes));
        assert_eq!(
            bad_ek_mlkem.decrypt(&[ed_jwk.clone()]),
            Err(JweDecryptError::NoMatchingRecipient)
        );

        let mut bad_ek_x25519 = jwe.clone();
        let mut ek_bytes2 = URL_SAFE_NO_PAD
            .decode(bad_ek_x25519.recipients[0].header.ek.as_ref().unwrap())
            .unwrap();
        ek_bytes2[1119] ^= 0x01;
        bad_ek_x25519.recipients[0].header.ek = Some(URL_SAFE_NO_PAD.encode(&ek_bytes2));
        assert_eq!(
            bad_ek_x25519.decrypt(&[ed_jwk.clone()]),
            Err(JweDecryptError::NoMatchingRecipient)
        );

        // 2. Non-contributory X25519 component in ek (all zeros)
        let mut non_contrib = jwe.clone();
        let mut ek_nc = URL_SAFE_NO_PAD
            .decode(non_contrib.recipients[0].header.ek.as_ref().unwrap())
            .unwrap();
        for b in &mut ek_nc[1088..1120] {
            *b = 0;
        }
        non_contrib.recipients[0].header.ek = Some(URL_SAFE_NO_PAD.encode(&ek_nc));
        assert_eq!(
            non_contrib.decrypt(&[ed_jwk.clone()]),
            Err(JweDecryptError::NoMatchingRecipient)
        );

        // 3. Algorithm confusion: swap alg to legacy while ek is present -> rejected
        let mut bad_alg = jwe.clone();
        bad_alg.recipients[0].header.alg = LEGACY_X25519_JWE_ALG.to_string();
        assert_eq!(
            bad_alg.decrypt(&[ed_jwk.clone()]),
            Err(JweDecryptError::NoMatchingRecipient)
        );

        // 4. Compatibility epk tampered/removed on X-Wing is ignored (ek drives decapsulation)
        let mut no_epk = jwe.clone();
        no_epk.recipients[0].header.epk = None;
        assert_eq!(
            no_epk.decrypt(&[ed_jwk.clone()]).unwrap(),
            b"integrity check"
        );

        // 5. Tamper ciphertext or tag after valid CEK unwrap -> ContentAuthFailed (hard error!)
        let mut bad_ct = jwe.clone();
        let mut ct = URL_SAFE_NO_PAD.decode(&bad_ct.ciphertext).unwrap();
        ct[0] ^= 0x80;
        bad_ct.ciphertext = URL_SAFE_NO_PAD.encode(&ct);
        assert_eq!(
            bad_ct.decrypt(&[ed_jwk.clone()]),
            Err(JweDecryptError::ContentAuthFailed)
        );

        let mut bad_tag = jwe.clone();
        let mut tag = URL_SAFE_NO_PAD.decode(&bad_tag.tag).unwrap();
        tag[0] ^= 0x80;
        bad_tag.tag = URL_SAFE_NO_PAD.encode(&tag);
        assert_eq!(
            bad_tag.decrypt(&[ed_jwk.clone()]),
            Err(JweDecryptError::ContentAuthFailed)
        );

        // 6. Malformed protected header / short IV -> Malformed (never panics!)
        let mut bad_protected = jwe.clone();
        bad_protected.protected_header = URL_SAFE_NO_PAD.encode(br#"{"enc":"A256GCM"}"#);
        assert!(matches!(
            bad_protected.decrypt(&[ed_jwk.clone()]),
            Err(JweDecryptError::Malformed(_))
        ));

        let mut short_iv = jwe.clone();
        short_iv.iv = URL_SAFE_NO_PAD.encode([0u8; 12]);
        assert!(matches!(
            short_iv.decrypt(&[ed_jwk.clone()]),
            Err(JweDecryptError::Malformed(_))
        ));

        let mut short_rec_iv = jwe.clone();
        short_rec_iv.recipients[0].header.iv = URL_SAFE_NO_PAD.encode([0u8; 12]);
        assert_eq!(
            short_rec_iv.decrypt(&[ed_jwk]),
            Err(JweDecryptError::NoMatchingRecipient)
        );

        Ok(())
    }

    #[tokio::test]
    async fn test_ephemeral_keys_are_fresh_and_not_publicly_derivable() -> Result<(), Error> {
        let receiver = JWK::generate_ed25519()?;
        let receiver_did = DID_METHODS
            .generate(&Source::KeyAndPattern(&receiver, "key"))
            .ok_or(Error::UnableToGenerateDID)?;
        let receiver_public = match &receiver.params {
            Params::OKP(params) => curve25519_dalek::edwards::CompressedEdwardsY(
                <[u8; 32]>::try_from(params.public_key.0.as_slice()).unwrap(),
            )
            .decompress()
            .unwrap()
            .to_montgomery(),
            _ => unreachable!(),
        };

        let known_secret = StaticSecret::from([0u8; 32]);
        let shared = known_secret.diffie_hellman(&X25519Public::from(receiver_public.to_bytes()));
        let wrapping_key = concat_kdf(shared.as_bytes(), LEGACY_X25519_JWE_ALG, &[], &[]);
        let attacker_cipher = XChaCha20Poly1305::new_from_slice(&wrapping_key).unwrap();
        let mut ephemeral_keys = std::collections::HashSet::new();

        for _ in 0..2 {
            let jwe = JWE::encrypt(
                b"private message",
                &[receiver_did.clone(), receiver_did.clone()],
            )
            .await?;
            assert_eq!(jwe.recipients.len(), 2);
            for recipient in &jwe.recipients {
                let mut wrapped_key = URL_SAFE_NO_PAD.decode(&recipient.encrypted_key).unwrap();
                wrapped_key.extend(URL_SAFE_NO_PAD.decode(&recipient.header.tag).unwrap());
                let nonce = URL_SAFE_NO_PAD.decode(&recipient.header.iv).unwrap();
                let nonce = XNonce::from(<[u8; 24]>::try_from(nonce.as_slice()).unwrap());
                assert!(attacker_cipher
                    .decrypt(&nonce, wrapped_key.as_slice())
                    .is_err());
                assert!(ephemeral_keys.insert(recipient.header.epk.as_ref().unwrap().x.clone()));
            }
            assert_eq!(
                jwe.decrypt(&[receiver.clone()]).unwrap(),
                b"private message"
            );
        }

        Ok(())
    }

    #[tokio::test]
    async fn test_legacy_encryption_and_multiple_recipients() -> Result<(), Error> {
        let sender = JWK::generate_ed25519()?;
        let receiver = JWK::generate_ed25519()?;
        let third_party = JWK::generate_ed25519()?;

        let sender_did = DID_METHODS
            .generate(&Source::KeyAndPattern(&sender, "key"))
            .ok_or(Error::UnableToGenerateDID)?;
        let receiver_did = DID_METHODS
            .generate(&Source::KeyAndPattern(&receiver, "key"))
            .ok_or(Error::UnableToGenerateDID)?;

        let content = b"Hello, DAG JWE!";
        let jwe = JWE::encrypt(content, &[sender_did, receiver_did]).await?;

        assert_eq!(jwe.decrypt(&[receiver.clone()]).unwrap(), content);
        assert_eq!(jwe.decrypt(&[sender.clone()]).unwrap(), content);
        assert_eq!(
            jwe.decrypt(&[third_party.clone()]),
            Err(JweDecryptError::NoMatchingRecipient)
        );
        assert_eq!(
            jwe.decrypt(&[receiver, sender, third_party]).unwrap(),
            content
        );

        Ok(())
    }

    fn review_xwing_recipient(seed: u8) -> (JWK, RecipientKey) {
        let private = derive_xwing_jwk_from_seed(&[seed; 32]).unwrap();
        let public = RecipientKey {
            jwk: private.to_public(),
            kid: None,
        };
        (private, public)
    }

    fn review_legacy_jwe_for(ed_jwk: &JWK, content: &[u8]) -> JWE {
        let secret = jwk_to_x25519_secret(ed_jwk).unwrap();
        let public = X25519Public::from(&secret);
        let jwk = JWK::from(Params::OKP(OctetParams {
            curve: "X25519".to_string(),
            public_key: Base64urlUInt(public.as_bytes().to_vec()),
            private_key: None,
        }));
        JWE::encrypt_to_keys(
            content,
            &[RecipientKey {
                jwk,
                kid: Some("legacy".to_string()),
            }],
        )
        .unwrap()
    }

    fn review_with_protected(jwe: &JWE, header_json: &str) -> JWE {
        let mut v = serde_json::to_value(jwe).unwrap();
        v["protected"] = serde_json::Value::String(URL_SAFE_NO_PAD.encode(header_json.as_bytes()));
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn review_rejects_external_aad() {
        let (private, public) = review_xwing_recipient(0x31);
        let jwe = JWE::encrypt_to_keys(b"aad", &[public]).unwrap();
        assert_eq!(jwe.decrypt(&[private.clone()]).unwrap(), b"aad");

        let mut v = serde_json::to_value(&jwe).unwrap();
        v["aad"] = serde_json::Value::String(URL_SAFE_NO_PAD.encode(b"context"));
        let with_aad: JWE = serde_json::from_value(v).unwrap();
        assert!(matches!(
            with_aad.decrypt(&[private]),
            Err(JweDecryptError::Malformed(_))
        ));
    }

    #[test]
    fn review_rejects_crit_conflicting_and_non_object_protected_headers() {
        let (private, public) = review_xwing_recipient(0x32);
        let jwe = JWE::encrypt_to_keys(b"hdr", &[public]).unwrap();

        for header in [
            r#"{"enc":"XC20P","crit":["custom"],"custom":true}"#,
            r#"{"enc":"XC20P","alg":"dir"}"#,
            r#"{"enc":"XC20P","zip":"DEF"}"#,
            r#"["XC20P"]"#,
        ] {
            let modified = review_with_protected(&jwe, header);
            assert!(
                matches!(
                    modified.decrypt(&[private.clone()]),
                    Err(JweDecryptError::Malformed(_))
                ),
                "header should be rejected: {}",
                header
            );
        }

        let mut v = serde_json::to_value(&jwe).unwrap();
        v["unprotected"] = serde_json::json!({"enc": "A128GCM"});
        let conflicting: JWE = serde_json::from_value(v).unwrap();
        assert!(matches!(
            conflicting.decrypt(&[private.clone()]),
            Err(JweDecryptError::Malformed(_))
        ));

        // Unrelated unprotected parameters stay accepted.
        let mut v = serde_json::to_value(&jwe).unwrap();
        v["unprotected"] = serde_json::json!({"note": "x"});
        let benign: JWE = serde_json::from_value(v).unwrap();
        assert_eq!(benign.decrypt(&[private]).unwrap(), b"hdr");
    }

    #[test]
    fn review_rejects_low_order_xwing_public_key_component() {
        let (_, public) = review_xwing_recipient(0x33);
        let mut jwk = public.jwk.clone();
        match &mut jwk.params {
            Params::OKP(okp) => {
                let len = okp.public_key.0.len();
                assert_eq!(len, XWING_ENCAPSULATION_KEY_SIZE);
                for b in &mut okp.public_key.0[len - 32..] {
                    *b = 0;
                }
            }
            _ => unreachable!(),
        }

        assert!(JWE::encrypt_to_keys(b"low order", &[RecipientKey { jwk, kid: None }]).is_err());
    }

    #[test]
    fn review_malformed_advertised_xwing_key_does_not_downgrade() {
        let did = "did:web:example.com";
        let ed = JWK::generate_ed25519_from_bytes(&[0x44u8; 32]).unwrap();
        let mut bad_xwing = derive_xwing_jwk_from_seed(&[0x44u8; 32])
            .unwrap()
            .to_public();
        match &mut bad_xwing.params {
            Params::OKP(okp) => {
                okp.public_key.0.pop();
            }
            _ => unreachable!(),
        }

        let doc = make_did_doc_with_keys(
            did,
            vec![
                VerificationMethod::Map(xwing_vm(did, "xwing-1", &bad_xwing)),
                VerificationMethod::Map(x25519_vm_from_ed25519(did, "x25519-1", &ed)),
            ],
            None,
        );

        for exact in [false, true] {
            assert!(JWE::encrypt_to_documents(b"no downgrade", &[doc.clone()], exact).is_err());
        }

        // A legacy-only document still encrypts to X25519.
        let legacy_doc = make_did_doc_with_keys(
            did,
            vec![VerificationMethod::Map(x25519_vm_from_ed25519(
                did, "x25519-1", &ed,
            ))],
            None,
        );
        let jwe = JWE::encrypt_to_documents(b"legacy", &[legacy_doc], true).unwrap();
        assert_eq!(jwe.recipients[0].header.alg, LEGACY_X25519_JWE_ALG);
        assert_eq!(jwe.decrypt(&[ed]).unwrap(), b"legacy");
    }

    #[test]
    fn review_legacy_party_info_is_honored_and_xwing_party_info_rejected() {
        let ed = JWK::generate_ed25519_from_bytes(&[0x55u8; 32]).unwrap();
        let jwe = review_legacy_jwe_for(&ed, b"party");
        assert_eq!(jwe.recipients[0].header.alg, LEGACY_X25519_JWE_ALG);
        assert_eq!(jwe.decrypt(&[ed.clone()]).unwrap(), b"party");

        // apu changes the legacy KEK, so the wrap no longer unwraps.
        let mut with_apu = jwe.clone();
        with_apu.recipients[0].header.apu = Some(URL_SAFE_NO_PAD.encode(b"party-u"));
        assert_eq!(
            with_apu.decrypt(&[ed]),
            Err(JweDecryptError::NoMatchingRecipient)
        );

        let (private, public) = review_xwing_recipient(0x56);
        let xjwe = JWE::encrypt_to_keys(b"party", &[public]).unwrap();
        let mut x_with_apv = xjwe.clone();
        x_with_apv.recipients[0].header.apv = Some(URL_SAFE_NO_PAD.encode(b"party-v"));
        assert_eq!(
            x_with_apv.decrypt(&[private.clone()]),
            Err(JweDecryptError::NoMatchingRecipient)
        );
        assert_eq!(xjwe.decrypt(&[private]).unwrap(), b"party");
    }

    #[test]
    fn review_missing_kid_and_malformed_compat_epk_still_decrypt() {
        let (private, public) = review_xwing_recipient(0x66);
        let jwe = JWE::encrypt_to_keys(b"lenient", &[public]).unwrap();

        let mut v = serde_json::to_value(&jwe).unwrap();
        v["recipients"][0]["header"]
            .as_object_mut()
            .unwrap()
            .remove("kid");
        v["recipients"][0]["header"]["epk"] = serde_json::json!({});
        let parsed: JWE = serde_json::from_value(v).unwrap();
        assert!(parsed.recipients[0].header.epk.is_none());
        assert_eq!(parsed.decrypt(&[private]).unwrap(), b"lenient");
    }

    #[tokio::test]
    async fn review_non_contributory_explicit_x25519_key_fails_in_non_exact_mode() {
        let (_, public) = review_xwing_recipient(0x77);
        let low_order = RecipientKey {
            jwk: JWK::from(Params::OKP(OctetParams {
                curve: "X25519".to_string(),
                public_key: Base64urlUInt(vec![0u8; 32]),
                private_key: None,
            })),
            kid: None,
        };

        let result =
            JWE::encrypt_to_keys_and_dids(b"strict", &[public, low_order], &[], false).await;
        assert!(result.is_err());
    }
}
