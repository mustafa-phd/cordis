use std::fmt;

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use serde::{Deserialize, Serialize};

use super::blake3_hash::{Blake3Hash, blake3_hash};
use super::error::IntegrityError;

/// Length in bytes of a FIPS 204 ML-DSA-65 public key.
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = ml_dsa_65::PK_LEN;

/// Length in bytes of a FIPS 204 ML-DSA-65 secret key.
pub const ML_DSA_65_SECRET_KEY_LEN: usize = ml_dsa_65::SK_LEN;

/// Length in bytes of a FIPS 204 ML-DSA-65 signature.
pub const ML_DSA_65_SIGNATURE_LEN: usize = ml_dsa_65::SIG_LEN;

/// Length in bytes of an ML-DSA-65 key generation or signing seed.
pub const ML_DSA_65_SEED_LEN: usize = 32;

/// Maximum length in bytes of the FIPS 204 ML-DSA context string.
pub const ML_DSA_65_MAX_CONTEXT_LEN: usize = 255;

/// A FIPS 204 ML-DSA-65 digital signature (3,309 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct MlDsa65Signature {
    bytes: Box<[u8; ML_DSA_65_SIGNATURE_LEN]>,
}

impl MlDsa65Signature {
    /// Construct a signature from a fixed-size byte array.
    pub fn from_bytes(bytes: [u8; ML_DSA_65_SIGNATURE_LEN]) -> Self {
        Self {
            bytes: Box::new(bytes),
        }
    }

    /// Construct a signature from a byte slice, rejecting lengths other than 3,309.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, IntegrityError> {
        let array: [u8; ML_DSA_65_SIGNATURE_LEN] =
            slice
                .try_into()
                .map_err(|_| IntegrityError::InvalidLength {
                    kind: "ML-DSA-65 signature",
                    expected: ML_DSA_65_SIGNATURE_LEN,
                    actual: slice.len(),
                })?;
        Ok(Self::from_bytes(array))
    }

    /// Borrow the fixed-size signature bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; ML_DSA_65_SIGNATURE_LEN] {
        &self.bytes
    }

    /// Borrow the signature as a byte slice.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}

impl fmt::Debug for MlDsa65Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa65Signature")
            .field("len", &ML_DSA_65_SIGNATURE_LEN)
            .field("digest", &blake3_hash(self.as_slice()))
            .finish()
    }
}

impl Serialize for MlDsa65Signature {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_bytes(self.as_slice())
    }
}

impl<'de> Deserialize<'de> for MlDsa65Signature {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = Vec::<u8>::deserialize(deserializer)?;
        Self::try_from_slice(&raw).map_err(serde::de::Error::custom)
    }
}

/// A FIPS 204 ML-DSA-65 public key (1,952 bytes) with cached verification state.
#[derive(Clone)]
pub struct MlDsa65PublicKey {
    inner: Box<ml_dsa_65::PublicKey>,
}

impl MlDsa65PublicKey {
    /// Deserialize and validate an ML-DSA-65 public key from its 1,952-byte FIPS 204 encoding.
    pub fn try_from_bytes(bytes: [u8; ML_DSA_65_PUBLIC_KEY_LEN]) -> Result<Self, IntegrityError> {
        let pk = ml_dsa_65::PublicKey::try_from_bytes(bytes)
            .map_err(|err| IntegrityError::InvalidKey(err.to_string()))?;
        Ok(Self {
            inner: Box::new(pk),
        })
    }

    /// Deserialize and validate an ML-DSA-65 public key from a byte slice.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, IntegrityError> {
        let array: [u8; ML_DSA_65_PUBLIC_KEY_LEN] =
            slice
                .try_into()
                .map_err(|_| IntegrityError::InvalidLength {
                    kind: "ML-DSA-65 public key",
                    expected: ML_DSA_65_PUBLIC_KEY_LEN,
                    actual: slice.len(),
                })?;
        Self::try_from_bytes(array)
    }

    /// Encode this public key to its 1,952-byte FIPS 204 representation.
    pub fn to_bytes(&self) -> [u8; ML_DSA_65_PUBLIC_KEY_LEN] {
        (*self.inner).clone().into_bytes()
    }

    /// Return the BLAKE3 key identifier (fingerprint) of this public key.
    pub fn key_id(&self) -> Blake3Hash {
        blake3_hash(&self.to_bytes())
    }

    /// Verify a FIPS 204 ML-DSA-65 `signature` over `message` and `context`.
    #[must_use]
    pub fn verify(&self, message: &[u8], signature: &MlDsa65Signature, context: &[u8]) -> bool {
        self.inner.verify(message, signature.as_bytes(), context)
    }

    /// Verify a FIPS 204 ML-DSA-65 `signature`, returning [`IntegrityError`] on failure.
    pub fn verify_strict(
        &self,
        message: &[u8],
        signature: &MlDsa65Signature,
        context: &[u8],
    ) -> Result<(), IntegrityError> {
        if context.len() > ML_DSA_65_MAX_CONTEXT_LEN {
            return Err(IntegrityError::ContextTooLong {
                actual: context.len(),
            });
        }
        if self.verify(message, signature, context) {
            Ok(())
        } else {
            Err(IntegrityError::VerificationFailed)
        }
    }
}

impl PartialEq for MlDsa65PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.to_bytes() == other.to_bytes()
    }
}

impl Eq for MlDsa65PublicKey {}

impl fmt::Debug for MlDsa65PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa65PublicKey")
            .field("key_id", &self.key_id())
            .finish()
    }
}

impl Serialize for MlDsa65PublicKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_bytes(&self.to_bytes())
    }
}

impl<'de> Deserialize<'de> for MlDsa65PublicKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = Vec::<u8>::deserialize(deserializer)?;
        Self::try_from_slice(&raw).map_err(serde::de::Error::custom)
    }
}

/// A FIPS 204 ML-DSA-65 secret signing key (4,032 bytes), zeroized on drop.
#[derive(Clone)]
pub struct MlDsa65SecretKey {
    inner: Box<ml_dsa_65::PrivateKey>,
}

impl MlDsa65SecretKey {
    /// Deserialize and validate an ML-DSA-65 secret key from its 4,032-byte FIPS 204 encoding.
    pub fn try_from_bytes(bytes: [u8; ML_DSA_65_SECRET_KEY_LEN]) -> Result<Self, IntegrityError> {
        let sk = ml_dsa_65::PrivateKey::try_from_bytes(bytes)
            .map_err(|err| IntegrityError::InvalidKey(err.to_string()))?;
        Ok(Self {
            inner: Box::new(sk),
        })
    }

    /// Deserialize and validate an ML-DSA-65 secret key from a byte slice.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, IntegrityError> {
        let array: [u8; ML_DSA_65_SECRET_KEY_LEN] =
            slice
                .try_into()
                .map_err(|_| IntegrityError::InvalidLength {
                    kind: "ML-DSA-65 secret key",
                    expected: ML_DSA_65_SECRET_KEY_LEN,
                    actual: slice.len(),
                })?;
        Self::try_from_bytes(array)
    }

    /// Encode this secret key to its 4,032-byte FIPS 204 representation.
    pub fn to_bytes(&self) -> [u8; ML_DSA_65_SECRET_KEY_LEN] {
        (*self.inner).clone().into_bytes()
    }

    /// Derive the corresponding [`MlDsa65PublicKey`].
    pub fn public_key(&self) -> MlDsa65PublicKey {
        MlDsa65PublicKey {
            inner: Box::new(self.inner.get_public_key()),
        }
    }

    /// Sign `message` with `context` using the OS CSPRNG (hedged FIPS 204 ML-DSA-65).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<MlDsa65Signature, IntegrityError> {
        if context.len() > ML_DSA_65_MAX_CONTEXT_LEN {
            return Err(IntegrityError::ContextTooLong {
                actual: context.len(),
            });
        }
        let sig = self
            .inner
            .try_sign(message, context)
            .map_err(|err| IntegrityError::SigningFailed(err.to_string()))?;
        Ok(MlDsa65Signature::from_bytes(sig))
    }

    /// Sign `message` with `context` using the FIPS 204 deterministic variant (`rnd = 0^32`).
    ///
    /// Works identically on both native targets and `wasm32-unknown-unknown`.
    pub fn sign_deterministic(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<MlDsa65Signature, IntegrityError> {
        self.sign_with_seed(&[0u8; ML_DSA_65_SEED_LEN], message, context)
    }

    /// Sign `message` with `context` using an explicit 32-byte signing `seed`.
    ///
    /// Works identically on both native targets and `wasm32-unknown-unknown`.
    pub fn sign_with_seed(
        &self,
        seed: &[u8; ML_DSA_65_SEED_LEN],
        message: &[u8],
        context: &[u8],
    ) -> Result<MlDsa65Signature, IntegrityError> {
        if context.len() > ML_DSA_65_MAX_CONTEXT_LEN {
            return Err(IntegrityError::ContextTooLong {
                actual: context.len(),
            });
        }
        let sig = self
            .inner
            .try_sign_with_seed(seed, message, context)
            .map_err(|err| IntegrityError::SigningFailed(err.to_string()))?;
        Ok(MlDsa65Signature::from_bytes(sig))
    }
}

impl fmt::Debug for MlDsa65SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa65SecretKey")
            .field("bytes", &"[REDACTED]")
            .finish()
    }
}

/// A FIPS 204 ML-DSA-65 public/secret keypair.
#[derive(Clone, Debug)]
pub struct MlDsa65Keypair {
    public: MlDsa65PublicKey,
    secret: MlDsa65SecretKey,
}

impl MlDsa65Keypair {
    /// Generate a fresh ML-DSA-65 keypair using the OS CSPRNG.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn generate() -> Result<Self, IntegrityError> {
        let (pk, sk) = ml_dsa_65::KG::try_keygen()
            .map_err(|err| IntegrityError::SigningFailed(err.to_string()))?;
        Ok(Self {
            public: MlDsa65PublicKey {
                inner: Box::new(pk),
            },
            secret: MlDsa65SecretKey {
                inner: Box::new(sk),
            },
        })
    }

    /// Deterministically derive an ML-DSA-65 keypair from a 32-byte seed (`xi`).
    ///
    /// Works identically on both native targets and `wasm32-unknown-unknown`.
    pub fn from_seed(seed: &[u8; ML_DSA_65_SEED_LEN]) -> Self {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(seed);
        Self {
            public: MlDsa65PublicKey {
                inner: Box::new(pk),
            },
            secret: MlDsa65SecretKey {
                inner: Box::new(sk),
            },
        }
    }

    /// Borrow the public key.
    #[inline]
    pub fn public_key(&self) -> &MlDsa65PublicKey {
        &self.public
    }

    /// Borrow the secret key.
    #[inline]
    pub fn secret_key(&self) -> &MlDsa65SecretKey {
        &self.secret
    }

    /// Consume the keypair into its `(public, secret)` components.
    #[inline]
    pub fn into_parts(self) -> (MlDsa65PublicKey, MlDsa65SecretKey) {
        (self.public, self.secret)
    }
}
