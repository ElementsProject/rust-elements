// SPDX-License-Identifier: MIT OR Apache-2.0

//! Confiential Nonces

use core::convert::TryFrom;
use core::fmt;
use std::io;

use hex::DisplayHex;
use secp256k1_zkp::rand::{CryptoRng, RngCore};
use secp256k1_zkp::{self, PublicKey, Secp256k1, SecretKey, Signing};
#[cfg(feature = "serde")]
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::CommitmentEncoder;
use crate::encode::{self, Decodable, Encodable};
use crate::encoding;
use crate::hashes::sha256d;

type ExplicitInner = [u8; 32];
type ConfInner = NonceCommitment;

const EXPLICIT_LEN: usize = 32;
const CONFIDENTIAL_LEN: usize = 33;
const CONFIDENTIAL_LEN_LESS_PREFIX: usize = CONFIDENTIAL_LEN - 1;
const CONF_PREFIX_1: u8 = 0x02;
const CONF_PREFIX_2: u8 = 0x03;

/// A CT commitment to an output nonce (i.e. a public key)
#[derive(Copy, Clone, Debug, Default, Eq, Hash, PartialEq, PartialOrd, Ord)]
pub enum Nonce {
    /// No value
    #[default]
    Null,
    /// There should be no such thing as an "explicit nonce", but Elements will deserialize
    /// such a thing (and insists that its size be 32 bytes). So we stick a 32-byte type here
    /// that implements all the traits we need.
    Explicit(ExplicitInner),
    /// Nonce is committed
    Confidential(ConfInner),
}

impl Nonce {
    /// Create nonce commitment.
    pub fn new_confidential<R: RngCore + CryptoRng, C: Signing>(
        rng: &mut R,
        secp: &Secp256k1<C>,
        receiver_blinding_pk: &PublicKey,
    ) -> (Self, SecretKey) {
        let ephemeral_sk = SecretKey::new(rng);
        Self::with_ephemeral_sk(secp, ephemeral_sk, receiver_blinding_pk)
    }

    /// Similar to [`Self::new_confidential`], but with a given `ephemeral_sk`
    /// instead of sampling it from rng.
    pub fn with_ephemeral_sk<C: Signing>(
        secp: &Secp256k1<C>,
        ephemeral_sk: SecretKey,
        receiver_blinding_pk: &PublicKey,
    ) -> (Self, SecretKey) {
        let sender_pk = PublicKey::from_secret_key(secp, &ephemeral_sk);
        let shared_secret = Self::make_shared_secret(receiver_blinding_pk, &ephemeral_sk);
        (Self::Confidential(sender_pk.into()), shared_secret)
    }

    /// Calculate the shared secret.
    ///
    /// Returns [None] if the nonce is not confidential or is not a valid public key.
    pub fn shared_secret(&self, receiver_blinding_sk: &SecretKey) -> Option<SecretKey> {
        match self {
            Self::Confidential(commitment) => {
                let sender_pk = PublicKey::from_slice(&commitment.serialize()).ok()?;
                Some(Self::make_shared_secret(&sender_pk, receiver_blinding_sk))
            }
            _ => None,
        }
    }

    /// Create the shared secret.
    fn make_shared_secret(pk: &PublicKey, sk: &SecretKey) -> SecretKey {
        let xy = secp256k1_zkp::ecdh::shared_secret_point(pk, sk);
        let shared_secret = {
            // Yes, what follows is the compressed representation of a Bitcoin public key.
            // However, this is more by accident then by design, see here: https://github.com/rust-bitcoin/rust-secp256k1/pull/255#issuecomment-744146282

            let mut dh_secret = [0u8; CONFIDENTIAL_LEN];
            dh_secret[0] = if xy.last().unwrap() % 2 == 0 { CONF_PREFIX_1 } else { CONF_PREFIX_2 };
            dh_secret[1..].copy_from_slice(&xy[0..32]);

            sha256d::Hash::hash(&dh_secret).to_byte_array()
        };

        SecretKey::from_slice(&shared_secret[..32]).expect("always has exactly 32 bytes")
    }

    /// Serialized length, in bytes
    pub fn encoded_length(&self) -> usize {
        match *self {
            Self::Null => 1,
            Self::Explicit(..) => 1 + EXPLICIT_LEN,
            Self::Confidential(..) => CONFIDENTIAL_LEN,
        }
    }

    /// Create from commitment.
    pub fn from_commitment(bytes: &[u8]) -> Result<Self, encode::Error> {
        Ok(Self::Confidential(ConfInner::from_slice(bytes)?))
    }

    /// Check if the object is null.
    pub fn is_null(&self) -> bool { matches!(*self, Self::Null) }

    /// Check if the object is explicit.
    pub fn is_explicit(&self) -> bool { matches!(*self, Self::Explicit(_)) }

    /// Check if the object is confidential.
    pub fn is_confidential(&self) -> bool { matches!(*self, Self::Confidential(_)) }

    /// Returns the explicit inner value.
    /// Returns [None] if [`Self::is_explicit`] returns false.
    pub fn explicit(&self) -> Option<ExplicitInner> {
        match *self {
            Self::Explicit(i) => Some(i),
            _ => None,
        }
    }

    /// Returns the confidential commitment in case of a confidential value.
    /// Returns [None] if [`Self::is_confidential`] returns false.
    pub fn commitment(&self) -> Option<ConfInner> {
        match *self {
            Self::Confidential(i) => Some(i),
            _ => None,
        }
    }
}

impl From<PublicKey> for Nonce {
    fn from(from: PublicKey) -> Self { Self::Confidential(from.into()) }
}

/// The 33 bytes of a confidential nonce: 0x02 or 0x03, then 32 bytes that need not be
/// the x coordinate of a point on the curve.
#[derive(Copy, Clone, Debug, Eq, Hash, PartialEq, PartialOrd, Ord)]
pub struct NonceCommitment([u8; CONFIDENTIAL_LEN]);

impl NonceCommitment {
    /// Create from 33 bytes. Only the first byte is checked.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, encode::Error> {
        let bytes = <[u8; CONFIDENTIAL_LEN]>::try_from(bytes)
            .map_err(|_| encode::Error::ParseFailed("nonce commitment must be 33 bytes"))?;
        match bytes[0] {
            CONF_PREFIX_1 | CONF_PREFIX_2 => Ok(Self(bytes)),
            p => Err(encode::Error::InvalidConfidentialPrefix(p)),
        }
    }

    /// Returns the 33 bytes.
    pub fn serialize(&self) -> [u8; CONFIDENTIAL_LEN] { self.0 }
}

impl From<PublicKey> for NonceCommitment {
    fn from(from: PublicKey) -> Self { Self(from.serialize()) }
}

impl fmt::Display for Nonce {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            Self::Null => f.write_str("null"),
            Self::Explicit(n) => {
                for b in &n {
                    write!(f, "{:02x}", b)?;
                }
                Ok(())
            }
            Self::Confidential(commitment) => write!(f, "{}", commitment.serialize().as_hex()),
        }
    }
}

impl Encodable for Nonce {
    fn consensus_encode<S: io::Write>(&self, mut s: S) -> Result<usize, encode::Error> {
        match *self {
            Self::Null => {
                s.write_all(&[0u8])?;
                Ok(1)
            }
            Self::Explicit(n) => {
                s.write_all(&[1u8])?;
                s.write_all(&n)?;
                Ok(1 + EXPLICIT_LEN)
            }
            Self::Confidential(commitment) => {
                s.write_all(&commitment.serialize())?;
                Ok(CONFIDENTIAL_LEN)
            }
        }
    }
}

impl Decodable for Nonce {
    fn consensus_decode<D: io::Read>(mut d: D) -> Result<Self, encode::Error> {
        let mut buf = [0u8; CONFIDENTIAL_LEN];
        d.read_exact(&mut buf[0..1])?;

        match buf[0] {
            0 => Ok(Self::Null),
            1 => {
                let mut buf = [0; EXPLICIT_LEN];
                d.read_exact(&mut buf)?;
                Ok(Self::Explicit(buf))
            }
            p if p == CONF_PREFIX_1 || p == CONF_PREFIX_2 => {
                d.read_exact(&mut buf[1..])?;
                Ok(Self::Confidential(NonceCommitment(buf)))
            }
            p => Err(encode::Error::InvalidConfidentialPrefix(p)),
        }
    }
}

#[cfg(feature = "serde")]
impl Serialize for Nonce {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;

        let seq_len = match *self {
            Self::Null => 1,
            Self::Explicit(_) | Self::Confidential(_) => 2,
        };
        let mut seq = s.serialize_seq(Some(seq_len))?;

        match *self {
            Self::Null => seq.serialize_element(&0u8)?,
            Self::Explicit(n) => {
                seq.serialize_element(&1u8)?;
                seq.serialize_element(&n)?;
            }
            Self::Confidential(commitment) => {
                seq.serialize_element(&2u8)?;
                seq.serialize_element(&commitment)?;
            }
        }
        seq.end()
    }
}

#[cfg(feature = "serde")]
impl<'de> Deserialize<'de> for Nonce {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::{Error, SeqAccess, Visitor};
        struct CommitVisitor;

        impl<'de> Visitor<'de> for CommitVisitor {
            type Value = Nonce;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a committed value")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut access: A) -> Result<Nonce, A::Error> {
                let prefix = access.next_element::<u8>()?;
                match prefix {
                    Some(0) => Ok(Self::Value::Null),
                    Some(1) => match access.next_element()? {
                        Some(x) => Ok(Self::Value::Explicit(x)),
                        None => Err(A::Error::custom("missing explicit nonce")),
                    },
                    Some(2) => match access.next_element()? {
                        Some(x) => Ok(Self::Value::Confidential(x)),
                        None => Err(A::Error::custom("missing nonce")),
                    },
                    _ => Err(A::Error::custom("wrong or missing prefix")),
                }
            }
        }

        d.deserialize_seq(CommitVisitor)
    }
}

/// Serialized the way `PublicKey` is: hex if human-readable, else a 33-tuple.
#[cfg(feature = "serde")]
impl Serialize for NonceCommitment {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;

        if s.is_human_readable() {
            return s.collect_str(&self.0.as_hex());
        }
        let mut tuple = s.serialize_tuple(CONFIDENTIAL_LEN)?;
        for byte in &self.0 {
            tuple.serialize_element(byte)?;
        }
        tuple.end()
    }
}

#[cfg(feature = "serde")]
impl<'de> Deserialize<'de> for NonceCommitment {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::{Error, SeqAccess, Visitor};
        struct BytesVisitor;

        impl<'de> Visitor<'de> for BytesVisitor {
            type Value = NonceCommitment;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("33 nonce bytes")
            }

            fn visit_str<E: Error>(self, v: &str) -> Result<Self::Value, E> {
                let bytes: [u8; CONFIDENTIAL_LEN] = hex::decode_to_array(v).map_err(E::custom)?;
                NonceCommitment::from_slice(&bytes).map_err(E::custom)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
                let mut bytes = [0; CONFIDENTIAL_LEN];
                for (i, byte) in bytes.iter_mut().enumerate() {
                    *byte =
                        access.next_element()?.ok_or_else(|| A::Error::invalid_length(i, &self))?;
                }
                NonceCommitment::from_slice(&bytes).map_err(A::Error::custom)
            }
        }

        if d.is_human_readable() {
            d.deserialize_str(BytesVisitor)
        } else {
            d.deserialize_tuple(CONFIDENTIAL_LEN, BytesVisitor)
        }
    }
}

encoding::encoder_newtype_exact! {
    /// Encoder for the [`Nonce`] type.
    #[derive(Clone, Debug)]
    pub struct Encoder<'e>(CommitmentEncoder<'e>);
}

impl encoding::Encode for Nonce {
    type Encoder<'e> = Encoder<'e>;

    fn encoder(&self) -> Self::Encoder<'_> {
        Encoder::new(match *self {
            Self::Null => CommitmentEncoder::Null(0),
            Self::Explicit(ref id) => CommitmentEncoder::Explicit32(Some(1), id),
            Self::Confidential(ref commitment) =>
                CommitmentEncoder::Explicit33(commitment.serialize()),
        })
    }
}

decoder_state_machine! {
    /// A decoder for the [`Nonce`] type.
    pub struct Decoder(enum DecoderInner {
        Done(Nonce),
        Errored,
        DecodePrefix {
            decoder: encoding::ArrayDecoder<1>,
            => transition_decode_prefix(prefix, ...) -> Result {
                match prefix {
                    [0] => Ok(DecoderInner::Done(Nonce::Null)),
                    [1] => {
                        Ok(DecoderInner::DecodeExplicit { decoder: encoding::ArrayDecoder::default() })
                    },
                    [prefix @ (CONF_PREFIX_1 | CONF_PREFIX_2)] => {
                        Ok(DecoderInner::DecodeConfidential { decoder: encoding::ArrayDecoder::default(), prefix })
                    },
                    [prefix] => Err(DecoderErrorInner::InvalidConfidentialPrefix { prefix })
                }
            }
        },
        DecodeExplicit {
            decoder: encoding::ArrayDecoder<EXPLICIT_LEN>
            => transition_decode_explicit(bytes, ...) -> Result {
                Ok(DecoderInner::Done(Nonce::Explicit(bytes)))
            }
        },
        DecodeConfidential {
            decoder: encoding::ArrayDecoder<CONFIDENTIAL_LEN_LESS_PREFIX>,
            prefix: u8
            => transition_decode_confidential(x_coord, ...) -> Result {
                let mut bytes = [0; CONFIDENTIAL_LEN];
                bytes[0] = prefix;
                bytes[1..].copy_from_slice(&x_coord);
                Ok(DecoderInner::Done(Nonce::Confidential(NonceCommitment(bytes))))
            }
        },
    });

    /// A decoder error for the [`Nonce`] type.
    #[derive(Clone, PartialEq, Eq, Debug)]
    pub struct DecoderError(enum DecoderErrorInner {
        [macro-inserted decoder variants]
        /// Confidential prefix was not one of the two allowable values.
        InvalidConfidentialPrefix {
            prefix: u8,
        },
    });
}

impl fmt::Display for DecoderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use DecoderErrorInner as Inner;
        match self.0 {
            Inner::DecodePrefix(_) => f.write_str("failed to decode prefix"),
            Inner::DecodeExplicit(_) => f.write_str("failed to decode explicit value"),
            Inner::DecodeConfidential(_) => f.write_str("failed to decode confidential value"),
            Inner::InvalidConfidentialPrefix { prefix, .. } => {
                write!(
                    f,
                    "confidential prefix 0x{:02x} was not one of 0, 1, 0x{:02x} or 0x{:02x}",
                    prefix, CONF_PREFIX_1, CONF_PREFIX_2,
                )
            }
        }
    }
}

impl std::error::Error for DecoderError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        use DecoderErrorInner as Inner;
        match self.0 {
            Inner::DecodePrefix(ref e) => Some(e),
            Inner::DecodeExplicit(ref e) => Some(e),
            Inner::DecodeConfidential(ref e) => Some(e),
            Inner::InvalidConfidentialPrefix { .. } => None,
        }
    }
}

impl Default for Decoder {
    fn default() -> Self {
        Self(DecoderInner::DecodePrefix { decoder: encoding::ArrayDecoder::default() })
    }
}
