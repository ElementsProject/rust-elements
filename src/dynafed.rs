// Rust Elements Library
// Written in 2019 by
//   Andrew Poelstra <apoelstra@blockstream.com>
//
// To the extent possible under law, the author(s) have dedicated all
// copyright and related and neighboring rights to this software to
// the public domain worldwide. This software is distributed without
// any warranty.
//
// You should have received a copy of the CC0 Public Domain Dedication
// along with this software.
// If not, see <http://creativecommons.org/publicdomain/zero/1.0/>.
//

//! Dynamic Federations

use std::{fmt, io};

use hex::DisplayHex as _;
#[cfg(feature = "serde")]
use serde::{Deserialize, Deserializer, Serialize, Serializer};
#[cfg(feature = "serde")]
use serde::ser::{SerializeSeq, SerializeStruct};

use crate::encode::{self, Encodable, Decodable};
use crate::encoding;
use crate::hashes::{self, sha256d};
use crate::Script;

impl_sha256_midstate_wrapper! {
    /// The Merkle root of a set of dynafed parameters.
    pub struct ParamsRoot([u8; 32]);
}

impl_sha256_midstate_wrapper! {
    /// A hash of elided dynafed parameter data.
    pub struct ElidedRoot([u8; 32]);
}

/// ad-hoc struct to fmt in hex
#[cfg(feature = "serde")]
struct HexBytes<'a>(&'a [u8]);
#[cfg(feature = "serde")]
impl Serialize for HexBytes<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.collect_str(&self.0.as_hex())
        } else {
            s.serialize_bytes(self.0)
        }
    }
}

/// ad-hoc struct to fmt in hex
struct HexBytesArray<'a>(&'a [Vec<u8>]);
impl fmt::Display for HexBytesArray<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "[")?;
        for (i, e) in self.0.iter().enumerate() {
            if i == 0 {
                write!(f, "{}", e.as_hex())?;
            } else {
                write!(f, ", {}", e.as_hex())?;
            }
        }
        write!(f, "]")
    }
}
impl fmt::Debug for HexBytesArray<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Display::fmt(&self, f)
    }
}
#[cfg(feature = "serde")]
impl Serialize for HexBytesArray<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut seq = s.serialize_seq(Some(self.0.len()))?;
        for b in self.0 {
            seq.serialize_element(&HexBytes(&b[..]))?;
        }
        seq.end()
    }
}

/// Full dynafed parameters with all fields.
#[derive(Clone, Eq, Hash, PartialEq, PartialOrd, Ord)]
pub struct FullParams {
    /// "scriptPubKey" used for block signing
    pub signblockscript: Script,
    /// Maximum, in bytes, of the size of a blocksigning witness
    pub signblock_witness_limit: u32,
    /// Untweaked `scriptPubKey` used for pegins
    pub fedpeg_program: bitcoin::ScriptBuf,
    /// For v0 fedpeg programs, the witness script of the untweaked
    /// pegin address. For future versions, this data has no defined
    /// meaning and will be considered "anyone can spend".
    pub fedpegscript: Vec<u8>,
    /// "Extension space" used by Liquid for PAK key entries
    pub extension_space: Vec<Vec<u8>>,
}

impl FullParams {
    /// Construct a set of `FullParams`
    pub fn new(
        signblockscript: Script,
        signblock_witness_limit: u32,
        fedpeg_program: bitcoin::ScriptBuf,
        fedpegscript: Vec<u8>,
        extension_space: Vec<Vec<u8>>,
    ) -> Self {
        Self {
            signblockscript,
            signblock_witness_limit,
            fedpeg_program,
            fedpegscript,
            extension_space,
        }
    }

    /// Return the `extra root` of this params.
    /// The extra root commits to the consensus parameters unrelated to
    /// blocksigning: `fedpeg_program`, `fedpegscript` and `extension_space`.
    fn extra_root(&self) -> ElidedRoot {
        let leaves = [
            hashes::encode_to_hash::<_, sha256d::HashEngine>(self.fedpeg_program.as_script())
                .to_byte_array(),
            hashes::drain_to_hash::<_, sha256d::HashEngine>(
                &mut encoding::PrefixedBytesEncoder::new(&self.fedpegscript),
            )
            .to_byte_array(),
            hashes::drain_to_hash::<_, sha256d::HashEngine>(&mut ExtensionSpaceEncoder::new(
                &self.extension_space,
            ))
            .to_byte_array(),
        ];
        ElidedRoot::from_midstate(crate::fast_merkle_root(&leaves))
    }

    /// Calculate the root of this [`FullParams`].
    pub fn calculate_root(&self) -> ParamsRoot {
        calculate_params_root(&self.signblockscript, self.signblock_witness_limit, self.extra_root())
    }

    /// Turns parameters into compact parameters.
    /// This returns self for compact params and [None] for null ones.
    pub fn into_compact(self) -> Params {
        Params::Compact {
            elided_root: self.extra_root(),
            signblockscript: self.signblockscript,
            signblock_witness_limit: self.signblock_witness_limit,
        }
    }

    /// Format for [`fmt::Debug`].
    fn fmt_debug(&self, f: &mut fmt::Formatter, name: &'static str) -> fmt::Result {
        let mut s = f.debug_struct(name);
        s.field("signblockscript", &self.signblockscript[..].as_hex());
        s.field("signblock_witness_limit", &self.signblock_witness_limit);
        s.field("fedpeg_program", &self.fedpeg_program.as_bytes().as_hex());
        s.field("fedpegscript", &self.fedpegscript[..].as_hex());
        s.field("extension_space", &HexBytesArray(&self.extension_space));
        s.finish()
    }


    #[cfg(feature = "serde")]
    fn serde_serialize<S: Serializer>(&self, s: S, name: &'static str) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct(name, 5)?;
        st.serialize_field("signblockscript", &self.signblockscript)?;
        st.serialize_field("signblock_witness_limit", &self.signblock_witness_limit)?;
        st.serialize_field("fedpeg_program", &self.fedpeg_program)?;
        st.serialize_field("fedpegscript", &HexBytes(&self.fedpegscript))?;
        st.serialize_field("extension_space", &HexBytesArray(&self.extension_space))?;
        st.end()
    }
}

impl fmt::Debug for FullParams {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.fmt_debug(f, "FullParams")
    }
}

fn calculate_params_root(
    signblockscript: &Script,
    signblock_witness_limit: u32,
    extra_root: ElidedRoot,
) -> ParamsRoot {
    let leaves = [
        hashes::encode_to_hash::<_, sha256d::HashEngine>(signblockscript).to_byte_array(),
        sha256d::Hash::hash(&signblock_witness_limit.to_le_bytes()).to_byte_array(),
    ];
    let compact_root = crate::fast_merkle_root(&leaves);

    let leaves = [
        compact_root.to_parts().0,
        extra_root.to_byte_array(),
    ];
    ParamsRoot::from_midstate(crate::fast_merkle_root(&leaves))
}

/// An encoder for the length-prefixed `extension_space` of a [`FullParams`].
#[derive(Clone, Debug)]
struct ExtensionSpaceEncoder<'e> {
    items: core::slice::Iter<'e, Vec<u8>>,
    prefix: Option<encoding::CompactSizeEncoder>,
    bytes: &'e [u8],
}

impl<'e> ExtensionSpaceEncoder<'e> {
    fn new(items: &'e [Vec<u8>]) -> Self {
        Self {
            items: items.iter(),
            prefix: Some(encoding::CompactSizeEncoder::new(items.len())),
            bytes: &[],
        }
    }
}

impl encoding::Encoder for ExtensionSpaceEncoder<'_> {
    fn current_chunk(&self) -> &[u8] {
        self.prefix.as_ref().map_or(self.bytes, encoding::Encoder::current_chunk)
    }

    fn advance(&mut self) -> encoding::EncoderStatus {
        use encoding::EncoderStatus::{Finished, HasMore};

        if let Some(ref mut prefix) = self.prefix {
            if prefix.advance().has_more() {
                return HasMore;
            }
            self.prefix = None;
            if !self.bytes.is_empty() {
                return HasMore;
            }
        }

        let Some(item) = self.items.next() else {
            self.bytes = &[];
            return Finished;
        };
        self.prefix = Some(encoding::CompactSizeEncoder::new(item.len()));
        self.bytes = item;
        HasMore
    }
}

impl encoding::ExactSizeEncoder for ExtensionSpaceEncoder<'_> {
    fn len(&self) -> usize {
        let prefix_len = self.prefix.as_ref().map_or(0, encoding::ExactSizeEncoder::len);
        let items_len = self
            .items
            .clone()
            .map(|item| encoding::CompactSizeEncoder::encoded_size(item.len()) + item.len())
            .sum::<usize>();
        prefix_len + self.bytes.len() + items_len
    }
}

type FullParamsEncoderInner<'e> = encoding::Encoder2<
    encoding::Encoder4<
        crate::script::ScriptEncoder<'e>,
        encoding::ArrayEncoder<4>,
        bitcoin::blockdata::script::ScriptEncoder<'e>,
        encoding::PrefixedBytesEncoder<'e>,
    >,
    ExtensionSpaceEncoder<'e>,
>;

/// Encoder for the [`FullParams`] type.
#[derive(Clone, Debug)]
pub struct FullParamsEncoder<'e> {
    inner: FullParamsEncoderInner<'e>,
    // The last chunk stays counted once finished, as `EncoderByteIter::len` expects.
    remaining: usize,
}

impl<'e> FullParamsEncoder<'e> {
    fn new(inner: FullParamsEncoderInner<'e>) -> Self {
        use encoding::ExactSizeEncoder as _;
        let remaining = inner.len();
        Self { inner, remaining }
    }
}

impl encoding::Encoder for FullParamsEncoder<'_> {
    fn current_chunk(&self) -> &[u8] {
        self.inner.current_chunk()
    }

    fn advance(&mut self) -> encoding::EncoderStatus {
        let consumed = self.inner.current_chunk().len();
        let status = self.inner.advance();
        if status.has_more() {
            self.remaining -= consumed;
        }
        status
    }
}

impl encoding::ExactSizeEncoder for FullParamsEncoder<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.remaining
    }
}

impl encoding::Encode for FullParams {
    type Encoder<'e> = FullParamsEncoder<'e>;

    fn encoder(&self) -> Self::Encoder<'_> {
        FullParamsEncoder::new(encoding::Encoder2::new(
            encoding::Encoder4::new(
                self.signblockscript.encoder(),
                encoding::ArrayEncoder::without_length_prefix(
                    self.signblock_witness_limit.to_le_bytes(),
                ),
                self.fedpeg_program.encoder(),
                encoding::PrefixedBytesEncoder::new(&self.fedpegscript),
            ),
            ExtensionSpaceEncoder::new(&self.extension_space),
        ))
    }
}

struct ExtensionSpaceItem(Vec<u8>);

#[derive(Default)]
struct ExtensionSpaceItemDecoder(encoding::ByteVecDecoder);

impl encoding::Decoder for ExtensionSpaceItemDecoder {
    type Output = ExtensionSpaceItem;
    type Error = encoding::ByteVecDecoderError;

    fn push_bytes(
        &mut self,
        bytes: &mut &[u8],
    ) -> Result<encoding::DecoderStatus, Self::Error> {
        self.0.push_bytes(bytes)
    }

    fn end(self) -> Result<Self::Output, Self::Error> {
        self.0.end().map(ExtensionSpaceItem)
    }

    fn read_limit(&self) -> usize {
        self.0.read_limit()
    }
}

impl encoding::Decode for ExtensionSpaceItem {
    type Decoder = ExtensionSpaceItemDecoder;
}

type FullFieldsDecoder = encoding::Decoder4<
    crate::script::ScriptDecoder,
    encoding::ArrayDecoder<4>,
    bitcoin::blockdata::script::ScriptBufDecoder,
    encoding::ByteVecDecoder,
>;

decoder_state_machine! {
    /// Decoder for the [`FullParams`] type.
    ///
    /// Note that `extension_space` uses [`encoding::VecDecoder`]'s platform-independent
    /// 4,000,000-element limit (matching [`crate::TransactionDecoder`]), rather than legacy
    /// [`Decodable`]'s architecture-dependent `MAX_VEC_SIZE / size_of::<Vec<u8>>()` cap.
    pub struct FullParamsDecoder(enum FullParamsDecoderInner {
        Done(FullParams),
        Errored,
        Fields {
            decoder: FullFieldsDecoder,
            => transition_fields(fields, ...) -> Result {
                Ok(FullParamsDecoderInner::ExtensionSpace {
                    decoder: encoding::VecDecoder::default(),
                    fields,
                })
            }
        },
        ExtensionSpace {
            decoder: encoding::VecDecoder<ExtensionSpaceItem>,
            fields: <FullFieldsDecoder as encoding::Decoder>::Output
            => transition_extension_space(items, ...) -> Result {
                let (signblockscript, limit, fedpeg_program, fedpegscript) = fields;
                Ok(FullParamsDecoderInner::Done(FullParams::new(
                    signblockscript,
                    u32::from_le_bytes(limit),
                    fedpeg_program,
                    fedpegscript,
                    items.into_iter().map(|item| item.0).collect(),
                )))
            }
        },
    });

    /// Decoder error for the [`FullParams`] type.
    #[derive(Clone, PartialEq, Eq, Debug)]
    pub struct FullParamsDecoderError(enum FullParamsDecoderErrorInner {
        [macro-inserted decoder variants]
    });
}

impl Default for FullParamsDecoder {
    fn default() -> Self {
        Self(FullParamsDecoderInner::Fields { decoder: FullFieldsDecoder::default() })
    }
}

impl fmt::Display for FullParamsDecoderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use encoding::Decoder4Error as Dec4;
        use FullParamsDecoderErrorInner as Inner;
        match self.0 {
            Inner::Fields(Dec4::First(_)) => f.write_str("failed to decode signblockscript"),
            Inner::Fields(Dec4::Second(_)) => {
                f.write_str("failed to decode signblock_witness_limit")
            }
            Inner::Fields(Dec4::Third(_)) => f.write_str("failed to decode fedpeg_program"),
            Inner::Fields(Dec4::Fourth(_)) => f.write_str("failed to decode fedpegscript"),
            Inner::ExtensionSpace(_) => f.write_str("failed to decode extension_space"),
        }
    }
}

impl std::error::Error for FullParamsDecoderError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        use FullParamsDecoderErrorInner as Inner;
        match self.0 {
            Inner::Fields(ref e) => e.source(),
            Inner::ExtensionSpace(ref e) => Some(e),
        }
    }
}

impl Encodable for FullParams {
    fn consensus_encode<S: io::Write>(&self, mut s: S) -> Result<usize, encode::Error> {
        let ret = Encodable::consensus_encode(&self.signblockscript, &mut s)? +
            Encodable::consensus_encode(&self.signblock_witness_limit, &mut s)? +
            Encodable::consensus_encode(&self.fedpeg_program, &mut s)? +
            Encodable::consensus_encode(&self.fedpegscript, &mut s)? +
            Encodable::consensus_encode(&self.extension_space, &mut s)?;
        Ok(ret)
    }
}

impl Decodable for FullParams {
    fn consensus_decode<D: io::Read>(mut d: D) -> Result<Self, encode::Error> {
        Ok(FullParams {
            signblockscript: Decodable::consensus_decode(&mut d)?,
            signblock_witness_limit: Decodable::consensus_decode(&mut d)?,
            fedpeg_program: Decodable::consensus_decode(&mut d)?,
            fedpegscript: Decodable::consensus_decode(&mut d)?,
            extension_space: Decodable::consensus_decode(&mut d)?,
        })
    }
}

/// Dynamic federations parameters, as encoded in a block header
#[derive(Clone, Default, Eq, Hash, PartialEq, PartialOrd, Ord)]
pub enum Params {
    /// Null entry, used to signal "no vote" as a proposal
    #[default]
    Null,
    /// Compact params where the fedpeg data and extension space
    /// are not included, and are assumed to be equal to the values
    /// from the previous block
    Compact {
        /// "scriptPubKey" used for block signing
        signblockscript: Script,
        /// Maximum, in bytes, of the size of a blocksigning witness
        signblock_witness_limit: u32,
        /// Merkle root of extra data
        elided_root: ElidedRoot,
    },
    /// Full dynamic federations parameters
    Full(FullParams),
}

impl fmt::Debug for Params {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Params::Null => write!(f, "Null"),
            Params::Compact { signblockscript, signblock_witness_limit, elided_root } => {
                let mut s = f.debug_struct("Compact");
                s.field("signblockscript", &signblockscript[..].as_hex());
                s.field("signblock_witness_limit", signblock_witness_limit);
                s.field("elided_root", elided_root);
                s.finish()
            }
            Params::Full(ref full) => full.fmt_debug(f, "Full"),
        }
    }
}

impl Params {
    /// Check whether this is [`Params::Null`].
    pub fn is_null(&self) -> bool {
        match *self {
            Params::Null => true,
            Params::Compact { .. } => false,
            Params::Full(..) => false,
        }
    }

    /// Check whether this is [`Params::Compact`].
    pub fn is_compact(&self) -> bool {
        match *self {
            Params::Null => false,
            Params::Compact { .. } => true,
            Params::Full(..) => false,
        }
    }

    /// Check whether this is [`Params::Full`].
    pub fn is_full(&self) -> bool {
        match *self {
            Params::Null => false,
            Params::Compact { .. } => false,
            Params::Full(..) => true,
        }
    }

    /// Get the signblockscript. Is [None] for [`Params::Null`] params.
    pub fn signblockscript(&self) -> Option<&Script> {
        match *self {
            Params::Null => None,
            Params::Compact { ref signblockscript, ..} => Some(signblockscript),
            Params::Full(ref f) => Some(&f.signblockscript),
        }
    }

    /// Get the `signblock_witness_limit`. Is [None] for [`Params::Null`] params.
    pub fn signblock_witness_limit(&self) -> Option<u32> {
        match *self {
            Params::Null => None,
            Params::Compact { signblock_witness_limit, ..} => Some(signblock_witness_limit),
            Params::Full(ref f) => Some(f.signblock_witness_limit),
        }
    }

    /// Get the `fedpeg_program`. Is [None] for non-[`Params::Full`] params.
    pub fn fedpeg_program(&self) -> Option<&bitcoin::ScriptBuf> {
        match *self {
            Params::Null => None,
            Params::Compact { .. } => None,
            Params::Full(ref f) => Some(&f.fedpeg_program),
        }
    }

    /// Get the fedpegscript. Is [None] for non-[`Params::Full`] params.
    pub fn fedpegscript(&self) -> Option<&Vec<u8>> {
        match *self {
            Params::Null => None,
            Params::Compact { .. } => None,
            Params::Full(ref f) => Some(&f.fedpegscript),
        }
    }

    /// Get the `extension_space`. Is [None] for non-[`Params::Full`] params.
    pub fn extension_space(&self) -> Option<&Vec<Vec<u8>>> {
        match *self {
            Params::Null => None,
            Params::Compact { .. } => None,
            Params::Full(ref f) => Some(&f.extension_space),
        }
    }

    /// Get the `elided_root`. Is [None] for non-[`Params::Compact`] params.
    pub fn elided_root(&self) -> Option<&ElidedRoot> {
        match *self {
            Params::Null => None,
            Params::Compact { ref elided_root, ..} => Some(elided_root),
            Params::Full(..) => None,
        }
    }

    /// Calculate the root of this [Params].
    pub fn calculate_root(&self) -> ParamsRoot {
        match *self {
            Self::Null => ParamsRoot::from_byte_array([0u8; 32]),
            Self::Compact { ref signblockscript, signblock_witness_limit, elided_root } => {
                calculate_params_root(signblockscript, signblock_witness_limit, elided_root)
            }
            Self::Full(ref f) => f.calculate_root(),
        }
    }

    /// Get the full params when this params are full.
    pub fn full(&self) -> Option<&FullParams> {
        match self {
            Params::Null => None,
            Params::Compact { .. } => None,
            Params::Full(ref f) => Some(f),
        }
    }

    /// Convert into the full params when this params are full.
    pub fn into_full(self) -> Option<FullParams> {
        match self {
            Params::Null => None,
            Params::Compact { .. } => None,
            Params::Full(f) => Some(f),
        }
    }

    /// Turns parameters into compact parameters.
    /// This returns self for compact params and [None] for null ones.
    pub fn into_compact(self) -> Option<Params> {
        match self {
            Params::Null => None,
            s @ Params::Compact { .. } => Some(s),
            Params::Full(f) => Some(f.into_compact()),
        }
    }
}

#[cfg(feature = "serde")]
impl<'de> Deserialize<'de> for Params {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de;

        enum Enum {
            Unknown,
            SignblockScript,
            SignblockWitnessLimit,
            ElidedRoot,
            FedpegProgram,
            FedpegScript,
            ExtSpace,
        }
        struct EnumVisitor;

        impl de::Visitor<'_> for EnumVisitor {
            type Value = Enum;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a field name")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                match v {
                    "signblockscript" => Ok(Enum::SignblockScript),
                    "signblock_witness_limit" => Ok(Enum::SignblockWitnessLimit),
                    "elided_root" => Ok(Enum::ElidedRoot),
                    "fedpeg_program" => Ok(Enum::FedpegProgram),
                    "fedpegscript" => Ok(Enum::FedpegScript),
                    "extension_space" => Ok(Enum::ExtSpace),
                    _ => Ok(Enum::Unknown),
                }
            }
        }

        impl<'de> Deserialize<'de> for Enum {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                d.deserialize_str(EnumVisitor)
            }
        }

        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = Params;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("block header extra data")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: de::MapAccess<'de>,
            {
                /// Utility type to parse bytes from either hex or array notation.
                struct HexBytes(Vec<u8>);
                impl<'de> Deserialize<'de> for HexBytes {
                    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                        struct Visitor;
                        impl<'de> de::Visitor<'de> for Visitor {
                            type Value = HexBytes;

                            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                                f.write_str("bytes in either hex or array format")
                            }

                            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                                Ok(HexBytes(hex::decode_to_vec(v).map_err(E::custom)?))
                            }

                            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                                Ok(HexBytes(v.to_vec()))
                            }

                            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error> where
                                A: de::SeqAccess<'de>,
                            {
                                let mut ret = if let Some(l) = seq.size_hint() {
                                    Vec::with_capacity(l)
                                } else {
                                    Vec::new()
                                };

                                while let Some(e) = seq.next_element()? {
                                    ret.push(e);
                                }
                                Ok(HexBytes(ret))
                            }
                        }

                        d.deserialize_any(Visitor)
                    }
                }

                let mut signblockscript = None;
                let mut signblock_witness_limit = None;
                let mut elided_root = None;
                let mut fedpeg_program = None;
                let mut fedpegscript: Option<HexBytes> = None;
                let mut extension_space: Option<Vec<HexBytes>> = None;

                loop {
                    match map.next_key::<Enum>()? {
                        Some(Enum::Unknown) => {
                            map.next_value::<de::IgnoredAny>()?;
                        },
                        Some(Enum::SignblockScript) => {
                            signblockscript = Some(map.next_value()?);
                        },
                        Some(Enum::SignblockWitnessLimit) => {
                            signblock_witness_limit = Some(map.next_value()?);
                        },
                        Some(Enum::ElidedRoot) => {
                            elided_root = Some(map.next_value()?);
                        },
                        Some(Enum::FedpegProgram) => {
                            fedpeg_program = Some(map.next_value()?);
                        },
                        Some(Enum::FedpegScript) => {
                            fedpegscript = Some(map.next_value()?);
                        },
                        Some(Enum::ExtSpace) => {
                            extension_space = Some(map.next_value()?);
                        },
                        None => { break; }
                    }
                }

                match (
                    signblockscript,
                    signblock_witness_limit,
                    elided_root,
                    fedpeg_program,
                    fedpegscript,
                    extension_space,
                ) {
                    (
                        Some(signblockscript),
                        Some(signblock_witness_limit),
                        _,
                        Some(fedpeg_program),
                        Some(HexBytes(fedpegscript)),
                        Some(extension_space),
                    ) => Ok(Params::Full(FullParams {
                        signblockscript,
                        signblock_witness_limit,
                        fedpeg_program,
                        fedpegscript,
                        extension_space: extension_space.into_iter().map(|h| h.0).collect(),
                    })),
                    (
                        Some(signblockscript),
                        Some(signblock_witness_limit),
                        Some(elided_root),
                        _,
                        _,
                        _
                    ) => Ok(Params::Compact {
                        signblockscript,
                        signblock_witness_limit,
                        elided_root,
                    }),
                    // We should probably be stricter about errors here
                    _ => Ok(Params::Null),
                }
            }
        }

        static FIELDS: &[&str] = &[
            "signblockscript",
            "signblock_witness_limit",
            "fedpeg_program",
            "fedpegscript",
            "extension_space",
            "elided_root",
        ];
        d.deserialize_struct("Params", FIELDS, Visitor)
    }
}

#[cfg(feature = "serde")]
impl Serialize for Params {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match *self {
            Params::Null => {
                let st = s.serialize_struct("Params", 0)?;
                st.end()
            },
            Params::Compact {
                ref signblockscript,
                ref signblock_witness_limit,
                ref elided_root,
            } => {
                let mut st = s.serialize_struct("Params", 3)?;
                st.serialize_field("signblockscript", signblockscript)?;
                st.serialize_field("signblock_witness_limit", signblock_witness_limit)?;
                st.serialize_field("elided_root", elided_root)?;
                st.end()
            },
            Params::Full(ref full) => full.serde_serialize(s, "Params"),
        }
    }
}

/// Encoder for the [`Params`] type.
#[derive(Clone, Debug)]
pub struct ParamsEncoder<'e> {
    inner: ParamsEncoderInner<'e>,
    // The last chunk stays counted once finished, as `EncoderByteIter::len` expects.
    remaining: usize,
}

#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
enum ParamsEncoderInner<'e> {
    Null(encoding::ArrayEncoder<1>),
    Compact(encoding::Encoder4<
        encoding::ArrayEncoder<1>,
        crate::script::ScriptEncoder<'e>,
        encoding::ArrayEncoder<4>,
        encoding::ArrayRefEncoder<'e, 32>,
    >),
    Full(encoding::Encoder2<encoding::ArrayEncoder<1>, FullParamsEncoder<'e>>),
}

impl<'e> ParamsEncoder<'e> {
    fn new(inner: ParamsEncoderInner<'e>) -> Self {
        use encoding::ExactSizeEncoder as _;
        use ParamsEncoderInner as Inner;
        let remaining = match inner {
            Inner::Null(ref enc) => enc.len(),
            Inner::Compact(ref enc) => enc.len(),
            Inner::Full(ref enc) => enc.len(),
        };
        Self { inner, remaining }
    }
}

impl encoding::Encoder for ParamsEncoder<'_> {
    fn current_chunk(&self) -> &[u8] {
        use ParamsEncoderInner as Inner;
        match self.inner {
            Inner::Null(ref enc) => enc.current_chunk(),
            Inner::Compact(ref enc) => enc.current_chunk(),
            Inner::Full(ref enc) => enc.current_chunk(),
        }
    }

    fn advance(&mut self) -> encoding::EncoderStatus {
        use ParamsEncoderInner as Inner;
        let consumed = self.current_chunk().len();
        let status = match self.inner {
            Inner::Null(ref mut enc) => enc.advance(),
            Inner::Compact(ref mut enc) => enc.advance(),
            Inner::Full(ref mut enc) => enc.advance(),
        };
        if status.has_more() {
            self.remaining -= consumed;
        }
        status
    }
}

impl encoding::ExactSizeEncoder for ParamsEncoder<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.remaining
    }
}

impl encoding::Encode for Params {
    type Encoder<'e> = ParamsEncoder<'e>;

    fn encoder(&self) -> Self::Encoder<'_> {
        use ParamsEncoderInner as Inner;
        ParamsEncoder::new(match *self {
            Self::Null => Inner::Null(encoding::ArrayEncoder::without_length_prefix([0])),
            Self::Compact { ref signblockscript, signblock_witness_limit, ref elided_root } => {
                Inner::Compact(encoding::Encoder4::new(
                    encoding::ArrayEncoder::without_length_prefix([1]),
                    signblockscript.encoder(),
                    encoding::ArrayEncoder::without_length_prefix(
                        signblock_witness_limit.to_le_bytes(),
                    ),
                    encoding::ArrayRefEncoder::without_length_prefix(elided_root.as_byte_array()),
                ))
            }
            Self::Full(ref f) => Inner::Full(encoding::Encoder2::new(
                encoding::ArrayEncoder::without_length_prefix([2]),
                f.encoder(),
            )),
        })
    }
}

type CompactDecoder = encoding::Decoder3<
    crate::script::ScriptDecoder,
    encoding::ArrayDecoder<4>,
    encoding::ArrayDecoder<32>,
>;

decoder_state_machine! {
    /// Decoder for the [`Params`] type.
    pub struct ParamsDecoder(enum ParamsDecoderInner {
        Done(Params),
        Errored,
        DecodeType {
            decoder: encoding::ArrayDecoder<1>,
            => transition_decode_type(tag, ...) -> Result {
                match tag {
                    [0] => Ok(ParamsDecoderInner::Done(Params::Null)),
                    [1] => Ok(ParamsDecoderInner::Compact {
                        decoder: CompactDecoder::default(),
                    }),
                    [2] => Ok(ParamsDecoderInner::Full {
                        decoder: FullParamsDecoder::default(),
                    }),
                    [tag] => Err(ParamsDecoderErrorInner::InvalidType { tag }),
                }
            }
        },
        Compact {
            decoder: CompactDecoder,
            => transition_compact(output, ...) -> Result {
                let (signblockscript, limit, root) = output;
                Ok(ParamsDecoderInner::Done(Params::Compact {
                    signblockscript,
                    signblock_witness_limit: u32::from_le_bytes(limit),
                    elided_root: ElidedRoot::from_byte_array(root),
                }))
            }
        },
        Full {
            decoder: FullParamsDecoder,
            => transition_full(full, ...) -> Result {
                Ok(ParamsDecoderInner::Done(Params::Full(full)))
            }
        },
    });

    /// Decoder error for the [`Params`] type.
    #[derive(Clone, PartialEq, Eq, Debug)]
    pub struct ParamsDecoderError(enum ParamsDecoderErrorInner {
        [macro-inserted decoder variants]
        /// Encountered a serialize type tag other than 0, 1, or 2.
        InvalidType { tag: u8 },
    });
}

impl Default for ParamsDecoder {
    fn default() -> Self {
        Self(ParamsDecoderInner::DecodeType { decoder: encoding::ArrayDecoder::new() })
    }
}

impl fmt::Display for ParamsDecoderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use encoding::Decoder3Error as Dec3;
        use ParamsDecoderErrorInner as Inner;
        match self.0 {
            Inner::DecodeType(_) => f.write_str("failed to decode dynafed parameters type"),
            Inner::Compact(Dec3::First(_)) => {
                f.write_str("failed to decode compact dynafed signblockscript")
            }
            Inner::Compact(Dec3::Second(_)) => {
                f.write_str("failed to decode compact dynafed signblock_witness_limit")
            }
            Inner::Compact(Dec3::Third(_)) => {
                f.write_str("failed to decode compact dynafed elided_root")
            }
            Inner::Full(_) => f.write_str("failed to decode full dynafed parameters"),
            Inner::InvalidType { tag } => {
                write!(f, "invalid dynafed parameters serialize type 0x{:02x}", tag)
            }
        }
    }
}

impl std::error::Error for ParamsDecoderError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        use ParamsDecoderErrorInner as Inner;
        match self.0 {
            Inner::DecodeType(ref e) => Some(e),
            Inner::Compact(ref e) => e.source(),
            Inner::Full(ref e) => Some(e),
            Inner::InvalidType { .. } => None,
        }
    }
}

impl Encodable for Params {
    fn consensus_encode<S: io::Write>(&self, mut s: S) -> Result<usize, encode::Error> {
        Ok(match *self {
            Params::Null => Encodable::consensus_encode(&0u8, &mut s)?,
            Params::Compact {
                ref signblockscript,
                ref signblock_witness_limit,
                ref elided_root,
            } => {
                Encodable::consensus_encode(&1u8, &mut s)? +
                Encodable::consensus_encode(signblockscript, &mut s)? +
                Encodable::consensus_encode(signblock_witness_limit, &mut s)? +
                Encodable::consensus_encode(&elided_root.to_byte_array(), &mut s)?
            },
            Params::Full(ref f) => {
                Encodable::consensus_encode(&2u8, &mut s)? +
                Encodable::consensus_encode(f, &mut s)?
            },
        })
    }
}

impl Decodable for Params {
    fn consensus_decode<D: io::Read>(mut d: D) -> Result<Self, encode::Error> {
        let ser_type: u8 = Decodable::consensus_decode(&mut d)?;
        match ser_type {
            0 => Ok(Params::Null),
            1 => Ok(Params::Compact {
                signblockscript: Decodable::consensus_decode(&mut d)?,
                signblock_witness_limit: Decodable::consensus_decode(&mut d)?,
                elided_root: ElidedRoot::from_byte_array(Decodable::consensus_decode(&mut d)?),
            }),
            2 => Ok(Params::Full(Decodable::consensus_decode(&mut d)?)),
            _ => Err(encode::Error::ParseFailed(
                "bad serialize type for dynafed parameters"
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::{self, Write};

    use crate::{BlockHash, TxMerkleNode};

    use super::*;

    #[test]
    fn test_param_roots() {
        // Taken from the following Elements Core test:

        // CScript signblockscript(opcodetype(1));
        // uint32_t signblock_wl(2);
        // CScript fp_program(opcodetype(3));
        // CScript fp_script(opcodetype(4));
        // std::vector<std::vector<unsigned char>> ext{ {5, 6}, {7} };
        //
        // DynaFedParamEntry compact_entry = DynaFedParamEntry(signblockscript, signblock_wl);
        // BOOST_CHECK_EQUAL(
        //     compact_entry.CalculateRoot().GetHex(),
        //     "dff5f3793abc06a6d75e80fe3cfd47406f732fa4ec9305960ae2a229222a1ad5"
        // );
        //
        // DynaFedParamEntry full_entry =
        //     DynaFedParamEntry(signblockscript, signblock_wl, fp_program, fp_script, ext);
        // BOOST_CHECK_EQUAL(
        //     full_entry.CalculateRoot().GetHex(),
        //     "175be2087ba7cc0e33348bef493bd3e34f31f64bf9226e5881ab310dafa432ff"
        // );
        //
        // DynaFedParams params = DynaFedParams(compact_entry, full_entry);
        // BOOST_CHECK_EQUAL(
        //     params.CalculateRoot().GetHex(),
        //     "e56cf79487952dfa85fe6a85829600adc19714ba6ab1157fdff02b25ae60cee2"
        // );

        let signblockscript: Script = vec![1].into();
        let signblock_wl = 2;
        let fp_program: bitcoin::ScriptBuf = vec![3].into();
        let fp_script = vec![4];
        let ext = vec![vec![5, 6], vec![7]];

        let compact_entry = Params::Compact {
            signblockscript: signblockscript.clone(),
            signblock_witness_limit: signblock_wl,
            elided_root: ElidedRoot::from_byte_array([0; 32]),
        };
        assert_eq!(
            format!("{:x}", compact_entry.calculate_root()),
            "f98f149fd11da6fbe26d0ee53cadd28372fa9eed2cb7080f41da7ca311531777"
        );

        let full_entry = Params::Full(FullParams::new(
            signblockscript,
            signblock_wl,
            fp_program,
            fp_script,
            ext,
        ));
        assert_eq!(
            format!("{:x}", full_entry.calculate_root()),
            "8eb1b83cce69a3d8b0bfb7fbe77ae8f1d24b57a9cae047b8c0aba084ad878249"
        );

        let header = crate::block::BlockHeader{
            ext: crate::block::ExtData::Dynafed {
                current: compact_entry,
                proposed: full_entry,
                signblock_witness: vec![],
            },
            version: Default::default(),
            prev_blockhash: BlockHash::GENESIS_PREVIOUS_BLOCK_HASH,
            merkle_root: TxMerkleNode::from_byte_array([0; 32]),
            time: Default::default(),
            height: Default::default(),
        };
        assert_eq!(
            format!("{:x}", header.calculate_dynafed_params_root().unwrap()),
            "113160f76dc17fe367a2def79aefe06feeea9c795310c9e88aeedc23e145982e"
        );
    }

    fn to_debug_string<O: fmt::Debug>(o: &O) -> String {
        let mut s = String::new();
        write!(&mut s, "{:?}", o).unwrap();
        s
    }

    #[test]
    fn into_compact_test() {
        let full = FullParams {
            signblockscript: vec![0x01, 0x02].into(),
            signblock_witness_limit: 3,
            fedpeg_program: vec![0x04, 0x05].into(),
            fedpegscript: vec![0x06, 0x07],
            extension_space: vec![vec![0x08, 0x09], vec![0x0a]],
        };
        let extra_root = full.extra_root();
        let root = full.calculate_root();
        let params = Params::Full(full.clone());
        assert_eq!(params.full(), Some(&full));
        assert_eq!(params.clone().into_full(), Some(full.clone()));
        assert_eq!(params.calculate_root(), root);

        assert_eq!(
            to_debug_string(&params),
            "Full { signblockscript: 0102, signblock_witness_limit: 3, fedpeg_program: 0405, fedpegscript: 0607, extension_space: [0809, 0a] }",
        );

        let compact = params.into_compact().unwrap();
        assert_eq!(
            to_debug_string(&compact),
            "Compact { signblockscript: 0102, signblock_witness_limit: 3, elided_root: c3058c822b22a13bb7c47cf50d3f3c7817e7d9075ff55a7d16c85b9673e7e553 }",
        );
        assert_eq!(compact.calculate_root(), full.calculate_root());
        assert_eq!(compact.elided_root(), Some(&extra_root));
    }

    #[cfg(feature = "serde")]
    #[test]
    fn test_serde_roundtrip() {
        use serde_json;

        let full = Params::Full(FullParams {
            signblockscript: vec![0x01, 0x02].into(),
            signblock_witness_limit: 3,
            fedpeg_program: vec![0x04, 0x05].into(),
            fedpegscript: vec![0x06, 0x07],
            extension_space: vec![vec![0x08, 0x09], vec![0x0a]],
        });
        let encoded = serde_json::to_string(&full).unwrap();
        let decoded: Params = serde_json::from_str(&encoded).unwrap();
        assert_eq!(full, decoded);

        // test old encoded format
        let old_encoded = {
            let s1 = encoded.replace("\"0607\"", "[6,7]");
            assert_ne!(s1, encoded);
            let s2 = s1.replace("\"0809\",\"0a\"", "[8,9],[10]");
            assert_ne!(s2, s1);
            s2
        };
        assert_ne!(old_encoded, encoded);
        let decoded: Params = serde_json::from_str(&old_encoded).unwrap();
        assert_eq!(full, decoded);
    }

    fn assert_roundtrip_equiv<'e, T>(val: &'e T)
    where
        T: Encodable + Decodable + encoding::Encode + encoding::Decode + PartialEq + fmt::Debug,
        T::Encoder<'e>: encoding::ExactSizeEncoder,
        <<T as encoding::Decode>::Decoder as encoding::Decoder>::Error: fmt::Debug,
    {
        use crate::encoding::{Encoder as _, ExactSizeEncoder as _};

        let mut bytes = encoding::encode_to_vec(val);
        assert_eq!(bytes, encode::serialize(val));

        let mut enc = val.encoder();
        let mut streamed = Vec::new();
        loop {
            assert_eq!(enc.len(), bytes.len() - streamed.len());
            streamed.extend_from_slice(enc.current_chunk());
            if enc.advance().has_finished() {
                break;
            }
        }
        assert_eq!(streamed, bytes);

        let mut iter = encoding::EncoderByteIter::new(val.encoder());
        for (idx, byte) in bytes.iter().enumerate() {
            assert_eq!(iter.len(), bytes.len() - idx);
            assert_eq!(iter.next(), Some(*byte));
        }
        assert_eq!(iter.next(), None);
        assert_eq!(iter.len(), 0);

        assert_eq!(encoding::decode_from_slice::<T>(&bytes).unwrap(), *val);
        assert!(encoding::decode_from_slice::<T>(&bytes[..bytes.len() - 1]).is_err());

        bytes.push(0x00);
        assert!(encoding::decode_from_slice::<T>(&bytes).is_err());
        let mut reader = bytes.as_slice();
        assert_eq!(encoding::decode_from_read_unbuffered::<T, _>(&mut reader).unwrap(), *val);
        assert_eq!(reader, &[0x00]);
    }

    #[test]
    fn test_encoding_params_and_full_params() {
        let mut multi_ext: Vec<Vec<u8>> = (0u8..252).map(|i| vec![i]).collect();
        multi_ext.push(vec![0x77; 254]);

        for full in [
            FullParams::new(Script::new(), 0, bitcoin::ScriptBuf::new(), vec![], vec![]),
            FullParams::new(
                vec![0x01, 0x02].into(),
                u32::MAX,
                vec![0x04, 0x05].into(),
                vec![0x06, 0x07],
                vec![vec![0x08, 0x09], vec![], vec![0x0a]],
            ),
            FullParams::new(
                vec![0x42; 300].into(),
                0x1234_5678,
                vec![0x33; 260].into(),
                vec![0x55; 253],
                multi_ext,
            ),
        ] {
            assert_roundtrip_equiv(&full);
            assert_roundtrip_equiv(&Params::Full(full.clone()));
            assert_roundtrip_equiv(&full.into_compact());
        }

        assert_roundtrip_equiv(&Params::Null);
        assert!(encoding::decode_from_slice::<Params>(&[3]).is_err());
    }
}
