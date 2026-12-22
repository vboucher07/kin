//! The single error type of the wire layer.

use core::fmt;

/// Why a parse or serialise call failed.
///
/// Parsers never panic: any byte string that is not a valid encoding yields one of these.
/// Serialisers return [`Error::BufferTooSmall`] when the caller's buffer can't hold the
/// output; the buffer's contents are then unspecified (partially written).
///
/// For the node, every parse error on a received packet means "drop the packet silently".
/// [`Error::UnsupportedVersion`] and [`Error::UnsupportedType`] are kept separate so the node
/// can tell "a newer peer speaking something we don't know" (expected, ignore) from
/// "garbage" (maybe worth counting).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The input ended in the middle of a field (or a mandatory trailing field such as the
    /// AEAD tag or the announce signature is missing).
    UnexpectedEnd,
    /// The output buffer is too small for the encoding.
    BufferTooSmall,
    /// The type byte carries a protocol version this implementation doesn't speak
    /// (anything but `0`, including `3` = "extended version byte follows").
    UnsupportedVersion,
    /// The packet type is reserved (5 = routed envelope, 7 = unassigned).
    UnsupportedType,
    /// A reserved bit asks for a feature this implementation doesn't have (the hop byte's
    /// "area ID follows" flag, M4). Like an unknown type: drop silently.
    UnsupportedFeature,
    /// A packet-specific parser was given a packet of another type.
    WrongPacketType,
    /// A link ID length outside `1..=8` was passed in or found on the wire.
    InvalidLinkIdLen,
    /// A packet-number argument is out of range (length not `1..=4`, or a packet number that
    /// can't be encoded in 4 bytes relative to the largest acknowledged one).
    InvalidPacketNumber,
    /// A value exceeds the varint range (`2^62 - 1`) or a field's limit.
    ValueTooLarge,
    /// The bytes are structurally readable but their content is invalid (e.g. an ACK range
    /// below packet number 0, a duplicate transport parameter, trailing bytes after an
    /// announce signature, a too-short encrypted payload passed to a writer).
    Malformed,
    /// A frame type this implementation doesn't know. Frames carry no generic length, so the
    /// rest of the payload can't be skipped; the whole packet must be treated as invalid.
    UnknownFrame,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Error::UnexpectedEnd => "input ended unexpectedly",
            Error::BufferTooSmall => "output buffer too small",
            Error::UnsupportedVersion => "unsupported protocol version",
            Error::UnsupportedType => "unsupported (reserved) packet type",
            Error::UnsupportedFeature => "unsupported feature flag",
            Error::WrongPacketType => "wrong packet type for this parser",
            Error::InvalidLinkIdLen => "link ID length must be 1..=8",
            Error::InvalidPacketNumber => "packet number out of range",
            Error::ValueTooLarge => "value too large",
            Error::Malformed => "malformed encoding",
            Error::UnknownFrame => "unknown frame type",
        };
        f.write_str(s)
    }
}
