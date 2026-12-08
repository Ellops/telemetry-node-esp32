#![no_std]
#![forbid(unsafe_code)]

//! Zero-allocation `#![no_std]` codec for the **`TGW1`** binary telemetry wire protocol.
//!
//! Designed to match `Ellops/telemetry-gateway` byte-for-byte with big-endian network byte order
//! and CRC-16/CCITT-FALSE checksums.
//!
//! Message types `0x05..=0xFF` are intentionally reserved for future protocol extensions
//! (such as TLV dynamic sensor channels or downlink actuator commands).

use core::fmt;

pub const MAGIC: [u8; 2] = *b"TG";
pub const PROTOCOL_VERSION: u8 = 0x01;
pub const HEADER_LEN: usize = 23;
pub const CRC_LEN: usize = 2;
pub const MAX_PAYLOAD_LEN: usize = 1024;

pub const TELEMETRY_PAYLOAD_LEN: usize = 16;
pub const TELEMETRY_FRAME_LEN: usize = HEADER_LEN + TELEMETRY_PAYLOAD_LEN + CRC_LEN;
pub const HEARTBEAT_PAYLOAD_LEN: usize = 4;
pub const HEARTBEAT_FRAME_LEN: usize = HEADER_LEN + HEARTBEAT_PAYLOAD_LEN + CRC_LEN;
pub const ACK_PAYLOAD_LEN: usize = 5;
pub const ACK_FRAME_LEN: usize = HEADER_LEN + ACK_PAYLOAD_LEN + CRC_LEN;

pub const MSG_TYPE_TELEMETRY: u8 = 0x01;
pub const MSG_TYPE_HEARTBEAT: u8 = 0x02;
pub const MSG_TYPE_ACK: u8 = 0x03;
pub const MSG_TYPE_NACK: u8 = 0x04;
// Message types 0x05..=0xFF are reserved for future extensible payloads (e.g. TLV channels or downlink commands).

pub const FLAG_LOW_BATTERY: u8 = 0x01;
pub const FLAG_FAULT: u8 = 0x02;
pub const FLAG_CALIBRATED: u8 = 0x04;

const fn build_crc16_table() -> [u16; 256] {
    let mut table = [0u16; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = (i as u16) << 8;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC16_TABLE: [u16; 256] = build_crc16_table();

/// Computes CRC-16/CCITT-FALSE (`poly = 0x1021`, `init = 0xFFFF`) over `data`.
#[must_use]
pub fn crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        let idx = ((crc >> 8) ^ u16::from(byte)) as usize;
        crc = (crc << 8) ^ CRC16_TABLE[idx];
    }
    crc
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AckStatus {
    Ok = 0,
    BadCrc = 1,
    UnknownDevice = 2,
    Malformed = 3,
}

impl TryFrom<u8> for AckStatus {
    type Error = WireError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Ok),
            1 => Ok(Self::BadCrc),
            2 => Ok(Self::UnknownDevice),
            3 => Ok(Self::Malformed),
            other => Err(WireError::UnknownAckStatus(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    BufferTooSmall { required: usize, available: usize },
    UnsupportedVersion(u8),
    UnknownMessageType(u8),
    UnknownAckStatus(u8),
    PayloadTooLarge(usize),
    InvalidMagic,
    NonFiniteFloat,
    MalformedPayloadLength { expected: usize, actual: usize },
    UnexpectedTrailingBytes { expected: usize, actual: usize },
    CrcMismatch { expected: u16, actual: u16 },
    IncompleteFrame,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooSmall {
                required,
                available,
            } => write!(
                f,
                "buffer too small: required {required} bytes, available {available}"
            ),
            Self::UnsupportedVersion(v) => write!(f, "unsupported protocol version: {v:#04x}"),
            Self::UnknownMessageType(t) => write!(f, "unknown message type: {t:#04x}"),
            Self::UnknownAckStatus(s) => write!(f, "unknown ack status byte: {s:#04x}"),
            Self::PayloadTooLarge(len) => {
                write!(f, "payload length {len} exceeds maximum {MAX_PAYLOAD_LEN}")
            }
            Self::InvalidMagic => write!(f, "missing TG magic header"),
            Self::NonFiniteFloat => write!(f, "telemetry sample contains NaN or infinite float"),
            Self::MalformedPayloadLength { expected, actual } => {
                write!(f, "expected {expected}-byte payload, got {actual}")
            }
            Self::UnexpectedTrailingBytes { expected, actual } => {
                write!(
                    f,
                    "unexpected trailing bytes: expected {expected}, got {actual}"
                )
            }
            Self::CrcMismatch { expected, actual } => {
                write!(
                    f,
                    "CRC-16 mismatch: expected {expected:#06x}, got {actual:#06x}"
                )
            }
            Self::IncompleteFrame => write!(f, "incomplete binary frame"),
        }
    }
}

impl core::error::Error for WireError {}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TelemetrySample {
    pub temperature_c: f32,
    pub current_a: f32,
    pub vibration_g: f32,
    pub battery_mv: u16,
    pub rssi_dbm: i16,
}

impl TelemetrySample {
    pub const WIRE_LEN: usize = TELEMETRY_PAYLOAD_LEN;

    /// Encodes the 16-byte big-endian telemetry sample payload into `dst[..16]`.
    ///
    /// # Errors
    /// Returns [`WireError::BufferTooSmall`] if `dst.len() < 16`, or [`WireError::NonFiniteFloat`]
    /// if any floating-point reading is NaN or infinite.
    pub fn encode_into(&self, dst: &mut [u8]) -> Result<(), WireError> {
        if dst.len() < Self::WIRE_LEN {
            return Err(WireError::BufferTooSmall {
                required: Self::WIRE_LEN,
                available: dst.len(),
            });
        }
        if !self.temperature_c.is_finite()
            || !self.current_a.is_finite()
            || !self.vibration_g.is_finite()
        {
            return Err(WireError::NonFiniteFloat);
        }

        dst[0..4].copy_from_slice(&self.temperature_c.to_be_bytes());
        dst[4..8].copy_from_slice(&self.current_a.to_be_bytes());
        dst[8..12].copy_from_slice(&self.vibration_g.to_be_bytes());
        dst[12..14].copy_from_slice(&self.battery_mv.to_be_bytes());
        dst[14..16].copy_from_slice(&self.rssi_dbm.to_be_bytes());
        Ok(())
    }

    /// Decodes a 16-byte big-endian telemetry sample payload.
    ///
    /// # Errors
    /// Returns [`WireError::MalformedPayloadLength`] if `buf.len() != 16`, or
    /// [`WireError::NonFiniteFloat`] if any decoded float is NaN or infinite.
    pub fn decode_from(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() != Self::WIRE_LEN {
            return Err(WireError::MalformedPayloadLength {
                expected: Self::WIRE_LEN,
                actual: buf.len(),
            });
        }

        let temperature_c = f32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let current_a = f32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let vibration_g = f32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let battery_mv = u16::from_be_bytes([buf[12], buf[13]]);
        let rssi_dbm = i16::from_be_bytes([buf[14], buf[15]]);

        if !temperature_c.is_finite() || !current_a.is_finite() || !vibration_g.is_finite() {
            return Err(WireError::NonFiniteFloat);
        }

        Ok(Self {
            temperature_c,
            current_a,
            vibration_g,
            battery_mv,
            rssi_dbm,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum FramePayload {
    Telemetry(TelemetrySample),
    Heartbeat { uptime_secs: u32 },
    Ack { acked_seq: u32, status: AckStatus },
    Nack { acked_seq: u32, status: AckStatus },
}

impl FramePayload {
    #[must_use]
    pub const fn msg_type(&self) -> u8 {
        match self {
            Self::Telemetry(_) => MSG_TYPE_TELEMETRY,
            Self::Heartbeat { .. } => MSG_TYPE_HEARTBEAT,
            Self::Ack { .. } => MSG_TYPE_ACK,
            Self::Nack { .. } => MSG_TYPE_NACK,
        }
    }

    #[must_use]
    pub const fn wire_len(&self) -> usize {
        match self {
            Self::Telemetry(_) => TELEMETRY_PAYLOAD_LEN,
            Self::Heartbeat { .. } => HEARTBEAT_PAYLOAD_LEN,
            Self::Ack { .. } | Self::Nack { .. } => ACK_PAYLOAD_LEN,
        }
    }

    fn encode_into(&self, dst: &mut [u8]) -> Result<(), WireError> {
        let len = self.wire_len();
        if dst.len() < len {
            return Err(WireError::BufferTooSmall {
                required: len,
                available: dst.len(),
            });
        }

        match self {
            Self::Telemetry(sample) => sample.encode_into(dst),
            Self::Heartbeat { uptime_secs } => {
                dst[0..4].copy_from_slice(&uptime_secs.to_be_bytes());
                Ok(())
            }
            Self::Ack { acked_seq, status } | Self::Nack { acked_seq, status } => {
                dst[0..4].copy_from_slice(&acked_seq.to_be_bytes());
                dst[4] = *status as u8;
                Ok(())
            }
        }
    }

    fn decode_from(msg_type: u8, payload: &[u8]) -> Result<Self, WireError> {
        match msg_type {
            MSG_TYPE_TELEMETRY => Ok(Self::Telemetry(TelemetrySample::decode_from(payload)?)),
            MSG_TYPE_HEARTBEAT => {
                if payload.len() != HEARTBEAT_PAYLOAD_LEN {
                    return Err(WireError::MalformedPayloadLength {
                        expected: HEARTBEAT_PAYLOAD_LEN,
                        actual: payload.len(),
                    });
                }
                let uptime_secs =
                    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                Ok(Self::Heartbeat { uptime_secs })
            }
            MSG_TYPE_ACK | MSG_TYPE_NACK => {
                if payload.len() != ACK_PAYLOAD_LEN {
                    return Err(WireError::MalformedPayloadLength {
                        expected: ACK_PAYLOAD_LEN,
                        actual: payload.len(),
                    });
                }
                let acked_seq =
                    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                let status = AckStatus::try_from(payload[4])?;
                if msg_type == MSG_TYPE_ACK {
                    Ok(Self::Ack { acked_seq, status })
                } else {
                    Ok(Self::Nack { acked_seq, status })
                }
            }
            other => Err(WireError::UnknownMessageType(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Frame {
    pub version: u8,
    pub device_uid: u32,
    pub sequence: u32,
    pub timestamp_ms: u64,
    pub flags: u8,
    pub payload: FramePayload,
}

impl Frame {
    #[must_use]
    pub const fn telemetry(
        device_uid: u32,
        sequence: u32,
        timestamp_ms: u64,
        flags: u8,
        sample: TelemetrySample,
    ) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            device_uid,
            sequence,
            timestamp_ms,
            flags,
            payload: FramePayload::Telemetry(sample),
        }
    }

    #[must_use]
    pub const fn heartbeat(
        device_uid: u32,
        sequence: u32,
        timestamp_ms: u64,
        uptime_secs: u32,
    ) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            device_uid,
            sequence,
            timestamp_ms,
            flags: 0,
            payload: FramePayload::Heartbeat { uptime_secs },
        }
    }

    #[must_use]
    pub const fn ack(device_uid: u32, acked_seq: u32, status: AckStatus) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            device_uid,
            sequence: acked_seq,
            timestamp_ms: 0,
            flags: 0,
            payload: FramePayload::Ack { acked_seq, status },
        }
    }

    #[must_use]
    pub const fn nack(device_uid: u32, acked_seq: u32, status: AckStatus) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            device_uid,
            sequence: acked_seq,
            timestamp_ms: 0,
            flags: 0,
            payload: FramePayload::Nack { acked_seq, status },
        }
    }

    #[must_use]
    pub const fn wire_len(&self) -> usize {
        HEADER_LEN + self.payload.wire_len() + CRC_LEN
    }

    /// Serializes this frame into `dst` without heap allocation, returning the written byte count.
    ///
    /// # Errors
    /// Returns [`WireError`] if the protocol version is unsupported, payload exceeds
    /// [`MAX_PAYLOAD_LEN`], `dst` is too small, or the payload contains non-finite floats.
    pub fn encode_to_slice(&self, dst: &mut [u8]) -> Result<usize, WireError> {
        if self.version != PROTOCOL_VERSION {
            return Err(WireError::UnsupportedVersion(self.version));
        }

        let payload_len = self.payload.wire_len();
        if payload_len > MAX_PAYLOAD_LEN {
            return Err(WireError::PayloadTooLarge(payload_len));
        }

        let total_len = HEADER_LEN + payload_len + CRC_LEN;
        if dst.len() < total_len {
            return Err(WireError::BufferTooSmall {
                required: total_len,
                available: dst.len(),
            });
        }

        let payload_len_u16 =
            u16::try_from(payload_len).map_err(|_| WireError::PayloadTooLarge(payload_len))?;

        dst[0..2].copy_from_slice(&MAGIC);
        dst[2] = self.version;
        dst[3] = self.payload.msg_type();
        dst[4..8].copy_from_slice(&self.device_uid.to_be_bytes());
        dst[8..12].copy_from_slice(&self.sequence.to_be_bytes());
        dst[12..20].copy_from_slice(&self.timestamp_ms.to_be_bytes());
        dst[20] = self.flags;
        dst[21..23].copy_from_slice(&payload_len_u16.to_be_bytes());

        let crc_offset = HEADER_LEN + payload_len;
        self.payload.encode_into(&mut dst[HEADER_LEN..crc_offset])?;

        let crc = crc16_ccitt(&dst[2..crc_offset]);
        dst[crc_offset..total_len].copy_from_slice(&crc.to_be_bytes());
        Ok(total_len)
    }

    /// Decodes a complete `TGW1` frame slice and validates its header and CRC-16 checksum.
    ///
    /// # Errors
    /// Returns [`WireError`] if the slice is incomplete, malformed, has invalid magic/version, or
    /// fails CRC-16 verification.
    pub fn decode_slice(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < HEADER_LEN + CRC_LEN {
            return Err(WireError::IncompleteFrame);
        }
        if bytes[0..2] != MAGIC {
            return Err(WireError::InvalidMagic);
        }

        let version = bytes[2];
        if version != PROTOCOL_VERSION {
            return Err(WireError::UnsupportedVersion(version));
        }

        let msg_type = bytes[3];
        let device_uid = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let sequence = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let timestamp_ms = u64::from_be_bytes([
            bytes[12], bytes[13], bytes[14], bytes[15], bytes[16], bytes[17], bytes[18], bytes[19],
        ]);
        let flags = bytes[20];
        let payload_len = usize::from(u16::from_be_bytes([bytes[21], bytes[22]]));

        if payload_len > MAX_PAYLOAD_LEN {
            return Err(WireError::PayloadTooLarge(payload_len));
        }

        let expected_len = HEADER_LEN + payload_len + CRC_LEN;
        if bytes.len() < expected_len {
            return Err(WireError::IncompleteFrame);
        }
        if bytes.len() > expected_len {
            return Err(WireError::UnexpectedTrailingBytes {
                expected: expected_len,
                actual: bytes.len(),
            });
        }

        let crc_offset = HEADER_LEN + payload_len;
        let expected_crc = crc16_ccitt(&bytes[2..crc_offset]);
        let actual_crc = u16::from_be_bytes([bytes[crc_offset], bytes[crc_offset + 1]]);
        if expected_crc != actual_crc {
            return Err(WireError::CrcMismatch {
                expected: expected_crc,
                actual: actual_crc,
            });
        }

        let payload = FramePayload::decode_from(msg_type, &bytes[HEADER_LEN..crc_offset])?;
        Ok(Self {
            version,
            device_uid,
            sequence,
            timestamp_ms,
            flags,
            payload,
        })
    }
}

/// Zero-allocation streaming `TGW1` frame decoder for TCP sockets and UART links.
///
/// Automatically discards leading noise until the `0x54 0x47` (`"TG"`) magic header, handles
/// fragmented reads, and preserves coalesced trailing bytes for subsequent frames.
#[derive(Debug, Clone)]
pub struct StreamFramer<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> Default for StreamFramer<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> StreamFramer<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub const fn spare_capacity(&self) -> usize {
        N - self.len
    }

    pub fn clear(&mut self) {
        self.len = 0;
    }

    /// Appends as many bytes from `data` as fit into the internal buffer, returning how many were copied.
    pub fn push(&mut self, data: &[u8]) -> usize {
        let count = data.len().min(self.spare_capacity());
        if count > 0 {
            self.buf[self.len..self.len + count].copy_from_slice(&data[..count]);
            self.len += count;
        }
        count
    }

    /// Appends a single byte into the internal buffer.
    ///
    /// # Errors
    /// Returns [`WireError::BufferTooSmall`] if the buffer is already full.
    pub fn push_byte(&mut self, byte: u8) -> Result<(), WireError> {
        if self.len >= N {
            return Err(WireError::BufferTooSmall {
                required: self.len + 1,
                available: N,
            });
        }
        self.buf[self.len] = byte;
        self.len += 1;
        Ok(())
    }

    fn consume(&mut self, count: usize) {
        if count == 0 {
            return;
        }
        if count >= self.len {
            self.len = 0;
        } else {
            self.buf.copy_within(count..self.len, 0);
            self.len -= count;
        }
    }

    /// Attempts to decode the next complete frame from the internal buffer.
    pub fn next_frame(&mut self) -> Option<Result<Frame, WireError>> {
        if self.len < MAGIC.len() {
            return None;
        }

        if let Some(pos) = self.buf[..self.len].windows(2).position(|w| w == MAGIC) {
            self.consume(pos);
        } else {
            let keep_last = usize::from(self.buf[self.len - 1] == MAGIC[0]);
            if keep_last == 1 {
                self.buf[0] = MAGIC[0];
            }
            self.len = keep_last;
            return None;
        }

        if self.len < HEADER_LEN {
            return None;
        }

        let version = self.buf[2];
        if version != PROTOCOL_VERSION {
            self.consume(MAGIC.len());
            return Some(Err(WireError::UnsupportedVersion(version)));
        }

        let payload_len = usize::from(u16::from_be_bytes([self.buf[21], self.buf[22]]));
        if payload_len > MAX_PAYLOAD_LEN {
            self.consume(MAGIC.len());
            return Some(Err(WireError::PayloadTooLarge(payload_len)));
        }

        let total_len = HEADER_LEN + payload_len + CRC_LEN;
        if total_len > N {
            self.consume(MAGIC.len());
            return Some(Err(WireError::BufferTooSmall {
                required: total_len,
                available: N,
            }));
        }

        if self.len < total_len {
            return None;
        }

        let decoded = Frame::decode_slice(&self.buf[..total_len]);
        self.consume(total_len);
        Some(decoded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_frame() -> Frame {
        Frame::telemetry(
            0x3200_0001,
            1,
            1_733_580_000_000,
            FLAG_CALIBRATED,
            TelemetrySample {
                temperature_c: 42.5,
                current_a: 3.25,
                vibration_g: 0.35,
                battery_mv: 3720,
                rssi_dbm: -58,
            },
        )
    }

    #[test]
    fn crc16_matches_standard_vector() {
        assert_eq!(crc16_ccitt(b"123456789"), 0x29B1);
    }

    #[test]
    fn matches_telemetry_gateway_sample_vector() {
        let frame = sample_frame();
        let mut buf = [0u8; TELEMETRY_FRAME_LEN];
        let written = frame.encode_to_slice(&mut buf).expect("encode sample");
        assert_eq!(written, 41);
        assert_eq!(&buf[0..2], b"TG");
        assert_eq!(buf[2], PROTOCOL_VERSION);
        assert_eq!(buf[3], MSG_TYPE_TELEMETRY);
        assert_eq!(&buf[4..8], &0x3200_0001u32.to_be_bytes());
        assert_eq!(&buf[8..12], &1u32.to_be_bytes());
        assert_eq!(&buf[12..20], &1_733_580_000_000u64.to_be_bytes());
        assert_eq!(buf[20], FLAG_CALIBRATED);
        assert_eq!(&buf[21..23], &16u16.to_be_bytes());
        assert_eq!(&buf[23..27], &42.5f32.to_be_bytes());
        assert_eq!(&buf[27..31], &3.25f32.to_be_bytes());
        assert_eq!(&buf[31..35], &0.35f32.to_be_bytes());
        assert_eq!(&buf[35..37], &3720u16.to_be_bytes());
        assert_eq!(&buf[37..39], &(-58i16).to_be_bytes());

        let decoded = Frame::decode_slice(&buf).expect("decode sample");
        assert_eq!(decoded, frame);
    }

    #[test]
    fn round_trip_all_frame_types() {
        let frames = [
            sample_frame(),
            Frame::heartbeat(0x1020_3040, 7, 1_733_580_001_000, 3600),
            Frame::ack(0x1020_3040, 7, AckStatus::Ok),
            Frame::nack(0x1020_3040, 8, AckStatus::BadCrc),
        ];

        for frame in frames {
            let mut buf = [0u8; 64];
            let len = frame.encode_to_slice(&mut buf).expect("encode frame");
            assert_eq!(len, frame.wire_len());
            let decoded = Frame::decode_slice(&buf[..len]).expect("decode frame");
            assert_eq!(decoded, frame);
        }
    }

    #[test]
    fn detects_bit_flip_crc_mismatch() {
        let mut buf = [0u8; TELEMETRY_FRAME_LEN];
        sample_frame().encode_to_slice(&mut buf).expect("encode");
        buf[25] ^= 0x01;

        let err = Frame::decode_slice(&buf).expect_err("bit flip must fail CRC");
        assert!(matches!(err, WireError::CrcMismatch { .. }));
    }

    #[test]
    fn rejects_non_finite_floats() {
        let frame = Frame::telemetry(
            1,
            1,
            0,
            0,
            TelemetrySample {
                temperature_c: f32::NAN,
                current_a: 1.0,
                vibration_g: 0.1,
                battery_mv: 3300,
                rssi_dbm: -60,
            },
        );
        let mut buf = [0u8; TELEMETRY_FRAME_LEN];
        let err = frame
            .encode_to_slice(&mut buf)
            .expect_err("NaN float must fail");
        assert_eq!(err, WireError::NonFiniteFloat);
    }

    #[test]
    fn stream_framer_resyncs_past_leading_noise() {
        let frame = sample_frame();
        let mut encoded = [0u8; TELEMETRY_FRAME_LEN];
        frame.encode_to_slice(&mut encoded).expect("encode");

        let mut framer = StreamFramer::<128>::new();
        assert_eq!(framer.push(b"\x00\xffT\x12noise"), 9);
        assert!(framer.next_frame().is_none());
        assert_eq!(framer.push(&encoded), TELEMETRY_FRAME_LEN);

        let decoded = framer
            .next_frame()
            .expect("frame present")
            .expect("resync decode");
        assert_eq!(decoded, frame);
        assert!(framer.is_empty());
    }

    #[test]
    fn stream_framer_handles_byte_by_byte_and_coalesced_frames() {
        let f1 = sample_frame();
        let f2 = Frame::ack(0x3200_0001, 1, AckStatus::Ok);

        let mut b1 = [0u8; TELEMETRY_FRAME_LEN];
        let mut b2 = [0u8; ACK_FRAME_LEN];
        f1.encode_to_slice(&mut b1).expect("encode f1");
        f2.encode_to_slice(&mut b2).expect("encode f2");

        let mut framer = StreamFramer::<128>::new();
        let mut decoded = [None, None];
        let mut idx = 0usize;

        for &byte in b1.iter().chain(b2.iter()) {
            framer.push_byte(byte).expect("push byte");
            if let Some(res) = framer.next_frame() {
                decoded[idx] = Some(res.expect("incremental decode"));
                idx += 1;
            }
        }

        assert_eq!(idx, 2);
        assert_eq!(decoded[0], Some(f1));
        assert_eq!(decoded[1], Some(f2));
        assert!(framer.is_empty());
    }

    #[test]
    fn rejects_buffer_too_small() {
        let mut small = [0u8; TELEMETRY_FRAME_LEN - 1];
        let err = sample_frame()
            .encode_to_slice(&mut small)
            .expect_err("small buffer must fail");
        assert_eq!(
            err,
            WireError::BufferTooSmall {
                required: TELEMETRY_FRAME_LEN,
                available: TELEMETRY_FRAME_LEN - 1,
            }
        );
    }
}
