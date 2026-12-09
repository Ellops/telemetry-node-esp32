#![no_std]
#![forbid(unsafe_code)]

//! Zero-allocation `#![no_std]` codec for the **`TGW1`** v1 + v2 binary telemetry wire protocol.
//!
//! Designed to match `Ellops/telemetry-gateway` and `Ellops/tgw-control-ota` byte-for-byte with
//! big-endian network byte order and CRC-16/CCITT-FALSE checksums.
//!
//! Includes v1 (`0x01..=0x04`) and v2 extensions:
//! - `0x05` `TlvTelemetry` (dynamic sensor/actuator channels)
//! - `0x06` `Command` (HMAC-SHA256 + monotonic-nonce authenticated downlink commands)
//! - `0x07` `OtaOffer`, `0x08` `OtaChunk`, `0x09` `OtaStatus` (Ed25519 A/B OTA)

pub mod crypto;

use core::fmt;

use crypto::{ct_eq_32, hmac_sha256};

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

pub const COMMAND_PAYLOAD_LEN: usize = 42;
pub const COMMAND_FRAME_LEN: usize = HEADER_LEN + COMMAND_PAYLOAD_LEN + CRC_LEN;
pub const OTA_OFFER_PAYLOAD_LEN: usize = 112;
pub const OTA_OFFER_FRAME_LEN: usize = HEADER_LEN + OTA_OFFER_PAYLOAD_LEN + CRC_LEN;
pub const OTA_STATUS_PAYLOAD_LEN: usize = 10;
pub const OTA_STATUS_FRAME_LEN: usize = HEADER_LEN + OTA_STATUS_PAYLOAD_LEN + CRC_LEN;
pub const OTA_CHUNK_HEADER_LEN: usize = 8;
pub const MAX_OTA_CHUNK_DATA: usize = 256;
pub const MAX_TLV_ENTRIES: usize = 8;

pub const MSG_TYPE_TELEMETRY: u8 = 0x01;
pub const MSG_TYPE_HEARTBEAT: u8 = 0x02;
pub const MSG_TYPE_ACK: u8 = 0x03;
pub const MSG_TYPE_NACK: u8 = 0x04;
pub const MSG_TYPE_TLV_TELEMETRY: u8 = 0x05;
pub const MSG_TYPE_COMMAND: u8 = 0x06;
pub const MSG_TYPE_OTA_OFFER: u8 = 0x07;
pub const MSG_TYPE_OTA_CHUNK: u8 = 0x08;
pub const MSG_TYPE_OTA_STATUS: u8 = 0x09;

pub const FLAG_LOW_BATTERY: u8 = 0x01;
pub const FLAG_FAULT: u8 = 0x02;
pub const FLAG_CALIBRATED: u8 = 0x04;

pub const OTA_FLAG_REQUIRE_CONFIRM: u32 = 0x01;
pub const OTA_SIGNATURE_DOMAIN: &[u8] = b"TGW-OTA-V1";
pub const DEFAULT_COMMAND_PSK: &[u8; 32] = b"tgw2-dev-psk-change-in-prod-0001";

pub const CH_TEMPERATURE_C: u8 = 0x01;
pub const CH_CURRENT_A: u8 = 0x02;
pub const CH_VIBRATION_G: u8 = 0x03;
pub const CH_BATTERY_MV: u8 = 0x04;
pub const CH_RSSI_DBM: u8 = 0x05;
pub const CH_RELAY_0: u8 = 0x10;
pub const CH_RELAY_1: u8 = 0x11;
pub const CH_POWER_WATTS: u8 = 0x12;
pub const CH_ENERGY_KWH: u8 = 0x13;
pub const CH_MOTION: u8 = 0x14;
pub const CH_LUX: u8 = 0x15;
pub const CH_SETPOINT_C: u8 = 0x16;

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
    UnknownValueType(u8),
    UnknownOpcode(u8),
    UnknownOtaState(u8),
    UnknownOtaError(u8),
    PayloadTooLarge(usize),
    InvalidMagic,
    NonFiniteFloat,
    MalformedPayloadLength { expected: usize, actual: usize },
    UnexpectedTrailingBytes { expected: usize, actual: usize },
    CrcMismatch { expected: u16, actual: u16 },
    IncompleteFrame,
    TooManyTlvEntries(usize),
    InvalidBoolByte(u8),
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
            Self::UnknownValueType(t) => write!(f, "unknown TLV value type: {t:#04x}"),
            Self::UnknownOpcode(o) => write!(f, "unknown command opcode: {o:#04x}"),
            Self::UnknownOtaState(s) => write!(f, "unknown OTA state: {s:#04x}"),
            Self::UnknownOtaError(e) => write!(f, "unknown OTA error code: {e:#04x}"),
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
            Self::TooManyTlvEntries(n) => {
                write!(f, "TLV entry count {n} exceeds max {MAX_TLV_ENTRIES}")
            }
            Self::InvalidBoolByte(b) => write!(f, "invalid TLV bool byte {b:#04x}"),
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
pub enum TlvValue {
    Bool(bool),
    I16(i16),
    U16(u16),
    I32(i32),
    F32(f32),
}

impl TlvValue {
    #[must_use]
    pub const fn type_id(&self) -> u8 {
        match self {
            Self::Bool(_) => 0x01,
            Self::I16(_) => 0x02,
            Self::U16(_) => 0x03,
            Self::I32(_) => 0x04,
            Self::F32(_) => 0x05,
        }
    }

    #[must_use]
    pub const fn value_len(&self) -> usize {
        match self {
            Self::Bool(_) => 1,
            Self::I16(_) | Self::U16(_) => 2,
            Self::I32(_) | Self::F32(_) => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TlvEntry {
    pub channel_id: u8,
    pub value: TlvValue,
}

impl TlvEntry {
    #[must_use]
    pub const fn new(channel_id: u8, value: TlvValue) -> Self {
        Self { channel_id, value }
    }

    #[must_use]
    pub const fn wire_len(&self) -> usize {
        2 + self.value.value_len()
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TlvList<const N: usize = MAX_TLV_ENTRIES> {
    entries: [TlvEntry; N],
    len: usize,
}

impl<const N: usize> Default for TlvList<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> TlvList<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [TlvEntry {
                channel_id: 0,
                value: TlvValue::Bool(false),
            }; N],
            len: 0,
        }
    }

    pub fn push(&mut self, entry: TlvEntry) -> Result<(), WireError> {
        if self.len >= N {
            return Err(WireError::TooManyTlvEntries(self.len + 1));
        }
        self.entries[self.len] = entry;
        self.len += 1;
        Ok(())
    }

    #[must_use]
    pub fn as_slice(&self) -> &[TlvEntry] {
        &self.entries[..self.len]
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
    pub fn wire_len(&self) -> usize {
        let mut total = 1usize;
        for entry in self.as_slice() {
            total += entry.wire_len();
        }
        total
    }

    pub fn encode_into(&self, dst: &mut [u8]) -> Result<usize, WireError> {
        if self.len == 0 || self.len > N {
            return Err(WireError::TooManyTlvEntries(self.len));
        }
        let needed = self.wire_len();
        if dst.len() < needed {
            return Err(WireError::BufferTooSmall {
                required: needed,
                available: dst.len(),
            });
        }
        dst[0] = u8::try_from(self.len).map_err(|_| WireError::TooManyTlvEntries(self.len))?;
        let mut offset = 1usize;
        for entry in self.as_slice() {
            dst[offset] = entry.channel_id;
            dst[offset + 1] = entry.value.type_id();
            offset += 2;
            match entry.value {
                TlvValue::Bool(b) => {
                    dst[offset] = u8::from(b);
                    offset += 1;
                }
                TlvValue::I16(v) => {
                    dst[offset..offset + 2].copy_from_slice(&v.to_be_bytes());
                    offset += 2;
                }
                TlvValue::U16(v) => {
                    dst[offset..offset + 2].copy_from_slice(&v.to_be_bytes());
                    offset += 2;
                }
                TlvValue::I32(v) => {
                    dst[offset..offset + 4].copy_from_slice(&v.to_be_bytes());
                    offset += 4;
                }
                TlvValue::F32(v) => {
                    if !v.is_finite() {
                        return Err(WireError::NonFiniteFloat);
                    }
                    dst[offset..offset + 4].copy_from_slice(&v.to_be_bytes());
                    offset += 4;
                }
            }
        }
        Ok(offset)
    }

    pub fn decode_from(buf: &[u8]) -> Result<Self, WireError> {
        if buf.is_empty() {
            return Err(WireError::MalformedPayloadLength {
                expected: 1,
                actual: 0,
            });
        }
        let count = usize::from(buf[0]);
        if count == 0 {
            return Err(WireError::MalformedPayloadLength {
                expected: 4,
                actual: buf.len(),
            });
        }
        if count > N {
            return Err(WireError::TooManyTlvEntries(count));
        }

        let mut list = Self::new();
        let mut offset = 1usize;
        for _ in 0..count {
            if offset + 2 > buf.len() {
                return Err(WireError::IncompleteFrame);
            }
            let channel_id = buf[offset];
            let value_type = buf[offset + 1];
            offset += 2;

            let value = match value_type {
                0x01 => {
                    if offset + 1 > buf.len() {
                        return Err(WireError::IncompleteFrame);
                    }
                    let b = match buf[offset] {
                        0 => false,
                        1 => true,
                        other => return Err(WireError::InvalidBoolByte(other)),
                    };
                    offset += 1;
                    TlvValue::Bool(b)
                }
                0x02 => {
                    if offset + 2 > buf.len() {
                        return Err(WireError::IncompleteFrame);
                    }
                    let v = i16::from_be_bytes([buf[offset], buf[offset + 1]]);
                    offset += 2;
                    TlvValue::I16(v)
                }
                0x03 => {
                    if offset + 2 > buf.len() {
                        return Err(WireError::IncompleteFrame);
                    }
                    let v = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
                    offset += 2;
                    TlvValue::U16(v)
                }
                0x04 => {
                    if offset + 4 > buf.len() {
                        return Err(WireError::IncompleteFrame);
                    }
                    let v = i32::from_be_bytes([
                        buf[offset],
                        buf[offset + 1],
                        buf[offset + 2],
                        buf[offset + 3],
                    ]);
                    offset += 4;
                    TlvValue::I32(v)
                }
                0x05 => {
                    if offset + 4 > buf.len() {
                        return Err(WireError::IncompleteFrame);
                    }
                    let v = f32::from_be_bytes([
                        buf[offset],
                        buf[offset + 1],
                        buf[offset + 2],
                        buf[offset + 3],
                    ]);
                    if !v.is_finite() {
                        return Err(WireError::NonFiniteFloat);
                    }
                    offset += 4;
                    TlvValue::F32(v)
                }
                other => return Err(WireError::UnknownValueType(other)),
            };
            list.push(TlvEntry::new(channel_id, value))?;
        }

        if offset != buf.len() {
            return Err(WireError::UnexpectedTrailingBytes {
                expected: offset,
                actual: buf.len(),
            });
        }
        Ok(list)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CommandOpcode {
    SetRelay = 1,
    SetPwm = 2,
    SetSetpoint = 3,
    Reboot = 4,
    ConfirmBoot = 5,
}

impl TryFrom<u8> for CommandOpcode {
    type Error = WireError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::SetRelay),
            2 => Ok(Self::SetPwm),
            3 => Ok(Self::SetSetpoint),
            4 => Ok(Self::Reboot),
            5 => Ok(Self::ConfirmBoot),
            other => Err(WireError::UnknownOpcode(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandPayload {
    pub cmd_nonce: u32,
    pub opcode: CommandOpcode,
    pub target: u8,
    pub param_i32: i32,
    pub hmac_tag: [u8; 32],
}

impl CommandPayload {
    pub const WIRE_LEN: usize = COMMAND_PAYLOAD_LEN;

    #[must_use]
    pub fn signed_bytes(
        device_uid: u32,
        cmd_nonce: u32,
        opcode: CommandOpcode,
        target: u8,
        param_i32: i32,
    ) -> [u8; 14] {
        let mut msg = [0u8; 14];
        msg[0..4].copy_from_slice(&device_uid.to_be_bytes());
        msg[4..8].copy_from_slice(&cmd_nonce.to_be_bytes());
        msg[8] = opcode as u8;
        msg[9] = target;
        msg[10..14].copy_from_slice(&param_i32.to_be_bytes());
        msg
    }

    #[must_use]
    pub fn new_signed(
        device_uid: u32,
        cmd_nonce: u32,
        opcode: CommandOpcode,
        target: u8,
        param_i32: i32,
        psk: &[u8],
    ) -> Self {
        let msg = Self::signed_bytes(device_uid, cmd_nonce, opcode, target, param_i32);
        let hmac_tag = hmac_sha256(psk, &msg);
        Self {
            cmd_nonce,
            opcode,
            target,
            param_i32,
            hmac_tag,
        }
    }

    #[must_use]
    pub fn verify_hmac(&self, device_uid: u32, psk: &[u8]) -> bool {
        let msg = Self::signed_bytes(
            device_uid,
            self.cmd_nonce,
            self.opcode,
            self.target,
            self.param_i32,
        );
        let expected = hmac_sha256(psk, &msg);
        ct_eq_32(&expected, &self.hmac_tag)
    }

    pub fn encode_into(&self, dst: &mut [u8]) -> Result<(), WireError> {
        if dst.len() < Self::WIRE_LEN {
            return Err(WireError::BufferTooSmall {
                required: Self::WIRE_LEN,
                available: dst.len(),
            });
        }
        dst[0..4].copy_from_slice(&self.cmd_nonce.to_be_bytes());
        dst[4] = self.opcode as u8;
        dst[5] = self.target;
        dst[6..10].copy_from_slice(&self.param_i32.to_be_bytes());
        dst[10..42].copy_from_slice(&self.hmac_tag);
        Ok(())
    }

    pub fn decode_from(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() != Self::WIRE_LEN {
            return Err(WireError::MalformedPayloadLength {
                expected: Self::WIRE_LEN,
                actual: buf.len(),
            });
        }
        let cmd_nonce = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let opcode = CommandOpcode::try_from(buf[4])?;
        let target = buf[5];
        let param_i32 = i32::from_be_bytes([buf[6], buf[7], buf[8], buf[9]]);
        let mut hmac_tag = [0u8; 32];
        hmac_tag.copy_from_slice(&buf[10..42]);
        Ok(Self {
            cmd_nonce,
            opcode,
            target,
            param_i32,
            hmac_tag,
        })
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct CommandGuard {
    last_nonce: u32,
}

impl CommandGuard {
    #[must_use]
    pub const fn new() -> Self {
        Self { last_nonce: 0 }
    }

    #[must_use]
    pub const fn last_nonce(&self) -> u32 {
        self.last_nonce
    }

    pub fn verify_and_accept(&mut self, device_uid: u32, cmd: &CommandPayload, psk: &[u8]) -> bool {
        if cmd.cmd_nonce <= self.last_nonce {
            return false;
        }
        if !cmd.verify_hmac(device_uid, psk) {
            return false;
        }
        self.last_nonce = cmd.cmd_nonce;
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtaOfferPayload {
    pub version_code: u32,
    pub image_size: u32,
    pub chunk_size: u16,
    pub hw_rev: u16,
    pub flags: u32,
    pub sha256: [u8; 32],
    pub ed25519_sig: [u8; 64],
}

impl OtaOfferPayload {
    pub const WIRE_LEN: usize = OTA_OFFER_PAYLOAD_LEN;

    pub fn encode_into(&self, dst: &mut [u8]) -> Result<(), WireError> {
        if dst.len() < Self::WIRE_LEN {
            return Err(WireError::BufferTooSmall {
                required: Self::WIRE_LEN,
                available: dst.len(),
            });
        }
        dst[0..4].copy_from_slice(&self.version_code.to_be_bytes());
        dst[4..8].copy_from_slice(&self.image_size.to_be_bytes());
        dst[8..10].copy_from_slice(&self.chunk_size.to_be_bytes());
        dst[10..12].copy_from_slice(&self.hw_rev.to_be_bytes());
        dst[12..16].copy_from_slice(&self.flags.to_be_bytes());
        dst[16..48].copy_from_slice(&self.sha256);
        dst[48..112].copy_from_slice(&self.ed25519_sig);
        Ok(())
    }

    pub fn decode_from(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() != Self::WIRE_LEN {
            return Err(WireError::MalformedPayloadLength {
                expected: Self::WIRE_LEN,
                actual: buf.len(),
            });
        }
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&buf[16..48]);
        let mut ed25519_sig = [0u8; 64];
        ed25519_sig.copy_from_slice(&buf[48..112]);
        Ok(Self {
            version_code: u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
            image_size: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
            chunk_size: u16::from_be_bytes([buf[8], buf[9]]),
            hw_rev: u16::from_be_bytes([buf[10], buf[11]]),
            flags: u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]),
            sha256,
            ed25519_sig,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtaChunkPayload {
    pub version_code: u32,
    pub offset: u32,
    pub len: u16,
    pub data: [u8; MAX_OTA_CHUNK_DATA],
}

impl OtaChunkPayload {
    pub fn from_slice(version_code: u32, offset: u32, slice: &[u8]) -> Result<Self, WireError> {
        if slice.is_empty() || slice.len() > MAX_OTA_CHUNK_DATA {
            return Err(WireError::PayloadTooLarge(
                OTA_CHUNK_HEADER_LEN + slice.len(),
            ));
        }
        let mut data = [0u8; MAX_OTA_CHUNK_DATA];
        data[..slice.len()].copy_from_slice(slice);
        Ok(Self {
            version_code,
            offset,
            len: u16::try_from(slice.len()).map_err(|_| WireError::PayloadTooLarge(slice.len()))?,
            data,
        })
    }

    #[must_use]
    pub fn data_slice(&self) -> &[u8] {
        &self.data[..usize::from(self.len)]
    }

    #[must_use]
    pub const fn wire_len(&self) -> usize {
        OTA_CHUNK_HEADER_LEN + self.len as usize
    }

    pub fn encode_into(&self, dst: &mut [u8]) -> Result<(), WireError> {
        let total = self.wire_len();
        if dst.len() < total {
            return Err(WireError::BufferTooSmall {
                required: total,
                available: dst.len(),
            });
        }
        dst[0..4].copy_from_slice(&self.version_code.to_be_bytes());
        dst[4..8].copy_from_slice(&self.offset.to_be_bytes());
        dst[8..total].copy_from_slice(self.data_slice());
        Ok(())
    }

    pub fn decode_from(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() <= OTA_CHUNK_HEADER_LEN {
            return Err(WireError::MalformedPayloadLength {
                expected: OTA_CHUNK_HEADER_LEN + 1,
                actual: buf.len(),
            });
        }
        let data_len = buf.len() - OTA_CHUNK_HEADER_LEN;
        if data_len > MAX_OTA_CHUNK_DATA {
            return Err(WireError::PayloadTooLarge(buf.len()));
        }
        let version_code = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let offset = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        Self::from_slice(version_code, offset, &buf[8..])
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum OtaState {
    Idle = 0,
    Downloading = 1,
    VerifiedPendingReboot = 2,
    PendingTrial = 3,
    Confirmed = 4,
    RolledBack = 5,
    Rejected = 6,
}

impl TryFrom<u8> for OtaState {
    type Error = WireError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Idle),
            1 => Ok(Self::Downloading),
            2 => Ok(Self::VerifiedPendingReboot),
            3 => Ok(Self::PendingTrial),
            4 => Ok(Self::Confirmed),
            5 => Ok(Self::RolledBack),
            6 => Ok(Self::Rejected),
            other => Err(WireError::UnknownOtaState(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum OtaErrorCode {
    None = 0,
    BadSignature = 1,
    RollbackBlocked = 2,
    HardwareMismatch = 3,
    ImageTooLarge = 4,
    BadOffset = 5,
    HashMismatch = 6,
    FlashError = 7,
    WatchdogRollback = 8,
}

impl TryFrom<u8> for OtaErrorCode {
    type Error = WireError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::None),
            1 => Ok(Self::BadSignature),
            2 => Ok(Self::RollbackBlocked),
            3 => Ok(Self::HardwareMismatch),
            4 => Ok(Self::ImageTooLarge),
            5 => Ok(Self::BadOffset),
            6 => Ok(Self::HashMismatch),
            7 => Ok(Self::FlashError),
            8 => Ok(Self::WatchdogRollback),
            other => Err(WireError::UnknownOtaError(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtaStatusPayload {
    pub version_code: u32,
    pub state: OtaState,
    pub error_code: OtaErrorCode,
    pub bytes_received: u32,
}

impl OtaStatusPayload {
    pub const WIRE_LEN: usize = OTA_STATUS_PAYLOAD_LEN;

    pub fn encode_into(&self, dst: &mut [u8]) -> Result<(), WireError> {
        if dst.len() < Self::WIRE_LEN {
            return Err(WireError::BufferTooSmall {
                required: Self::WIRE_LEN,
                available: dst.len(),
            });
        }
        dst[0..4].copy_from_slice(&self.version_code.to_be_bytes());
        dst[4] = self.state as u8;
        dst[5] = self.error_code as u8;
        dst[6..10].copy_from_slice(&self.bytes_received.to_be_bytes());
        Ok(())
    }

    pub fn decode_from(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() != Self::WIRE_LEN {
            return Err(WireError::MalformedPayloadLength {
                expected: Self::WIRE_LEN,
                actual: buf.len(),
            });
        }
        Ok(Self {
            version_code: u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
            state: OtaState::try_from(buf[4])?,
            error_code: OtaErrorCode::try_from(buf[5])?,
            bytes_received: u32::from_be_bytes([buf[6], buf[7], buf[8], buf[9]]),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum FramePayload {
    Telemetry(TelemetrySample),
    Heartbeat { uptime_secs: u32 },
    Ack { acked_seq: u32, status: AckStatus },
    Nack { acked_seq: u32, status: AckStatus },
    TlvTelemetry(TlvList<MAX_TLV_ENTRIES>),
    Command(CommandPayload),
    OtaOffer(OtaOfferPayload),
    OtaChunk(OtaChunkPayload),
    OtaStatus(OtaStatusPayload),
}

impl FramePayload {
    #[must_use]
    pub const fn msg_type(&self) -> u8 {
        match self {
            Self::Telemetry(_) => MSG_TYPE_TELEMETRY,
            Self::Heartbeat { .. } => MSG_TYPE_HEARTBEAT,
            Self::Ack { .. } => MSG_TYPE_ACK,
            Self::Nack { .. } => MSG_TYPE_NACK,
            Self::TlvTelemetry(_) => MSG_TYPE_TLV_TELEMETRY,
            Self::Command(_) => MSG_TYPE_COMMAND,
            Self::OtaOffer(_) => MSG_TYPE_OTA_OFFER,
            Self::OtaChunk(_) => MSG_TYPE_OTA_CHUNK,
            Self::OtaStatus(_) => MSG_TYPE_OTA_STATUS,
        }
    }

    #[must_use]
    pub fn wire_len(&self) -> usize {
        match self {
            Self::Telemetry(_) => TELEMETRY_PAYLOAD_LEN,
            Self::Heartbeat { .. } => HEARTBEAT_PAYLOAD_LEN,
            Self::Ack { .. } | Self::Nack { .. } => ACK_PAYLOAD_LEN,
            Self::TlvTelemetry(tlv) => tlv.wire_len(),
            Self::Command(_) => COMMAND_PAYLOAD_LEN,
            Self::OtaOffer(_) => OTA_OFFER_PAYLOAD_LEN,
            Self::OtaChunk(chunk) => chunk.wire_len(),
            Self::OtaStatus(_) => OTA_STATUS_PAYLOAD_LEN,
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
            Self::TlvTelemetry(tlv) => {
                let _ = tlv.encode_into(dst)?;
                Ok(())
            }
            Self::Command(cmd) => cmd.encode_into(dst),
            Self::OtaOffer(offer) => offer.encode_into(dst),
            Self::OtaChunk(chunk) => chunk.encode_into(dst),
            Self::OtaStatus(status) => status.encode_into(dst),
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
            MSG_TYPE_TLV_TELEMETRY => Ok(Self::TlvTelemetry(TlvList::decode_from(payload)?)),
            MSG_TYPE_COMMAND => Ok(Self::Command(CommandPayload::decode_from(payload)?)),
            MSG_TYPE_OTA_OFFER => Ok(Self::OtaOffer(OtaOfferPayload::decode_from(payload)?)),
            MSG_TYPE_OTA_CHUNK => Ok(Self::OtaChunk(OtaChunkPayload::decode_from(payload)?)),
            MSG_TYPE_OTA_STATUS => Ok(Self::OtaStatus(OtaStatusPayload::decode_from(payload)?)),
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
    pub const fn tlv_telemetry(
        device_uid: u32,
        sequence: u32,
        timestamp_ms: u64,
        flags: u8,
        tlv: TlvList<MAX_TLV_ENTRIES>,
    ) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            device_uid,
            sequence,
            timestamp_ms,
            flags,
            payload: FramePayload::TlvTelemetry(tlv),
        }
    }

    #[must_use]
    pub const fn command(
        device_uid: u32,
        sequence: u32,
        timestamp_ms: u64,
        cmd: CommandPayload,
    ) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            device_uid,
            sequence,
            timestamp_ms,
            flags: 0,
            payload: FramePayload::Command(cmd),
        }
    }

    #[must_use]
    pub const fn ota_offer(
        device_uid: u32,
        sequence: u32,
        timestamp_ms: u64,
        offer: OtaOfferPayload,
    ) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            device_uid,
            sequence,
            timestamp_ms,
            flags: 0,
            payload: FramePayload::OtaOffer(offer),
        }
    }

    #[must_use]
    pub const fn ota_chunk(
        device_uid: u32,
        sequence: u32,
        timestamp_ms: u64,
        chunk: OtaChunkPayload,
    ) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            device_uid,
            sequence,
            timestamp_ms,
            flags: 0,
            payload: FramePayload::OtaChunk(chunk),
        }
    }

    #[must_use]
    pub const fn ota_status(
        device_uid: u32,
        sequence: u32,
        timestamp_ms: u64,
        status: OtaStatusPayload,
    ) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            device_uid,
            sequence,
            timestamp_ms,
            flags: 0,
            payload: FramePayload::OtaStatus(status),
        }
    }

    #[must_use]
    pub fn wire_len(&self) -> usize {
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
        let mut tlv = TlvList::new();
        tlv.push(TlvEntry::new(CH_TEMPERATURE_C, TlvValue::F32(28.5)))
            .unwrap();
        tlv.push(TlvEntry::new(CH_RELAY_0, TlvValue::Bool(true)))
            .unwrap();

        let frames = [
            sample_frame(),
            Frame::heartbeat(0x1020_3040, 7, 1_733_580_001_000, 3600),
            Frame::ack(0x1020_3040, 7, AckStatus::Ok),
            Frame::nack(0x1020_3040, 8, AckStatus::BadCrc),
            Frame::tlv_telemetry(0x1020_3040, 9, 1_733_580_002_000, FLAG_CALIBRATED, tlv),
            Frame::command(
                0x1020_3040,
                10,
                1_733_580_003_000,
                CommandPayload::new_signed(
                    0x1020_3040,
                    1,
                    CommandOpcode::SetRelay,
                    0,
                    1,
                    DEFAULT_COMMAND_PSK,
                ),
            ),
            Frame::ota_offer(
                0x1020_3040,
                11,
                1_733_580_004_000,
                OtaOfferPayload {
                    version_code: 200,
                    image_size: 1024,
                    chunk_size: 256,
                    hw_rev: 1,
                    flags: OTA_FLAG_REQUIRE_CONFIRM,
                    sha256: [0xAB; 32],
                    ed25519_sig: [0xCD; 64],
                },
            ),
            Frame::ota_chunk(
                0x1020_3040,
                12,
                1_733_580_005_000,
                OtaChunkPayload::from_slice(200, 0, b"ota-chunk-data").unwrap(),
            ),
            Frame::ota_status(
                0x1020_3040,
                13,
                1_733_580_006_000,
                OtaStatusPayload {
                    version_code: 200,
                    state: OtaState::Confirmed,
                    error_code: OtaErrorCode::None,
                    bytes_received: 1024,
                },
            ),
        ];

        for frame in frames {
            let mut buf = [0u8; 320];
            let len = frame.encode_to_slice(&mut buf).expect("encode frame");
            assert_eq!(len, frame.wire_len());
            let decoded = Frame::decode_slice(&buf[..len]).expect("decode frame");
            assert_eq!(decoded, frame);
        }
    }

    #[test]
    fn command_guard_rejects_replay_and_tampering() {
        let uid = 0x3200_0001;
        let mut guard = CommandGuard::new();
        let cmd =
            CommandPayload::new_signed(uid, 1, CommandOpcode::SetRelay, 0, 1, DEFAULT_COMMAND_PSK);
        assert!(guard.verify_and_accept(uid, &cmd, DEFAULT_COMMAND_PSK));
        assert!(!guard.verify_and_accept(uid, &cmd, DEFAULT_COMMAND_PSK));

        let mut bad =
            CommandPayload::new_signed(uid, 2, CommandOpcode::SetRelay, 0, 1, DEFAULT_COMMAND_PSK);
        bad.param_i32 = 0;
        assert!(!guard.verify_and_accept(uid, &bad, DEFAULT_COMMAND_PSK));
        assert_eq!(guard.last_nonce(), 1);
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
