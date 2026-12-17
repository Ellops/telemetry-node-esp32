#![no_std]
#![forbid(unsafe_code)]

//! Zero-allocation `#![no_std]` codec for the per-device **TGW node config record**.
//!
//! The record lives in its own 4 KB flash partition (`tgwcfg`) and holds what differs from one
//! node to the next: its UID, the Wi-Fi network, the gateway address and a random 32-byte command
//! key. A provisioning tool writes it over USB and the firmware reads it at boot, so one firmware
//! image serves every node and no Wi-Fi password or key is compiled into a binary that gets
//! copied, uploaded or attached to a release.
//!
//! The OTA verifying key is deliberately not part of the record. It belongs to the release, and
//! keeping it in the firmware stops a config write from swapping the key that updates are checked
//! against.
//!
//! # Layout (format version 1, 156 bytes, big-endian)
//!
//! | Offset | Size | Field |
//! |---:|---:|---|
//! | 0 | 4 | magic `TGWC` |
//! | 4 | 2 | format version (`1`) |
//! | 6 | 2 | record length, CRC included (`156`) |
//! | 8 | 4 | device UID |
//! | 12 | 2 | sample interval, seconds |
//! | 14 | 2 | heartbeat every N samples (`0` = never) |
//! | 16 | 4 | gateway IPv4 address |
//! | 20 | 2 | gateway TCP port |
//! | 22 | 1 | Wi-Fi SSID length |
//! | 23 | 32 | Wi-Fi SSID, UTF-8, zero padded |
//! | 55 | 1 | Wi-Fi password length (`0` = open network) |
//! | 56 | 64 | Wi-Fi password, zero padded |
//! | 120 | 32 | command key (HMAC-SHA256 key for downlink commands) |
//! | 152 | 4 | CRC-32/ISO-HDLC of bytes `0..152` |
//!
//! The CRC catches flash corruption and half-written records. It is not an authenticity check:
//! whoever can write this partition can also reflash the firmware.

use core::fmt;

/// First four bytes of every record.
pub const MAGIC: [u8; 4] = *b"TGWC";
/// Format version this crate writes and the only one it reads.
pub const FORMAT_VERSION: u16 = 1;
/// Label of the flash partition that holds the record.
pub const PARTITION_LABEL: &str = "tgwcfg";

/// Longest SSID 802.11 allows, in bytes.
pub const MAX_SSID_LEN: usize = 32;
/// Longest WPA2 password: a 64-digit hex PSK.
pub const MAX_PASSWORD_LEN: usize = 64;
/// Length of the command key, which keys HMAC-SHA256.
pub const COMMAND_KEY_LEN: usize = 32;

/// The development key every TGW component used to share. A record carrying it is refused.
pub const DEV_COMMAND_KEY: [u8; COMMAND_KEY_LEN] = *b"tgw2-dev-psk-change-in-prod-0001";

const OFF_VERSION: usize = 4;
const OFF_LEN: usize = 6;
const OFF_UID: usize = 8;
const OFF_INTERVAL: usize = 12;
const OFF_HEARTBEAT: usize = 14;
const OFF_GW_IP: usize = 16;
const OFF_GW_PORT: usize = 20;
const OFF_SSID_LEN: usize = 22;
const OFF_SSID: usize = OFF_SSID_LEN + 1;
const OFF_PASS_LEN: usize = OFF_SSID + MAX_SSID_LEN;
const OFF_PASS: usize = OFF_PASS_LEN + 1;
const OFF_KEY: usize = OFF_PASS + MAX_PASSWORD_LEN;
const OFF_CRC: usize = OFF_KEY + COMMAND_KEY_LEN;

/// Size of an encoded record, CRC included.
pub const RECORD_LEN: usize = OFF_CRC + 4;
const RECORD_LEN_FIELD: u16 = RECORD_LEN as u16;
const _: () = assert!(RECORD_LEN == 156);

const fn build_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32_TABLE: [u32; 256] = build_crc32_table();

/// Computes CRC-32/ISO-HDLC, the zlib and Ethernet CRC (reflected `0x04C11DB7`, init and
/// xorout `0xFFFF_FFFF`).
#[must_use]
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in data {
        crc = (crc >> 8) ^ CRC32_TABLE[((crc ^ u32::from(byte)) & 0xFF) as usize];
    }
    !crc
}

/// A field value that [`DeviceConfig::new`] refuses, or that a record read from flash carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigError {
    /// The UID is `0` (unset) or `0xFFFF_FFFF` (erased flash).
    DeviceUid(u32),
    /// The SSID is empty or longer than 32 bytes.
    SsidLength(usize),
    /// The SSID read from flash is not UTF-8.
    SsidNotUtf8,
    /// The password is 1 to 7 bytes long, or longer than 64.
    PasswordLength(usize),
    /// An 8 to 63 byte password holds a byte outside printable ASCII, or a 64 byte one is not hex.
    PasswordCharset,
    /// The gateway address is `0.0.0.0` or `255.255.255.255`.
    GatewayIp([u8; 4]),
    /// The gateway port is `0`.
    GatewayPort,
    /// The sample interval is `0`.
    SampleInterval,
    /// The command key is all zeros, all `0xFF`, or the published development key.
    WeakCommandKey,
    /// Bytes after the SSID or password in flash are not zero.
    NonZeroPadding,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeviceUid(uid) => write!(f, "device UID {uid:#010x} is reserved"),
            Self::SsidLength(len) => write!(f, "SSID is {len} bytes, expected 1 to 32"),
            Self::SsidNotUtf8 => f.write_str("SSID is not UTF-8"),
            Self::PasswordLength(len) => {
                write!(f, "Wi-Fi password is {len} bytes, expected 0 or 8 to 64")
            }
            Self::PasswordCharset => f.write_str(
                "Wi-Fi password must be 8 to 63 printable ASCII characters or 64 hex digits",
            ),
            Self::GatewayIp([a, b, c, d]) => {
                write!(f, "gateway address {a}.{b}.{c}.{d} is not usable")
            }
            Self::GatewayPort => f.write_str("gateway port is 0"),
            Self::SampleInterval => f.write_str("sample interval is 0 seconds"),
            Self::WeakCommandKey => {
                f.write_str("command key is blank or the published development key")
            }
            Self::NonZeroPadding => f.write_str("string padding is not zero"),
        }
    }
}

impl core::error::Error for ConfigError {}

/// Why [`DeviceConfig::decode`] rejected some bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeError {
    /// Fewer than [`RECORD_LEN`] bytes were given.
    TooShort {
        /// Number of bytes given.
        len: usize,
    },
    /// The record area is erased (`0xFF`): the node was never provisioned.
    Blank,
    /// The record does not start with [`MAGIC`].
    BadMagic([u8; 4]),
    /// The record uses a format version this crate cannot read.
    UnsupportedVersion(u16),
    /// The length field does not match the format version.
    BadLength(u16),
    /// The stored CRC does not match the record.
    CrcMismatch {
        /// CRC stored in the record.
        stored: u32,
        /// CRC computed over the record.
        computed: u32,
    },
    /// The record is intact but holds a value [`DeviceConfig::new`] refuses.
    Invalid(ConfigError),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { len } => {
                write!(f, "record needs {RECORD_LEN} bytes, got {len}")
            }
            Self::Blank => f.write_str("config partition is blank"),
            Self::BadMagic(magic) => write!(f, "bad record magic {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported record format version {v}"),
            Self::BadLength(len) => {
                write!(f, "record length field is {len}, expected {RECORD_LEN}")
            }
            Self::CrcMismatch { stored, computed } => write!(
                f,
                "record CRC mismatch: stored {stored:#010x}, computed {computed:#010x}"
            ),
            Self::Invalid(err) => write!(f, "invalid record: {err}"),
        }
    }
}

impl core::error::Error for DecodeError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Invalid(err) => Some(err),
            _ => None,
        }
    }
}

/// The values a provisioning tool picks for one node. [`DeviceConfig::new`] checks them.
#[derive(Clone, PartialEq, Eq)]
pub struct Settings<'a> {
    /// Node UID reported in every frame.
    pub device_uid: u32,
    /// Wi-Fi network name, 1 to 32 bytes of UTF-8.
    pub wifi_ssid: &'a str,
    /// Wi-Fi password: empty for an open network, 8 to 63 printable ASCII characters,
    /// or 64 hex digits.
    pub wifi_password: &'a str,
    /// Gateway IPv4 address.
    pub gateway_ip: [u8; 4],
    /// Gateway TCP port.
    pub gateway_port: u16,
    /// Key for HMAC-SHA256 on downlink commands. Draw it from a secure random source.
    pub command_key: [u8; COMMAND_KEY_LEN],
    /// Seconds between samples; at least 1.
    pub sample_interval_secs: u16,
    /// Send a heartbeat in place of every Nth sample; `0` turns heartbeats off.
    pub heartbeat_every: u16,
}

/// A checked node configuration that encodes to exactly one record.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceConfig {
    device_uid: u32,
    sample_interval_secs: u16,
    heartbeat_every: u16,
    gateway_ip: [u8; 4],
    gateway_port: u16,
    ssid: [u8; MAX_SSID_LEN],
    ssid_len: u8,
    password: [u8; MAX_PASSWORD_LEN],
    password_len: u8,
    command_key: [u8; COMMAND_KEY_LEN],
}

impl DeviceConfig {
    /// Checks every setting and builds the config.
    ///
    /// # Errors
    /// Returns the first [`ConfigError`] found, checking fields in record order.
    pub fn new(s: &Settings<'_>) -> Result<Self, ConfigError> {
        if s.device_uid == 0 || s.device_uid == u32::MAX {
            return Err(ConfigError::DeviceUid(s.device_uid));
        }
        if s.sample_interval_secs == 0 {
            return Err(ConfigError::SampleInterval);
        }
        if s.gateway_ip == [0; 4] || s.gateway_ip == [255; 4] {
            return Err(ConfigError::GatewayIp(s.gateway_ip));
        }
        if s.gateway_port == 0 {
            return Err(ConfigError::GatewayPort);
        }
        let ssid = s.wifi_ssid.as_bytes();
        if ssid.is_empty() || ssid.len() > MAX_SSID_LEN {
            return Err(ConfigError::SsidLength(ssid.len()));
        }
        let password = s.wifi_password.as_bytes();
        check_password(password)?;
        if is_weak_key(&s.command_key) {
            return Err(ConfigError::WeakCommandKey);
        }

        let mut config = Self {
            device_uid: s.device_uid,
            sample_interval_secs: s.sample_interval_secs,
            heartbeat_every: s.heartbeat_every,
            gateway_ip: s.gateway_ip,
            gateway_port: s.gateway_port,
            ssid: [0; MAX_SSID_LEN],
            ssid_len: ssid.len() as u8,
            password: [0; MAX_PASSWORD_LEN],
            password_len: password.len() as u8,
            command_key: s.command_key,
        };
        config.ssid[..ssid.len()].copy_from_slice(ssid);
        config.password[..password.len()].copy_from_slice(password);
        Ok(config)
    }

    /// Encodes the record. The bytes after it in the partition are left to the caller.
    #[must_use]
    pub fn encode(&self) -> [u8; RECORD_LEN] {
        let mut out = [0u8; RECORD_LEN];
        out[..4].copy_from_slice(&MAGIC);
        out[OFF_VERSION..OFF_VERSION + 2].copy_from_slice(&FORMAT_VERSION.to_be_bytes());
        out[OFF_LEN..OFF_LEN + 2].copy_from_slice(&RECORD_LEN_FIELD.to_be_bytes());
        out[OFF_UID..OFF_UID + 4].copy_from_slice(&self.device_uid.to_be_bytes());
        out[OFF_INTERVAL..OFF_INTERVAL + 2]
            .copy_from_slice(&self.sample_interval_secs.to_be_bytes());
        out[OFF_HEARTBEAT..OFF_HEARTBEAT + 2].copy_from_slice(&self.heartbeat_every.to_be_bytes());
        out[OFF_GW_IP..OFF_GW_IP + 4].copy_from_slice(&self.gateway_ip);
        out[OFF_GW_PORT..OFF_GW_PORT + 2].copy_from_slice(&self.gateway_port.to_be_bytes());
        out[OFF_SSID_LEN] = self.ssid_len;
        out[OFF_SSID..OFF_SSID + MAX_SSID_LEN].copy_from_slice(&self.ssid);
        out[OFF_PASS_LEN] = self.password_len;
        out[OFF_PASS..OFF_PASS + MAX_PASSWORD_LEN].copy_from_slice(&self.password);
        out[OFF_KEY..OFF_KEY + COMMAND_KEY_LEN].copy_from_slice(&self.command_key);
        let crc = crc32(&out[..OFF_CRC]);
        out[OFF_CRC..].copy_from_slice(&crc.to_be_bytes());
        out
    }

    /// Decodes a record from the start of `bytes`, which may be the whole partition.
    ///
    /// The checks run in this order: length, blank, magic, version, length field, CRC, fields.
    /// A record that decodes re-encodes to the same bytes.
    ///
    /// # Errors
    /// [`DecodeError::Blank`] means the node was never provisioned; any other error means the
    /// record is damaged or was written by a newer tool.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let Some(rec) = bytes.get(..RECORD_LEN) else {
            return Err(DecodeError::TooShort { len: bytes.len() });
        };
        if rec.iter().all(|&b| b == 0xFF) {
            return Err(DecodeError::Blank);
        }
        let magic = [rec[0], rec[1], rec[2], rec[3]];
        if magic != MAGIC {
            return Err(DecodeError::BadMagic(magic));
        }
        let version = be_u16(rec, OFF_VERSION);
        if version != FORMAT_VERSION {
            return Err(DecodeError::UnsupportedVersion(version));
        }
        let len = be_u16(rec, OFF_LEN);
        if len != RECORD_LEN_FIELD {
            return Err(DecodeError::BadLength(len));
        }
        let stored = u32::from_be_bytes([
            rec[OFF_CRC],
            rec[OFF_CRC + 1],
            rec[OFF_CRC + 2],
            rec[OFF_CRC + 3],
        ]);
        let computed = crc32(&rec[..OFF_CRC]);
        if stored != computed {
            return Err(DecodeError::CrcMismatch { stored, computed });
        }

        let ssid = padded_field(rec, OFF_SSID_LEN, MAX_SSID_LEN)
            .map_err(|len| DecodeError::Invalid(ConfigError::SsidLength(len)))?;
        let ssid = core::str::from_utf8(ssid)
            .map_err(|_| DecodeError::Invalid(ConfigError::SsidNotUtf8))?;
        let password = padded_field(rec, OFF_PASS_LEN, MAX_PASSWORD_LEN)
            .map_err(|len| DecodeError::Invalid(ConfigError::PasswordLength(len)))?;
        let password = core::str::from_utf8(password)
            .map_err(|_| DecodeError::Invalid(ConfigError::PasswordCharset))?;
        if !padding_is_zero(rec, OFF_SSID_LEN, MAX_SSID_LEN)
            || !padding_is_zero(rec, OFF_PASS_LEN, MAX_PASSWORD_LEN)
        {
            return Err(DecodeError::Invalid(ConfigError::NonZeroPadding));
        }

        let mut command_key = [0u8; COMMAND_KEY_LEN];
        command_key.copy_from_slice(&rec[OFF_KEY..OFF_KEY + COMMAND_KEY_LEN]);
        Self::new(&Settings {
            device_uid: u32::from_be_bytes([
                rec[OFF_UID],
                rec[OFF_UID + 1],
                rec[OFF_UID + 2],
                rec[OFF_UID + 3],
            ]),
            wifi_ssid: ssid,
            wifi_password: password,
            gateway_ip: [
                rec[OFF_GW_IP],
                rec[OFF_GW_IP + 1],
                rec[OFF_GW_IP + 2],
                rec[OFF_GW_IP + 3],
            ],
            gateway_port: be_u16(rec, OFF_GW_PORT),
            command_key,
            sample_interval_secs: be_u16(rec, OFF_INTERVAL),
            heartbeat_every: be_u16(rec, OFF_HEARTBEAT),
        })
        .map_err(DecodeError::Invalid)
    }

    /// Node UID reported in every frame.
    #[must_use]
    pub const fn device_uid(&self) -> u32 {
        self.device_uid
    }

    /// Wi-Fi network name.
    #[must_use]
    pub fn wifi_ssid(&self) -> &str {
        core::str::from_utf8(&self.ssid[..usize::from(self.ssid_len)]).unwrap_or_default()
    }

    /// Wi-Fi password; empty for an open network. Never log it.
    #[must_use]
    pub fn wifi_password(&self) -> &str {
        core::str::from_utf8(&self.password[..usize::from(self.password_len)]).unwrap_or_default()
    }

    /// Gateway IPv4 address.
    #[must_use]
    pub const fn gateway_ip(&self) -> [u8; 4] {
        self.gateway_ip
    }

    /// Gateway TCP port.
    #[must_use]
    pub const fn gateway_port(&self) -> u16 {
        self.gateway_port
    }

    /// Key for HMAC-SHA256 on downlink commands. Never log it.
    #[must_use]
    pub const fn command_key(&self) -> &[u8; COMMAND_KEY_LEN] {
        &self.command_key
    }

    /// Seconds between samples.
    #[must_use]
    pub const fn sample_interval_secs(&self) -> u16 {
        self.sample_interval_secs
    }

    /// A heartbeat replaces every Nth sample; `0` means never.
    #[must_use]
    pub const fn heartbeat_every(&self) -> u16 {
        self.heartbeat_every
    }
}

/// Prints every field except the password and the command key, so a config can be logged.
impl fmt::Debug for DeviceConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceConfig")
            .field("device_uid", &format_args!("{:#010x}", self.device_uid))
            .field("wifi_ssid", &self.wifi_ssid())
            .field("wifi_password", &Redacted(self.password_len != 0))
            .field("gateway", &Endpoint(self.gateway_ip, self.gateway_port))
            .field("command_key", &Redacted(true))
            .field("sample_interval_secs", &self.sample_interval_secs)
            .field("heartbeat_every", &self.heartbeat_every)
            .finish()
    }
}

/// Prints every field except the password and the command key.
impl fmt::Debug for Settings<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Settings")
            .field("device_uid", &format_args!("{:#010x}", self.device_uid))
            .field("wifi_ssid", &self.wifi_ssid)
            .field("wifi_password", &Redacted(!self.wifi_password.is_empty()))
            .field("gateway", &Endpoint(self.gateway_ip, self.gateway_port))
            .field("command_key", &Redacted(true))
            .field("sample_interval_secs", &self.sample_interval_secs)
            .field("heartbeat_every", &self.heartbeat_every)
            .finish()
    }
}

struct Redacted(bool);

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0 { "<redacted>" } else { "<none>" })
    }
}

struct Endpoint([u8; 4], u16);

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d] = self.0;
        write!(f, "{a}.{b}.{c}.{d}:{}", self.1)
    }
}

fn check_password(password: &[u8]) -> Result<(), ConfigError> {
    match password.len() {
        0 => Ok(()),
        8..=63 if password.iter().all(|b| (0x20..=0x7E).contains(b)) => Ok(()),
        64 if password.iter().all(u8::is_ascii_hexdigit) => Ok(()),
        8..=64 => Err(ConfigError::PasswordCharset),
        len => Err(ConfigError::PasswordLength(len)),
    }
}

fn is_weak_key(key: &[u8; COMMAND_KEY_LEN]) -> bool {
    *key == [0; COMMAND_KEY_LEN] || *key == [0xFF; COMMAND_KEY_LEN] || *key == DEV_COMMAND_KEY
}

fn be_u16(rec: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([rec[off], rec[off + 1]])
}

/// Returns the used part of a length-prefixed field, or the length byte if it exceeds `cap`.
fn padded_field(rec: &[u8], len_off: usize, cap: usize) -> Result<&[u8], usize> {
    let len = usize::from(rec[len_off]);
    if len > cap {
        return Err(len);
    }
    Ok(&rec[len_off + 1..len_off + 1 + len])
}

fn padding_is_zero(rec: &[u8], len_off: usize, cap: usize) -> bool {
    let len = usize::from(rec[len_off]);
    rec[len_off + 1 + len..len_off + 1 + cap]
        .iter()
        .all(|&b| b == 0)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::format;

    const fn counting_key() -> [u8; COMMAND_KEY_LEN] {
        let mut key = [0u8; COMMAND_KEY_LEN];
        let mut i = 0;
        while i < COMMAND_KEY_LEN {
            key[i] = i as u8;
            i += 1;
        }
        key
    }

    fn settings() -> Settings<'static> {
        Settings {
            device_uid: 0x3200_0001,
            wifi_ssid: "LabNet",
            wifi_password: "correct horse",
            gateway_ip: [192, 168, 1, 100],
            gateway_port: 9000,
            command_key: counting_key(),
            sample_interval_secs: 5,
            heartbeat_every: 6,
        }
    }

    fn record() -> [u8; RECORD_LEN] {
        DeviceConfig::new(&settings()).unwrap().encode()
    }

    /// Recomputes the CRC after a test edits a field.
    fn reseal(rec: &mut [u8; RECORD_LEN]) {
        let crc = crc32(&rec[..OFF_CRC]);
        rec[OFF_CRC..].copy_from_slice(&crc.to_be_bytes());
    }

    fn unhex(s: &str) -> [u8; RECORD_LEN] {
        let digits: std::vec::Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        assert_eq!(digits.len(), RECORD_LEN * 2);
        let mut out = [0u8; RECORD_LEN];
        for (i, pair) in digits.chunks(2).enumerate() {
            let pair = core::str::from_utf8(pair).unwrap();
            out[i] = u8::from_str_radix(pair, 16).unwrap();
        }
        out
    }

    #[test]
    fn crc32_matches_the_standard_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn crc32_table_matches_a_bitwise_crc() {
        fn bitwise(data: &[u8]) -> u32 {
            let mut crc = u32::MAX;
            for &byte in data {
                crc ^= u32::from(byte);
                for _ in 0..8 {
                    crc = if crc & 1 == 1 {
                        (crc >> 1) ^ 0xEDB8_8320
                    } else {
                        crc >> 1
                    };
                }
            }
            !crc
        }
        let rec = record();
        assert_eq!(crc32(&rec), bitwise(&rec));
    }

    /// Built with Python's `struct.pack` and `zlib.crc32`, independently of this crate.
    const GOLDEN: &str = "
        54475743 0001 009c 32000001 0005 0006 c0a80164 2328
        06 4c61624e65740000000000000000000000000000000000000000000000000000
        0d 636f727265637420686f72736500000000000000000000000000000000000000
        0000000000000000000000000000000000000000000000000000000000000000
        000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
        dcbaff71";

    #[test]
    fn encodes_the_documented_layout() {
        let golden = unhex(GOLDEN);
        assert_eq!(record(), golden);
        assert_eq!(
            DeviceConfig::decode(&golden),
            Ok(DeviceConfig::new(&settings()).unwrap())
        );
    }

    #[test]
    fn decodes_what_it_encodes() {
        let config = DeviceConfig::new(&settings()).unwrap();
        assert_eq!(DeviceConfig::decode(&config.encode()), Ok(config.clone()));
        assert_eq!(config.wifi_ssid(), "LabNet");
        assert_eq!(config.wifi_password(), "correct horse");
        assert_eq!(config.command_key(), &counting_key());
    }

    #[test]
    fn decodes_a_record_at_the_start_of_a_full_partition() {
        let mut sector = [0xFFu8; 4096];
        sector[..RECORD_LEN].copy_from_slice(&record());
        let config = DeviceConfig::decode(&sector).unwrap();
        assert_eq!(config.device_uid(), 0x3200_0001);
        assert_eq!(config.gateway_ip(), [192, 168, 1, 100]);
        assert_eq!(config.gateway_port(), 9000);
        assert_eq!(config.sample_interval_secs(), 5);
        assert_eq!(config.heartbeat_every(), 6);
    }

    #[test]
    fn reports_an_erased_partition_as_blank() {
        assert_eq!(DeviceConfig::decode(&[0xFF; 4096]), Err(DecodeError::Blank));
        assert_eq!(
            DeviceConfig::decode(&[0x00; 4096]),
            Err(DecodeError::BadMagic([0; 4]))
        );
        assert_eq!(
            DeviceConfig::decode(&[0xFF; RECORD_LEN - 1]),
            Err(DecodeError::TooShort {
                len: RECORD_LEN - 1
            })
        );
    }

    #[test]
    fn rejects_every_single_bit_flip() {
        let good = record();
        for byte in 0..RECORD_LEN {
            for bit in 0..8 {
                let mut bad = good;
                bad[byte] ^= 1 << bit;
                assert!(
                    DeviceConfig::decode(&bad).is_err(),
                    "flip of byte {byte} bit {bit} went unnoticed"
                );
            }
        }
    }

    #[test]
    fn rejects_other_format_versions_and_lengths() {
        let mut rec = record();
        rec[OFF_VERSION + 1] = 2;
        reseal(&mut rec);
        assert_eq!(
            DeviceConfig::decode(&rec),
            Err(DecodeError::UnsupportedVersion(2))
        );

        let mut rec = record();
        rec[OFF_LEN + 1] = 0xA0;
        reseal(&mut rec);
        assert_eq!(
            DeviceConfig::decode(&rec),
            Err(DecodeError::BadLength(0xA0))
        );
    }

    #[test]
    fn rejects_bytes_left_after_a_string() {
        let mut rec = record();
        rec[OFF_SSID + MAX_SSID_LEN - 1] = b'x';
        reseal(&mut rec);
        assert_eq!(
            DeviceConfig::decode(&rec),
            Err(DecodeError::Invalid(ConfigError::NonZeroPadding))
        );

        let mut rec = record();
        rec[OFF_PASS + MAX_PASSWORD_LEN - 1] = b'x';
        reseal(&mut rec);
        assert_eq!(
            DeviceConfig::decode(&rec),
            Err(DecodeError::Invalid(ConfigError::NonZeroPadding))
        );
    }

    #[test]
    fn checks_fields_read_from_flash_like_new_does() {
        let mut rec = record();
        rec[OFF_GW_PORT..OFF_GW_PORT + 2].copy_from_slice(&[0, 0]);
        reseal(&mut rec);
        assert_eq!(
            DeviceConfig::decode(&rec),
            Err(DecodeError::Invalid(ConfigError::GatewayPort))
        );

        let mut rec = record();
        rec[OFF_KEY..OFF_KEY + COMMAND_KEY_LEN].copy_from_slice(&DEV_COMMAND_KEY);
        reseal(&mut rec);
        assert_eq!(
            DeviceConfig::decode(&rec),
            Err(DecodeError::Invalid(ConfigError::WeakCommandKey))
        );

        let mut rec = record();
        rec[OFF_SSID_LEN] = 33;
        reseal(&mut rec);
        assert_eq!(
            DeviceConfig::decode(&rec),
            Err(DecodeError::Invalid(ConfigError::SsidLength(33)))
        );

        let mut rec = record();
        rec[OFF_SSID] = 0xC3;
        reseal(&mut rec);
        assert_eq!(
            DeviceConfig::decode(&rec),
            Err(DecodeError::Invalid(ConfigError::SsidNotUtf8))
        );
    }

    #[test]
    fn refuses_reserved_and_out_of_range_values() {
        let check = |edit: fn(&mut Settings<'static>), expected: ConfigError| {
            let mut s = settings();
            edit(&mut s);
            assert_eq!(DeviceConfig::new(&s), Err(expected), "{s:?}");
        };
        check(|s| s.device_uid = 0, ConfigError::DeviceUid(0));
        check(
            |s| s.device_uid = u32::MAX,
            ConfigError::DeviceUid(u32::MAX),
        );
        check(|s| s.sample_interval_secs = 0, ConfigError::SampleInterval);
        check(|s| s.gateway_ip = [0; 4], ConfigError::GatewayIp([0; 4]));
        check(
            |s| s.gateway_ip = [255; 4],
            ConfigError::GatewayIp([255; 4]),
        );
        check(|s| s.gateway_port = 0, ConfigError::GatewayPort);
        check(|s| s.wifi_ssid = "", ConfigError::SsidLength(0));
        check(
            |s| s.wifi_ssid = "a-network-name-that-is-33-bytes-x",
            ConfigError::SsidLength(33),
        );
        check(|s| s.command_key = [0; 32], ConfigError::WeakCommandKey);
        check(|s| s.command_key = [0xFF; 32], ConfigError::WeakCommandKey);
        check(
            |s| s.command_key = DEV_COMMAND_KEY,
            ConfigError::WeakCommandKey,
        );
    }

    #[test]
    fn accepts_only_valid_wpa2_passwords() {
        let accepts = |password: &str| {
            let s = Settings {
                wifi_password: password,
                ..settings()
            };
            DeviceConfig::new(&s).map(|c| c.wifi_password() == password)
        };
        assert_eq!(accepts(""), Ok(true));
        assert_eq!(accepts("12345678"), Ok(true));
        assert_eq!(accepts(&"~".repeat(63)), Ok(true));
        assert_eq!(accepts(&"a b".repeat(21)), Ok(true));
        assert_eq!(accepts(&"0f".repeat(32)), Ok(true));
        assert_eq!(accepts("1234567"), Err(ConfigError::PasswordLength(7)));
        assert_eq!(
            accepts(&"0".repeat(65)),
            Err(ConfigError::PasswordLength(65))
        );
        assert_eq!(accepts(&"0g".repeat(32)), Err(ConfigError::PasswordCharset));
        assert_eq!(accepts("pässwörd"), Err(ConfigError::PasswordCharset));
        assert_eq!(accepts("tab\there!"), Err(ConfigError::PasswordCharset));
    }

    #[test]
    fn keeps_multibyte_ssids_intact() {
        let ssid = "Café-Ünïcode-Wi-Fi-é"; // 24 bytes
        let s = Settings {
            wifi_ssid: ssid,
            ..settings()
        };
        let config = DeviceConfig::new(&s).unwrap();
        let back = DeviceConfig::decode(&config.encode()).unwrap();
        assert_eq!(back.wifi_ssid(), ssid);
        let too_long = "é".repeat(17); // 34 bytes
        let s = Settings {
            wifi_ssid: &too_long,
            ..settings()
        };
        assert_eq!(DeviceConfig::new(&s), Err(ConfigError::SsidLength(34)));
    }

    #[test]
    fn debug_output_hides_the_password_and_key() {
        let config = DeviceConfig::new(&settings()).unwrap();
        for text in [format!("{config:?}"), format!("{:?}", settings())] {
            assert!(!text.contains("correct horse"), "{text}");
            assert!(!text.contains("[0, 1, 2"), "{text}");
            assert!(text.contains("wifi_password: <redacted>"), "{text}");
            assert!(text.contains("command_key: <redacted>"), "{text}");
            assert!(text.contains("192.168.1.100:9000"), "{text}");
            assert!(text.contains("0x32000001"), "{text}");
        }
        let open = DeviceConfig::new(&Settings {
            wifi_password: "",
            ..settings()
        })
        .unwrap();
        assert!(format!("{open:?}").contains("wifi_password: <none>"));
    }
}
