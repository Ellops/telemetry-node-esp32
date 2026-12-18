//! Compile-time node configuration with `#![no_std]` zero-allocation parsers.
//!
//! A provisioned board takes its UID, Wi-Fi, gateway, timing and command key from the record in
//! its `tgwcfg` partition (see [`crate::node_config`]); these values are the fallback for boards
//! that were never provisioned, such as Wokwi runs and development boards. `TGW_FW_VERSION` and
//! `TGW_OTA_PUBKEY` always come from here.
//!
//! Override any setting at build time via environment variables:
//! - `TGW_WIFI_SSID` (default: `"Wokwi-GUEST"`)
//! - `TGW_WIFI_PASSWORD` (default: `""`)
//! - `TGW_GATEWAY_IP` (default: `"192.168.1.100"`)
//! - `TGW_GATEWAY_PORT` (default: `"9000"`)
//! - `TGW_DEVICE_UID` (default: `"0x32000001"`)
//! - `TGW_SAMPLE_INTERVAL_SECS` (default: `"5"`)
//! - `TGW_HEARTBEAT_EVERY` (default: `"6"`)

pub const WIFI_SSID: &str = match option_env!("TGW_WIFI_SSID") {
    Some(v) => v,
    None => "Wokwi-GUEST",
};

pub const WIFI_PASSWORD: &str = match option_env!("TGW_WIFI_PASSWORD") {
    Some(v) => v,
    None => "",
};

const COMMAND_PSK_STR: &str = match option_env!("TGW_COMMAND_PSK") {
    Some(v) => v,
    None => "tgw2-dev-psk-change-in-prod-0001",
};

#[must_use]
pub const fn command_psk() -> &'static [u8] {
    COMMAND_PSK_STR.as_bytes()
}

const GATEWAY_IP_STR: &str = match option_env!("TGW_GATEWAY_IP") {
    Some(v) => v,
    None => "192.168.1.100",
};

const GATEWAY_PORT_STR: &str = match option_env!("TGW_GATEWAY_PORT") {
    Some(v) => v,
    None => "9000",
};

const DEVICE_UID_STR: &str = match option_env!("TGW_DEVICE_UID") {
    Some(v) => v,
    None => "0x32000001",
};

const SAMPLE_INTERVAL_SECS_STR: &str = match option_env!("TGW_SAMPLE_INTERVAL_SECS") {
    Some(v) => v,
    None => "5",
};

const FW_VERSION_STR: &str = match option_env!("TGW_FW_VERSION") {
    Some(v) => v,
    None => "1",
};

/// Hex Ed25519 verifying key that OTA offers must be signed with (64 hex chars).
const OTA_PUBKEY_STR: &str = match option_env!("TGW_OTA_PUBKEY") {
    Some(v) => v,
    None => "",
};

const HEARTBEAT_EVERY_STR: &str = match option_env!("TGW_HEARTBEAT_EVERY") {
    Some(v) => v,
    None => "6",
};

#[must_use]
pub const fn gateway_ip() -> [u8; 4] {
    match parse_ipv4(GATEWAY_IP_STR) {
        Some(octets) => octets,
        None => [192, 168, 1, 100],
    }
}

#[must_use]
pub const fn gateway_port() -> u16 {
    match parse_u16(GATEWAY_PORT_STR) {
        Some(port) => port,
        None => 9000,
    }
}

#[must_use]
pub const fn device_uid() -> u32 {
    match parse_u32_hex_or_dec(DEVICE_UID_STR) {
        Some(uid) => uid,
        None => 0x3200_0001,
    }
}

#[must_use]
pub const fn sample_interval_secs() -> u64 {
    match parse_u16(SAMPLE_INTERVAL_SECS_STR) {
        Some(secs) if secs > 0 => secs as u64,
        _ => 5,
    }
}

#[must_use]
pub const fn heartbeat_every() -> u32 {
    match parse_u16(HEARTBEAT_EVERY_STR) {
        Some(n) => n as u32,
        None => 6,
    }
}

/// Firmware version code used for OTA anti-rollback (`TGW_FW_VERSION`, default 1).
#[must_use]
pub const fn fw_version() -> u32 {
    match parse_u32_hex_or_dec(FW_VERSION_STR) {
        Some(v) if v > 0 => v,
        _ => 1,
    }
}

/// OTA verifying key from `TGW_OTA_PUBKEY`, or `None` if unset or malformed (OTA disabled).
#[must_use]
pub const fn ota_pubkey() -> Option<[u8; 32]> {
    parse_hex32(OTA_PUBKEY_STR)
}

/// Parses exactly 64 hex characters into 32 bytes at compile time.
#[must_use]
pub const fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    const fn nibble(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        let (Some(hi), Some(lo)) = (nibble(b[2 * i]), nibble(b[2 * i + 1])) else {
            return None;
        };
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    Some(out)
}

/// Parses a dotted-quad IPv4 address without heap allocation.
#[must_use]
pub const fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let bytes = s.as_bytes();
    let mut octets = [0u8; 4];
    let mut octet_idx = 0usize;
    let mut current: u16 = 0;
    let mut has_digits = false;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'.' {
            if !has_digits || octet_idx >= 3 {
                return None;
            }
            octets[octet_idx] = current as u8;
            octet_idx += 1;
            current = 0;
            has_digits = false;
        } else if b >= b'0' && b <= b'9' {
            current = current * 10 + (b - b'0') as u16;
            if current > 255 {
                return None;
            }
            has_digits = true;
        } else {
            return None;
        }
        i += 1;
    }

    if octet_idx != 3 || !has_digits {
        return None;
    }
    octets[3] = current as u8;
    Some(octets)
}

/// Parses an unsigned decimal `u16` without heap allocation.
#[must_use]
pub const fn parse_u16(s: &str) -> Option<u16> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut acc: u32 = 0;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b < b'0' || b > b'9' {
            return None;
        }
        acc = acc * 10 + (b - b'0') as u32;
        if acc > u16::MAX as u32 {
            return None;
        }
        i += 1;
    }
    Some(acc as u16)
}

/// Parses a `u32` from decimal or `0x`/`0X`-prefixed hexadecimal without heap allocation.
#[must_use]
pub const fn parse_u32_hex_or_dec(s: &str) -> Option<u32> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return None;
    }

    if bytes.len() > 2 && bytes[0] == b'0' && (bytes[1] == b'x' || bytes[1] == b'X') {
        let mut acc: u64 = 0;
        let mut i = 2usize;
        while i < bytes.len() {
            let b = bytes[i];
            let digit = if b >= b'0' && b <= b'9' {
                (b - b'0') as u64
            } else if b >= b'a' && b <= b'f' {
                (b - b'a' + 10) as u64
            } else if b >= b'A' && b <= b'F' {
                (b - b'A' + 10) as u64
            } else if b == b'_' {
                i += 1;
                continue;
            } else {
                return None;
            };
            acc = (acc << 4) | digit;
            if acc > u32::MAX as u64 {
                return None;
            }
            i += 1;
        }
        return Some(acc as u32);
    }

    let mut acc: u64 = 0;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b < b'0' || b > b'9' {
            return None;
        }
        acc = acc * 10 + (b - b'0') as u64;
        if acc > u32::MAX as u64 {
            return None;
        }
        i += 1;
    }
    Some(acc as u32)
}
