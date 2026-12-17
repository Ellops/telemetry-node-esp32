//! Property tests for the config record: round trip, canonical encoding, panic freedom and
//! burst-error detection.

use proptest::prelude::*;
use tgw_devcfg::{COMMAND_KEY_LEN, DEV_COMMAND_KEY, DeviceConfig, RECORD_LEN, Settings, crc32};

const CRC_OFFSET: usize = RECORD_LEN - 4;

/// Owned twin of [`Settings`] so proptest can generate it.
#[derive(Debug, Clone)]
struct Input {
    device_uid: u32,
    wifi_ssid: String,
    wifi_password: String,
    gateway_ip: [u8; 4],
    gateway_port: u16,
    command_key: [u8; COMMAND_KEY_LEN],
    sample_interval_secs: u16,
    heartbeat_every: u16,
}

impl Input {
    fn settings(&self) -> Settings<'_> {
        Settings {
            device_uid: self.device_uid,
            wifi_ssid: &self.wifi_ssid,
            wifi_password: &self.wifi_password,
            gateway_ip: self.gateway_ip,
            gateway_port: self.gateway_port,
            command_key: self.command_key,
            sample_interval_secs: self.sample_interval_secs,
            heartbeat_every: self.heartbeat_every,
        }
    }
}

/// Any UTF-8 text of 1 to 32 bytes, control characters and NUL included.
fn ssid() -> impl Strategy<Value = String> {
    prop::collection::vec(any::<char>(), 1..=32).prop_map(|chars| {
        let mut ssid = String::new();
        for c in chars {
            if ssid.len() + c.len_utf8() > 32 {
                break;
            }
            ssid.push(c);
        }
        ssid
    })
}

fn password() -> impl Strategy<Value = String> {
    prop_oneof![Just(String::new()), "[ -~]{8,63}", "[0-9a-fA-F]{64}",]
}

fn input() -> impl Strategy<Value = Input> {
    (
        1..u32::MAX,
        ssid(),
        password(),
        any::<[u8; 4]>().prop_filter("usable address", |ip| *ip != [0; 4] && *ip != [255; 4]),
        1..=u16::MAX,
        any::<[u8; COMMAND_KEY_LEN]>().prop_filter("strong key", |k| {
            *k != [0; COMMAND_KEY_LEN] && *k != [0xFF; COMMAND_KEY_LEN] && *k != DEV_COMMAND_KEY
        }),
        1..=u16::MAX,
        any::<u16>(),
    )
        .prop_map(
            |(uid, ssid, password, ip, port, key, interval, heartbeat)| Input {
                device_uid: uid,
                wifi_ssid: ssid,
                wifi_password: password,
                gateway_ip: ip,
                gateway_port: port,
                command_key: key,
                sample_interval_secs: interval,
                heartbeat_every: heartbeat,
            },
        )
}

fn reseal(rec: &mut [u8]) {
    let crc = crc32(&rec[..CRC_OFFSET]);
    rec[CRC_OFFSET..RECORD_LEN].copy_from_slice(&crc.to_be_bytes());
}

proptest! {
    #[test]
    fn round_trips_any_valid_settings(
        input in input(),
        tail in prop::collection::vec(any::<u8>(), 0..64),
    ) {
        let config = DeviceConfig::new(&input.settings()).unwrap();
        let mut flash = config.encode().to_vec();
        flash.extend_from_slice(&tail);
        let back = DeviceConfig::decode(&flash).unwrap();

        prop_assert_eq!(&back, &config);
        prop_assert_eq!(back.device_uid(), input.device_uid);
        prop_assert_eq!(back.wifi_ssid(), input.wifi_ssid.as_str());
        prop_assert_eq!(back.wifi_password(), input.wifi_password.as_str());
        prop_assert_eq!(back.gateway_ip(), input.gateway_ip);
        prop_assert_eq!(back.gateway_port(), input.gateway_port);
        prop_assert_eq!(back.command_key(), &input.command_key);
        prop_assert_eq!(back.sample_interval_secs(), input.sample_interval_secs);
        prop_assert_eq!(back.heartbeat_every(), input.heartbeat_every);
    }

    /// Edits a valid record anywhere, seals it again, and checks that whatever still decodes
    /// encodes back to exactly those bytes: no two records mean the same config.
    #[test]
    fn every_record_that_decodes_is_canonical(
        input in input(),
        edits in prop::collection::vec((0..CRC_OFFSET, any::<u8>()), 1..4),
    ) {
        let mut rec = DeviceConfig::new(&input.settings()).unwrap().encode();
        for (offset, value) in edits {
            rec[offset] = value;
        }
        reseal(&mut rec);
        if let Ok(config) = DeviceConfig::decode(&rec) {
            prop_assert_eq!(config.encode(), rec);
        }
    }

    #[test]
    fn decoding_arbitrary_bytes_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..400)) {
        let _ = DeviceConfig::decode(&bytes);
    }

    /// CRC-32 detects every error confined to 32 consecutive bits of the data it covers.
    #[test]
    fn detects_any_corruption_within_four_bytes(
        input in input(),
        offset in 0..=CRC_OFFSET - 4,
        mask in 1..=u32::MAX,
    ) {
        let mut rec = DeviceConfig::new(&input.settings()).unwrap().encode();
        for (byte, m) in rec[offset..offset + 4].iter_mut().zip(mask.to_be_bytes()) {
            *byte ^= m;
        }
        prop_assert!(DeviceConfig::decode(&rec).is_err());
    }
}
