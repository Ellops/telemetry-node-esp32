//! The settings this node runs with: the provisioned record in `tgwcfg`, or the build-time values.
//!
//! A provisioning tool writes one [`DeviceConfig`] record per board, so a single firmware image
//! serves every node and no Wi-Fi password or command key has to be compiled in. A board that
//! was never provisioned (blank partition) or whose record is damaged falls back to the `TGW_*`
//! build-time settings in [`crate::config`], which keeps Wokwi and development builds working.
//!
//! The OTA verifying key and the firmware version stay build-time settings: they belong to the
//! release, not to the board.

use core::fmt;

use embedded_storage::ReadStorage;
use esp_bootloader_esp_idf::partitions::{self, PARTITION_TABLE_MAX_LEN};
use log::{error, info, warn};
use tgw_devcfg::{DEV_COMMAND_KEY, DecodeError, DeviceConfig, PARTITION_LABEL, RECORD_LEN};

use crate::{config, ota::SharedFlash, partition};

/// Where the running settings came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The provisioned record in the `tgwcfg` partition.
    Record,
    /// The `TGW_*` values compiled into the firmware.
    BuildTime,
}

/// Why the record could not be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoadError {
    PartitionTable,
    MissingPartition,
    Flash,
    Decode(DecodeError),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PartitionTable => f.write_str("partition table unreadable"),
            Self::MissingPartition => write!(f, "no `{PARTITION_LABEL}` partition"),
            Self::Flash => f.write_str("flash read failed"),
            Self::Decode(err) => write!(f, "{err}"),
        }
    }
}

/// The node's runtime settings.
pub struct NodeConfig {
    record: Option<DeviceConfig>,
}

impl NodeConfig {
    /// Reads the record from `tgwcfg`, falling back to the build-time settings if the partition
    /// is missing, blank or damaged. Logs which settings it picked, never the SSID or secrets.
    #[must_use]
    pub fn load(flash: SharedFlash) -> Self {
        let record = match read_record(flash) {
            Ok(record) => Some(record),
            Err(LoadError::Decode(DecodeError::Blank)) => {
                info!("Config partition is blank (board not provisioned)");
                None
            }
            Err(LoadError::MissingPartition) => {
                warn!(
                    "No `{PARTITION_LABEL}` partition: reflash with partitions.csv to provision \
                     this board"
                );
                None
            }
            Err(err) => {
                error!("Config record unusable: {err}");
                None
            }
        };
        let node = Self { record };
        node.log_summary();
        node
    }

    /// Where these settings came from.
    #[must_use]
    pub const fn source(&self) -> Source {
        match self.record {
            Some(_) => Source::Record,
            None => Source::BuildTime,
        }
    }

    /// Node UID reported in every frame.
    #[must_use]
    pub fn device_uid(&self) -> u32 {
        self.record
            .as_ref()
            .map_or_else(config::device_uid, DeviceConfig::device_uid)
    }

    /// Wi-Fi network name. Never log it.
    #[must_use]
    pub fn wifi_ssid(&self) -> &str {
        self.record
            .as_ref()
            .map_or(config::WIFI_SSID, DeviceConfig::wifi_ssid)
    }

    /// Wi-Fi password; empty for an open network. Never log it.
    #[must_use]
    pub fn wifi_password(&self) -> &str {
        self.record
            .as_ref()
            .map_or(config::WIFI_PASSWORD, DeviceConfig::wifi_password)
    }

    /// Gateway IPv4 address.
    #[must_use]
    pub fn gateway_ip(&self) -> [u8; 4] {
        self.record
            .as_ref()
            .map_or_else(config::gateway_ip, DeviceConfig::gateway_ip)
    }

    /// Gateway TCP port.
    #[must_use]
    pub fn gateway_port(&self) -> u16 {
        self.record
            .as_ref()
            .map_or_else(config::gateway_port, DeviceConfig::gateway_port)
    }

    /// Key for HMAC-SHA256 on downlink commands. Never log it.
    #[must_use]
    pub fn command_key(&self) -> &[u8] {
        self.record
            .as_ref()
            .map_or(config::command_psk(), |r| r.command_key().as_slice())
    }

    /// Seconds between samples.
    #[must_use]
    pub fn sample_interval_secs(&self) -> u64 {
        self.record
            .as_ref()
            .map_or_else(config::sample_interval_secs, |r| {
                u64::from(r.sample_interval_secs())
            })
    }

    /// A heartbeat replaces every Nth sample; `0` means never.
    #[must_use]
    pub fn heartbeat_every(&self) -> u32 {
        self.record
            .as_ref()
            .map_or_else(config::heartbeat_every, |r| u32::from(r.heartbeat_every()))
    }

    fn log_summary(&self) {
        let [a, b, c, d] = self.gateway_ip();
        info!(
            "Settings from {:?}: device_uid=0x{:08X}, gateway={a}.{b}.{c}.{d}:{}, \
             interval={}s, heartbeat_every={}",
            self.source(),
            self.device_uid(),
            self.gateway_port(),
            self.sample_interval_secs(),
            self.heartbeat_every()
        );
        if self.command_key() == DEV_COMMAND_KEY.as_slice() {
            warn!(
                "Downlink commands use the published development key: provision this board \
                 before it leaves the bench"
            );
        }
    }
}

#[allow(
    clippy::large_stack_frames,
    reason = "reads the 3 KB partition table once at boot"
)]
fn read_record(flash: SharedFlash) -> Result<DeviceConfig, LoadError> {
    let mut f = flash.borrow_mut();
    let mut table_buf = [0u8; PARTITION_TABLE_MAX_LEN];
    let table = partitions::read_partition_table(&mut f, &mut table_buf)
        .map_err(|_| LoadError::PartitionTable)?;
    let region =
        partition::find_labeled(&table, PARTITION_LABEL).ok_or(LoadError::MissingPartition)?;
    let mut rec = [0u8; RECORD_LEN];
    ReadStorage::read(&mut *f, region.offset, &mut rec).map_err(|_| LoadError::Flash)?;
    DeviceConfig::decode(&rec).map_err(LoadError::Decode)
}
