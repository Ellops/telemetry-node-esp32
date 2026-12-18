//! Real A/B OTA for the ESP32-C3: a flash backend for `tgw-ota-core` plus boot-state persistence.
//!
//! - Images stream into the inactive app slot (`ota_0` <-> `ota_1`, see `partitions.csv`). Each
//!   4 KB sector is erased just before data reaches it, so Wi-Fi keeps running (erasing a whole
//!   slot up front blocks for tens of seconds).
//! - `tgw-ota-core` checks the Ed25519 signature, the anti-rollback version, the hardware
//!   revision and the streamed SHA-256. This module only stores bytes and switches slots.
//! - Trial boots work with any bootloader. A marker word in the `tgwstate` partition is set to
//!   `ARMED` before rebooting into a new image and to `BOOTED` on that image's first boot. A
//!   trial that boots a second time without confirming marks itself invalid and switches back.

use core::cell::RefCell;

use embedded_storage::{ReadStorage, nor_flash::NorFlash};
use esp_bootloader_esp_idf::{
    ota::OtaImageState,
    ota_updater::OtaUpdater,
    partitions::{self, AppPartitionSubType, PARTITION_TABLE_MAX_LEN, PartitionType},
};
use esp_storage::FlashStorage;
use log::{info, warn};
use tgw_ota_core::{FlashError, FlashStorage as OtaFlash, Slot};

use crate::partition::{self, Region};

const SECTOR: u32 = 4096;
const STATE_PARTITION: &str = "tgwstate";
const MARK_CLEAR: u32 = u32::MAX;
const MARK_ARMED: u32 = 0x5447_4152;
const MARK_BOOTED: u32 = 0x5447_4254;

/// The flash driver, shared by the OTA backend and the boot-state code (one task uses both).
pub type SharedFlash = &'static RefCell<FlashStorage<'static>>;

/// How this boot started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootMode {
    /// A confirmed image, or one flashed over USB.
    Normal,
    /// The first boot of a new OTA image: it must confirm (see [`OtaDevice::confirm`]) or it
    /// rolls back on its next boot.
    Trial,
}

/// Why the OTA layer could not start or switch slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtaDeviceError {
    PartitionTable,
    MissingPartition(&'static str),
    Flash,
    Otadata,
}

/// Flash layout and boot state, read from the partition table and otadata at boot.
pub struct OtaDevice {
    flash: SharedFlash,
    slots: [Region; 2],
    state: Region,
    active: Slot,
    mode: BootMode,
}

const fn slot_index(slot: Slot) -> usize {
    match slot {
        Slot::A => 0,
        Slot::B => 1,
    }
}

const fn slot_subtype(slot: Slot) -> AppPartitionSubType {
    match slot {
        Slot::A => AppPartitionSubType::Ota0,
        Slot::B => AppPartitionSubType::Ota1,
    }
}

impl OtaDevice {
    /// Reads the layout and applies the trial-boot rules.
    ///
    /// Does not return when an unconfirmed trial boots for the second time: it marks its slot
    /// invalid, switches otadata back to the other slot and resets.
    ///
    /// # Errors
    /// Returns an error if the partition table lacks `ota_0`, `ota_1` or `tgwstate`, or flash fails.
    pub fn boot(flash: SharedFlash) -> Result<Self, OtaDeviceError> {
        let mut buf = [0u8; PARTITION_TABLE_MAX_LEN];
        let (slots, state) = {
            let mut f = flash.borrow_mut();
            let pt = partitions::read_partition_table(&mut f, &mut buf)
                .map_err(|_| OtaDeviceError::PartitionTable)?;
            let find = |kind: PartitionType, name: &'static str| {
                let entry = pt
                    .find_partition(kind)
                    .map_err(|_| OtaDeviceError::PartitionTable)?
                    .ok_or(OtaDeviceError::MissingPartition(name))?;
                Ok::<_, OtaDeviceError>(Region {
                    offset: entry.offset(),
                    size: entry.len(),
                })
            };
            (
                [
                    find(PartitionType::App(AppPartitionSubType::Ota0), "ota_0")?,
                    find(PartitionType::App(AppPartitionSubType::Ota1), "ota_1")?,
                ],
                // tgwcfg shares tgwstate's data/undefined subtype: look it up by label.
                partition::find_labeled(&pt, STATE_PARTITION)
                    .ok_or(OtaDeviceError::MissingPartition(STATE_PARTITION))?,
            )
        };

        // Blank otadata (just flashed over USB) means the bootloader started ota_0.
        let (active, image_state) = {
            let mut f = flash.borrow_mut();
            match OtaUpdater::new(&mut f, &mut buf) {
                Ok(mut updater) => {
                    let active = match updater.selected_partition() {
                        Ok(AppPartitionSubType::Ota1) => Slot::B,
                        _ => Slot::A,
                    };
                    (active, updater.current_ota_state().ok())
                }
                Err(_) => (Slot::A, None),
            }
        };

        let mut device = Self {
            flash,
            slots,
            state,
            active,
            mode: BootMode::Normal,
        };
        let marker = device.read_marker()?;
        let is_trial = matches!(
            image_state,
            Some(OtaImageState::New | OtaImageState::PendingVerify)
        );
        if is_trial {
            if marker == MARK_BOOTED {
                warn!(
                    "Trial image in slot {active:?} booted again without confirming: rolling back"
                );
                device.roll_back();
            }
            device.write_marker(MARK_BOOTED)?;
            device.mode = BootMode::Trial;
        } else if marker != MARK_CLEAR {
            device.write_marker(MARK_CLEAR)?;
        }
        Ok(device)
    }

    /// The slot this firmware is running from.
    #[must_use]
    pub const fn active_slot(&self) -> Slot {
        self.active
    }

    /// Whether this is a trial boot that still has to confirm.
    #[must_use]
    pub const fn mode(&self) -> BootMode {
        self.mode
    }

    /// The `tgw-ota-core` storage backend over both app slots.
    #[must_use]
    pub const fn ab_flash(&self) -> EspAbFlash {
        EspAbFlash {
            flash: self.flash,
            slots: self.slots,
            erased_end: [0; 2],
        }
    }

    /// Marks the running trial image valid, so it stays the boot image.
    ///
    /// # Errors
    /// Returns an error if otadata or the marker can't be written.
    pub fn confirm(&mut self) -> Result<(), OtaDeviceError> {
        {
            let mut buf = [0u8; PARTITION_TABLE_MAX_LEN];
            let mut f = self.flash.borrow_mut();
            let mut updater =
                OtaUpdater::new(&mut f, &mut buf).map_err(|_| OtaDeviceError::Otadata)?;
            updater
                .set_current_ota_state(OtaImageState::Valid)
                .map_err(|_| OtaDeviceError::Otadata)?;
        }
        self.write_marker(MARK_CLEAR)?;
        self.mode = BootMode::Normal;
        Ok(())
    }

    /// Points otadata at the slot that was just written and verified, arms the trial marker and
    /// resets into it. Returns only on failure.
    ///
    /// # Errors
    /// Returns an error if the slot to activate isn't the one written, or flash fails.
    pub fn activate_and_reset(
        &mut self,
        written: Slot,
    ) -> Result<core::convert::Infallible, OtaDeviceError> {
        {
            let mut buf = [0u8; PARTITION_TABLE_MAX_LEN];
            let mut f = self.flash.borrow_mut();
            let mut updater =
                OtaUpdater::new(&mut f, &mut buf).map_err(|_| OtaDeviceError::Otadata)?;
            let next = updater
                .next_partition()
                .map(|(_, subtype)| subtype)
                .map_err(|_| OtaDeviceError::Otadata)?;
            if next != slot_subtype(written) {
                warn!("otadata's next slot {next:?} is not the written slot {written:?}");
                return Err(OtaDeviceError::Otadata);
            }
            updater
                .activate_next_partition()
                .map_err(|_| OtaDeviceError::Otadata)?;
            updater
                .set_current_ota_state(OtaImageState::New)
                .map_err(|_| OtaDeviceError::Otadata)?;
        }
        self.write_marker(MARK_ARMED)?;
        info!("Rebooting into slot {written:?} for a trial boot");
        esp_hal::system::software_reset()
    }

    fn roll_back(&mut self) -> ! {
        {
            let mut buf = [0u8; PARTITION_TABLE_MAX_LEN];
            let mut f = self.flash.borrow_mut();
            if let Ok(mut updater) = OtaUpdater::new(&mut f, &mut buf) {
                let _ = updater.set_current_ota_state(OtaImageState::Invalid);
                let _ = updater.activate_next_partition();
                let _ = updater.set_current_ota_state(OtaImageState::Valid);
            }
        }
        let _ = self.write_marker(MARK_CLEAR);
        esp_hal::system::software_reset()
    }

    fn read_marker(&self) -> Result<u32, OtaDeviceError> {
        let mut word = [0u8; 4];
        ReadStorage::read(&mut *self.flash.borrow_mut(), self.state.offset, &mut word)
            .map_err(|_| OtaDeviceError::Flash)?;
        Ok(u32::from_le_bytes(word))
    }

    fn write_marker(&self, marker: u32) -> Result<(), OtaDeviceError> {
        let mut f = self.flash.borrow_mut();
        let start = self.state.offset;
        NorFlash::erase(&mut *f, start, start + SECTOR).map_err(|_| OtaDeviceError::Flash)?;
        if marker != MARK_CLEAR {
            NorFlash::write(&mut *f, start, &marker.to_le_bytes())
                .map_err(|_| OtaDeviceError::Flash)?;
        }
        Ok(())
    }
}

/// `tgw-ota-core` storage over the two app slots, erasing each sector just before writing it.
pub struct EspAbFlash {
    flash: SharedFlash,
    slots: [Region; 2],
    erased_end: [u32; 2],
}

impl EspAbFlash {
    fn range(
        &self,
        slot: Slot,
        offset: usize,
        len: usize,
    ) -> Result<(Region, u32, u32), FlashError> {
        let region = self.slots[slot_index(slot)];
        let start = u32::try_from(offset).map_err(|_| FlashError::InvalidSlotOrRange)?;
        let len = u32::try_from(len).map_err(|_| FlashError::InvalidSlotOrRange)?;
        let end = start
            .checked_add(len)
            .filter(|&end| end <= region.size)
            .ok_or(FlashError::InvalidSlotOrRange)?;
        Ok((region, start, end))
    }
}

impl OtaFlash for EspAbFlash {
    fn slot_capacity(&self) -> usize {
        self.slots[0].size.min(self.slots[1].size) as usize
    }

    fn erase_slot(&mut self, slot: Slot) -> Result<(), FlashError> {
        // Erasing happens lazily in write_slot, one sector at a time.
        self.erased_end[slot_index(slot)] = 0;
        Ok(())
    }

    fn write_slot(&mut self, slot: Slot, offset: usize, data: &[u8]) -> Result<(), FlashError> {
        let (region, start, end) = self.range(slot, offset, data.len())?;
        if start % 4 != 0 {
            return Err(FlashError::InvalidSlotOrRange);
        }
        let index = slot_index(slot);
        let mut f = self.flash.borrow_mut();
        let erase_to = end.div_ceil(SECTOR) * SECTOR;
        if erase_to > self.erased_end[index] {
            NorFlash::erase(
                &mut *f,
                region.offset + self.erased_end[index],
                region.offset + erase_to,
            )
            .map_err(|_| FlashError::WriteFailed)?;
            self.erased_end[index] = erase_to;
        }
        // Flash writes are 4-byte aligned: pad the last chunk's tail with erased bytes.
        let whole = data.len() & !3;
        if whole > 0 {
            NorFlash::write(&mut *f, region.offset + start, &data[..whole])
                .map_err(|_| FlashError::WriteFailed)?;
        }
        if whole < data.len() {
            let mut tail = [0xFF_u8; 4];
            tail[..data.len() - whole].copy_from_slice(&data[whole..]);
            let tail_at = region.offset + start + u32::try_from(whole).unwrap_or(u32::MAX);
            NorFlash::write(&mut *f, tail_at, &tail).map_err(|_| FlashError::WriteFailed)?;
        }
        Ok(())
    }

    fn read_slot(&self, slot: Slot, offset: usize, out: &mut [u8]) -> Result<(), FlashError> {
        let (region, start, _) = self.range(slot, offset, out.len())?;
        ReadStorage::read(&mut *self.flash.borrow_mut(), region.offset + start, out)
            .map_err(|_| FlashError::WriteFailed)
    }
}

/// Converts a `TGW1` wire offer into the `tgw-ota-core` type (identical layout).
#[must_use]
pub const fn offer_to_core(o: &tgw1_wire::OtaOfferPayload) -> tgw2_proto::OtaOfferPayload {
    tgw2_proto::OtaOfferPayload {
        version_code: o.version_code,
        image_size: o.image_size,
        chunk_size: o.chunk_size,
        hw_rev: o.hw_rev,
        flags: o.flags,
        sha256: o.sha256,
        ed25519_sig: o.ed25519_sig,
    }
}

/// Converts a `TGW1` wire chunk into the `tgw-ota-core` type (identical layout).
#[must_use]
pub const fn chunk_to_core(c: &tgw1_wire::OtaChunkPayload) -> tgw2_proto::OtaChunkPayload {
    tgw2_proto::OtaChunkPayload {
        version_code: c.version_code,
        offset: c.offset,
        len: c.len,
        data: c.data,
    }
}

/// Converts a `tgw-ota-core` status into the `TGW1` wire type.
#[must_use]
pub const fn status_to_wire(s: &tgw2_proto::OtaStatusPayload) -> tgw1_wire::OtaStatusPayload {
    use tgw1_wire::{OtaErrorCode as E, OtaState as S};
    use tgw2_proto::{OtaErrorCode as CE, OtaState as CS};
    tgw1_wire::OtaStatusPayload {
        version_code: s.version_code,
        state: match s.state {
            CS::Idle => S::Idle,
            CS::Downloading => S::Downloading,
            CS::VerifiedPendingReboot => S::VerifiedPendingReboot,
            CS::PendingTrial => S::PendingTrial,
            CS::Confirmed => S::Confirmed,
            CS::RolledBack => S::RolledBack,
            CS::Rejected => S::Rejected,
        },
        error_code: match s.error_code {
            CE::None => E::None,
            CE::BadSignature => E::BadSignature,
            CE::RollbackBlocked => E::RollbackBlocked,
            CE::HardwareMismatch => E::HardwareMismatch,
            CE::ImageTooLarge => E::ImageTooLarge,
            CE::BadOffset => E::BadOffset,
            CE::HashMismatch => E::HashMismatch,
            CE::FlashError => E::FlashError,
            CE::WatchdogRollback => E::WatchdogRollback,
        },
        bytes_received: s.bytes_received,
    }
}
