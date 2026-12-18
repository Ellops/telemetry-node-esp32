//! Partition lookup by label.
//!
//! `tgwstate` (the OTA trial marker) and `tgwcfg` (the device config record) are both
//! `data, undefined` partitions, so a lookup by type alone returns whichever comes first in the
//! table. Every TGW partition is found by its label instead.

use esp_bootloader_esp_idf::partitions::PartitionTable;

/// A partition's place in flash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Region {
    /// Byte offset from the start of flash.
    pub offset: u32,
    /// Size in bytes.
    pub size: u32,
}

/// Returns the partition named `label`, if the table has one.
#[must_use]
pub fn find_labeled(table: &PartitionTable<'_>, label: &str) -> Option<Region> {
    table
        .iter()
        .find(|entry| entry.label_as_str() == label)
        .map(|entry| Region {
            offset: entry.offset(),
            size: entry.len(),
        })
}
