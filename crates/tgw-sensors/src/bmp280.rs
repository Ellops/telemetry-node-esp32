//! Bosch BMP280 / BME280 temperature and pressure over I2C.
//!
//! The chip runs in normal mode (temperature ×2, pressure ×16 oversampling, IIR filter 16,
//! 125 ms standby) and keeps measuring on its own; [`Bmp280::read`] fetches the latest result and
//! applies the 32-bit temperature and 64-bit pressure compensation from the datasheet.

use embedded_hal_async::{delay::DelayNs, i2c::I2c};

use crate::{Error, read_reg, write_reg};

/// I2C addresses with the SDO pin low and high.
pub const ADDRESSES: [u8; 2] = [0x76, 0x77];

const REG_CALIB: u8 = 0x88;
const REG_ID: u8 = 0xD0;
const REG_RESET: u8 = 0xE0;
const REG_CTRL_MEAS: u8 = 0xF4;
const REG_CONFIG: u8 = 0xF5;
const REG_DATA: u8 = 0xF7;

const RESET_WORD: u8 = 0xB6;
/// `t_sb = 125 ms` (`0b010`), `filter = 16` (`0b100`).
const CONFIG_VALUE: u8 = (0b010 << 5) | (0b100 << 2);
/// `osrs_t = ×2` (`0b010`), `osrs_p = ×16` (`0b101`), normal mode (`0b11`).
const CTRL_MEAS_VALUE: u8 = (0b010 << 5) | (0b101 << 2) | 0b11;
const _: () = assert!(CONFIG_VALUE == 0x50 && CTRL_MEAS_VALUE == 0x57);
/// What a data register holds before the first measurement.
const ADC_SKIPPED: i32 = 0x80000;

/// Which part answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Model {
    /// Chip ID `0x58` (`0x56` and `0x57` on samples).
    Bmp280,
    /// Chip ID `0x60`. Only temperature and pressure are read.
    Bme280,
}

impl Model {
    /// Maps a chip ID to a supported part.
    #[must_use]
    pub const fn from_chip_id(id: u8) -> Option<Self> {
        match id {
            0x56..=0x58 => Some(Self::Bmp280),
            0x60 => Some(Self::Bme280),
            _ => None,
        }
    }

    /// Part name, as printed in logs and the monitor report.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Bmp280 => "BMP280",
            Self::Bme280 => "BME280",
        }
    }
}

/// The factory trimming values stored in each chip (`dig_T1` .. `dig_P9`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Calibration {
    t1: u16,
    t2: i16,
    t3: i16,
    p1: u16,
    p2: i16,
    p3: i16,
    p4: i16,
    p5: i16,
    p6: i16,
    p7: i16,
    p8: i16,
    p9: i16,
}

impl Calibration {
    /// Parses registers `0x88..=0x9F` (little-endian words).
    #[must_use]
    pub fn from_registers(raw: &[u8; 24]) -> Self {
        let u = |i: usize| u16::from_le_bytes([raw[2 * i], raw[2 * i + 1]]);
        let s = |i: usize| i16::from_le_bytes([raw[2 * i], raw[2 * i + 1]]);
        Self {
            t1: u(0),
            t2: s(1),
            t3: s(2),
            p1: u(3),
            p2: s(4),
            p3: s(5),
            p4: s(6),
            p5: s(7),
            p6: s(8),
            p7: s(9),
            p8: s(10),
            p9: s(11),
        }
    }

    /// Returns `(t_fine, temperature in 0.01 °C)` for a raw 20-bit temperature.
    #[must_use]
    pub fn compensate_temperature(&self, adc_t: i32) -> (i32, i32) {
        let t1 = i32::from(self.t1);
        let var1 = (((adc_t >> 3) - (t1 << 1)) * i32::from(self.t2)) >> 11;
        let delta = (adc_t >> 4) - t1;
        let var2 = (((delta * delta) >> 12) * i32::from(self.t3)) >> 14;
        let t_fine = var1 + var2;
        (t_fine, (t_fine * 5 + 128) >> 8)
    }

    /// Returns pressure in Pa as unsigned Q24.8 (divide by 256), or `None` if the calibration
    /// would divide by zero.
    #[must_use]
    pub fn compensate_pressure(&self, adc_p: i32, t_fine: i32) -> Option<u32> {
        let mut var1 = i64::from(t_fine) - 128_000;
        let mut var2 = var1 * var1 * i64::from(self.p6);
        var2 += (var1 * i64::from(self.p5)) << 17;
        var2 += i64::from(self.p4) << 35;
        var1 = ((var1 * var1 * i64::from(self.p3)) >> 8) + ((var1 * i64::from(self.p2)) << 12);
        var1 = (((1_i64 << 47) + var1) * i64::from(self.p1)) >> 33;
        if var1 == 0 {
            return None;
        }
        let mut p = 1_048_576 - i64::from(adc_p);
        p = (((p << 31) - var2) * 3125) / var1;
        let var1 = (i64::from(self.p9) * (p >> 13) * (p >> 13)) >> 25;
        let var2 = (i64::from(self.p8) * p) >> 19;
        p = ((p + var1 + var2) >> 8) + (i64::from(self.p7) << 4);
        u32::try_from(p).ok()
    }
}

/// One temperature and pressure reading.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Climate {
    /// Temperature, in °C.
    pub temperature_c: f32,
    /// Pressure, in Pa.
    pub pressure_pa: f32,
}

/// A configured BMP280 or BME280 at a known address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bmp280 {
    address: u8,
    model: Model,
    calibration: Calibration,
}

impl Bmp280 {
    /// Looks for a supported part at both addresses, resets it, reads its calibration and starts
    /// normal-mode measurements.
    ///
    /// # Errors
    /// [`Error::NotFound`] if nothing answers, [`Error::UnknownChip`] if the first chip that
    /// answers has an unsupported ID, or [`Error::Bus`] if setting it up fails.
    pub async fn probe<I: I2c, D: DelayNs>(
        i2c: &mut I,
        delay: &mut D,
    ) -> Result<Self, Error<I::Error>> {
        for address in ADDRESSES {
            let Ok(id) = read_reg(i2c, address, REG_ID).await else {
                continue;
            };
            let model = Model::from_chip_id(id).ok_or(Error::UnknownChip { address, id })?;
            write_reg(i2c, address, REG_RESET, RESET_WORD).await?;
            // Start-up takes 2 ms, then the chip copies its calibration out of NVM.
            delay.delay_ms(10).await;
            let mut raw = [0u8; 24];
            i2c.write_read(address, &[REG_CALIB], &mut raw).await?;
            // The filter and standby settings only stick while the chip sleeps, so set them first.
            write_reg(i2c, address, REG_CONFIG, CONFIG_VALUE).await?;
            write_reg(i2c, address, REG_CTRL_MEAS, CTRL_MEAS_VALUE).await?;
            return Ok(Self {
                address,
                model,
                calibration: Calibration::from_registers(&raw),
            });
        }
        Err(Error::NotFound)
    }

    /// Reads the latest temperature and pressure.
    ///
    /// # Errors
    /// [`Error::NotReady`] until the first measurement after [`Bmp280::probe`] completes (about
    /// 45 ms), or [`Error::Bus`] if the transfer fails.
    pub async fn read<I: I2c>(&self, i2c: &mut I) -> Result<Climate, Error<I::Error>> {
        let mut raw = [0u8; 6];
        i2c.write_read(self.address, &[REG_DATA], &mut raw).await?;
        let adc = |i: usize| {
            (i32::from(raw[i]) << 12) | (i32::from(raw[i + 1]) << 4) | (i32::from(raw[i + 2]) >> 4)
        };
        let (adc_p, adc_t) = (adc(0), adc(3));
        if adc_t == ADC_SKIPPED || adc_p == ADC_SKIPPED {
            return Err(Error::NotReady);
        }
        let (t_fine, centi_c) = self.calibration.compensate_temperature(adc_t);
        let pressure = self
            .calibration
            .compensate_pressure(adc_p, t_fine)
            .ok_or(Error::NotReady)?;
        // Both values fit an f32 mantissa to far better than the sensor's noise.
        Ok(Climate {
            temperature_c: centi_c as f32 / 100.0,
            pressure_pa: pressure as f32 / 256.0,
        })
    }

    /// The part that answered.
    #[must_use]
    pub const fn model(&self) -> Model {
        self.model
    }

    /// The 7-bit address it answered at.
    #[must_use]
    pub const fn address(&self) -> u8 {
        self.address
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::{FakeBus, NoDelay, block_on};

    /// The calibration words from the worked example in the BMP280 datasheet.
    fn datasheet_registers() -> [u8; 24] {
        let words: [i32; 12] = [
            27504, 26435, -1000, 36477, -10685, 3024, 2855, 140, -7, 15500, -14600, 6000,
        ];
        let mut raw = [0u8; 24];
        for (i, w) in words.iter().enumerate() {
            let bytes = if i == 0 || i == 3 {
                u16::try_from(*w).unwrap().to_le_bytes()
            } else {
                i16::try_from(*w).unwrap().to_le_bytes()
            };
            raw[2 * i..2 * i + 2].copy_from_slice(&bytes);
        }
        raw
    }

    /// Packs raw 20-bit pressure and temperature into the `0xF7..=0xFC` burst.
    fn data_burst(adc_p: i32, adc_t: i32) -> [u8; 6] {
        let pack = |v: i32| {
            let v = u32::try_from(v).unwrap();
            [(v >> 12) as u8, (v >> 4) as u8, ((v & 0xF) << 4) as u8]
        };
        let (p, t) = (pack(adc_p), pack(adc_t));
        [p[0], p[1], p[2], t[0], t[1], t[2]]
    }

    #[test]
    fn matches_the_datasheet_worked_example() {
        // Datasheet example: adc_T = 519888 and adc_P = 415148 give t_fine = 128422,
        // 25.08 °C and 100653.27 Pa. The example rounds through floating point; the 64-bit
        // integer formula lands within a few hundredths of a pascal.
        let cal = Calibration::from_registers(&datasheet_registers());
        let (t_fine, centi_c) = cal.compensate_temperature(519_888);
        assert_eq!(t_fine, 128_422);
        assert_eq!(centi_c, 2508);
        let q24_8 = cal.compensate_pressure(415_148, t_fine).unwrap();
        let pa = f64::from(q24_8) / 256.0;
        assert!((pa - 100_653.27).abs() < 0.05, "{pa} Pa");
    }

    #[test]
    fn sets_up_and_reads_a_bmp280() {
        let mut bus = FakeBus::default().with_chip(
            0x76,
            &[
                (REG_ID, &[0x58]),
                (REG_CALIB, &datasheet_registers()),
                (REG_DATA, &data_burst(415_148, 519_888)),
            ],
        );
        let bmp = block_on(Bmp280::probe(&mut bus, &mut NoDelay)).unwrap();
        assert_eq!(bmp.model(), Model::Bmp280);
        assert_eq!(bmp.address(), 0x76);
        assert_eq!(
            bus.writes,
            [
                (0x76, REG_RESET, RESET_WORD),
                (0x76, REG_CONFIG, CONFIG_VALUE),
                (0x76, REG_CTRL_MEAS, CTRL_MEAS_VALUE),
            ]
        );
        let c = block_on(bmp.read(&mut bus)).unwrap();
        assert!((c.temperature_c - 25.08).abs() < 1e-4, "{c:?}");
        assert!((c.pressure_pa - 100_653.27).abs() < 0.1, "{c:?}");
    }

    #[test]
    fn finds_a_bme280_at_the_high_address() {
        let mut bus = FakeBus::default().with_chip(
            0x77,
            &[(REG_ID, &[0x60]), (REG_CALIB, &datasheet_registers())],
        );
        let bmp = block_on(Bmp280::probe(&mut bus, &mut NoDelay)).unwrap();
        assert_eq!(bmp.model(), Model::Bme280);
        assert_eq!(bmp.address(), 0x77);
    }

    #[test]
    fn reports_not_ready_before_the_first_measurement() {
        let mut bus = FakeBus::default().with_chip(
            0x76,
            &[
                (REG_ID, &[0x58]),
                (REG_CALIB, &datasheet_registers()),
                (REG_DATA, &data_burst(ADC_SKIPPED, ADC_SKIPPED)),
            ],
        );
        let bmp = block_on(Bmp280::probe(&mut bus, &mut NoDelay)).unwrap();
        assert_eq!(block_on(bmp.read(&mut bus)), Err(Error::NotReady));
    }

    #[test]
    fn reports_a_missing_or_unknown_chip() {
        let mut empty = FakeBus::default();
        assert_eq!(
            block_on(Bmp280::probe(&mut empty, &mut NoDelay)),
            Err(Error::NotFound)
        );
        let mut other = FakeBus::default().with_chip(0x76, &[(REG_ID, &[0x55])]);
        assert_eq!(
            block_on(Bmp280::probe(&mut other, &mut NoDelay)),
            Err(Error::UnknownChip {
                address: 0x76,
                id: 0x55
            })
        );
        assert!(
            other.writes.is_empty(),
            "an unknown chip must not be written"
        );
    }

    #[test]
    fn refuses_a_calibration_that_divides_by_zero() {
        let mut raw = datasheet_registers();
        raw[6..8].copy_from_slice(&0_u16.to_le_bytes()); // dig_P1 = 0
        let cal = Calibration::from_registers(&raw);
        assert_eq!(cal.compensate_pressure(415_148, 128_422), None);
    }
}
