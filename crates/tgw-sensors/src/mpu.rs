//! InvenSense MPU-6050 / MPU-6500 / MPU-9250 / MPU-9255 accelerometer over I2C.
//!
//! These parts share the registers used here (power, accelerometer range, the
//! `ACCEL_XOUT_H..TEMP_OUT_L` burst), so one driver serves the plain MPU6050 breakout and a
//! GY-91. The accelerometer runs at ±8 g, since a tap on the desk can pass ±2 g, behind a
//! ~44 Hz low-pass filter so 50 Hz polling does not alias.

use embedded_hal_async::{delay::DelayNs, i2c::I2c};

use crate::{Error, read_reg, write_reg};

/// I2C addresses with the AD0 pin low and high.
pub const ADDRESSES: [u8; 2] = [0x68, 0x69];

const REG_CONFIG: u8 = 0x1A;
const REG_ACCEL_CONFIG: u8 = 0x1C;
const REG_ACCEL_CONFIG2: u8 = 0x1D;
const REG_ACCEL_XOUT_H: u8 = 0x3B;
const REG_PWR_MGMT_1: u8 = 0x6B;
const REG_WHO_AM_I: u8 = 0x75;

const PWR_RESET: u8 = 0x80;
/// Wake up and clock from the best available source (the gyro PLL).
const PWR_CLOCK_AUTO: u8 = 0x01;
/// `DLPF_CFG = 3`: about 44 Hz bandwidth (accelerometer on the MPU-6050, gyro on the others).
const DLPF_44HZ: u8 = 0x03;
/// `ACCEL_FS_SEL = 2`: ±8 g.
const ACCEL_FS_8G: u8 = 0x10;
const LSB_PER_G: f32 = 4096.0;

/// Which part answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Model {
    /// `WHO_AM_I` `0x68`.
    Mpu6050,
    /// `WHO_AM_I` `0x70`, often found on GY-91 boards.
    Mpu6500,
    /// `WHO_AM_I` `0x71`.
    Mpu9250,
    /// `WHO_AM_I` `0x73`.
    Mpu9255,
}

impl Model {
    /// Maps a `WHO_AM_I` value to a supported part.
    #[must_use]
    pub const fn from_who_am_i(id: u8) -> Option<Self> {
        match id {
            0x68 => Some(Self::Mpu6050),
            0x70 => Some(Self::Mpu6500),
            0x71 => Some(Self::Mpu9250),
            0x73 => Some(Self::Mpu9255),
            _ => None,
        }
    }

    /// Part name, as printed in logs and the monitor report.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Mpu6050 => "MPU-6050",
            Self::Mpu6500 => "MPU-6500",
            Self::Mpu9250 => "MPU-9250",
            Self::Mpu9255 => "MPU-9255",
        }
    }

    /// The MPU-6500 family filters the accelerometer through its own register.
    const fn has_accel_config2(self) -> bool {
        !matches!(self, Self::Mpu6050)
    }

    fn die_temperature_c(self, raw: i16) -> f32 {
        match self {
            Self::Mpu6050 => f32::from(raw) / 340.0 + 36.53,
            _ => f32::from(raw) / 333.87 + 21.0,
        }
    }
}

/// One accelerometer reading.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Motion {
    /// Acceleration on X, Y and Z, in g (gravity included).
    pub accel_g: [f32; 3],
    /// Die temperature, in °C. It runs a few degrees above the room.
    pub die_temperature_c: f32,
}

/// A configured accelerometer at a known address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mpu {
    address: u8,
    model: Model,
}

impl Mpu {
    /// Looks for a supported part at both addresses, resets it and sets it up.
    ///
    /// # Errors
    /// [`Error::NotFound`] if nothing answers, [`Error::UnknownChip`] if the first chip that
    /// answers has an unsupported `WHO_AM_I`, or [`Error::Bus`] if setting it up fails.
    pub async fn probe<I: I2c, D: DelayNs>(
        i2c: &mut I,
        delay: &mut D,
    ) -> Result<Self, Error<I::Error>> {
        for address in ADDRESSES {
            let Ok(id) = read_reg(i2c, address, REG_WHO_AM_I).await else {
                continue;
            };
            let model = Model::from_who_am_i(id).ok_or(Error::UnknownChip { address, id })?;
            let mpu = Self { address, model };
            mpu.init(i2c, delay).await?;
            return Ok(mpu);
        }
        Err(Error::NotFound)
    }

    async fn init<I: I2c, D: DelayNs>(&self, i2c: &mut I, delay: &mut D) -> Result<(), I::Error> {
        write_reg(i2c, self.address, REG_PWR_MGMT_1, PWR_RESET).await?;
        delay.delay_ms(100).await;
        write_reg(i2c, self.address, REG_PWR_MGMT_1, PWR_CLOCK_AUTO).await?;
        delay.delay_ms(10).await;
        write_reg(i2c, self.address, REG_CONFIG, DLPF_44HZ).await?;
        write_reg(i2c, self.address, REG_ACCEL_CONFIG, ACCEL_FS_8G).await?;
        if self.model.has_accel_config2() {
            write_reg(i2c, self.address, REG_ACCEL_CONFIG2, DLPF_44HZ).await?;
        }
        Ok(())
    }

    /// Reads acceleration and die temperature in one burst.
    ///
    /// # Errors
    /// Returns [`Error::Bus`] if the transfer fails.
    pub async fn read<I: I2c>(&self, i2c: &mut I) -> Result<Motion, Error<I::Error>> {
        let mut raw = [0u8; 8];
        i2c.write_read(self.address, &[REG_ACCEL_XOUT_H], &mut raw)
            .await?;
        Ok(self.decode(&raw))
    }

    /// Converts the 8-byte `ACCEL_XOUT_H..TEMP_OUT_L` burst (big-endian `i16`s).
    #[must_use]
    pub fn decode(&self, raw: &[u8; 8]) -> Motion {
        let word = |i: usize| i16::from_be_bytes([raw[i], raw[i + 1]]);
        Motion {
            accel_g: [
                f32::from(word(0)) / LSB_PER_G,
                f32::from(word(2)) / LSB_PER_G,
                f32::from(word(4)) / LSB_PER_G,
            ],
            die_temperature_c: self.model.die_temperature_c(word(6)),
        }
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

    fn approx(a: f32, b: f32) -> bool {
        (a - b).abs() < 1e-3
    }

    #[test]
    fn sets_up_an_mpu6500_at_the_high_address() {
        let mut bus = FakeBus::default().with_chip(0x69, &[(REG_WHO_AM_I, &[0x70])]);
        let mpu = block_on(Mpu::probe(&mut bus, &mut NoDelay)).unwrap();
        assert_eq!(mpu.model(), Model::Mpu6500);
        assert_eq!(mpu.address(), 0x69);
        assert_eq!(
            bus.writes,
            [
                (0x69, REG_PWR_MGMT_1, PWR_RESET),
                (0x69, REG_PWR_MGMT_1, PWR_CLOCK_AUTO),
                (0x69, REG_CONFIG, DLPF_44HZ),
                (0x69, REG_ACCEL_CONFIG, ACCEL_FS_8G),
                (0x69, REG_ACCEL_CONFIG2, DLPF_44HZ),
            ]
        );
    }

    #[test]
    fn leaves_the_reserved_register_alone_on_an_mpu6050() {
        let mut bus = FakeBus::default().with_chip(0x68, &[(REG_WHO_AM_I, &[0x68])]);
        let mpu = block_on(Mpu::probe(&mut bus, &mut NoDelay)).unwrap();
        assert_eq!(mpu.model(), Model::Mpu6050);
        assert!(bus.writes.iter().all(|w| w.1 != REG_ACCEL_CONFIG2));
        assert_eq!(bus.reg(0x68, REG_ACCEL_CONFIG), ACCEL_FS_8G);
    }

    #[test]
    fn reports_a_missing_or_unknown_chip() {
        let mut empty = FakeBus::default();
        assert_eq!(
            block_on(Mpu::probe(&mut empty, &mut NoDelay)),
            Err(Error::NotFound)
        );
        let mut other = FakeBus::default().with_chip(0x68, &[(REG_WHO_AM_I, &[0xEA])]);
        assert_eq!(
            block_on(Mpu::probe(&mut other, &mut NoDelay)),
            Err(Error::UnknownChip {
                address: 0x68,
                id: 0xEA
            })
        );
        assert!(
            other.writes.is_empty(),
            "an unknown chip must not be written"
        );
    }

    #[test]
    fn converts_counts_to_g_at_8g_full_scale() {
        // +1 g on Z (4096 counts), -0.5 g on X, 0.25 g on Y; temperature raw 0.
        let mut bus = FakeBus::default().with_chip(
            0x68,
            &[
                (REG_WHO_AM_I, &[0x71]),
                (
                    REG_ACCEL_XOUT_H,
                    &[0xF8, 0x00, 0x04, 0x00, 0x10, 0x00, 0x00, 0x00],
                ),
            ],
        );
        let mpu = block_on(Mpu::probe(&mut bus, &mut NoDelay)).unwrap();
        let m = block_on(mpu.read(&mut bus)).unwrap();
        assert!(approx(m.accel_g[0], -0.5), "{m:?}");
        assert!(approx(m.accel_g[1], 0.25), "{m:?}");
        assert!(approx(m.accel_g[2], 1.0), "{m:?}");
        assert!(approx(m.die_temperature_c, 21.0), "{m:?}");
    }

    #[test]
    fn uses_each_family_temperature_formula() {
        // Register-map formulas: MPU-6050 raw/340 + 36.53, MPU-6500 family raw/333.87 + 21.
        let raw = (-1700_i16).to_be_bytes();
        let burst = [0, 0, 0, 0, 0, 0, raw[0], raw[1]];
        let mpu6050 = Mpu {
            address: 0x68,
            model: Model::Mpu6050,
        };
        assert!(approx(mpu6050.decode(&burst).die_temperature_c, 31.53));
        let raw = 2000_i16.to_be_bytes();
        let burst = [0, 0, 0, 0, 0, 0, raw[0], raw[1]];
        let mpu9250 = Mpu {
            address: 0x68,
            model: Model::Mpu9250,
        };
        assert!(approx(
            mpu9250.decode(&burst).die_temperature_c,
            2000.0 / 333.87 + 21.0
        ));
    }

    #[test]
    fn rereads_after_the_chip_updates() {
        let mut bus = FakeBus::default().with_chip(0x68, &[(REG_WHO_AM_I, &[0x68])]);
        let mpu = block_on(Mpu::probe(&mut bus, &mut NoDelay)).unwrap();
        bus.set_regs(0x68, REG_ACCEL_XOUT_H, &[0x20, 0x00]); // +2 g on X
        let m = block_on(mpu.read(&mut bus)).unwrap();
        assert!(approx(m.accel_g[0], 2.0), "{m:?}");
    }
}
