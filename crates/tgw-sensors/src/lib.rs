#![no_std]
#![forbid(unsafe_code)]

//! `#![no_std]` sensor support for TGW nodes, kept apart from the firmware so it runs and is
//! tested on any host.
//!
//! - [`mpu`]: InvenSense MPU-6050, MPU-6500, MPU-9250 and MPU-9255 accelerometers. GY-91 boards
//!   sold as "MPU-9250" often carry an MPU-6500; both work, since only the accelerometer is used.
//! - [`bmp280`]: Bosch BMP280 and BME280 temperature and pressure (BME280 humidity is not read).
//! - [`vibration`]: splits gravity from motion and keeps peak and RMS figures over a window, so a
//!   tap between two telemetry frames still shows up in the next one.
//! - [`report`]: the one-line JSON report the firmware prints for the desktop monitor.
//!
//! The drivers do not own the bus. Every call borrows it, so one task can drive both chips of a
//! GY-91 over the same I2C peripheral without a bus-sharing layer.

pub mod bmp280;
pub mod mpu;
pub mod report;
pub mod vibration;

use embedded_hal_async::i2c::I2c;

/// Why a sensor call failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error<E> {
    /// The I2C transfer failed.
    Bus(E),
    /// No chip answered at any of the driver's addresses.
    NotFound,
    /// A chip answered with an ID this driver does not support.
    UnknownChip {
        /// 7-bit I2C address that answered.
        address: u8,
        /// Value of the chip's ID register.
        id: u8,
    },
    /// The chip has not finished its first measurement yet.
    NotReady,
}

impl<E> From<E> for Error<E> {
    fn from(err: E) -> Self {
        Self::Bus(err)
    }
}

async fn read_reg<I: I2c>(i2c: &mut I, address: u8, reg: u8) -> Result<u8, I::Error> {
    let mut value = [0u8];
    i2c.write_read(address, &[reg], &mut value).await?;
    Ok(value[0])
}

async fn write_reg<I: I2c>(i2c: &mut I, address: u8, reg: u8, value: u8) -> Result<(), I::Error> {
    i2c.write(address, &[reg, value]).await
}

#[cfg(test)]
mod fake {
    //! A register-file I2C bus and a poll-to-completion executor for driver tests.

    extern crate std;

    use core::future::Future;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};
    use embedded_hal_async::delay::DelayNs;
    use embedded_hal_async::i2c::{ErrorKind, ErrorType, I2c, NoAcknowledgeSource, Operation};
    use std::vec::Vec;

    /// Runs a future whose every await completes at once, as with [`FakeBus`].
    pub fn block_on<F: Future>(future: F) -> F::Output {
        let mut future = pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            if let Poll::Ready(out) = future.as_mut().poll(&mut cx) {
                return out;
            }
        }
    }

    /// Chips at 7-bit addresses, each a 256-byte register file with auto-increment.
    #[derive(Default)]
    pub struct FakeBus {
        chips: Vec<(u8, [u8; 256], u8)>,
        /// Every register write, in order: (address, register, value).
        pub writes: Vec<(u8, u8, u8)>,
    }

    impl FakeBus {
        pub fn with_chip(mut self, address: u8, regs: &[(u8, &[u8])]) -> Self {
            let mut file = [0u8; 256];
            for &(reg, bytes) in regs {
                file[usize::from(reg)..usize::from(reg) + bytes.len()].copy_from_slice(bytes);
            }
            self.chips.push((address, file, 0));
            self
        }

        pub fn reg(&self, address: u8, reg: u8) -> u8 {
            let chip = self.chips.iter().find(|c| c.0 == address).unwrap();
            chip.1[usize::from(reg)]
        }

        pub fn set_regs(&mut self, address: u8, reg: u8, bytes: &[u8]) {
            let chip = self.chips.iter_mut().find(|c| c.0 == address).unwrap();
            chip.1[usize::from(reg)..usize::from(reg) + bytes.len()].copy_from_slice(bytes);
        }
    }

    impl ErrorType for FakeBus {
        type Error = ErrorKind;
    }

    impl I2c for FakeBus {
        async fn transaction(
            &mut self,
            address: u8,
            operations: &mut [Operation<'_>],
        ) -> Result<(), Self::Error> {
            let Some(chip) = self.chips.iter_mut().find(|c| c.0 == address) else {
                return Err(ErrorKind::NoAcknowledge(NoAcknowledgeSource::Address));
            };
            for op in operations {
                match op {
                    Operation::Write(bytes) => {
                        let Some((&reg, data)) = bytes.split_first() else {
                            continue;
                        };
                        chip.2 = reg;
                        for &value in data {
                            chip.1[usize::from(chip.2)] = value;
                            self.writes.push((address, chip.2, value));
                            chip.2 = chip.2.wrapping_add(1);
                        }
                    }
                    Operation::Read(buf) => {
                        for byte in buf.iter_mut() {
                            *byte = chip.1[usize::from(chip.2)];
                            chip.2 = chip.2.wrapping_add(1);
                        }
                    }
                }
            }
            Ok(())
        }
    }

    /// A delay that returns at once.
    pub struct NoDelay;

    impl DelayNs for NoDelay {
        async fn delay_ns(&mut self, _ns: u32) {}
    }
}
