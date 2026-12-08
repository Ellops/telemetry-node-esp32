//! Sensor sampling abstraction for the ESP32-C3 telemetry node.
//!
//! Currently generates deterministic, realistic motor/industrial telemetry so the node can be
//! verified end-to-end in Wokwi or on a bare devkit without external sensors attached.
//!
//! To attach real hardware sensors:
//! - **Temperature (`temperature_c`)**: ESP32-C3 internal temp sensor, I2C BME280, or NTC thermistor via `esp_hal::analog::adc::Adc`.
//! - **Current (`current_a`)**: INA219 over I2C (`esp_hal::i2c::master::I2c`) or ACS712 Hall sensor on ADC.
//! - **Vibration (`vibration_g`)**: MPU6050 / ADXL345 accelerometer over I2C/SPI.
//! - **Battery (`battery_mv`)**: Resistive voltage divider on an ADC channel.

use tgw1_wire::{FLAG_CALIBRATED, FLAG_LOW_BATTERY, TelemetrySample};

#[derive(Debug, Default)]
pub struct SensorSampler {
    sample_index: u32,
}

impl SensorSampler {
    #[must_use]
    pub const fn new() -> Self {
        Self { sample_index: 0 }
    }

    /// Produces the next telemetry sample and protocol status flags.
    pub fn sample(&mut self, rssi_dbm: Option<i16>) -> (TelemetrySample, u8) {
        let phase = (self.sample_index % 16) as f32;
        self.sample_index = self.sample_index.wrapping_add(1);

        let temperature_c = 42.0 + phase * 0.65;
        let current_a = 3.10 + phase * 0.12;
        let vibration_g = 0.28 + phase * 0.025;
        let battery_mv = 3780_u16.saturating_sub(((self.sample_index % 8) * 20) as u16);

        let mut flags = FLAG_CALIBRATED;
        if battery_mv < 3300 {
            flags |= FLAG_LOW_BATTERY;
        }

        (
            TelemetrySample {
                temperature_c,
                current_a,
                vibration_g,
                battery_mv,
                rssi_dbm: rssi_dbm.unwrap_or(-58),
            },
            flags,
        )
    }
}
