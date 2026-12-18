//! Sensors for the ESP32-C3 telemetry node.
//!
//! A GY-91 (MPU-9250 or MPU-6500 plus BMP280), a plain MPU6050 breakout or a BMP280/BME280 on
//! I2C (SDA = GPIO6, SCL = GPIO7, 3V3, GND) gives real vibration, temperature and pressure:
//!
//! - [`sensor_task`] polls the accelerometer at 50 Hz, keeps the peak dynamic acceleration for
//!   the next gateway frame and prints a [`Report`] line for the desktop monitor every 200 ms.
//! - [`SensorSampler`] builds each gateway frame from the latest real readings and simulates the
//!   rest: current and battery always, and everything when no sensor answers (Wokwi, a bare
//!   board).
//!
//! GPIO8 (status LED) and GPIO9 (BOOT button) are taken on the SuperMini, so the I2C pins are not
//! the Arduino defaults.

use core::cell::RefCell;
use core::fmt::Debug;

use critical_section::Mutex;
use embassy_time::{Delay, Duration, Instant, Ticker, with_timeout};
use esp_hal::{Async, i2c::master::I2c};
use log::{info, warn};
use tgw_sensors::{
    Error,
    bmp280::Bmp280,
    mpu::Mpu,
    report::Report,
    vibration::{GravityFilter, Window},
};
use tgw1_wire::{FLAG_CALIBRATED, FLAG_FAULT, FLAG_LOW_BATTERY, TelemetrySample};

/// I2C data pin, for log messages.
pub const SDA_GPIO: u8 = 6;
/// I2C clock pin, for log messages.
pub const SCL_GPIO: u8 = 7;

const POLL_PERIOD: Duration = Duration::from_millis(20);
const POLLS_PER_REPORT: u32 = 10;
/// About a 1 s time constant at 50 Hz: slow enough to pass taps, fast enough to follow a tilt.
const GRAVITY_ALPHA: f32 = 0.02;
/// Upper bound for one I2C call, so a stuck bus cannot stall the task.
const I2C_TIMEOUT: Duration = Duration::from_millis(50);
/// Log the first failed read, then one in this many.
const ERROR_LOG_EVERY: u32 = 250;

/// What the sensor task shares with the frame builder.
struct Shared {
    imu_present: bool,
    thermometer_present: bool,
    frame_window: Window,
    temperature_c: Option<f32>,
}

static SHARED: Mutex<RefCell<Shared>> = Mutex::new(RefCell::new(Shared {
    imu_present: false,
    thermometer_present: false,
    frame_window: Window::new(),
    temperature_c: None,
}));

/// Builds the sample in each gateway frame.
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
    ///
    /// With an accelerometer, `vibration_g` is the peak dynamic acceleration since the previous
    /// frame, so a tap between frames still shows. Temperature comes from the BMP280, or the
    /// accelerometer's die when there is no BMP280. Anything without a sensor is simulated. A
    /// sensor that was found but has no fresh reading sends 0 and sets [`FLAG_FAULT`].
    pub fn sample(&mut self, rssi_dbm: Option<i16>) -> (TelemetrySample, u8) {
        let phase = (self.sample_index % 16) as f32;
        self.sample_index = self.sample_index.wrapping_add(1);

        let (imu_present, thermometer_present, window, temperature) =
            critical_section::with(|cs| {
                let mut shared = SHARED.borrow_ref_mut(cs);
                (
                    shared.imu_present,
                    shared.thermometer_present,
                    shared.frame_window.take(),
                    shared.temperature_c,
                )
            });

        let mut fault = false;
        let temperature_c = match (temperature, thermometer_present) {
            (Some(t), _) => t,
            (None, true) => {
                fault = true;
                0.0
            }
            (None, false) => 42.0 + phase * 0.65,
        };
        let vibration_g = match (window, imu_present) {
            (Some(w), _) => w.peak_g,
            (None, true) => {
                fault = true;
                0.0
            }
            (None, false) => 0.28 + phase * 0.025,
        };
        let current_a = 3.10 + phase * 0.12;
        let battery_mv = 3780_u16.saturating_sub(((self.sample_index % 8) * 20) as u16);

        let mut flags = FLAG_CALIBRATED;
        if battery_mv < 3300 {
            flags |= FLAG_LOW_BATTERY;
        }
        if fault {
            flags |= FLAG_FAULT;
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

/// Counts failed reads and logs a few of them.
struct ErrorLog {
    what: &'static str,
    count: u32,
}

impl ErrorLog {
    const fn new(what: &'static str) -> Self {
        Self { what, count: 0 }
    }

    fn note(&mut self, err: &dyn Debug) {
        if self.count.is_multiple_of(ERROR_LOG_EVERY) {
            warn!(
                "{} read failed ({} so far): {err:?}",
                self.what,
                self.count + 1
            );
        }
        self.count = self.count.wrapping_add(1);
    }
}

/// Finds the sensors, then samples them until the board resets. Returns at once if none answers.
#[embassy_executor::task]
pub async fn sensor_task(mut i2c: I2c<'static, Async>, device_uid: u32) {
    let mut delay = Delay;

    let imu = match with_timeout(I2C_TIMEOUT * 4, Mpu::probe(&mut i2c, &mut delay)).await {
        Ok(Ok(imu)) => {
            info!(
                "Accelerometer: {} at 0x{:02X}",
                imu.model().name(),
                imu.address()
            );
            Some(imu)
        }
        Ok(Err(Error::NotFound)) => None,
        Ok(Err(err)) => {
            warn!("Accelerometer not usable: {err:?}");
            None
        }
        Err(_) => {
            warn!("Accelerometer probe timed out");
            None
        }
    };
    let climate = match with_timeout(I2C_TIMEOUT * 2, Bmp280::probe(&mut i2c, &mut delay)).await {
        Ok(Ok(bmp)) => {
            info!(
                "Climate sensor: {} at 0x{:02X}",
                bmp.model().name(),
                bmp.address()
            );
            Some(bmp)
        }
        Ok(Err(Error::NotFound)) => None,
        Ok(Err(err)) => {
            warn!("Climate sensor not usable: {err:?}");
            None
        }
        Err(_) => {
            warn!("Climate sensor probe timed out");
            None
        }
    };
    if imu.is_none() && climate.is_none() {
        info!(
            "No sensors on I2C (SDA GPIO{SDA_GPIO}, SCL GPIO{SCL_GPIO}): frames carry simulated \
             values"
        );
        return;
    }

    critical_section::with(|cs| {
        let mut shared = SHARED.borrow_ref_mut(cs);
        shared.imu_present = imu.is_some();
        shared.thermometer_present = true; // the BMP280, or else the accelerometer's die
    });
    let imu_name = imu.map(|m| m.model().name());
    let temperature_source = climate.map(|c| c.model().name()).or(imu_name);

    let mut filter = GravityFilter::new(GRAVITY_ALPHA);
    let mut report_window = Window::new();
    let mut temperature_c = None;
    let mut pressure_pa = None;
    let mut imu_errors = ErrorLog::new("Accelerometer");
    let mut climate_errors = ErrorLog::new("Climate sensor");
    let mut ticker = Ticker::every(POLL_PERIOD);
    let mut polls = 0_u32;
    let mut counter = 0_u32;

    loop {
        ticker.next().await;

        if let Some(imu) = imu {
            let motion = match with_timeout(I2C_TIMEOUT, imu.read(&mut i2c)).await {
                Ok(Ok(motion)) => Some(motion),
                Ok(Err(err)) => {
                    imu_errors.note(&err);
                    None
                }
                Err(timeout) => {
                    imu_errors.note(&timeout);
                    None
                }
            };
            if let Some(motion) = motion {
                let g = filter.dynamic_g(motion.accel_g);
                report_window.push(g);
                critical_section::with(|cs| SHARED.borrow_ref_mut(cs).frame_window.push(g));
            }
            if climate.is_none() {
                // Without a BMP280 the die is the thermometer: no reading, no temperature.
                temperature_c = motion.map(|m| m.die_temperature_c);
            }
        }

        polls = polls.wrapping_add(1);
        if !polls.is_multiple_of(POLLS_PER_REPORT) {
            continue;
        }

        if let Some(bmp) = climate {
            match with_timeout(I2C_TIMEOUT, bmp.read(&mut i2c)).await {
                Ok(Ok(reading)) => {
                    temperature_c = Some(reading.temperature_c);
                    pressure_pa = Some(reading.pressure_pa);
                }
                Ok(Err(Error::NotReady)) => {}
                Ok(Err(err)) => {
                    climate_errors.note(&err);
                    (temperature_c, pressure_pa) = (None, None);
                }
                Err(timeout) => {
                    climate_errors.note(&timeout);
                    (temperature_c, pressure_pa) = (None, None);
                }
            }
        }
        critical_section::with(|cs| SHARED.borrow_ref_mut(cs).temperature_c = temperature_c);

        counter = counter.wrapping_add(1);
        esp_println::println!(
            "{}",
            Report {
                device_uid,
                counter,
                uptime_ms: Instant::now().as_millis(),
                imu: imu_name,
                vibration: report_window.take(),
                temperature_source,
                temperature_c,
                pressure_pa,
            }
        );
    }
}
