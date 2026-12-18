//! The monitor report: one JSON object per line, behind a fixed prefix, for a desktop tool
//! reading the serial log.
//!
//! ```text
//! TGW:TEL {"v":1,"uid":"0x32000001","n":42,"up_ms":8400,"imu":"MPU-6500","vib_peak_g":0.0123,"vib_rms_g":0.0040,"temp_src":"BMP280","temp_c":27.31,"press_hpa":1008.21}
//! ```
//!
//! | Key | Meaning |
//! |---|---|
//! | `v` | report format version, `1` |
//! | `uid` | device UID, hex |
//! | `n` | report counter since boot |
//! | `up_ms` | uptime, ms |
//! | `imu` | accelerometer part, or `null` |
//! | `vib_peak_g`, `vib_rms_g` | peak and RMS dynamic acceleration since the previous report, g |
//! | `temp_src` | part the temperature comes from, or `null` |
//! | `temp_c` | temperature, °C |
//! | `press_hpa` | pressure, hPa |
//!
//! A reading the node does not have is `null`, never a made-up value: simulated values only go
//! into gateway frames. A reader skips lines without the prefix (ordinary log lines) and should
//! ignore keys it does not know, so later versions can add keys without breaking it.

use core::fmt;

use crate::vibration::Stats;

/// Starts every report line. Everything after it is one JSON object.
pub const PREFIX: &str = "TGW:TEL ";
/// Format version written in the `v` key.
pub const VERSION: u8 = 1;

/// One report. Its [`fmt::Display`] output is the whole line, prefix included, without a newline.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Report<'a> {
    /// Device UID.
    pub device_uid: u32,
    /// Report counter since boot.
    pub counter: u32,
    /// Uptime, ms.
    pub uptime_ms: u64,
    /// Accelerometer part name, if one was found. Must be plain ASCII without quotes.
    pub imu: Option<&'a str>,
    /// Vibration figures since the previous report.
    pub vibration: Option<Stats>,
    /// Part the temperature comes from. Must be plain ASCII without quotes.
    pub temperature_source: Option<&'a str>,
    /// Temperature, °C.
    pub temperature_c: Option<f32>,
    /// Pressure, Pa (written as hPa).
    pub pressure_pa: Option<f32>,
}

/// A JSON number with a fixed count of decimals, or `null` when absent or not finite.
struct Num(Option<f32>, usize);

impl fmt::Display for Num {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(v) if v.is_finite() => write!(f, "{v:.prec$}", prec = self.1),
            _ => f.write_str("null"),
        }
    }
}

/// A JSON string from a trusted ASCII name, or `null`.
struct Name<'a>(Option<&'a str>);

impl fmt::Display for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(name) => write!(f, "\"{name}\""),
            None => f.write_str("null"),
        }
    }
}

impl fmt::Display for Report<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{PREFIX}{{\"v\":{VERSION},\"uid\":\"0x{:08X}\",\"n\":{},\"up_ms\":{},\
             \"imu\":{},\"vib_peak_g\":{},\"vib_rms_g\":{},\
             \"temp_src\":{},\"temp_c\":{},\"press_hpa\":{}}}",
            self.device_uid,
            self.counter,
            self.uptime_ms,
            Name(self.imu),
            Num(self.vibration.map(|v| v.peak_g), 4),
            Num(self.vibration.map(|v| v.rms_g), 4),
            Name(self.temperature_source),
            Num(self.temperature_c, 2),
            Num(self.pressure_pa.map(|pa| pa / 100.0), 2),
        )
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::string::ToString;

    fn full() -> Report<'static> {
        Report {
            device_uid: 0x3200_0001,
            counter: 42,
            uptime_ms: 8400,
            imu: Some("MPU-6500"),
            vibration: Some(Stats {
                peak_g: 0.012_34,
                rms_g: 0.004,
                samples: 10,
            }),
            temperature_source: Some("BMP280"),
            temperature_c: Some(27.314),
            pressure_pa: Some(100_821.0),
        }
    }

    fn json(report: &Report<'_>) -> serde_json::Value {
        let line = report.to_string();
        let body = line
            .strip_prefix(PREFIX)
            .expect("line starts with the prefix");
        serde_json::from_str(body).unwrap_or_else(|e| panic!("not JSON ({e}): {line}"))
    }

    #[test]
    fn writes_the_documented_line() {
        assert_eq!(
            full().to_string(),
            "TGW:TEL {\"v\":1,\"uid\":\"0x32000001\",\"n\":42,\"up_ms\":8400,\
             \"imu\":\"MPU-6500\",\"vib_peak_g\":0.0123,\"vib_rms_g\":0.0040,\
             \"temp_src\":\"BMP280\",\"temp_c\":27.31,\"press_hpa\":1008.21}"
        );
    }

    #[test]
    fn is_one_json_object_on_one_line() {
        let line = full().to_string();
        assert!(!line.contains('\n'));
        let v = json(&full());
        assert_eq!(v["v"], 1);
        assert_eq!(v["uid"], "0x32000001");
        assert_eq!(v["imu"], "MPU-6500");
        assert!((v["press_hpa"].as_f64().unwrap() - 1008.21).abs() < 1e-9);
    }

    #[test]
    fn writes_null_for_missing_or_broken_readings() {
        let bare = Report {
            imu: None,
            vibration: None,
            temperature_source: None,
            temperature_c: Some(f32::NAN),
            pressure_pa: Some(f32::INFINITY),
            ..full()
        };
        let v = json(&bare);
        for key in [
            "imu",
            "vib_peak_g",
            "vib_rms_g",
            "temp_src",
            "temp_c",
            "press_hpa",
        ] {
            assert!(v[key].is_null(), "{key} should be null: {v}");
        }
        assert_eq!(v["n"], 42);
    }

    #[test]
    fn keeps_large_counters_exact() {
        let late = Report {
            counter: u32::MAX,
            uptime_ms: 1 << 40,
            ..full()
        };
        let v = json(&late);
        assert_eq!(v["n"], u64::from(u32::MAX));
        assert_eq!(v["up_ms"], 1_u64 << 40);
    }
}
