//! Vibration figures from raw acceleration.
//!
//! [`GravityFilter`] tracks the slowly changing gravity vector with a first-order low-pass
//! filter and returns how far each reading departs from it, so a board lying at any angle reads
//! about 0 g at rest. [`Window`] keeps the peak and RMS of those departures between two reports:
//! polling at 50 Hz and reporting the window peak every few seconds still catches a 20 ms tap.

/// Removes gravity from acceleration readings.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GravityFilter {
    alpha: f32,
    gravity: Option<[f32; 3]>,
}

impl GravityFilter {
    /// Builds a filter that moves `alpha` (0 < alpha <= 1) of the way to each new reading. At a
    /// sample rate `f`, the time constant is about `1 / (alpha * f)`: `0.02` at 50 Hz is 1 s.
    #[must_use]
    pub const fn new(alpha: f32) -> Self {
        Self {
            alpha,
            gravity: None,
        }
    }

    /// Returns the size of the reading minus the gravity estimate, in g, then updates the
    /// estimate. The first reading only seeds the estimate and returns 0.
    pub fn dynamic_g(&mut self, accel_g: [f32; 3]) -> f32 {
        let Some(gravity) = self.gravity.as_mut() else {
            self.gravity = Some(accel_g);
            return 0.0;
        };
        let mut sum_sq = 0.0;
        for (g, a) in gravity.iter_mut().zip(accel_g) {
            let d = a - *g;
            sum_sq += d * d;
            *g += self.alpha * d;
        }
        libm::sqrtf(sum_sq)
    }
}

/// Peak and RMS of the dynamic acceleration over one window.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Stats {
    /// Largest single value, in g.
    pub peak_g: f32,
    /// Root mean square, in g.
    pub rms_g: f32,
    /// Number of readings in the window.
    pub samples: u32,
}

/// Collects dynamic acceleration values until [`Window::take`] empties it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Window {
    peak_g: f32,
    sum_sq: f32,
    samples: u32,
}

impl Window {
    /// An empty window.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            peak_g: 0.0,
            sum_sq: 0.0,
            samples: 0,
        }
    }

    /// Adds one value, in g. Non-finite values are skipped.
    pub fn push(&mut self, g: f32) {
        if !g.is_finite() {
            return;
        }
        self.peak_g = self.peak_g.max(g.abs());
        self.sum_sq += g * g;
        self.samples += 1;
    }

    /// Returns the window's figures and starts a new window, or `None` if it holds no values.
    pub fn take(&mut self) -> Option<Stats> {
        let window = core::mem::take(self);
        if window.samples == 0 {
            return None;
        }
        #[allow(
            clippy::cast_precision_loss,
            reason = "a window holds far fewer than 2^24 samples"
        )]
        let mean_sq = window.sum_sq / window.samples as f32;
        Some(Stats {
            peak_g: window.peak_g,
            rms_g: libm::sqrtf(mean_sq),
            samples: window.samples,
        })
    }
}

impl Default for Window {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(a: f32, b: f32) -> bool {
        (a - b).abs() < 1e-4
    }

    #[test]
    fn reads_zero_at_rest_at_any_angle() {
        let mut filter = GravityFilter::new(0.02);
        let tilted = [0.6, 0.0, 0.8]; // 1 g, tipped about 37 degrees
        assert!(close(filter.dynamic_g(tilted), 0.0));
        for _ in 0..100 {
            assert!(close(filter.dynamic_g(tilted), 0.0));
        }
    }

    #[test]
    fn passes_a_short_tap_through() {
        let mut filter = GravityFilter::new(0.02);
        let rest = [0.0, 0.0, 1.0];
        for _ in 0..50 {
            filter.dynamic_g(rest);
        }
        let tap = filter.dynamic_g([0.0, 0.0, 2.5]);
        assert!(close(tap, 1.5), "{tap}");
        // The estimate barely moved, so the board reads near zero again right after.
        let after = filter.dynamic_g(rest);
        assert!(after < 0.05, "{after}");
    }

    #[test]
    fn follows_a_slow_change_of_orientation() {
        let mut filter = GravityFilter::new(0.02);
        filter.dynamic_g([0.0, 0.0, 1.0]);
        let turned = [1.0, 0.0, 0.0];
        let first = filter.dynamic_g(turned);
        assert!(close(first, core::f32::consts::SQRT_2), "{first}");
        let mut last = first;
        for _ in 0..500 {
            last = filter.dynamic_g(turned);
        }
        assert!(last < 0.01, "estimate did not settle: {last}");
    }

    #[test]
    fn keeps_peak_and_rms_per_window() {
        let mut window = Window::new();
        assert_eq!(window.take(), None);
        for g in [0.3, 0.4, -1.2, f32::NAN, 0.0] {
            window.push(g);
        }
        let stats = window.take().unwrap();
        assert_eq!(stats.samples, 4);
        assert!(close(stats.peak_g, 1.2));
        // sqrt((0.09 + 0.16 + 1.44 + 0) / 4)
        assert!(close(stats.rms_g, (1.69_f32 / 4.0).sqrt()), "{stats:?}");
        assert_eq!(window.take(), None, "take must start a new window");
    }
}
