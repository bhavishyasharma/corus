//! Tones: a generator, for what is played without a recording, and a
//! detector (the Goertzel algorithm), for checking what is heard.

use std::f32::consts::TAU;

use crate::SAMPLE_RATE;

/// A sine tone, frame after frame without a break in phase.
#[derive(Debug, Clone)]
pub struct Tone {
    step: f32,
    phase: f32,
    amplitude: f32,
}

impl Tone {
    /// `frequency` in Hz; `amplitude` of full scale, 0 to 1.
    pub fn new(frequency: f32, amplitude: f32) -> Tone {
        Tone {
            step: TAU * frequency / SAMPLE_RATE as f32,
            phase: 0.0,
            amplitude: amplitude.clamp(0.0, 1.0) * f32::from(i16::MAX),
        }
    }

    /// The next `len` samples.
    pub fn frame(&mut self, len: usize) -> Vec<i16> {
        (0..len)
            .map(|_| {
                let s = self.phase.sin() * self.amplitude;
                self.phase = (self.phase + self.step) % TAU;
                s as i16
            })
            .collect()
    }
}

/// The power of `frequency` in `samples`, relative to their whole power:
/// near 1 for a pure tone of that frequency, near 0 for silence or
/// another tone.
pub fn share(samples: &[i16], frequency: f32) -> f32 {
    if samples.is_empty() {
        return 0.0;
    }
    let coefficient = 2.0 * (TAU * frequency / SAMPLE_RATE as f32).cos();
    let (mut s1, mut s2) = (0f64, 0f64);
    let mut total = 0f64;
    for &x in samples {
        let x = f64::from(x);
        let s0 = x + f64::from(coefficient) * s1 - s2;
        s2 = s1;
        s1 = s0;
        total += x * x;
    }
    if total == 0.0 {
        return 0.0;
    }
    let power = s1 * s1 + s2 * s2 - f64::from(coefficient) * s1 * s2;
    // A tone of amplitude A over N samples: power is (A N / 2)², total is A² N / 2.
    (2.0 * power / (samples.len() as f64 * total)) as f32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tone_is_found_and_others_are_not() {
        let mut t = Tone::new(1000.0, 0.5);
        let mut samples = t.frame(160);
        samples.extend(t.frame(640));
        assert!(share(&samples, 1000.0) > 0.9, "{}", share(&samples, 1000.0));
        assert!(share(&samples, 400.0) < 0.05, "{}", share(&samples, 400.0));
        assert_eq!(share(&[0; 160], 1000.0), 0.0);
        assert!(samples.iter().all(|s| s.unsigned_abs() <= 16384));
    }

    #[test]
    fn frames_join_without_a_break() {
        let mut a = Tone::new(440.0, 1.0);
        let joined: Vec<i16> = [a.frame(100), a.frame(60)].concat();
        let whole = Tone::new(440.0, 1.0).frame(160);
        for (x, y) in joined.iter().zip(&whole) {
            assert!((i32::from(*x) - i32::from(*y)).abs() <= 1);
        }
    }
}
