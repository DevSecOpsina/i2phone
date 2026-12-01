//! Eight-band noise vocoder for 8 kHz telephone speech. Each worklet gets its own instance.
use std::cell::RefCell;
use std::f32::consts::TAU;

const RATE: f32 = 8000.0;
const EDGES: [f32; 9] = [180., 330., 530., 790., 1110., 1530., 2050., 2720., 3650.];

#[derive(Default)]
struct Delay {
    z1: f32,
    z2: f32,
}

struct Band {
    b: f32,
    a1: f32,
    a2: f32,
    level: f32,
    envelope: f32,
    speech: Delay,
    carrier: Delay,
}

impl Band {
    fn new(low: f32, high: f32) -> Self {
        let center = (low * high).sqrt();
        let omega = TAU * center / RATE;
        // Constant-peak biquad bandpass, using the octave-bandwidth form of the Audio EQ Cookbook.
        let alpha = omega.sin() * (0.5 * (high / low).ln() * omega / omega.sin()).sinh();
        let b = alpha / (1.0 + alpha);
        Self {
            b,
            a1: -2.0 * omega.cos() / (1.0 + alpha),
            a2: 1.0 - 2.0 * b,
            level: (3.0 / b).sqrt(),
            envelope: 0.0,
            speech: Delay::default(),
            carrier: Delay::default(),
        }
    }

    fn filter(x: f32, b: f32, a1: f32, a2: f32, delay: &mut Delay) -> f32 {
        let y = b * x + delay.z1;
        delay.z1 = delay.z2 - a1 * y;
        delay.z2 = -b * x - a2 * y;
        y
    }

    fn sample(&mut self, speech: f32, noise: f32) -> f32 {
        let source = Self::filter(speech, self.b, self.a1, self.a2, &mut self.speech);
        // A 10 ms envelope carries syllables and consonants while smoothing vocal-fold pulses.
        self.envelope += 0.01242 * (source.abs() - self.envelope);
        let carrier = Self::filter(noise, self.b, self.a1, self.a2, &mut self.carrier);
        carrier * self.level * self.envelope
    }
}

struct Vocoder {
    bands: [Band; 8],
    random: u32,
}

impl Vocoder {
    fn new() -> Self {
        Self {
            bands: std::array::from_fn(|i| Band::new(EDGES[i], EDGES[i + 1])),
            random: 0x9e3779b9,
        }
    }

    fn sample(&mut self, input: f32) -> f32 {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 17;
        self.random ^= self.random << 5;
        let noise = self.random as i32 as f32 / 2147483648.0;
        self.bands
            .iter_mut()
            .map(|b| b.sample(input, noise))
            .sum::<f32>()
            .clamp(-1.0, 1.0)
    }
}

thread_local! { static VOICE: RefCell<Vocoder> = RefCell::new(Vocoder::new()); }

#[unsafe(no_mangle)]
pub extern "C" fn mask_sample(input: f32) -> f32 {
    VOICE.with_borrow_mut(|v| v.sample(input))
}
