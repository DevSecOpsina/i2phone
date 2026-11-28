//! ITU G.711 at 8 kHz, mono. The AudioWorklet supplies one resampled 20 ms
//! block at a time. Values outside WebAudio's nominal range saturate.
pub(crate) const FRAME_SAMPLES: usize = 160;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Codec {
    Pcmu = 0,
    Pcma = 1,
}

impl TryFrom<u8> for Codec {
    type Error = String;
    fn try_from(id: u8) -> Result<Self, String> {
        match id {
            0 => Ok(Self::Pcmu),
            1 => Ok(Self::Pcma),
            _ => Err("unsupported G.711 codec".into()),
        }
    }
}

impl Codec {
    pub fn name(self) -> &'static str {
        match self {
            Self::Pcmu => "PCMU",
            Self::Pcma => "PCMA",
        }
    }

    pub fn encode_pcm(self, sample: i16) -> u8 {
        let pcm = i32::from(sample);
        match self {
            Codec::Pcmu => {
                // First scale signed linear PCM to the 14-bit G.711 input.
                let linear = pcm >> 2;
                let magnitude = linear.unsigned_abs().min(8158) + 33;
                let segment = magnitude.ilog2() - 5;
                let quantized = ((segment << 4) | ((magnitude >> (segment + 1)) & 15)) as u8;
                quantized ^ if pcm < 0 { 0x7f } else { 0xff }
            }
            Codec::Pcma => {
                let linear = pcm >> 3;
                let magnitude = if linear < 0 { !linear } else { linear } as u32;
                let segment = (32 - magnitude.leading_zeros()).saturating_sub(5);
                let quantized = ((segment << 4) | ((magnitude >> segment.max(1)) & 15)) as u8;
                quantized ^ if pcm < 0 { 0x55 } else { 0xd5 }
            }
        }
    }

    pub fn decode_pcm(self, encoded: u8) -> i16 {
        match self {
            Codec::Pcmu => {
                let code = !encoded;
                let mantissa = i32::from(code & 15) * 8 + 132;
                let magnitude = (mantissa << ((code >> 4) & 7)) - 132;
                if code & 0x80 == 0 {
                    magnitude as i16
                } else {
                    -magnitude as i16
                }
            }
            Codec::Pcma => {
                let code = encoded ^ 0x55;
                let segment = (code >> 4) & 7;
                let base = i32::from(code & 15) * 16 + 8;
                let magnitude = if segment == 0 {
                    base
                } else {
                    (base + 256) << (segment - 1)
                };
                if code & 0x80 != 0 {
                    magnitude as i16
                } else {
                    -magnitude as i16
                }
            }
        }
    }

    pub fn encode(self, samples: &[f32]) -> Result<[u8; FRAME_SAMPLES], String> {
        let block: &[f32; FRAME_SAMPLES] = samples
            .try_into()
            .map_err(|_| "expected 160 mono samples at 8000 Hz")?;
        Ok(block.map(|x| self.encode_pcm((x.clamp(-1., 1.) * 32768.).round() as i16)))
    }

    pub fn decode(self, payload: &[u8; FRAME_SAMPLES]) -> Vec<f32> {
        payload
            .iter()
            .map(|b| f32::from(self.decode_pcm(*b)) / 32768.)
            .collect()
    }
}
