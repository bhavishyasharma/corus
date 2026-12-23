//! WAV files (RIFF WAVE) as announcements: mono, 8000 Hz, in 16-bit
//! linear PCM or in G.711 µ-law or A-law. Others are refused rather
//! than resampled: a recording is made for the network.

use crate::{MediaError, SAMPLE_RATE, g711};

const PCM: u16 = 1;
const ALAW: u16 = 6;
const ULAW: u16 = 7;

fn err(m: impl Into<String>) -> MediaError {
    MediaError::Wav(m.into())
}

/// The samples of a WAV file.
pub fn read(bytes: &[u8]) -> Result<Vec<i16>, MediaError> {
    if bytes.len() < 12 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return Err(err("not a RIFF WAVE file"));
    }
    let mut at = 12;
    let mut format = None;
    while at + 8 <= bytes.len() {
        let id = &bytes[at..at + 4];
        let len = u32::from_le_bytes([bytes[at + 4], bytes[at + 5], bytes[at + 6], bytes[at + 7]]) as usize;
        let body = bytes
            .get(at + 8..at + 8 + len)
            .ok_or_else(|| err("a chunk is cut short"))?;
        match id {
            b"fmt " => {
                if body.len() < 16 {
                    return Err(err("fmt chunk cut short"));
                }
                let u16_at = |i: usize| u16::from_le_bytes([body[i], body[i + 1]]);
                let tag = u16_at(0);
                let channels = u16_at(2);
                let rate = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
                let bits = u16_at(14);
                if channels != 1 || rate != SAMPLE_RATE {
                    return Err(err(format!(
                        "{channels} channels at {rate} Hz: mono at {SAMPLE_RATE} Hz is needed"
                    )));
                }
                match (tag, bits) {
                    (PCM, 16) | (ALAW, 8) | (ULAW, 8) => format = Some(tag),
                    _ => return Err(err(format!("format {tag} with {bits} bits is not supported"))),
                }
            }
            b"data" => {
                let tag = format.ok_or_else(|| err("data before fmt"))?;
                return Ok(match tag {
                    PCM => body.as_chunks::<2>().0.iter().map(|c| i16::from_le_bytes(*c)).collect(),
                    ALAW => body.iter().map(|&b| g711::alaw_decode(b)).collect(),
                    _ => body.iter().map(|&b| g711::ulaw_decode(b)).collect(),
                });
            }
            _ => {}
        }
        // Chunks are padded to an even length.
        at += 8 + len + (len & 1);
    }
    Err(err("no data chunk"))
}

/// `samples` as a 16-bit PCM WAV file, mono, 8000 Hz.
pub fn write(samples: &[i16]) -> Vec<u8> {
    let data = (samples.len() * 2) as u32;
    let mut b = Vec::with_capacity(44 + data as usize);
    b.extend(b"RIFF");
    b.extend((36 + data).to_le_bytes());
    b.extend(b"WAVEfmt ");
    b.extend(16u32.to_le_bytes());
    b.extend(PCM.to_le_bytes());
    b.extend(1u16.to_le_bytes());
    b.extend(SAMPLE_RATE.to_le_bytes());
    b.extend((SAMPLE_RATE * 2).to_le_bytes());
    b.extend(2u16.to_le_bytes());
    b.extend(16u16.to_le_bytes());
    b.extend(b"data");
    b.extend(data.to_le_bytes());
    for s in samples {
        b.extend(s.to_le_bytes());
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn written_files_read_again() {
        let samples: Vec<i16> = (0..400).map(|i| (i * 37 - 7000) as i16).collect();
        let file = write(&samples);
        assert_eq!(file.len(), 44 + 800);
        assert_eq!(read(&file).unwrap(), samples);
    }

    #[test]
    fn g711_files_and_extra_chunks() {
        let mut file = write(&[]);
        // µ-law, 8 bits, with a LIST chunk of odd length before the data.
        file[20..22].copy_from_slice(&ULAW.to_le_bytes());
        file[34..36].copy_from_slice(&8u16.to_le_bytes());
        file.truncate(36);
        file.extend(b"LIST");
        file.extend(3u32.to_le_bytes());
        file.extend([1, 2, 3, 0]);
        file.extend(b"data");
        file.extend(2u32.to_le_bytes());
        file.extend([0xFF, 0x80]);
        assert_eq!(read(&file).unwrap(), [0, 32124]);
    }

    #[test]
    fn other_formats_are_refused() {
        let mut stereo = write(&[0; 4]);
        stereo[22] = 2;
        assert!(read(&stereo).unwrap_err().to_string().contains("2 channels"));
        let mut wideband = write(&[0; 4]);
        wideband[24..28].copy_from_slice(&16000u32.to_le_bytes());
        assert!(read(&wideband).is_err());
        assert!(read(b"RIFF\0\0\0\0AVI ").is_err());
        assert!(read(&write(&[0; 4])[..40]).is_err());
    }
}
