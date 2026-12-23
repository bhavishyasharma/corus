//! Announcements (RFC 4240 §3): `sip:annc@<mrf>;play=<name>`, with
//! `repeat` (a count or `forever`), `delay` between repeats and
//! `duration`, in milliseconds.
//!
//! RFC 4240 lets `play` be any URI the media server fetches. This MRF
//! fetches nothing: `play` names one of its catalogue's announcements,
//! which its managed objects list, so a request cannot make it read a
//! file or reach a server of the requester's choosing.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use anyhow::Context;
use corus_media::tone::Tone;
use corus_media::{SAMPLE_RATE, wav};
use corus_sip::SipUri;

use crate::config::{Announcement, Source};

/// The amplitude of generated tones: of full scale.
const TONE_LEVEL: f32 = 0.3;

/// One announcement, ready to play.
#[derive(Debug, Clone)]
pub struct Entry {
    pub samples: Arc<Vec<i16>>,
    /// The final status the call is refused with after it, as early
    /// media; None: answered.
    pub reject: Option<u16>,
}

/// The announcements, as samples.
#[derive(Debug, Default)]
pub struct Catalogue(HashMap<String, Entry>);

impl Catalogue {
    /// Reads every file and generates every tone.
    pub fn load(config: &BTreeMap<String, Announcement>) -> anyhow::Result<Catalogue> {
        let mut out = HashMap::new();
        for (name, a) in config {
            let source = a.source().map_err(|e| anyhow::anyhow!("announcement {name}: {e}"))?;
            let samples = match source {
                Source::File(path) => {
                    let bytes =
                        std::fs::read(path).with_context(|| format!("announcement {name}: {}", path.display()))?;
                    wav::read(&bytes).with_context(|| format!("announcement {name}: {}", path.display()))?
                }
                Source::Tone(t) => {
                    let len = (u64::from(t.duration_ms) * u64::from(SAMPLE_RATE) / 1000) as usize;
                    Tone::new(t.frequency, TONE_LEVEL).frame(len)
                }
            };
            out.insert(
                name.clone(),
                Entry {
                    samples: Arc::new(samples),
                    reject: a.reject,
                },
            );
        }
        Ok(Catalogue(out))
    }

    pub fn get(&self, name: &str) -> Option<Entry> {
        self.0.get(name).cloned()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Repeat {
    Times(u32),
    Forever,
}

/// What an `annc` URI asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Play {
    pub name: String,
    pub repeat: Repeat,
    pub delay_ms: u32,
    pub duration_ms: Option<u32>,
}

impl Play {
    /// The request of an `annc` Request-URI; `None` if it names no
    /// announcement or a parameter is malformed.
    pub fn parse(uri: &SipUri) -> Option<Play> {
        let name = uri.params.value("play")?.trim().to_string();
        if name.is_empty() {
            return None;
        }
        let repeat = match uri.params.value("repeat") {
            None => Repeat::Times(1),
            Some(r) if r.eq_ignore_ascii_case("forever") => Repeat::Forever,
            Some(r) => Repeat::Times(r.parse().ok().filter(|&n| n > 0)?),
        };
        let number = |p: &str| -> Option<Option<u32>> {
            match uri.params.value(p) {
                None => Some(None),
                Some(v) => v.parse().ok().map(Some),
            }
        };
        Some(Play {
            name,
            repeat,
            delay_ms: number("delay")?.unwrap_or(0),
            duration_ms: number("duration")?,
        })
    }

    /// What is played: the announcement, repeated with the delay's
    /// silence between, no longer than the duration or `max_seconds`.
    pub fn program(&self, samples: &[i16], max_seconds: u32) -> Vec<i16> {
        let per_ms = (SAMPLE_RATE / 1000) as usize;
        let mut cap = max_seconds as usize * SAMPLE_RATE as usize;
        if let Some(d) = self.duration_ms {
            cap = cap.min(d as usize * per_ms);
        }
        let times = match self.repeat {
            Repeat::Times(n) => n as usize,
            Repeat::Forever => usize::MAX,
        };
        let gap = self.delay_ms as usize * per_ms;
        let mut out = Vec::new();
        for i in 0..times {
            if out.len() >= cap || (samples.is_empty() && gap == 0) {
                break;
            }
            if i > 0 {
                out.resize(out.len() + gap, 0);
            }
            out.extend_from_slice(samples);
        }
        out.truncate(cap);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uri(params: &str) -> SipUri {
        match corus_sip::Uri::parse(&format!("sip:annc@mrf.ims{params}")).unwrap() {
            corus_sip::Uri::Sip(u) => u,
            _ => unreachable!(),
        }
    }

    #[test]
    fn parameters() {
        assert_eq!(
            Play::parse(&uri(";play=barred")).unwrap(),
            Play {
                name: "barred".into(),
                repeat: Repeat::Times(1),
                delay_ms: 0,
                duration_ms: None
            }
        );
        let p = Play::parse(&uri(";play=busy;repeat=forever;delay=500;duration=4000")).unwrap();
        assert_eq!(
            (p.repeat, p.delay_ms, p.duration_ms),
            (Repeat::Forever, 500, Some(4000))
        );
        assert!(Play::parse(&uri("")).is_none());
        assert!(Play::parse(&uri(";play=x;repeat=0")).is_none());
        assert!(Play::parse(&uri(";play=x;delay=soon")).is_none());
    }

    #[test]
    fn programs() {
        let s = vec![1i16; 8];
        let p = |params| Play::parse(&uri(params)).unwrap();
        assert_eq!(p(";play=x").program(&s, 300).len(), 8);
        // Twice with 1 ms (8 samples) of silence between.
        let twice = p(";play=x;repeat=2;delay=1").program(&s, 300);
        assert_eq!(twice.len(), 24);
        assert_eq!(&twice[8..16], &[0; 8]);
        // Forever stops at the duration, or the MRF's limit.
        assert_eq!(p(";play=x;repeat=forever;duration=2").program(&s, 300).len(), 16);
        assert_eq!(p(";play=x;repeat=forever").program(&s, 1).len(), 8000);
        assert!(p(";play=x;repeat=forever").program(&[], 1).is_empty());
    }

    #[test]
    fn the_catalogue_loads_files_and_tones() {
        let dir = std::env::temp_dir().join(format!("corus-mrf-catalogue-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("a.wav");
        std::fs::write(&file, wav::write(&[5; 80])).unwrap();
        let mut config = BTreeMap::new();
        config.insert("a".to_string(), Announcement::file(file.clone()));
        config.insert("beep".to_string(), Announcement::tone(1000.0, 250).rejecting(603));
        let c = Catalogue::load(&config).unwrap();
        assert_eq!(c.get("a").unwrap().samples.len(), 80);
        assert_eq!(c.get("a").unwrap().reject, None);
        assert_eq!(c.get("beep").unwrap().samples.len(), 2000);
        assert_eq!(c.get("beep").unwrap().reject, Some(603));
        assert!(c.get("nope").is_none());
        config.insert("bad".to_string(), Announcement::default());
        assert!(Catalogue::load(&config).unwrap_err().to_string().contains("bad"));
        config.remove("bad");
        config.insert("missing".to_string(), Announcement::file(dir.join("missing.wav")));
        assert!(Catalogue::load(&config).unwrap_err().to_string().contains("missing"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
