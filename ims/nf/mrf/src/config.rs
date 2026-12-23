//! MRF configuration.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use corus_sbi::nrf::NrfConfig;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    /// The MRF's SIP URI: its Contact, and the host of the RFC 4240 URIs
    /// that name its services, such as `sip:mrf.ims.example.org:5060`.
    pub name: String,
    pub sip: SipConfig,
    pub media: MediaConfig,
    /// The announcements it plays, by the name the `play` parameter gives.
    pub announcements: BTreeMap<String, Announcement>,
    pub conferences: ConferenceConfig,
    /// The NRF to register with (as `MRF`).
    pub nrf: Option<NrfConfig>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            name: "sip:mrf.ims.example.org:9160".into(),
            sip: SipConfig::default(),
            media: MediaConfig::default(),
            announcements: BTreeMap::new(),
            conferences: ConferenceConfig::default(),
            nrf: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct SipConfig {
    /// The UDP and TCP address to listen on.
    pub bind: SocketAddr,
    /// Other `host[:port]`s that name this MRF.
    pub aliases: Vec<String>,
    /// Who may ask for its services (S-CSCFs, ASs), as address prefixes.
    /// Empty: anyone.
    pub trusted: Vec<String>,
    /// Static host entries for SIP names, for networks without DNS.
    pub hosts: HashMap<String, Vec<IpAddr>>,
}

impl Default for SipConfig {
    fn default() -> Self {
        SipConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 9160)),
            aliases: Vec::new(),
            trusted: Vec::new(),
            hosts: HashMap::new(),
        }
    }
}

/// Where the media function sends and receives RTP.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct MediaConfig {
    /// The address RTP is bound to.
    pub bind: IpAddr,
    /// The address its SDP gives (`c=`), if not the bound one: in a pod
    /// that binds every address, its address on the network the UEs'
    /// media comes over.
    pub address: Option<IpAddr>,
    /// The first RTP port; each stream takes an even one and the next
    /// (RTCP).
    pub port_min: u16,
    /// The last port.
    pub port_max: u16,
}

impl Default for MediaConfig {
    fn default() -> Self {
        MediaConfig {
            bind: IpAddr::from([127, 0, 0, 1]),
            address: None,
            port_min: 30000,
            port_max: 30999,
        }
    }
}

impl MediaConfig {
    pub fn advertised(&self) -> IpAddr {
        self.address.unwrap_or(self.bind)
    }
}

/// An announcement: a WAV file (mono, 8000 Hz, 16-bit linear or G.711)
/// or a generated tone.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub enum Announcement {
    File(PathBuf),
    Tone(ToneConfig),
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct ToneConfig {
    /// In Hz.
    pub frequency: f32,
    /// How long it sounds, in milliseconds.
    pub duration_ms: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct ConferenceConfig {
    /// The most participants a conference takes.
    pub max_participants: usize,
    /// The longest an announcement plays, `repeat=forever` included, in
    /// seconds.
    pub max_play_seconds: u32,
}

impl Default for ConferenceConfig {
    fn default() -> Self {
        ConferenceConfig {
            max_participants: 16,
            max_play_seconds: 300,
        }
    }
}

impl Config {
    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn announcements_by_kind() {
        let c = Config::from_toml(
            r#"
            name = "sip:mrf.ims:9160"
            [announcements.barred]
            file = "/etc/corus/announcements/barred.wav"
            [announcements.beep]
            tone = { frequency = 1000, duration-ms = 500 }
            "#,
        )
        .unwrap();
        assert_eq!(
            c.announcements["barred"],
            Announcement::File("/etc/corus/announcements/barred.wav".into())
        );
        assert_eq!(
            c.announcements["beep"],
            Announcement::Tone(ToneConfig {
                frequency: 1000.0,
                duration_ms: 500
            })
        );
        assert_eq!(c.media.advertised(), IpAddr::from([127, 0, 0, 1]));
        assert!(Config::from_toml("[announcements.x]\nvideo = \"a\"").is_err());
    }
}
