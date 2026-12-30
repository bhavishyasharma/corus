//! Telescopic FQDNs (TS 33.501 §13.1.1.1; TS 29.500 §6.1.4.3.2; TS 23.003
//! §28.5.2): partners' NFs under this SEPP's own name, for NFs that do not
//! use `3gpp-Sbi-Target-apiRoot`. An NF then has a TLS connection with what
//! it takes for the partner's NF, which the SEPP's wildcard certificate
//! ends; and `Nsepp_Telescopic_FQDN_Mapping` (TS 29.573 §5.4), which tells
//! an NF, mostly the NRF, a partner's NF's telescopic FQDN.
//!
//! A telescopic FQDN's one label is the partner's NF's FQDN itself, with
//! hyphens for dots, and without `.3gppnetwork.org`; the port and "http",
//! if they are not the default, are at its end. So every SEPP of the PLMN
//! understands every other's, also after a restart.

use std::sync::Arc;

use axum::extract::{RawQuery, State};
use axum::response::{IntoResponse, Response};
use corus_sbi::interconnect::PlmnDomain;
use corus_sbi::nrf::{Service, is_fqdn};
use corus_sbi::{Cause, SbiError};
use corus_sbi_models::TelescopicMapping;
use http::StatusCode;

use crate::Sepp;
use crate::rename::{Names, Root};

pub const SERVICE: Service = Service {
    name: "nsepp-telescopic",
    api_version_in_uri: "v1",
    api_full_version: "1.3.1",
};
pub const MAPPING: &str = "/nsepp-telescopic/v1/mapping";

const NETWORK: &str = ".3gppnetwork.org";

/// The label for an NF. A dot becomes a hyphen, and a hyphen two: no
/// label of a name starts or ends with one, so an odd number of hyphens is
/// a dot. `None` if it is longer than a label may be (63 octets, RFC 1035).
pub fn label(root: &Root) -> Option<String> {
    let name = root.host.strip_suffix(NETWORK)?;
    let mut label = name.replace('-', "--").replace('.', "-");
    // After "-mcc<MCC>", which ends every name's.
    match (root.https, root.port) {
        (true, None) => {}
        (true, Some(port)) => label.push_str(&format!("-p{port}")),
        (false, None) => label.push_str("-h"),
        (false, Some(port)) => label.push_str(&format!("-h{port}")),
    }
    (label.len() <= 63).then_some(label)
}

/// The NF of a label; `None` if [`label`] makes no such one.
pub fn of_label(label: &str) -> Option<Root> {
    let label = label.to_ascii_lowercase();
    let (name, https, port) = match label.rsplit_once('-') {
        Some((name, end)) if !end.starts_with("mcc") => {
            let (https, port) = match end.split_at_checked(1)? {
                ("p", port) => (true, Some(port.parse().ok()?)),
                ("h", "") => (false, None),
                ("h", port) => (false, Some(port.parse().ok()?)),
                _ => return None,
            };
            (name, https, port)
        }
        _ => (label.as_str(), true, None),
    };
    let mut host = name.replace("--", "\0").replace('-', ".").replace('\0', "-");
    host.push_str(NETWORK);
    let root = Root::new(https, &host, port);
    let is_one = is_fqdn(&host) && PlmnDomain::of_fqdn(&host).is_some();
    (is_one && self::label(&root).as_deref() == Some(&label)).then_some(root)
}

/// What a SEPP needs to make telescopic FQDNs.
#[derive(Debug)]
pub struct Telescope {
    /// The SEPP's FQDN, on the SBI.
    fqdn: String,
    /// Its port there.
    port: u16,
    https: bool,
    partners: Vec<PlmnDomain>,
    /// Who gets telescopic FQDNs in partners' requests.
    nfs: Vec<String>,
}

impl Telescope {
    pub fn new(fqdn: &str, port: u16, https: bool, partners: Vec<PlmnDomain>, nfs: &[String]) -> Self {
        Telescope {
            fqdn: fqdn.to_ascii_lowercase(),
            port,
            https,
            partners,
            nfs: nfs.iter().map(|n| n.to_ascii_lowercase()).collect(),
        }
    }

    /// Whether `host` is a name under this SEPP's.
    pub fn is_under(&self, host: &str) -> bool {
        self.label_in(&host.to_ascii_lowercase()).is_some()
    }

    fn label_in<'a>(&self, host: &'a str) -> Option<&'a str> {
        host.strip_suffix(&self.fqdn)?.strip_suffix('.')
    }

    /// The partner's NF that `host` is the telescopic FQDN of.
    pub fn original(&self, host: &str) -> Option<Root> {
        of_label(self.label_in(&host.to_ascii_lowercase())?)
    }

    /// Whether partners' requests to `host` get telescopic FQDNs, because
    /// it does not use `3gpp-Sbi-Target-apiRoot` (TS 29.500 §6.1.4.3.1,
    /// "SEPP policies based on the target URI").
    pub fn is_for(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        self.nfs.iter().any(|n| {
            host.strip_suffix(n.as_str())
                .is_some_and(|h| h.is_empty() || h.ends_with('.'))
        })
    }

    /// Partners' names to telescopic ones, in what this PLMN's NFs get.
    pub fn extend(&self) -> Extend<'_> {
        Extend(self)
    }

    /// Telescopic names to partners', in what partners get.
    pub fn collapse(&self) -> Collapse<'_> {
        Collapse(self)
    }
}

#[derive(Debug)]
pub struct Extend<'a>(&'a Telescope);

impl Names for Extend<'_> {
    fn rename(&self, root: &Root) -> Option<Root> {
        if !PlmnDomain::of_fqdn(&root.host).is_some_and(|p| self.0.partners.contains(&p)) {
            return None;
        }
        let Some(label) = label(root) else {
            tracing::warn!(host = %root.host, "no telescopic FQDN: the name is too long");
            return None;
        };
        let host = format!("{label}.{}", self.0.fqdn);
        Some(Root::new(self.0.https, &host, Some(self.0.port)))
    }
}

#[derive(Debug)]
pub struct Collapse<'a>(&'a Telescope);

impl Names for Collapse<'_> {
    fn rename(&self, root: &Root) -> Option<Root> {
        self.0.original(&root.host)
    }
}

/// `GET /mapping` (TS 29.573 §5.4.2, §5.4.3).
pub(crate) async fn mapping(State(sepp): State<Arc<Sepp>>, RawQuery(query): RawQuery) -> Response {
    match map(&sepp, query.as_deref().unwrap_or_default()) {
        Ok(mapping) => axum::Json(mapping).into_response(),
        Err(e) => sepp.refusal(e),
    }
}

fn map(sepp: &Sepp, query: &str) -> Result<TelescopicMapping, SbiError> {
    let parameter = |name: &str| {
        let value = query.split('&').find_map(|p| p.strip_prefix(name)?.strip_prefix('='))?;
        Some(
            percent_encoding::percent_decode_str(value)
                .decode_utf8_lossy()
                .into_owned(),
        )
    };
    let unknown = |what: &str| {
        SbiError::without_cause(
            StatusCode::NOT_FOUND,
            format!("no mapping between a partner's FQDN and a telescopic one for {what:?}"),
        )
    };
    let telescope = sepp
        .telescope
        .as_ref()
        .ok_or_else(|| SbiError::without_cause(StatusCode::NOT_FOUND, "this SEPP makes no telescopic FQDNs"))?;
    let is_partners = |root: &Root| PlmnDomain::of_fqdn(&root.host).is_some_and(|p| telescope.partners.contains(&p));
    match (parameter("foreign-fqdn"), parameter("telescopic-label")) {
        (Some(fqdn), None) => {
            let root = Root::new(true, &fqdn, None);
            let label = Some(&root)
                .filter(|r| is_fqdn(&r.host) && is_partners(r))
                .and_then(label)
                .ok_or_else(|| unknown(&fqdn))?;
            Ok(TelescopicMapping {
                telescopic_label: Some(label),
                sepp_domain: Some(telescope.fqdn.parse().map_err(|_| unknown(&fqdn))?),
                foreign_fqdn: None,
            })
        }
        (None, Some(label)) => {
            let root = of_label(&label).filter(is_partners).ok_or_else(|| unknown(&label))?;
            Ok(TelescopicMapping {
                foreign_fqdn: Some(root.host.parse().map_err(|_| unknown(&label))?),
                ..Default::default()
            })
        }
        (None, None) => Err(SbiError::new(
            Cause::MandatoryQueryParamMissing,
            "foreign-fqdn or telescopic-label is needed",
        )),
        (Some(_), Some(_)) => Err(SbiError::new(
            Cause::InvalidMsgFormat,
            "foreign-fqdn and telescopic-label exclude each other",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_label_is_its_nfs_name() {
        let udm = "udm.5gc.mnc070.mcc999.3gppnetwork.org";
        for (root, expected) in [
            (Root::new(true, udm, None), "udm-5gc-mnc070-mcc999"),
            (Root::new(true, udm, Some(443)), "udm-5gc-mnc070-mcc999"),
            (Root::new(true, udm, Some(8443)), "udm-5gc-mnc070-mcc999-p8443"),
            (Root::new(false, udm, None), "udm-5gc-mnc070-mcc999-h"),
            (Root::new(false, udm, Some(7777)), "udm-5gc-mnc070-mcc999-h7777"),
            (
                Root::new(true, "a-b--c.d.5gc.mnc070.mcc999.3gppnetwork.org", None),
                "a--b----c-d-5gc-mnc070-mcc999",
            ),
        ] {
            assert_eq!(label(&root).as_deref(), Some(expected));
            assert_eq!(of_label(expected), Some(root));
        }
        assert_eq!(of_label("UDM-5gc-mnc070-mcc999").unwrap().host, udm);
        let long = format!("{}.5gc.mnc070.mcc999.3gppnetwork.org", "x".repeat(60));
        assert_eq!(label(&Root::new(true, &long, None)), None);
        for bad in [
            "",
            "udm",
            "udm-5gc-mnc070-mcc999-x",
            "udm-5gc-mnc070-mcc999-p443",
            "udm-5gc-mnc070-mcc999-h080",
            "udm-5gc-mnc070-mcc999-p",
            "udm---5gc-mnc070-mcc999",
            "-udm-5gc-mnc070-mcc999",
            "udm-5gc-mnc070",
            "udm.5gc.mnc070.mcc999",
        ] {
            assert_eq!(of_label(bad), None, "{bad}");
        }
    }

    #[test]
    fn who_gets_them() {
        let nfs = ["smf.example".to_string()];
        let t = Telescope::new("SEPP.example", 443, true, Vec::new(), &nfs);
        assert!(t.is_for("smf.example") && t.is_for("1.SMF.example"));
        assert!(!t.is_for("xsmf.example") && !t.is_for("example"));
        assert!(t.is_under("x.sepp.example") && !t.is_under("sepp.example") && !t.is_under("xsepp.example"));
    }
}
