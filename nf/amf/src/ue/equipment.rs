//! The ME identity check (TS 23.502 §4.2.2.2.2, steps 13 and 14): at
//! registration, the AMF has the UE's PEI (the IMEISV it asked for in the
//! SECURITY MODE COMMAND, or else the IMEI from an IDENTITY REQUEST) and
//! asks the 5G-EIR for the equipment's status
//! (N5g-eir_EquipmentIdentityCheck_Get, TS 29.511). Blacklisted equipment
//! is refused (5GMM cause #5, PEI not accepted), as is equipment the EIR
//! does not know if the AMF is so configured. Without a 5G-EIR, or if it
//! cannot be asked, the equipment is not checked.

use corus_nas::gmm::{GmmBody, GmmMessage, iei};
use corus_nas::security::header_type;
use corus_nas::types::MobileIdentity;
use corus_sbi::client::ClientError;
use http::StatusCode;
use serde_json::Value;

use super::{Abort, Step, Ue, gmm_cause};
use crate::ngap::cause;

/// The 5GS identity type of an IMEI (TS 24.501 §9.11.3.3).
const IMEI: u8 = 3;

/// A PEI (TS 29.571) of an IMEI or IMEISV identity.
fn pei(identity: &MobileIdentity) -> Option<String> {
    match identity {
        MobileIdentity::Imeisv(d) if d.len() == 16 => Some(format!("imeisv-{d}")),
        MobileIdentity::Imei(d) if d.len() == 15 => Some(format!("imei-{d}")),
        _ => None,
    }
}

/// What the 5G-EIR answered.
#[derive(Debug, PartialEq, Eq)]
enum Check {
    Whitelisted,
    Blacklisted,
    Greylisted,
    Unknown,
}

impl Ue {
    /// The IMEISV in a SECURITY MODE COMPLETE, if the UE sent one.
    pub(super) fn take_imeisv(&mut self, complete: &GmmMessage) {
        if let Some(identity) = complete
            .ies
            .get(iei::IMEISV)
            .and_then(|v| MobileIdentity::decode(v).ok())
            .and_then(|i| pei(&i))
        {
            self.pei = Some(identity);
        }
    }

    /// IDENTITY REQUEST for the IMEI (TS 24.501 §5.4.3), under NAS security.
    async fn identify_equipment(&mut self) -> Step<Option<String>> {
        let request = GmmMessage::new(GmmBody::IdentityRequest { identity_type: IMEI })
            .encode()
            .expect("encodes");
        let answer = self
            .exchange(
                |ue| ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &request),
                self.amf.t3560(),
            )
            .await?;
        Ok(match answer.body {
            GmmBody::IdentityResponse { mobile_identity } => pei(&mobile_identity),
            _ => None,
        })
    }

    /// Check the UE's equipment with the 5G-EIR, if there is one, and
    /// refuse the registration if it may not be used.
    pub(super) async fn check_equipment(&mut self) -> Step<()> {
        let Some(root) = self.amf.eir_api_root().await else {
            return Ok(());
        };
        if self.pei.is_none() {
            self.pei = self.identify_equipment().await?;
        }
        let supi = self.supi.clone().unwrap_or_default();
        let Some(pei) = self.pei.clone() else {
            tracing::warn!(amf_ue_ngap_id = self.amf_ue_ngap_id, %supi, "UE gave no PEI; equipment not checked");
            return Ok(());
        };
        let url = format!("{root}/n5g-eir-eic/v1/equipment-status?pei={pei}&supi={supi}");
        let check = match self.amf.client.get::<Value>(&url).await {
            Ok(r) => match r.body.as_ref().and_then(|b| b["status"].as_str()) {
                Some("WHITELISTED") => Check::Whitelisted,
                Some("BLACKLISTED") => Check::Blacklisted,
                Some("GREYLISTED") => Check::Greylisted,
                other => {
                    tracing::warn!(%supi, %pei, status = ?other, "5G-EIR answer not understood; equipment not checked");
                    return Ok(());
                }
            },
            Err(ClientError::Problem(p))
                if p.status == StatusCode::NOT_FOUND && p.cause() == Some("ERROR_EQUIPMENT_UNKNOWN") =>
            {
                Check::Unknown
            }
            Err(e) => {
                tracing::warn!(%supi, %pei, error = %e, "5G-EIR check failed; equipment not checked");
                return Ok(());
            }
        };
        let refused = match check {
            Check::Blacklisted => true,
            Check::Unknown => self.amf.config.eir.reject_unknown,
            Check::Whitelisted | Check::Greylisted => false,
        };
        if refused {
            tracing::warn!(amf_ue_ngap_id = self.amf_ue_ngap_id, %supi, %pei, ?check, "equipment refused");
            self.reject_registration(gmm_cause::PEI_NOT_ACCEPTED).await?;
            return Err(Abort::Release(cause::unspecified()));
        }
        tracing::info!(%supi, %pei, ?check, "equipment checked");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peis() {
        assert_eq!(
            pei(&MobileIdentity::Imeisv("3569380356438091".into())).as_deref(),
            Some("imeisv-3569380356438091")
        );
        assert_eq!(
            pei(&MobileIdentity::Imei("356938035643809".into())).as_deref(),
            Some("imei-356938035643809")
        );
        assert_eq!(pei(&MobileIdentity::Imei("3569".into())), None);
        assert_eq!(pei(&MobileIdentity::NoIdentity), None);
    }
}
