//! Building and reading the NGAP messages the AMF uses (TS 38.413 §9.2).
//! IE criticalities follow the message definitions there.

use bitvec::prelude::*;
use corus_nas::types::{PlmnId, SNssai, UeSecurityCapability};
use corus_ngap::*;

use crate::config::Config;
use crate::ue::restrictions::{MobilityRestrictions, ServiceArea};

/// Build a protocol IE container: `ies!(Container, Entry, Value; (ID, CRITICALITY, Variant(value)), …)`.
macro_rules! ies {
    ($container:ident, $entry:ident, $value:ident; $(($id:expr, $crit:ident, $variant:ident($v:expr))),* $(,)?) => {
        $container(vec![$($entry {
            id: ProtocolIE_ID($id),
            criticality: Criticality(Criticality::$crit),
            value: $value::$variant($v),
        }),*])
    };
}

pub fn plmn_identity(plmn: &PlmnId) -> PLMNIdentity {
    PLMNIdentity(plmn.encode().expect("configured PLMNs are valid").to_vec())
}

/// The `len` low bits of `value`, most significant first.
fn bits(value: u64, len: usize) -> BitVec<u8, Msb0> {
    let mut out = BitVec::<u8, Msb0>::with_capacity(len);
    for i in (0..len).rev() {
        out.push((value >> i) & 1 == 1);
    }
    out
}

fn bits_from_octets(octets: &[u8]) -> BitVec<u8, Msb0> {
    BitVec::from_slice(octets)
}

pub fn tac(tac: u32) -> TAC {
    TAC(tac.to_be_bytes()[1..].to_vec())
}

pub fn s_nssai(s: &SNssai) -> S_NSSAI {
    S_NSSAI {
        sst: SST(vec![s.sst]),
        sd: s.sd.map(|sd| SD(sd.to_vec())),
        ie_extensions: None,
    }
}

pub fn guami(config: &Config) -> GUAMI {
    let g = &config.guami;
    GUAMI {
        plmn_identity: plmn_identity(&g.plmn()),
        amf_region_id: AMFRegionID(bits(u64::from(g.region_id), 8)),
        amf_set_id: AMFSetID(bits(u64::from(g.set_id), 10)),
        amf_pointer: AMFPointer(bits(u64::from(g.pointer), 6)),
        ie_extensions: None,
    }
}

fn initiating(procedure_code: u8, criticality: u8, value: InitiatingMessageValue) -> NGAP_PDU {
    NGAP_PDU::InitiatingMessage(InitiatingMessage {
        procedure_code: ProcedureCode(procedure_code),
        criticality: Criticality(criticality),
        value,
    })
}

fn successful(procedure_code: u8, criticality: u8, value: SuccessfulOutcomeValue) -> NGAP_PDU {
    NGAP_PDU::SuccessfulOutcome(SuccessfulOutcome {
        procedure_code: ProcedureCode(procedure_code),
        criticality: Criticality(criticality),
        value,
    })
}

fn unsuccessful(procedure_code: u8, criticality: u8, value: UnsuccessfulOutcomeValue) -> NGAP_PDU {
    NGAP_PDU::UnsuccessfulOutcome(UnsuccessfulOutcome {
        procedure_code: ProcedureCode(procedure_code),
        criticality: Criticality(criticality),
        value,
    })
}

/// NG SETUP RESPONSE (TS 38.413 §9.2.6.2).
pub fn ng_setup_response(config: &Config, slices: &[SNssai]) -> NGAP_PDU {
    use NGSetupResponseProtocolIEs_EntryValue as V;
    let served = ServedGUAMIList(vec![ServedGUAMIItem {
        guami: guami(config),
        backup_amf_name: None,
        ie_extensions: None,
    }]);
    let plmns = PLMNSupportList(vec![PLMNSupportItem {
        plmn_identity: plmn_identity(&config.guami.plmn()),
        slice_support_list: SliceSupportList(
            slices
                .iter()
                .map(|s| SliceSupportItem {
                    s_nssai: s_nssai(s),
                    ie_extensions: None,
                })
                .collect(),
        ),
        ie_extensions: None,
    }]);
    let ies = ies!(NGSetupResponseProtocolIEs, NGSetupResponseProtocolIEs_Entry, V;
        (ID_AMF_NAME, REJECT, Id_AMFName(AMFName(config.amf_name.clone()))),
        (ID_SERVED_GUAMI_LIST, REJECT, Id_ServedGUAMIList(served)),
        (ID_RELATIVE_AMF_CAPACITY, IGNORE, Id_RelativeAMFCapacity(RelativeAMFCapacity(255))),
        (ID_PLMN_SUPPORT_LIST, REJECT, Id_PLMNSupportList(plmns)),
    );
    successful(
        ID_NG_SETUP,
        Criticality::REJECT,
        SuccessfulOutcomeValue::Id_NGSetup(NGSetupResponse { protocol_i_es: ies }),
    )
}

/// RAN CONFIGURATION UPDATE ACKNOWLEDGE (TS 38.413 §9.2.6.5).
pub fn ran_configuration_update_acknowledge() -> NGAP_PDU {
    successful(
        ID_RAN_CONFIGURATION_UPDATE,
        Criticality::REJECT,
        SuccessfulOutcomeValue::Id_RANConfigurationUpdate(RANConfigurationUpdateAcknowledge {
            protocol_i_es: RANConfigurationUpdateAcknowledgeProtocolIEs(Vec::new()),
        }),
    )
}

/// RAN CONFIGURATION UPDATE FAILURE (TS 38.413 §9.2.6.6).
pub fn ran_configuration_update_failure(cause: Cause) -> NGAP_PDU {
    use RANConfigurationUpdateFailureProtocolIEs_EntryValue as V;
    let ies = ies!(RANConfigurationUpdateFailureProtocolIEs, RANConfigurationUpdateFailureProtocolIEs_Entry, V;
        (ID_CAUSE, IGNORE, Id_Cause(cause)),
    );
    unsuccessful(
        ID_RAN_CONFIGURATION_UPDATE,
        Criticality::REJECT,
        UnsuccessfulOutcomeValue::Id_RANConfigurationUpdate(RANConfigurationUpdateFailure { protocol_i_es: ies }),
    )
}

/// NG RESET ACKNOWLEDGE (TS 38.413 §9.2.6.12): for a reset of part of the
/// NG interface, the UE-associated logical NG-connections it named, in the
/// same order (§8.7.4.2.2).
pub fn ng_reset_acknowledge(reset: Option<UE_associatedLogicalNG_connectionList>) -> NGAP_PDU {
    use NGResetAcknowledgeProtocolIEs_EntryValue as V;
    let ies = NGResetAcknowledgeProtocolIEs(
        reset
            .into_iter()
            .map(|list| NGResetAcknowledgeProtocolIEs_Entry {
                id: ProtocolIE_ID(ID_UE_ASSOCIATED_LOGICAL_NG_CONNECTION_LIST),
                criticality: Criticality(Criticality::IGNORE),
                value: V::Id_UE_associatedLogicalNG_connectionList(list),
            })
            .collect(),
    );
    successful(
        ID_NG_RESET,
        Criticality::REJECT,
        SuccessfulOutcomeValue::Id_NGReset(NGResetAcknowledge { protocol_i_es: ies }),
    )
}

/// NG SETUP FAILURE (TS 38.413 §9.2.6.3).
pub fn ng_setup_failure(cause: Cause) -> NGAP_PDU {
    use NGSetupFailureProtocolIEs_EntryValue as V;
    let ies = ies!(NGSetupFailureProtocolIEs, NGSetupFailureProtocolIEs_Entry, V;
        (ID_CAUSE, IGNORE, Id_Cause(cause)),
    );
    unsuccessful(
        ID_NG_SETUP,
        Criticality::REJECT,
        UnsuccessfulOutcomeValue::Id_NGSetup(NGSetupFailure { protocol_i_es: ies }),
    )
}

/// DOWNLINK NAS TRANSPORT (TS 38.413 §9.2.5.2).
pub fn downlink_nas_transport(amf_ue_ngap_id: u64, ran_ue_ngap_id: u32, nas: Vec<u8>) -> NGAP_PDU {
    downlink_nas_transport_with(amf_ue_ngap_id, ran_ue_ngap_id, nas, None)
}

/// DOWNLINK NAS TRANSPORT, with a new Mobility Restriction List for the
/// gNB if given.
pub fn downlink_nas_transport_with(
    amf_ue_ngap_id: u64,
    ran_ue_ngap_id: u32,
    nas: Vec<u8>,
    restrictions: Option<MobilityRestrictionList>,
) -> NGAP_PDU {
    use DownlinkNASTransportProtocolIEs_EntryValue as V;
    let mut ies = ies!(DownlinkNASTransportProtocolIEs, DownlinkNASTransportProtocolIEs_Entry, V;
        (ID_AMF_UE_NGAP_ID, REJECT, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_ue_ngap_id))),
        (ID_RAN_UE_NGAP_ID, REJECT, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(ran_ue_ngap_id))),
        (ID_NAS_PDU, REJECT, Id_NAS_PDU(NAS_PDU(nas))),
    );
    if let Some(list) = restrictions {
        ies.0.push(DownlinkNASTransportProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_MOBILITY_RESTRICTION_LIST),
            criticality: Criticality(Criticality::IGNORE),
            value: V::Id_MobilityRestrictionList(list),
        });
    }
    initiating(
        ID_DOWNLINK_NAS_TRANSPORT,
        Criticality::IGNORE,
        InitiatingMessageValue::Id_DownlinkNASTransport(DownlinkNASTransport { protocol_i_es: ies }),
    )
}

/// The UE's radio capability from UE RADIO CAPABILITY INFO INDICATION (TS
/// 38.413 §8.14.1, TS 23.502 §5.4.4.1), which the AMF keeps for the gNBs
/// the UE connects to: the NR capability container and, for paging, the
/// NR and E-UTRA paging capabilities.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RadioCapability {
    pub capability: Vec<u8>,
    pub paging_nr: Option<Vec<u8>>,
    pub paging_eutra: Option<Vec<u8>>,
}

impl RadioCapability {
    /// From the indication's IEs.
    pub fn new(capability: &UERadioCapability, paging: Option<&UERadioCapabilityForPaging>) -> Self {
        RadioCapability {
            capability: capability.0.clone(),
            paging_nr: paging.and_then(|p| p.ue_radio_capability_for_paging_of_nr.as_ref().map(|c| c.0.clone())),
            paging_eutra: paging.and_then(|p| p.ue_radio_capability_for_paging_of_eutra.as_ref().map(|c| c.0.clone())),
        }
    }

    /// The UE Radio Capability for Paging IE, if the gNB gave one.
    pub fn for_paging(&self) -> Option<UERadioCapabilityForPaging> {
        (self.paging_nr.is_some() || self.paging_eutra.is_some()).then(|| UERadioCapabilityForPaging {
            ue_radio_capability_for_paging_of_nr: self.paging_nr.clone().map(UERadioCapabilityForPagingOfNR),
            ue_radio_capability_for_paging_of_eutra: self.paging_eutra.clone().map(UERadioCapabilityForPagingOfEUTRA),
            ie_extensions: None,
        })
    }
}

/// The Mobility Restriction List (TS 38.413 §9.3.1.85) for the serving
/// PLMN: RAT restrictions (E-UTRA, NR), forbidden TACs and the service
/// area (the serving PLMN alone without restrictions). An allowed area
/// with no TAC has no list of TACs to give the gNB, which then only
/// enforces the rest; the gNB takes up to 16 allowed or not allowed TACs.
pub fn mobility_restriction_list(plmn: &PlmnId, r: &MobilityRestrictions) -> MobilityRestrictionList {
    let serving = plmn_identity(plmn);
    let rats = (r.rat_restricted("EUTRA") || r.rat_restricted("NR")).then(|| {
        let mut information = bits(0, 8);
        information.set(0, r.rat_restricted("EUTRA"));
        information.set(1, r.rat_restricted("NR"));
        RATRestrictions(vec![RATRestrictions_Item {
            plmn_identity: serving.clone(),
            rat_restriction_information: RATRestrictionInformation(information),
            ie_extensions: None,
        }])
    });
    let tac_list = |tacs: &[u32]| tacs.iter().take(4096).copied().map(tac).collect::<Vec<_>>();
    let forbidden = (!r.forbidden_tacs.is_empty()).then(|| {
        ForbiddenAreaInformation(vec![ForbiddenAreaInformation_Item {
            plmn_identity: serving.clone(),
            forbidden_ta_cs: ForbiddenTACs(tac_list(&r.forbidden_tacs)),
            ie_extensions: None,
        }])
    });
    let service_area = match &r.service_area {
        Some(ServiceArea::Allowed(t)) if !t.is_empty() => {
            Some((Some(AllowedTACs(tac_list(t).into_iter().take(16).collect())), None))
        }
        Some(ServiceArea::NotAllowed(t)) => {
            Some((None, Some(NotAllowedTACs(tac_list(t).into_iter().take(16).collect()))))
        }
        _ => None,
    }
    .map(|(allowed_ta_cs, not_allowed_ta_cs)| {
        ServiceAreaInformation(vec![ServiceAreaInformation_Item {
            plmn_identity: serving.clone(),
            allowed_ta_cs,
            not_allowed_ta_cs,
            ie_extensions: None,
        }])
    });
    MobilityRestrictionList {
        serving_plmn: serving,
        equivalent_plm_ns: None,
        rat_restrictions: rats,
        forbidden_area_information: forbidden,
        service_area_information: service_area,
        ie_extensions: None,
    }
}

/// What an INITIAL CONTEXT SETUP REQUEST carries.
pub struct InitialContextSetup<'a> {
    pub amf_ue_ngap_id: u64,
    pub ran_ue_ngap_id: u32,
    pub allowed_nssai: &'a [SNssai],
    pub ue_security_capability: &'a UeSecurityCapability,
    pub kgnb: [u8; 32],
    pub nas: Vec<u8>,
    /// PDU sessions to set up: ID, S-NSSAI and the SMF's setup request
    /// transfer (for a Service Request).
    pub sessions: Vec<(u8, SNssai, Vec<u8>)>,
    /// UE-AMBR (uplink, downlink) in bit/s, sent with sessions.
    pub ue_ambr: (u64, u64),
    /// RAT/Frequency Selection Priority index, from the PCF.
    pub rfsp: Option<u16>,
    /// The UE's radio capability, if the AMF has it.
    pub radio_capability: Option<&'a RadioCapability>,
    pub mobility_restrictions: Option<MobilityRestrictionList>,
}

impl std::fmt::Debug for InitialContextSetup<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InitialContextSetup")
            .field("amf_ue_ngap_id", &self.amf_ue_ngap_id)
            .field("ran_ue_ngap_id", &self.ran_ue_ngap_id)
            .finish_non_exhaustive()
    }
}

/// INITIAL CONTEXT SETUP REQUEST (TS 38.413 §9.2.2.1).
pub fn initial_context_setup_request(config: &Config, ics: InitialContextSetup<'_>) -> NGAP_PDU {
    use InitialContextSetupRequestProtocolIEs_EntryValue as V;
    let allowed = AllowedNSSAI(
        ics.allowed_nssai
            .iter()
            .map(|s| AllowedNSSAI_Item {
                s_nssai: s_nssai(s),
                ie_extensions: None,
            })
            .collect(),
    );
    let mut ies = ies!(InitialContextSetupRequestProtocolIEs, InitialContextSetupRequestProtocolIEs_Entry, V;
        (ID_AMF_UE_NGAP_ID, REJECT, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(ics.amf_ue_ngap_id))),
        (ID_RAN_UE_NGAP_ID, REJECT, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(ics.ran_ue_ngap_id))),
        (ID_GUAMI, REJECT, Id_GUAMI(guami(config))),
        (ID_ALLOWED_NSSAI, REJECT, Id_AllowedNSSAI(allowed)),
        (ID_UE_SECURITY_CAPABILITIES, REJECT, Id_UESecurityCapabilities(ue_security_capabilities(ics.ue_security_capability))),
        (ID_SECURITY_KEY, REJECT, Id_SecurityKey(SecurityKey(bits_from_octets(&ics.kgnb)))),
        (ID_NAS_PDU, IGNORE, Id_NAS_PDU(NAS_PDU(ics.nas))),
    );
    // With sessions, the UE-AMBR is mandatory (TS 38.413 §9.2.2.1).
    if !ics.sessions.is_empty() {
        let items = ics
            .sessions
            .into_iter()
            .map(|(psi, s, transfer)| PDUSessionResourceSetupItemCxtReq {
                pdu_session_id: PDUSessionID(psi),
                nas_pdu: None,
                s_nssai: s_nssai(&s),
                pdu_session_resource_setup_request_transfer:
                    PDUSessionResourceSetupItemCxtReqPDUSessionResourceSetupRequestTransfer(transfer),
                ie_extensions: None,
            })
            .collect();
        let ambr = UEAggregateMaximumBitRate {
            ue_aggregate_maximum_bit_rate_dl: BitRate(ics.ue_ambr.1),
            ue_aggregate_maximum_bit_rate_ul: BitRate(ics.ue_ambr.0),
            ie_extensions: None,
        };
        let more = ies!(InitialContextSetupRequestProtocolIEs, InitialContextSetupRequestProtocolIEs_Entry, V;
            (ID_UE_AGGREGATE_MAXIMUM_BIT_RATE, REJECT, Id_UEAggregateMaximumBitRate(ambr)),
            (ID_PDU_SESSION_RESOURCE_SETUP_LIST_CXT_REQ, REJECT, Id_PDUSessionResourceSetupListCxtReq(PDUSessionResourceSetupListCxtReq(items))),
        );
        ies.0.extend(more.0);
    }
    if let Some(radio) = ics.radio_capability {
        ies.0.push(InitialContextSetupRequestProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_UE_RADIO_CAPABILITY),
            criticality: Criticality(Criticality::IGNORE),
            value: V::Id_UERadioCapability(UERadioCapability(radio.capability.clone())),
        });
        if let Some(paging) = radio.for_paging() {
            ies.0.push(InitialContextSetupRequestProtocolIEs_Entry {
                id: ProtocolIE_ID(ID_UE_RADIO_CAPABILITY_FOR_PAGING),
                criticality: Criticality(Criticality::IGNORE),
                value: V::Id_UERadioCapabilityForPaging(paging),
            });
        }
    }
    if let Some(rfsp) = ics.rfsp {
        ies.0.push(InitialContextSetupRequestProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_INDEX_TO_RFSP),
            criticality: Criticality(Criticality::IGNORE),
            value: V::Id_IndexToRFSP(IndexToRFSP(rfsp)),
        });
    }
    if let Some(list) = ics.mobility_restrictions {
        ies.0.push(InitialContextSetupRequestProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_MOBILITY_RESTRICTION_LIST),
            criticality: Criticality(Criticality::IGNORE),
            value: V::Id_MobilityRestrictionList(list),
        });
    }
    initiating(
        ID_INITIAL_CONTEXT_SETUP,
        Criticality::REJECT,
        InitiatingMessageValue::Id_InitialContextSetup(InitialContextSetupRequest { protocol_i_es: ies }),
    )
}

/// PAGING (TS 38.413 §9.2.4.1) for the UE with 5G-TMSI `tmsi` of this AMF,
/// in every TAI the AMF serves (the UE's registration area).
/// What a PAGING carries.
#[derive(Debug, Clone, Copy)]
pub struct PagingRequest<'a> {
    /// The UE's 5G-TMSI.
    pub tmsi: u32,
    /// Its radio capability, for the capability for paging.
    pub radio: Option<&'a RadioCapability>,
    /// Its registration area: the TACs, in the GUAMI's PLMN, to page in.
    pub area: &'a [u32],
    /// Paging Priority: 0 (priolevel1) to 7 (priolevel8).
    pub priority: Option<u8>,
    /// The UE's DRX cycle as negotiated in NAS (TS 24.501 §9.11.3.2A:
    /// 1 = 32 to 4 = 256 radio frames).
    pub drx: Option<u8>,
}

pub fn paging(config: &Config, p: PagingRequest<'_>) -> NGAP_PDU {
    let (tmsi, radio) = (p.tmsi, p.radio);
    use PagingProtocolIEs_EntryValue as V;
    let g = &config.guami;
    let identity = UEPagingIdentity::FiveG_S_TMSI(FiveG_S_TMSI {
        amf_set_id: AMFSetID(bits(u64::from(g.set_id), 10)),
        amf_pointer: AMFPointer(bits(u64::from(g.pointer), 6)),
        five_g_tmsi: FiveG_TMSI(tmsi.to_be_bytes().to_vec()),
        ie_extensions: None,
    });
    let tais = TAIListForPaging(
        p.area
            .iter()
            .map(|t| TAIListForPagingItem {
                tai: TAI {
                    plmn_identity: plmn_identity(&g.plmn()),
                    tac: tac(*t),
                    ie_extensions: None,
                },
                ie_extensions: None,
            })
            .collect(),
    );
    let mut ies = ies!(PagingProtocolIEs, PagingProtocolIEs_Entry, V;
        (ID_UE_PAGING_IDENTITY, IGNORE, Id_UEPagingIdentity(identity)),
        (ID_TAI_LIST_FOR_PAGING, IGNORE, Id_TAIListForPaging(tais)),
    );
    if let Some(priority) = p.priority {
        ies.0.push(PagingProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_PAGING_PRIORITY),
            criticality: Criticality(Criticality::IGNORE),
            value: V::Id_PagingPriority(PagingPriority(priority.min(PagingPriority::PRIOLEVEL8))),
        });
    }
    if let Some(drx) = p.drx.filter(|d| (1..=4).contains(d)) {
        ies.0.push(PagingProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_PAGING_DRX),
            criticality: Criticality(Criticality::IGNORE),
            value: V::Id_PagingDRX(PagingDRX(drx - 1)),
        });
    }
    if let Some(paging) = radio.and_then(RadioCapability::for_paging) {
        ies.0.push(PagingProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_UE_RADIO_CAPABILITY_FOR_PAGING),
            criticality: Criticality(Criticality::IGNORE),
            value: V::Id_UERadioCapabilityForPaging(paging),
        });
    }
    initiating(
        ID_PAGING,
        Criticality::IGNORE,
        InitiatingMessageValue::Id_Paging(Paging { protocol_i_es: ies }),
    )
}

/// The UE's algorithms for the gNB (TS 38.413 §9.3.1.86): 16-bit strings
/// whose first bit is algorithm 1 (the NAS bitmaps start at algorithm 0).
fn ue_security_capabilities(cap: &UeSecurityCapability) -> UESecurityCapabilities {
    let field = |nas_bitmap: u8| bits(u64::from(nas_bitmap << 1) << 8, 16);
    UESecurityCapabilities {
        n_rencryption_algorithms: NRencryptionAlgorithms(field(cap.nea)),
        n_rintegrity_protection_algorithms: NRintegrityProtectionAlgorithms(field(cap.nia)),
        eutr_aencryption_algorithms: EUTRAencryptionAlgorithms(field(cap.eea.unwrap_or(0))),
        eutr_aintegrity_protection_algorithms: EUTRAintegrityProtectionAlgorithms(field(cap.eia.unwrap_or(0))),
        ie_extensions: None,
    }
}

/// The UE-AMBR the AMF gives gNBs, in bit/s, when the subscription has none.
pub const UE_AMBR_BPS: u64 = 1_000_000_000;

/// One session in a PDU SESSION RESOURCE SETUP REQUEST: its ID, S-NSSAI,
/// the NAS-PDU for it (5GSM), and the SMF's setup request transfer.
#[derive(Debug, Clone)]
pub struct SessionSetup {
    pub pdu_session_id: u8,
    pub s_nssai: SNssai,
    pub nas: Option<Vec<u8>>,
    pub transfer: Vec<u8>,
}

/// PDU SESSION RESOURCE SETUP REQUEST (TS 38.413 §9.2.1.1): the sessions,
/// and a NAS-PDU for the UE not tied to one of them (a SERVICE ACCEPT).
pub fn pdu_session_resource_setup_request(
    amf_ue_ngap_id: u64,
    ran_ue_ngap_id: u32,
    sessions: Vec<SessionSetup>,
    nas: Option<Vec<u8>>,
    ue_ambr: (u64, u64),
) -> NGAP_PDU {
    use PDUSessionResourceSetupRequestProtocolIEs_EntryValue as V;
    let items = sessions
        .into_iter()
        .map(|s| PDUSessionResourceSetupItemSUReq {
            pdu_session_id: PDUSessionID(s.pdu_session_id),
            pdu_session_nas_pdu: s.nas.map(NAS_PDU),
            s_nssai: self::s_nssai(&s.s_nssai),
            pdu_session_resource_setup_request_transfer:
                PDUSessionResourceSetupItemSUReqPDUSessionResourceSetupRequestTransfer(s.transfer),
            ie_extensions: None,
        })
        .collect();
    let ambr = UEAggregateMaximumBitRate {
        ue_aggregate_maximum_bit_rate_dl: BitRate(ue_ambr.1),
        ue_aggregate_maximum_bit_rate_ul: BitRate(ue_ambr.0),
        ie_extensions: None,
    };
    let mut ies = ies!(PDUSessionResourceSetupRequestProtocolIEs, PDUSessionResourceSetupRequestProtocolIEs_Entry, V;
        (ID_AMF_UE_NGAP_ID, REJECT, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_ue_ngap_id))),
        (ID_RAN_UE_NGAP_ID, REJECT, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(ran_ue_ngap_id))),
        (ID_PDU_SESSION_RESOURCE_SETUP_LIST_SU_REQ, REJECT, Id_PDUSessionResourceSetupListSUReq(PDUSessionResourceSetupListSUReq(items))),
        (ID_UE_AGGREGATE_MAXIMUM_BIT_RATE, IGNORE, Id_UEAggregateMaximumBitRate(ambr)),
    );
    if let Some(nas) = nas {
        // After the NGAP IDs, as the message's IEs are ordered.
        ies.0.insert(
            2,
            PDUSessionResourceSetupRequestProtocolIEs_Entry {
                id: ProtocolIE_ID(ID_NAS_PDU),
                criticality: Criticality(Criticality::REJECT),
                value: V::Id_NAS_PDU(NAS_PDU(nas)),
            },
        );
    }
    initiating(
        ID_PDU_SESSION_RESOURCE_SETUP,
        Criticality::REJECT,
        InitiatingMessageValue::Id_PDUSessionResourceSetup(PDUSessionResourceSetupRequest { protocol_i_es: ies }),
    )
}

fn allowed_nssai(slices: &[SNssai]) -> AllowedNSSAI {
    AllowedNSSAI(
        slices
            .iter()
            .map(|s| AllowedNSSAI_Item {
                s_nssai: s_nssai(s),
                ie_extensions: None,
            })
            .collect(),
    )
}

/// The {NH, NCC} pair for a handover's target (TS 38.413 §9.3.1.88).
fn security_context(next_hop: ([u8; 32], u8)) -> SecurityContext {
    SecurityContext {
        next_hop_chaining_count: NextHopChainingCount(next_hop.1),
        next_hop_nh: SecurityKey(bits_from_octets(&next_hop.0)),
        ie_extensions: None,
    }
}

/// A Global RAN Node ID as a lookup key: its PER encoding.
pub fn ran_node_key(id: &GlobalRANNodeID) -> Option<Vec<u8>> {
    encode_value(id).ok()
}

/// PATH SWITCH REQUEST ACKNOWLEDGE (TS 38.413 §9.2.3.9): the new {NH, NCC}
/// and the switched sessions with the SMF's acknowledge transfers.
pub fn path_switch_request_acknowledge(
    amf_ue_ngap_id: u64,
    ran_ue_ngap_id: u32,
    next_hop: ([u8; 32], u8),
    switched: Vec<(u8, Vec<u8>)>,
    allowed: &[SNssai],
    ue_security_capability: &UeSecurityCapability,
) -> NGAP_PDU {
    use PathSwitchRequestAcknowledgeProtocolIEs_EntryValue as V;
    let items = switched
        .into_iter()
        .map(|(psi, transfer)| PDUSessionResourceSwitchedItem {
            pdu_session_id: PDUSessionID(psi),
            path_switch_request_acknowledge_transfer:
                PDUSessionResourceSwitchedItemPathSwitchRequestAcknowledgeTransfer(transfer),
            ie_extensions: None,
        })
        .collect();
    let ies = ies!(PathSwitchRequestAcknowledgeProtocolIEs, PathSwitchRequestAcknowledgeProtocolIEs_Entry, V;
        (ID_AMF_UE_NGAP_ID, IGNORE, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_ue_ngap_id))),
        (ID_RAN_UE_NGAP_ID, IGNORE, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(ran_ue_ngap_id))),
        (ID_UE_SECURITY_CAPABILITIES, REJECT, Id_UESecurityCapabilities(ue_security_capabilities(ue_security_capability))),
        (ID_SECURITY_CONTEXT, REJECT, Id_SecurityContext(security_context(next_hop))),
        (ID_PDU_SESSION_RESOURCE_SWITCHED_LIST, IGNORE, Id_PDUSessionResourceSwitchedList(PDUSessionResourceSwitchedList(items))),
        (ID_ALLOWED_NSSAI, REJECT, Id_AllowedNSSAI(allowed_nssai(allowed))),
    );
    successful(
        ID_PATH_SWITCH_REQUEST,
        Criticality::REJECT,
        SuccessfulOutcomeValue::Id_PathSwitchRequest(PathSwitchRequestAcknowledge { protocol_i_es: ies }),
    )
}

/// PATH SWITCH REQUEST FAILURE (TS 38.413 §9.2.3.10): none of the sessions
/// could be switched; they are released.
pub fn path_switch_request_failure(
    amf_ue_ngap_id: u64,
    ran_ue_ngap_id: u32,
    sessions: &[u8],
    cause: Cause,
) -> NGAP_PDU {
    use PathSwitchRequestFailureProtocolIEs_EntryValue as V;
    let transfer = encode_value(&PathSwitchRequestUnsuccessfulTransfer {
        cause,
        ie_extensions: None,
    })
    .expect("the transfer encodes");
    let items = sessions
        .iter()
        .map(|psi| PDUSessionResourceReleasedItemPSFail {
            pdu_session_id: PDUSessionID(*psi),
            path_switch_request_unsuccessful_transfer:
                PDUSessionResourceReleasedItemPSFailPathSwitchRequestUnsuccessfulTransfer(transfer.clone()),
            ie_extensions: None,
        })
        .collect();
    let ies = ies!(PathSwitchRequestFailureProtocolIEs, PathSwitchRequestFailureProtocolIEs_Entry, V;
        (ID_AMF_UE_NGAP_ID, IGNORE, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_ue_ngap_id))),
        (ID_RAN_UE_NGAP_ID, IGNORE, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(ran_ue_ngap_id))),
        (ID_PDU_SESSION_RESOURCE_RELEASED_LIST_PS_FAIL, IGNORE, Id_PDUSessionResourceReleasedListPSFail(PDUSessionResourceReleasedListPSFail(items))),
    );
    unsuccessful(
        ID_PATH_SWITCH_REQUEST,
        Criticality::REJECT,
        UnsuccessfulOutcomeValue::Id_PathSwitchRequest(PathSwitchRequestFailure { protocol_i_es: ies }),
    )
}

/// What HANDOVER REQUEST carries (TS 38.413 §9.2.3.4).
pub struct HandoverResources<'a> {
    /// The AMF UE NGAP ID for the UE at the target.
    pub amf_ue_ngap_id: u64,
    pub cause: Cause,
    pub ue_ambr: (u64, u64),
    pub ue_security_capability: &'a UeSecurityCapability,
    pub next_hop: ([u8; 32], u8),
    /// ID, S-NSSAI and the SMF's setup request transfer.
    pub sessions: Vec<(u8, SNssai, Vec<u8>)>,
    pub allowed_nssai: &'a [SNssai],
    pub container: Vec<u8>,
    pub mobility_restrictions: Option<MobilityRestrictionList>,
}

impl std::fmt::Debug for HandoverResources<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandoverResources")
            .field("amf_ue_ngap_id", &self.amf_ue_ngap_id)
            .finish_non_exhaustive()
    }
}

pub fn handover_request(config: &Config, request: HandoverResources<'_>) -> NGAP_PDU {
    use HandoverRequestProtocolIEs_EntryValue as V;
    let items = request
        .sessions
        .into_iter()
        .map(|(psi, s, transfer)| PDUSessionResourceSetupItemHOReq {
            pdu_session_id: PDUSessionID(psi),
            s_nssai: s_nssai(&s),
            handover_request_transfer: PDUSessionResourceSetupItemHOReqHandoverRequestTransfer(transfer),
            ie_extensions: None,
        })
        .collect();
    let ambr = UEAggregateMaximumBitRate {
        ue_aggregate_maximum_bit_rate_dl: BitRate(request.ue_ambr.1),
        ue_aggregate_maximum_bit_rate_ul: BitRate(request.ue_ambr.0),
        ie_extensions: None,
    };
    let mut ies = ies!(HandoverRequestProtocolIEs, HandoverRequestProtocolIEs_Entry, V;
        (ID_AMF_UE_NGAP_ID, REJECT, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(request.amf_ue_ngap_id))),
        (ID_HANDOVER_TYPE, REJECT, Id_HandoverType(HandoverType(HandoverType::INTRA5GS))),
        (ID_CAUSE, IGNORE, Id_Cause(request.cause)),
        (ID_UE_AGGREGATE_MAXIMUM_BIT_RATE, REJECT, Id_UEAggregateMaximumBitRate(ambr)),
        (ID_UE_SECURITY_CAPABILITIES, REJECT, Id_UESecurityCapabilities(ue_security_capabilities(request.ue_security_capability))),
        (ID_SECURITY_CONTEXT, REJECT, Id_SecurityContext(security_context(request.next_hop))),
        (ID_PDU_SESSION_RESOURCE_SETUP_LIST_HO_REQ, REJECT, Id_PDUSessionResourceSetupListHOReq(PDUSessionResourceSetupListHOReq(items))),
        (ID_ALLOWED_NSSAI, REJECT, Id_AllowedNSSAI(allowed_nssai(request.allowed_nssai))),
        (ID_SOURCE_TO_TARGET_TRANSPARENT_CONTAINER, REJECT, Id_SourceToTarget_TransparentContainer(SourceToTarget_TransparentContainer(request.container))),
        (ID_GUAMI, REJECT, Id_GUAMI(guami(config))),
    );
    if let Some(list) = request.mobility_restrictions {
        ies.0.push(HandoverRequestProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_MOBILITY_RESTRICTION_LIST),
            criticality: Criticality(Criticality::IGNORE),
            value: V::Id_MobilityRestrictionList(list),
        });
    }
    initiating(
        ID_HANDOVER_RESOURCE_ALLOCATION,
        Criticality::REJECT,
        InitiatingMessageValue::Id_HandoverResourceAllocation(HandoverRequest { protocol_i_es: ies }),
    )
}

/// HANDOVER COMMAND (TS 38.413 §9.2.3.2) to the source: the sessions the
/// target admitted, with the SMF's command transfers, and the target's
/// container for the UE.
pub fn handover_command(
    amf_ue_ngap_id: u64,
    ran_ue_ngap_id: u32,
    sessions: Vec<(u8, Vec<u8>)>,
    container: Vec<u8>,
) -> NGAP_PDU {
    use HandoverCommandProtocolIEs_EntryValue as V;
    let mut ies = ies!(HandoverCommandProtocolIEs, HandoverCommandProtocolIEs_Entry, V;
        (ID_AMF_UE_NGAP_ID, REJECT, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_ue_ngap_id))),
        (ID_RAN_UE_NGAP_ID, REJECT, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(ran_ue_ngap_id))),
        (ID_HANDOVER_TYPE, REJECT, Id_HandoverType(HandoverType(HandoverType::INTRA5GS))),
    );
    if !sessions.is_empty() {
        let items = sessions
            .into_iter()
            .map(|(psi, transfer)| PDUSessionResourceHandoverItem {
                pdu_session_id: PDUSessionID(psi),
                handover_command_transfer: PDUSessionResourceHandoverItemHandoverCommandTransfer(transfer),
                ie_extensions: None,
            })
            .collect();
        ies.0.push(HandoverCommandProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_PDU_SESSION_RESOURCE_HANDOVER_LIST),
            criticality: Criticality(Criticality::IGNORE),
            value: V::Id_PDUSessionResourceHandoverList(PDUSessionResourceHandoverList(items)),
        });
    }
    ies.0.push(HandoverCommandProtocolIEs_Entry {
        id: ProtocolIE_ID(ID_TARGET_TO_SOURCE_TRANSPARENT_CONTAINER),
        criticality: Criticality(Criticality::REJECT),
        value: V::Id_TargetToSource_TransparentContainer(TargetToSource_TransparentContainer(container)),
    });
    successful(
        ID_HANDOVER_PREPARATION,
        Criticality::REJECT,
        SuccessfulOutcomeValue::Id_HandoverPreparation(HandoverCommand { protocol_i_es: ies }),
    )
}

/// HANDOVER PREPARATION FAILURE (TS 38.413 §9.2.3.3).
pub fn handover_preparation_failure(amf_ue_ngap_id: u64, ran_ue_ngap_id: u32, cause: Cause) -> NGAP_PDU {
    use HandoverPreparationFailureProtocolIEs_EntryValue as V;
    let ies = ies!(HandoverPreparationFailureProtocolIEs, HandoverPreparationFailureProtocolIEs_Entry, V;
        (ID_AMF_UE_NGAP_ID, IGNORE, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_ue_ngap_id))),
        (ID_RAN_UE_NGAP_ID, IGNORE, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(ran_ue_ngap_id))),
        (ID_CAUSE, IGNORE, Id_Cause(cause)),
    );
    unsuccessful(
        ID_HANDOVER_PREPARATION,
        Criticality::REJECT,
        UnsuccessfulOutcomeValue::Id_HandoverPreparation(HandoverPreparationFailure { protocol_i_es: ies }),
    )
}

/// DOWNLINK RAN STATUS TRANSFER (TS 38.413 §9.2.3.14): the source's PDCP
/// status, for the target.
pub fn downlink_ran_status_transfer(
    amf_ue_ngap_id: u64,
    ran_ue_ngap_id: u32,
    container: RANStatusTransfer_TransparentContainer,
) -> NGAP_PDU {
    use DownlinkRANStatusTransferProtocolIEs_EntryValue as V;
    let ies = ies!(DownlinkRANStatusTransferProtocolIEs, DownlinkRANStatusTransferProtocolIEs_Entry, V;
        (ID_AMF_UE_NGAP_ID, REJECT, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_ue_ngap_id))),
        (ID_RAN_UE_NGAP_ID, REJECT, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(ran_ue_ngap_id))),
        (ID_RAN_STATUS_TRANSFER_TRANSPARENT_CONTAINER, REJECT, Id_RANStatusTransfer_TransparentContainer(container)),
    );
    initiating(
        ID_DOWNLINK_RAN_STATUS_TRANSFER,
        Criticality::IGNORE,
        InitiatingMessageValue::Id_DownlinkRANStatusTransfer(DownlinkRANStatusTransfer { protocol_i_es: ies }),
    )
}

/// HANDOVER CANCEL ACKNOWLEDGE (TS 38.413 §9.2.3.12).
pub fn handover_cancel_acknowledge(amf_ue_ngap_id: u64, ran_ue_ngap_id: u32) -> NGAP_PDU {
    use HandoverCancelAcknowledgeProtocolIEs_EntryValue as V;
    let ies = ies!(HandoverCancelAcknowledgeProtocolIEs, HandoverCancelAcknowledgeProtocolIEs_Entry, V;
        (ID_AMF_UE_NGAP_ID, IGNORE, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_ue_ngap_id))),
        (ID_RAN_UE_NGAP_ID, IGNORE, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(ran_ue_ngap_id))),
    );
    successful(
        ID_HANDOVER_CANCEL,
        Criticality::REJECT,
        SuccessfulOutcomeValue::Id_HandoverCancel(HandoverCancelAcknowledge { protocol_i_es: ies }),
    )
}

/// PDU SESSION RESOURCE RELEASE COMMAND (TS 38.413 §9.2.1.5) for one session.
pub fn pdu_session_resource_release_command(
    amf_ue_ngap_id: u64,
    ran_ue_ngap_id: u32,
    pdu_session_id: u8,
    nas: Option<Vec<u8>>,
    transfer: Vec<u8>,
) -> NGAP_PDU {
    use PDUSessionResourceReleaseCommandProtocolIEs_EntryValue as V;
    let item = PDUSessionResourceToReleaseItemRelCmd {
        pdu_session_id: PDUSessionID(pdu_session_id),
        pdu_session_resource_release_command_transfer:
            PDUSessionResourceToReleaseItemRelCmdPDUSessionResourceReleaseCommandTransfer(transfer),
        ie_extensions: None,
    };
    let mut entries = vec![
        PDUSessionResourceReleaseCommandProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_AMF_UE_NGAP_ID),
            criticality: Criticality(Criticality::REJECT),
            value: V::Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_ue_ngap_id)),
        },
        PDUSessionResourceReleaseCommandProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_RAN_UE_NGAP_ID),
            criticality: Criticality(Criticality::REJECT),
            value: V::Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(ran_ue_ngap_id)),
        },
    ];
    if let Some(nas) = nas {
        entries.push(PDUSessionResourceReleaseCommandProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_NAS_PDU),
            criticality: Criticality(Criticality::IGNORE),
            value: V::Id_NAS_PDU(NAS_PDU(nas)),
        });
    }
    entries.push(PDUSessionResourceReleaseCommandProtocolIEs_Entry {
        id: ProtocolIE_ID(ID_PDU_SESSION_RESOURCE_TO_RELEASE_LIST_REL_CMD),
        criticality: Criticality(Criticality::REJECT),
        value: V::Id_PDUSessionResourceToReleaseListRelCmd(PDUSessionResourceToReleaseListRelCmd(vec![item])),
    });
    initiating(
        ID_PDU_SESSION_RESOURCE_RELEASE,
        Criticality::REJECT,
        InitiatingMessageValue::Id_PDUSessionResourceRelease(PDUSessionResourceReleaseCommand {
            protocol_i_es: PDUSessionResourceReleaseCommandProtocolIEs(entries),
        }),
    )
}

/// PDU SESSION RESOURCE MODIFY REQUEST (TS 38.413 §9.2.1.5) for one
/// session, with the UE's NAS message for it.
pub fn pdu_session_resource_modify_request(
    amf_ue_ngap_id: u64,
    ran_ue_ngap_id: u32,
    pdu_session_id: u8,
    nas: Option<Vec<u8>>,
    transfer: Vec<u8>,
) -> NGAP_PDU {
    use PDUSessionResourceModifyRequestProtocolIEs_EntryValue as V;
    let item = PDUSessionResourceModifyItemModReq {
        pdu_session_id: PDUSessionID(pdu_session_id),
        nas_pdu: nas.map(NAS_PDU),
        pdu_session_resource_modify_request_transfer:
            PDUSessionResourceModifyItemModReqPDUSessionResourceModifyRequestTransfer(transfer),
        ie_extensions: None,
    };
    let ies = ies!(PDUSessionResourceModifyRequestProtocolIEs, PDUSessionResourceModifyRequestProtocolIEs_Entry, V;
        (ID_AMF_UE_NGAP_ID, REJECT, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_ue_ngap_id))),
        (ID_RAN_UE_NGAP_ID, REJECT, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(ran_ue_ngap_id))),
        (ID_PDU_SESSION_RESOURCE_MODIFY_LIST_MOD_REQ, REJECT, Id_PDUSessionResourceModifyListModReq(PDUSessionResourceModifyListModReq(vec![item]))),
    );
    initiating(
        ID_PDU_SESSION_RESOURCE_MODIFY,
        Criticality::REJECT,
        InitiatingMessageValue::Id_PDUSessionResourceModify(PDUSessionResourceModifyRequest { protocol_i_es: ies }),
    )
}

/// PDU SESSION RESOURCE MODIFY CONFIRM (TS 38.413 §9.2.1.7): the sessions
/// whose SMFs confirmed the gNB's modification, and those that did not,
/// with their transfers.
pub fn pdu_session_resource_modify_confirm(
    amf_ue_ngap_id: u64,
    ran_ue_ngap_id: u32,
    confirmed: Vec<(u8, Vec<u8>)>,
    failed: Vec<(u8, Vec<u8>)>,
) -> NGAP_PDU {
    use PDUSessionResourceModifyConfirmProtocolIEs_EntryValue as V;
    let mut ies = ies!(PDUSessionResourceModifyConfirmProtocolIEs, PDUSessionResourceModifyConfirmProtocolIEs_Entry, V;
        (ID_AMF_UE_NGAP_ID, IGNORE, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_ue_ngap_id))),
        (ID_RAN_UE_NGAP_ID, IGNORE, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(ran_ue_ngap_id))),
    );
    if !confirmed.is_empty() {
        let items = confirmed
            .into_iter()
            .map(|(psi, transfer)| PDUSessionResourceModifyItemModCfm {
                pdu_session_id: PDUSessionID(psi),
                pdu_session_resource_modify_confirm_transfer:
                    PDUSessionResourceModifyItemModCfmPDUSessionResourceModifyConfirmTransfer(transfer),
                ie_extensions: None,
            })
            .collect();
        ies.0.push(PDUSessionResourceModifyConfirmProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_PDU_SESSION_RESOURCE_MODIFY_LIST_MOD_CFM),
            criticality: Criticality(Criticality::IGNORE),
            value: V::Id_PDUSessionResourceModifyListModCfm(PDUSessionResourceModifyListModCfm(items)),
        });
    }
    if !failed.is_empty() {
        let items = failed
            .into_iter()
            .map(|(psi, transfer)| PDUSessionResourceFailedToModifyItemModCfm {
                pdu_session_id: PDUSessionID(psi),
                pdu_session_resource_modify_indication_unsuccessful_transfer:
                    PDUSessionResourceFailedToModifyItemModCfmPDUSessionResourceModifyIndicationUnsuccessfulTransfer(
                        transfer,
                    ),
                ie_extensions: None,
            })
            .collect();
        ies.0.push(PDUSessionResourceModifyConfirmProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_PDU_SESSION_RESOURCE_FAILED_TO_MODIFY_LIST_MOD_CFM),
            criticality: Criticality(Criticality::IGNORE),
            value: V::Id_PDUSessionResourceFailedToModifyListModCfm(PDUSessionResourceFailedToModifyListModCfm(items)),
        });
    }
    successful(
        ID_PDU_SESSION_RESOURCE_MODIFY_INDICATION,
        Criticality::REJECT,
        SuccessfulOutcomeValue::Id_PDUSessionResourceModifyIndication(PDUSessionResourceModifyConfirm {
            protocol_i_es: ies,
        }),
    )
}

/// PDU Session Resource Modify Indication Unsuccessful Transfer (TS 38.413
/// §9.3.4.22), for a session whose SMF did not answer.
pub fn modify_indication_unsuccessful_transfer() -> Vec<u8> {
    let transfer = PDUSessionResourceModifyIndicationUnsuccessfulTransfer {
        cause: cause::unspecified(),
        ie_extensions: None,
    };
    encode_value(&transfer).expect("the transfer encodes")
}

/// What LOCATION REPORTING CONTROL asks of the gNB (TS 38.413 §9.3.1.65).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocationReporting {
    /// Report where the UE is, once, now.
    Direct,
    /// Report each change of the UE's serving cell.
    CellChanges,
    /// Stop reporting changes of the serving cell.
    Stop,
}

/// LOCATION REPORTING CONTROL (TS 38.413 §9.2.8.1).
pub fn location_reporting_control(amf_ue_ngap_id: u64, ran_ue_ngap_id: u32, reporting: LocationReporting) -> NGAP_PDU {
    use LocationReportingControlProtocolIEs_EntryValue as V;
    let request = LocationReportingRequestType {
        event_type: EventType(match reporting {
            LocationReporting::Direct => EventType::DIRECT,
            LocationReporting::CellChanges => EventType::CHANGE_OF_SERVE_CELL,
            LocationReporting::Stop => EventType::STOP_CHANGE_OF_SERVE_CELL,
        }),
        report_area: ReportArea(ReportArea::CELL),
        area_of_interest_list: None,
        location_reporting_reference_id_to_be_cancelled: None,
        ie_extensions: None,
    };
    let ies = ies!(LocationReportingControlProtocolIEs, LocationReportingControlProtocolIEs_Entry, V;
        (ID_AMF_UE_NGAP_ID, REJECT, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_ue_ngap_id))),
        (ID_RAN_UE_NGAP_ID, REJECT, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(ran_ue_ngap_id))),
        (ID_LOCATION_REPORTING_REQUEST_TYPE, IGNORE, Id_LocationReportingRequestType(request)),
    );
    initiating(
        ID_LOCATION_REPORTING_CONTROL,
        Criticality::IGNORE,
        InitiatingMessageValue::Id_LocationReportingControl(LocationReportingControl { protocol_i_es: ies }),
    )
}

/// DOWNLINK UE ASSOCIATED NRPPA TRANSPORT (TS 38.413 §9.2.9.1): an NRPPa
/// PDU from the LMF that `routing` names, for the UE's gNB.
pub fn downlink_ue_nrppa(amf_ue_ngap_id: u64, ran_ue_ngap_id: u32, routing: Vec<u8>, pdu: Vec<u8>) -> NGAP_PDU {
    use DownlinkUEAssociatedNRPPaTransportProtocolIEs_EntryValue as V;
    let ies = ies!(DownlinkUEAssociatedNRPPaTransportProtocolIEs, DownlinkUEAssociatedNRPPaTransportProtocolIEs_Entry, V;
        (ID_AMF_UE_NGAP_ID, REJECT, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_ue_ngap_id))),
        (ID_RAN_UE_NGAP_ID, REJECT, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(ran_ue_ngap_id))),
        (ID_ROUTING_ID, REJECT, Id_RoutingID(RoutingID(routing))),
        (ID_NRP_PA_PDU, REJECT, Id_NRPPa_PDU(NRPPa_PDU(pdu))),
    );
    initiating(
        ID_DOWNLINK_UE_ASSOCIATED_NRP_PA_TRANSPORT,
        Criticality::IGNORE,
        InitiatingMessageValue::Id_DownlinkUEAssociatedNRPPaTransport(DownlinkUEAssociatedNRPPaTransport {
            protocol_i_es: ies,
        }),
    )
}

/// DOWNLINK NON UE ASSOCIATED NRPPA TRANSPORT (TS 38.413 §9.2.9.3): an
/// NRPPa PDU for the gNB itself from the LMF that `routing` names.
pub fn downlink_non_ue_nrppa(routing: Vec<u8>, pdu: Vec<u8>) -> NGAP_PDU {
    use DownlinkNonUEAssociatedNRPPaTransportProtocolIEs_EntryValue as V;
    let ies = ies!(DownlinkNonUEAssociatedNRPPaTransportProtocolIEs, DownlinkNonUEAssociatedNRPPaTransportProtocolIEs_Entry, V;
        (ID_ROUTING_ID, REJECT, Id_RoutingID(RoutingID(routing))),
        (ID_NRP_PA_PDU, REJECT, Id_NRPPa_PDU(NRPPa_PDU(pdu))),
    );
    initiating(
        ID_DOWNLINK_NON_UE_ASSOCIATED_NRP_PA_TRANSPORT,
        Criticality::IGNORE,
        InitiatingMessageValue::Id_DownlinkNonUEAssociatedNRPPaTransport(DownlinkNonUEAssociatedNRPPaTransport {
            protocol_i_es: ies,
        }),
    )
}

/// UE CONTEXT RELEASE COMMAND (TS 38.413 §9.2.2.5).
pub fn ue_context_release_command(amf_ue_ngap_id: u64, ran_ue_ngap_id: u32, cause: Cause) -> NGAP_PDU {
    use UEContextReleaseCommandProtocolIEs_EntryValue as V;
    let ids = UE_NGAP_IDs::UE_NGAP_ID_pair(UE_NGAP_ID_pair {
        amf_ue_ngap_id: AMF_UE_NGAP_ID(amf_ue_ngap_id),
        ran_ue_ngap_id: RAN_UE_NGAP_ID(ran_ue_ngap_id),
        ie_extensions: None,
    });
    let ies = ies!(UEContextReleaseCommandProtocolIEs, UEContextReleaseCommandProtocolIEs_Entry, V;
        (ID_UE_NGAP_I_DS, REJECT, Id_UE_NGAP_IDs(ids)),
        (ID_CAUSE, IGNORE, Id_Cause(cause)),
    );
    initiating(
        ID_UE_CONTEXT_RELEASE,
        Criticality::REJECT,
        InitiatingMessageValue::Id_UEContextRelease(UEContextReleaseCommand { protocol_i_es: ies }),
    )
}

/// UE CONTEXT MODIFICATION REQUEST (TS 38.413 §9.2.2.7) with a new RFSP
/// index and UE-AMBR (uplink, downlink, in bit/s), as after an AM policy
/// update (TS 23.502 §4.16.2.2).
pub fn ue_context_modification_request(
    amf_ue_ngap_id: u64,
    ran_ue_ngap_id: u32,
    rfsp: Option<u16>,
    ue_ambr: Option<(u64, u64)>,
) -> NGAP_PDU {
    use UEContextModificationRequestProtocolIEs_EntryValue as V;
    let mut ies = ies!(UEContextModificationRequestProtocolIEs, UEContextModificationRequestProtocolIEs_Entry, V;
        (ID_AMF_UE_NGAP_ID, REJECT, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_ue_ngap_id))),
        (ID_RAN_UE_NGAP_ID, REJECT, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(ran_ue_ngap_id))),
    );
    if let Some(rfsp) = rfsp {
        ies.0.push(UEContextModificationRequestProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_INDEX_TO_RFSP),
            criticality: Criticality(Criticality::IGNORE),
            value: V::Id_IndexToRFSP(IndexToRFSP(rfsp)),
        });
    }
    if let Some((uplink, downlink)) = ue_ambr {
        ies.0.push(UEContextModificationRequestProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_UE_AGGREGATE_MAXIMUM_BIT_RATE),
            criticality: Criticality(Criticality::IGNORE),
            value: V::Id_UEAggregateMaximumBitRate(UEAggregateMaximumBitRate {
                ue_aggregate_maximum_bit_rate_dl: BitRate(downlink),
                ue_aggregate_maximum_bit_rate_ul: BitRate(uplink),
                ie_extensions: None,
            }),
        });
    }
    initiating(
        ID_UE_CONTEXT_MODIFICATION,
        Criticality::REJECT,
        InitiatingMessageValue::Id_UEContextModification(UEContextModificationRequest { protocol_i_es: ies }),
    )
}

/// ERROR INDICATION (TS 38.413 §9.2.7.1), for a message the AMF cannot handle.
pub fn error_indication(amf_ue_ngap_id: Option<u64>, ran_ue_ngap_id: Option<u32>, cause: Cause) -> NGAP_PDU {
    use ErrorIndicationProtocolIEs_EntryValue as V;
    let mut entries = Vec::new();
    let entry = |id, value| ErrorIndicationProtocolIEs_Entry {
        id: ProtocolIE_ID(id),
        criticality: Criticality(Criticality::IGNORE),
        value,
    };
    if let Some(id) = amf_ue_ngap_id {
        entries.push(entry(ID_AMF_UE_NGAP_ID, V::Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(id))));
    }
    if let Some(id) = ran_ue_ngap_id {
        entries.push(entry(ID_RAN_UE_NGAP_ID, V::Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(id))));
    }
    entries.push(entry(ID_CAUSE, V::Id_Cause(cause)));
    initiating(
        ID_ERROR_INDICATION,
        Criticality::IGNORE,
        InitiatingMessageValue::Id_ErrorIndication(ErrorIndication {
            protocol_i_es: ErrorIndicationProtocolIEs(entries),
        }),
    )
}

/// ERROR INDICATION for an initiating message of a procedure the AMF does
/// not implement, as its criticality asks (TS 38.413 §10.3.4.1): with
/// cause "abstract syntax error (reject)" or "(ignore and notify)" and the
/// procedure in Criticality Diagnostics; `None` for criticality ignore.
pub fn error_indication_for_procedure(procedure_code: u8, criticality: u8) -> Option<NGAP_PDU> {
    use ErrorIndicationProtocolIEs_EntryValue as V;
    let cause = match criticality {
        Criticality::REJECT => CauseProtocol::ABSTRACT_SYNTAX_ERROR_REJECT,
        Criticality::NOTIFY => CauseProtocol::ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY,
        _ => return None,
    };
    let diagnostics = CriticalityDiagnostics {
        procedure_code: Some(ProcedureCode(procedure_code)),
        triggering_message: Some(TriggeringMessage(TriggeringMessage::INITIATING_MESSAGE)),
        procedure_criticality: Some(Criticality(criticality)),
        i_es_criticality_diagnostics: None,
        ie_extensions: None,
    };
    let ies = ies!(ErrorIndicationProtocolIEs, ErrorIndicationProtocolIEs_Entry, V;
        (ID_CAUSE, IGNORE, Id_Cause(Cause::Protocol(CauseProtocol(cause)))),
        (ID_CRITICALITY_DIAGNOSTICS, IGNORE, Id_CriticalityDiagnostics(diagnostics)),
    );
    Some(initiating(
        ID_ERROR_INDICATION,
        Criticality::IGNORE,
        InitiatingMessageValue::Id_ErrorIndication(ErrorIndication { protocol_i_es: ies }),
    ))
}

/// An IP address as a Transport Layer Address (TS 38.414 §5.1: 32 bits for
/// IPv4, 128 for IPv6).
pub fn transport_layer_address(ip: std::net::IpAddr) -> TransportLayerAddress {
    let octets = match ip {
        std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
        std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
    };
    TransportLayerAddress(BitVec::from_vec(octets))
}

/// The IP address of a Transport Layer Address, if it holds one.
pub fn read_transport_layer_address(a: &TransportLayerAddress) -> Option<std::net::IpAddr> {
    let octets = a.0.clone().into_vec();
    match a.0.len() {
        32 => <[u8; 4]>::try_from(octets).ok().map(std::net::IpAddr::from),
        128 => <[u8; 16]>::try_from(octets).ok().map(std::net::IpAddr::from),
        _ => None,
    }
}

/// AMF CONFIGURATION UPDATE (TS 38.413 §8.7.3) that only changes the AMF's
/// TNL associations: the NG-RAN node sets one up to each address of `add`,
/// for UE-associated and non-UE-associated signalling alike and with equal
/// weight, and releases those to `remove`.
pub fn amf_configuration_update(add: &[std::net::IpAddr], remove: &[std::net::IpAddr]) -> NGAP_PDU {
    use AMFConfigurationUpdateProtocolIEs_EntryValue as V;
    let mut entries = Vec::new();
    if !add.is_empty() {
        let items = add
            .iter()
            .map(|ip| AMF_TNLAssociationToAddItem {
                amf_tnl_association_address: CPTransportLayerInformation::EndpointIPAddress(transport_layer_address(
                    *ip,
                )),
                tnl_association_usage: Some(TNLAssociationUsage(TNLAssociationUsage::BOTH)),
                tnl_address_weight_factor: TNLAddressWeightFactor(1),
                ie_extensions: None,
            })
            .collect();
        entries.push(AMFConfigurationUpdateProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_AMF_TNL_ASSOCIATION_TO_ADD_LIST),
            criticality: Criticality(Criticality::REJECT),
            value: V::Id_AMF_TNLAssociationToAddList(AMF_TNLAssociationToAddList(items)),
        });
    }
    if !remove.is_empty() {
        let items = remove
            .iter()
            .map(|ip| AMF_TNLAssociationToRemoveItem {
                amf_tnl_association_address: CPTransportLayerInformation::EndpointIPAddress(transport_layer_address(
                    *ip,
                )),
                ie_extensions: None,
            })
            .collect();
        entries.push(AMFConfigurationUpdateProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_AMF_TNL_ASSOCIATION_TO_REMOVE_LIST),
            criticality: Criticality(Criticality::REJECT),
            value: V::Id_AMF_TNLAssociationToRemoveList(AMF_TNLAssociationToRemoveList(items)),
        });
    }
    initiating(
        ID_AMF_CONFIGURATION_UPDATE,
        Criticality::REJECT,
        InitiatingMessageValue::Id_AMFConfigurationUpdate(AMFConfigurationUpdate {
            protocol_i_es: AMFConfigurationUpdateProtocolIEs(entries),
        }),
    )
}

/// OVERLOAD START (TS 38.413 §8.7.6): the AMF is overloaded; the NG-RAN
/// node is to act as `action` says (TS 38.413 §9.3.1.105), cutting the
/// signalling it sends by `reduction` percent if given (§9.3.1.106).
pub fn overload_start(action: u8, reduction: Option<u8>) -> NGAP_PDU {
    use OverloadStartProtocolIEs_EntryValue as V;
    let mut entries = vec![OverloadStartProtocolIEs_Entry {
        id: ProtocolIE_ID(ID_AMF_OVERLOAD_RESPONSE),
        criticality: Criticality(Criticality::REJECT),
        value: V::Id_AMFOverloadResponse(OverloadResponse::OverloadAction(OverloadAction(action))),
    }];
    if let Some(reduction) = reduction {
        entries.push(OverloadStartProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_AMF_TRAFFIC_LOAD_REDUCTION_INDICATION),
            criticality: Criticality(Criticality::IGNORE),
            value: V::Id_AMFTrafficLoadReductionIndication(TrafficLoadReductionIndication(reduction)),
        });
    }
    initiating(
        ID_OVERLOAD_START,
        Criticality::IGNORE,
        InitiatingMessageValue::Id_OverloadStart(OverloadStart {
            protocol_i_es: OverloadStartProtocolIEs(entries),
        }),
    )
}

/// OVERLOAD STOP (TS 38.413 §8.7.7): the AMF is no longer overloaded.
pub fn overload_stop() -> NGAP_PDU {
    initiating(
        ID_OVERLOAD_STOP,
        Criticality::REJECT,
        InitiatingMessageValue::Id_OverloadStop(OverloadStop {
            protocol_i_es: OverloadStopProtocolIEs(Vec::new()),
        }),
    )
}

/// AMF STATUS INDICATION (TS 38.413 §8.7.5): this AMF's GUAMI is no
/// longer served; the NG-RAN node selects another AMF of the set for its
/// UEs (TS 23.501 §5.21.2.2).
pub fn amf_status_indication(config: &Config) -> NGAP_PDU {
    use AMFStatusIndicationProtocolIEs_EntryValue as V;
    let item = UnavailableGUAMIItem {
        guami: guami(config),
        timer_approach_for_guami_removal: None,
        backup_amf_name: None,
        ie_extensions: None,
    };
    initiating(
        ID_AMF_STATUS_INDICATION,
        Criticality::IGNORE,
        InitiatingMessageValue::Id_AMFStatusIndication(AMFStatusIndication {
            protocol_i_es: AMFStatusIndicationProtocolIEs(vec![AMFStatusIndicationProtocolIEs_Entry {
                id: ProtocolIE_ID(ID_UNAVAILABLE_GUAMI_LIST),
                criticality: Criticality(Criticality::REJECT),
                value: V::Id_UnavailableGUAMIList(UnavailableGUAMIList(vec![item])),
            }]),
        }),
    )
}

/// Causes the AMF sends (TS 38.413 §9.3.1.2).
pub mod cause {
    use corus_ngap::*;

    pub fn unknown_plmn() -> Cause {
        Cause::Misc(CauseMisc(CauseMisc::UNKNOWN_PLMN_OR_SNPN))
    }

    pub fn unspecified() -> Cause {
        Cause::Misc(CauseMisc(CauseMisc::UNSPECIFIED))
    }

    pub fn deregister() -> Cause {
        Cause::Nas(CauseNas(CauseNas::DEREGISTER))
    }

    pub fn normal_release() -> Cause {
        Cause::Nas(CauseNas(CauseNas::NORMAL_RELEASE))
    }

    pub fn authentication_failure() -> Cause {
        Cause::Nas(CauseNas(CauseNas::AUTHENTICATION_FAILURE))
    }

    pub fn unknown_local_ue_ngap_id() -> Cause {
        Cause::RadioNetwork(CauseRadioNetwork(CauseRadioNetwork::UNKNOWN_LOCAL_UE_NGAP_ID))
    }

    pub fn successful_handover() -> Cause {
        Cause::RadioNetwork(CauseRadioNetwork(CauseRadioNetwork::SUCCESSFUL_HANDOVER))
    }

    pub fn handover_failure_in_target() -> Cause {
        Cause::RadioNetwork(CauseRadioNetwork(
            CauseRadioNetwork::HO_FAILURE_IN_TARGET_5GC_NGRAN_NODE_OR_TARGET_SYSTEM,
        ))
    }

    pub fn unknown_target_id() -> Cause {
        Cause::RadioNetwork(CauseRadioNetwork(CauseRadioNetwork::UNKNOWN_TARGET_ID))
    }

    pub fn handover_cancelled() -> Cause {
        Cause::RadioNetwork(CauseRadioNetwork(CauseRadioNetwork::HANDOVER_CANCELLED))
    }

    pub fn tngrelocoverall_expiry() -> Cause {
        Cause::RadioNetwork(CauseRadioNetwork(CauseRadioNetwork::TNGRELOCOVERALL_EXPIRY))
    }

    pub fn message_not_compatible() -> Cause {
        Cause::Protocol(CauseProtocol(CauseProtocol::MESSAGE_NOT_COMPATIBLE_WITH_RECEIVER_STATE))
    }
}

/// Read a PLMN identity from NGAP octets.
pub fn read_plmn(p: &PLMNIdentity) -> Option<PlmnId> {
    PlmnId::decode(p.0.as_slice().try_into().ok()?).ok()
}

/// Read a 3-octet TAC.
pub fn read_tac(t: &TAC) -> Option<u32> {
    let [a, b, c] = <[u8; 3]>::try_from(t.0.as_slice()).ok()?;
    Some(u32::from_be_bytes([0, a, b, c]))
}

/// A HANDOVER REQUIRED's target NG-RAN node as an `NgRanTargetId` (TS
/// 29.518): its Global gNB ID and the TAI it selected, for the SMFs.
pub fn target_id(t: &TargetRANNodeID) -> Option<serde_json::Value> {
    let plmn = |p: PlmnId| serde_json::json!({ "mcc": p.mcc, "mnc": p.mnc });
    Some(serde_json::json!({
        "ranNodeId": ran_node_json(&t.global_ran_node_id)?,
        "tai": {
            "plmnId": plmn(read_plmn(&t.selected_tai.plmn_identity)?),
            "tac": format!("{:06x}", read_tac(&t.selected_tai.tac)?),
        },
    }))
}

/// A Global gNB ID as a `GlobalRanNodeId` (TS 29.571).
pub fn ran_node_json(id: &GlobalRANNodeID) -> Option<serde_json::Value> {
    let GlobalRANNodeID::GlobalGNB_ID(gnb) = id else {
        return None;
    };
    let GNB_ID::GNB_ID(bits) = &gnb.gnb_id else {
        return None;
    };
    let value = bits.0.iter().fold(0u32, |acc, bit| (acc << 1) | u32::from(*bit));
    let width = if bits.0.len() > 24 { 8 } else { 6 };
    let plmn = read_plmn(&gnb.plmn_identity)?;
    Some(serde_json::json!({
        "plmnId": { "mcc": plmn.mcc, "mnc": plmn.mnc },
        "gNbId": { "bitLength": bits.0.len(), "gNBValue": format!("{value:0width$x}") },
    }))
}

/// The [`ran_node_key`] of the gNB an `NgRanTargetId`'s `ranNodeId`
/// (TS 29.518, TS 29.571 `GlobalRanNodeId`) names.
pub fn ran_node_key_from_json(id: &serde_json::Value) -> Option<Vec<u8>> {
    let plmn = PlmnId::new(id["plmnId"]["mcc"].as_str()?, id["plmnId"]["mnc"].as_str()?);
    let len = usize::try_from(id["gNbId"]["bitLength"].as_u64()?).ok()?;
    let value = u64::from_str_radix(id["gNbId"]["gNBValue"].as_str()?, 16).ok()?;
    let gnb = GlobalRANNodeID::GlobalGNB_ID(GlobalGNB_ID {
        plmn_identity: plmn_identity(&plmn),
        gnb_id: GNB_ID::GNB_ID(GNB_ID_gNB_ID(bits(value, len))),
        ie_extensions: None,
    });
    ran_node_key(&gnb)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_target_ran_node_id_round_trips_through_json() {
        let gnb = GlobalRANNodeID::GlobalGNB_ID(GlobalGNB_ID {
            plmn_identity: plmn_identity(&PlmnId::new("001", "01")),
            gnb_id: GNB_ID::GNB_ID(GNB_ID_gNB_ID(bits(0x10, 22))),
            ie_extensions: None,
        });
        let target = TargetRANNodeID {
            global_ran_node_id: gnb.clone(),
            selected_tai: TAI {
                plmn_identity: plmn_identity(&PlmnId::new("001", "01")),
                tac: TAC(vec![0, 0, 1]),
                ie_extensions: None,
            },
            ie_extensions: None,
        };
        let json = target_id(&target).unwrap();
        assert_eq!(ran_node_key_from_json(&json["ranNodeId"]), ran_node_key(&gnb));
    }

    #[test]
    fn paging_carries_the_radio_capability_for_paging() {
        let config = Config::default();
        let read = |pdu: NGAP_PDU| {
            let NGAP_PDU::InitiatingMessage(InitiatingMessage {
                value: InitiatingMessageValue::Id_Paging(paging),
                ..
            }) = pdu
            else {
                panic!()
            };
            use PagingProtocolIEs_EntryValue as P;
            find_ie!(paging.protocol_i_es, P::Id_UERadioCapabilityForPaging).cloned()
        };
        let at = |radio| PagingRequest {
            tmsi: 7,
            radio,
            area: &[1],
            priority: None,
            drx: None,
        };
        let radio = RadioCapability {
            capability: vec![1],
            paging_nr: Some(vec![2]),
            paging_eutra: None,
        };
        let for_paging = read(paging(&config, at(Some(&radio)))).unwrap();
        assert_eq!(
            for_paging.ue_radio_capability_for_paging_of_nr,
            Some(UERadioCapabilityForPagingOfNR(vec![2]))
        );
        let without = RadioCapability {
            paging_nr: None,
            ..radio.clone()
        };
        assert_eq!(read(paging(&config, at(Some(&without)))), None);
        assert_eq!(read(paging(&config, at(None))), None);
    }
}
