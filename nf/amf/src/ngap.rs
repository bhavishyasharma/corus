//! Building and reading the NGAP messages the AMF uses (TS 38.413 §9.2).
//! IE criticalities follow the message definitions there.

use bitvec::prelude::*;
use corus_nas::types::{PlmnId, SNssai, UeSecurityCapability};
use corus_ngap::*;

use crate::config::Config;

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
    use DownlinkNASTransportProtocolIEs_EntryValue as V;
    let ies = ies!(DownlinkNASTransportProtocolIEs, DownlinkNASTransportProtocolIEs_Entry, V;
        (ID_AMF_UE_NGAP_ID, REJECT, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_ue_ngap_id))),
        (ID_RAN_UE_NGAP_ID, REJECT, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(ran_ue_ngap_id))),
        (ID_NAS_PDU, REJECT, Id_NAS_PDU(NAS_PDU(nas))),
    );
    initiating(
        ID_DOWNLINK_NAS_TRANSPORT,
        Criticality::IGNORE,
        InitiatingMessageValue::Id_DownlinkNASTransport(DownlinkNASTransport { protocol_i_es: ies }),
    )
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
    initiating(
        ID_INITIAL_CONTEXT_SETUP,
        Criticality::REJECT,
        InitiatingMessageValue::Id_InitialContextSetup(InitialContextSetupRequest { protocol_i_es: ies }),
    )
}

/// PAGING (TS 38.413 §9.2.4.1) for the UE with 5G-TMSI `tmsi` of this AMF,
/// in every TAI the AMF serves (the UE's registration area).
pub fn paging(config: &Config, tmsi: u32) -> NGAP_PDU {
    use PagingProtocolIEs_EntryValue as V;
    let g = &config.guami;
    let identity = UEPagingIdentity::FiveG_S_TMSI(FiveG_S_TMSI {
        amf_set_id: AMFSetID(bits(u64::from(g.set_id), 10)),
        amf_pointer: AMFPointer(bits(u64::from(g.pointer), 6)),
        five_g_tmsi: FiveG_TMSI(tmsi.to_be_bytes().to_vec()),
        ie_extensions: None,
    });
    let tais = TAIListForPaging(
        config
            .tacs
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
    let ies = ies!(PagingProtocolIEs, PagingProtocolIEs_Entry, V;
        (ID_UE_PAGING_IDENTITY, IGNORE, Id_UEPagingIdentity(identity)),
        (ID_TAI_LIST_FOR_PAGING, IGNORE, Id_TAIListForPaging(tais)),
    );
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
