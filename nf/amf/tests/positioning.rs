//! Positioning transport (TS 23.273 §6.11), with a stand-in LMF (corus
//! has none): the LMF's LPP to the UE in DL NAS TRANSPORT and the UE's
//! back in N1MessageNotify; its NRPPa to the UE's gNB and to named gNBs,
//! and theirs back in N2InfoNotify. The routing information the UE and the
//! gNB return names the LMF.

mod common;

use std::time::Duration;

use common::*;
use corus_nas::gmm::{GmmBody, GmmMessage, iei, payload_container_type};
use corus_nas::security::header_type;
use corus_ngap::*;
use corus_sbi::multipart::{NAS, NGAP, Part};
use http::{Method, StatusCode};
use serde_json::{Value, json};
use tokio::sync::mpsc;

const LMF_ID: &str = "5d8d1a54-2d3b-4c0e-9d52-1e1f6f7c0a01";

fn routing() -> Vec<u8> {
    uuid::Uuid::parse_str(LMF_ID).unwrap().as_bytes().to_vec()
}

/// What the stand-in LMF was notified of: the path, JSON and binary part.
type Notified = (String, Value, Vec<u8>);

/// An LMF that takes N1MessageNotify at `/n1` and N2InfoNotify at `/n2`.
struct FakeLmf {
    root: String,
    notified: mpsc::UnboundedReceiver<Notified>,
}

impl FakeLmf {
    async fn start() -> Self {
        use axum::extract::Path;
        use axum::routing::post;
        use corus_sbi::multipart::Multipart;
        let (l, root) = listener().await;
        let (tx, notified) = mpsc::unbounded_channel();
        let app = axum::Router::new().route(
            "/{what}",
            post(
                move |Path(what): Path<String>, Multipart { json, parts }: Multipart<Value>| {
                    let tx = tx.clone();
                    async move {
                        let part = parts.first().map(|p| p.body.clone()).unwrap_or_default();
                        let _ = tx.send((what, json, part));
                        StatusCode::NO_CONTENT
                    }
                },
            ),
        );
        tokio::spawn(async move { axum::serve(l, app).await });
        FakeLmf { root, notified }
    }

    async fn next(&mut self) -> Notified {
        tokio::time::timeout(Duration::from_secs(5), self.notified.recv())
            .await
            .expect("the LMF is notified")
            .unwrap()
    }
}

/// A multipart request to the AMF: its status and JSON body.
async fn post_parts(core: &Core, path: &str, json: Value, parts: &[Part]) -> (StatusCode, Value) {
    let (content_type, body) = corus_sbi::multipart::encode(&serde_json::to_vec(&json).unwrap(), parts);
    let (status, _, body) = corus_sbi::client::SbiClient::new()
        .unwrap()
        .send_raw(
            Method::POST,
            &format!("{}{path}", core.amf.sbi_api_root()),
            Some((&content_type, body)),
            &[],
        )
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

fn n1n2() -> String {
    format!("/namf-comm/v1/ue-contexts/{SUPI}/n1-n2-messages")
}

async fn subscribe(core: &Core, body: Value) {
    let path = format!("{}/subscriptions", n1n2());
    let (status, created) = ask_amf(core, Method::POST, &path, Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
}

/// An LMF's LPP message for the UE.
async fn send_lpp(core: &Core, lpp: &[u8]) -> (StatusCode, Value) {
    let data = json!({
        "n1MessageContainer": {
            "n1MessageClass": "LPP",
            "n1MessageContent": { "contentId": "lpp" },
            "nfId": LMF_ID,
        },
        "lcsCorrelationId": "c0ffee",
    });
    post_parts(core, &n1n2(), data, &[Part::new("lpp", NAS, lpp.to_vec())]).await
}

/// The next DL NAS TRANSPORT: its payload container type and payload,
/// Additional information and 5GMM cause.
async fn dl_nas_transport(gnb: &mut Gnb, ue: &mut Ue) -> (u8, Vec<u8>, Option<Vec<u8>>, Option<u8>) {
    let dl = gnb.downlink().await;
    let message = ue.read(&dl.nas);
    let GmmBody::DlNasTransport {
        payload_container_type,
        payload_container,
    } = message.body
    else {
        panic!("expected DL NAS TRANSPORT, got {message:?}")
    };
    (
        payload_container_type,
        payload_container,
        message.ies.get(iei::ADDITIONAL_INFORMATION).map(<[u8]>::to_vec),
        message.ies.get(iei::CAUSE).map(|c| c[0]),
    )
}

/// The UE's LPP message, with routing information if given.
async fn ul_lpp(gnb: &Gnb, ue: &mut Ue, amf_id: u64, ran_id: u32, lpp: &[u8], routing: Option<Vec<u8>>) {
    let mut ul = GmmMessage::new(GmmBody::UlNasTransport {
        payload_container_type: payload_container_type::LPP,
        payload_container: lpp.to_vec(),
    });
    if let Some(routing) = routing {
        ul.ies.set(iei::ADDITIONAL_INFORMATION, routing).unwrap();
    }
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &ul);
    gnb.uplink_nas(amf_id, ran_id, nas).await;
}

/// The routing ID and PDU of the next NRPPa the gNB gets, UE associated
/// or not.
async fn nrppa(gnb: &mut Gnb) -> (Vec<u8>, Vec<u8>) {
    match gnb.recv().await {
        NGAP_PDU::InitiatingMessage(InitiatingMessage {
            value: InitiatingMessageValue::Id_DownlinkUEAssociatedNRPPaTransport(m),
            ..
        }) => {
            use DownlinkUEAssociatedNRPPaTransportProtocolIEs_EntryValue as V;
            let ies = &m.protocol_i_es;
            (
                find_ie!(ies, V::Id_RoutingID).unwrap().0.clone(),
                find_ie!(ies, V::Id_NRPPa_PDU).unwrap().0.clone(),
            )
        }
        NGAP_PDU::InitiatingMessage(InitiatingMessage {
            value: InitiatingMessageValue::Id_DownlinkNonUEAssociatedNRPPaTransport(m),
            ..
        }) => {
            use DownlinkNonUEAssociatedNRPPaTransportProtocolIEs_EntryValue as V;
            let ies = &m.protocol_i_es;
            (
                find_ie!(ies, V::Id_RoutingID).unwrap().0.clone(),
                find_ie!(ies, V::Id_NRPPa_PDU).unwrap().0.clone(),
            )
        }
        other => panic!("expected NRPPa, got {other:?}"),
    }
}

fn this_gnb() -> Value {
    json!({ "plmnId": { "mcc": "001", "mnc": "01" }, "gNbId": { "bitLength": 22, "gNBValue": "3fffff" } })
}

fn nrppa_info(content_id: &str) -> Value {
    json!({
        "n2InformationClass": "NRPPa",
        "nrppaInfo": {
            "nfId": LMF_ID,
            "nrppaPdu": { "ngapIeType": "NRPPA_PDU", "ngapData": { "contentId": content_id } },
        },
    })
}

#[tokio::test]
async fn lpp_goes_to_the_ue_and_its_answer_to_the_lmf() {
    let core = Core::start("000000000000", 6).await;
    let mut lmf = FakeLmf::start().await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    subscribe(
        &core,
        json!({ "n1MessageClass": "LPP", "n1NotifyCallbackUri": format!("{}/n1", lmf.root), "nfId": LMF_ID }),
    )
    .await;

    let (status, body) = send_lpp(&core, &[0x92, 0x2b]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["cause"], "N1_N2_TRANSFER_INITIATED");
    let (kind, lpp, additional, _) = dl_nas_transport(&mut gnb, &mut ue).await;
    assert_eq!(kind, payload_container_type::LPP);
    assert_eq!(lpp, [0x92, 0x2b]);
    assert_eq!(additional, Some(routing()), "the LMF's routing information");

    ul_lpp(&gnb, &mut ue, amf_id, RAN_ID, &[0x93, 0x01], additional).await;
    let (path, data, part) = lmf.next().await;
    assert_eq!(path, "n1");
    assert_eq!(data["n1MessageContainer"]["n1MessageClass"], "LPP");
    assert_eq!(data["n1MessageContainer"]["nfId"], LMF_ID);
    assert_eq!(data["lcsCorrelationId"], "c0ffee");
    assert_eq!(data["supi"], SUPI);
    assert!(data["n1NotifySubscriptionId"].is_string());
    assert_eq!(part, [0x93, 0x01]);
}

#[tokio::test]
async fn lpp_for_no_known_lmf_is_returned_to_the_ue() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;

    // No routing information; then an LMF with no subscription and no
    // profile.
    for routing in [None, Some(routing())] {
        ul_lpp(&gnb, &mut ue, amf_id, RAN_ID, &[0x93], routing).await;
        let (kind, lpp, _, cause) = dl_nas_transport(&mut gnb, &mut ue).await;
        assert_eq!((kind, lpp.as_slice()), (payload_container_type::LPP, &[0x93][..]));
        assert_eq!(cause, Some(90), "payload was not forwarded");
    }
}

#[tokio::test]
async fn an_idle_ue_is_paged_for_lpp() {
    let core = Core::start("000000000000", 6).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let accept = register_then_idle(&mut gnb, &mut ue).await;

    let (status, body) = send_lpp(&core, &[0x92]).await;
    assert!(status.is_success(), "{body}");
    expect_paging(&mut gnb).await;
    answer_paging(&mut gnb, &mut ue, &accept).await;
    let (kind, lpp, additional, _) = dl_nas_transport(&mut gnb, &mut ue).await;
    assert_eq!((kind, lpp.as_slice()), (payload_container_type::LPP, &[0x92][..]));
    assert_eq!(additional, Some(routing()));
}

#[tokio::test]
async fn nrppa_goes_to_the_ues_gnb_and_its_answer_to_the_lmf() {
    let core = Core::start("000000000000", 6).await;
    let mut lmf = FakeLmf::start().await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    subscribe(
        &core,
        json!({ "n2InformationClass": "NRPPa", "n2NotifyCallbackUri": format!("{}/n2", lmf.root), "nfId": LMF_ID }),
    )
    .await;

    let data = json!({ "n2InfoContainer": nrppa_info("nrppa"), "lcsCorrelationId": "c0ffee" });
    let (status, body) = post_parts(&core, &n1n2(), data, &[Part::new("nrppa", NGAP, vec![0x00, 0x01])]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (routing_id, pdu) = nrppa(&mut gnb).await;
    assert_eq!((routing_id.clone(), pdu), (routing(), vec![0x00, 0x01]));

    use UplinkUEAssociatedNRPPaTransportProtocolIEs_EntryValue as V;
    let ies = UplinkUEAssociatedNRPPaTransportProtocolIEs(vec![
        UplinkUEAssociatedNRPPaTransportProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_AMF_UE_NGAP_ID),
            criticality: Criticality(Criticality::REJECT),
            value: V::Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_id)),
        },
        UplinkUEAssociatedNRPPaTransportProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_RAN_UE_NGAP_ID),
            criticality: Criticality(Criticality::REJECT),
            value: V::Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(RAN_ID)),
        },
        UplinkUEAssociatedNRPPaTransportProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_ROUTING_ID),
            criticality: Criticality(Criticality::REJECT),
            value: V::Id_RoutingID(RoutingID(routing_id)),
        },
        UplinkUEAssociatedNRPPaTransportProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_NRP_PA_PDU),
            criticality: Criticality(Criticality::REJECT),
            value: V::Id_NRPPa_PDU(NRPPa_PDU(vec![0x20, 0x02])),
        },
    ]);
    gnb.send(initiating(
        ID_UPLINK_UE_ASSOCIATED_NRP_PA_TRANSPORT,
        InitiatingMessageValue::Id_UplinkUEAssociatedNRPPaTransport(UplinkUEAssociatedNRPPaTransport {
            protocol_i_es: ies,
        }),
    ))
    .await;
    let (path, data, part) = lmf.next().await;
    assert_eq!(path, "n2");
    assert_eq!(data["n2InfoContainer"]["n2InformationClass"], "NRPPa");
    assert_eq!(data["n2InfoContainer"]["nrppaInfo"]["nfId"], LMF_ID);
    assert_eq!(data["lcsCorrelationId"], "c0ffee");
    assert_eq!(part, [0x20, 0x02]);
}

/// UPLINK NON UE ASSOCIATED NRPPA TRANSPORT from the gNB.
async fn uplink_non_ue_nrppa(gnb: &Gnb, routing_id: Vec<u8>, pdu: Vec<u8>) {
    use UplinkNonUEAssociatedNRPPaTransportProtocolIEs_EntryValue as V;
    let ies = UplinkNonUEAssociatedNRPPaTransportProtocolIEs(vec![
        UplinkNonUEAssociatedNRPPaTransportProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_ROUTING_ID),
            criticality: Criticality(Criticality::REJECT),
            value: V::Id_RoutingID(RoutingID(routing_id)),
        },
        UplinkNonUEAssociatedNRPPaTransportProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_NRP_PA_PDU),
            criticality: Criticality(Criticality::REJECT),
            value: V::Id_NRPPa_PDU(NRPPa_PDU(pdu)),
        },
    ]);
    gnb.send(initiating(
        ID_UPLINK_NON_UE_ASSOCIATED_NRP_PA_TRANSPORT,
        InitiatingMessageValue::Id_UplinkNonUEAssociatedNRPPaTransport(UplinkNonUEAssociatedNRPPaTransport {
            protocol_i_es: ies,
        }),
    ))
    .await;
}

#[tokio::test]
async fn non_ue_nrppa_goes_to_the_named_gnbs_and_back() {
    let core = Core::start("000000000000", 6).await;
    let mut lmf = FakeLmf::start().await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let subscription = json!({
        "n2InformationClass": "NRPPa",
        "n2NotifyCallbackUri": format!("{}/n2", lmf.root),
        "nfId": LMF_ID,
    });
    let (status, created) = ask_amf(
        &core,
        Method::POST,
        "/namf-comm/v1/non-ue-n2-messages/subscriptions",
        Some(subscription),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["n2NotifySubscriptionId"].as_str().unwrap().to_string();

    // To this gNB and one the AMF does not know.
    let elsewhere =
        json!({ "plmnId": { "mcc": "001", "mnc": "01" }, "gNbId": { "bitLength": 22, "gNBValue": "000001" } });
    let transfer = |nodes: Vec<Value>| json!({ "globalRanNodeList": nodes, "n2Information": nrppa_info("n2") });
    let pdu = [Part::new("n2", NGAP, vec![0x00, 0x07])];
    let (status, body) = post_parts(
        &core,
        "/namf-comm/v1/non-ue-n2-messages/transfer",
        transfer(vec![this_gnb(), elsewhere.clone()]),
        &pdu,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"], "PARTIAL_N2_INFO_TRANSFER");
    assert_eq!(
        body["nrppaRspPerNgranList"],
        json!([{ "ngranId": elsewhere, "cause": "NG_RAN_NODE_UNKNOWN" }])
    );
    assert_eq!(nrppa(&mut gnb).await, (routing(), vec![0x00, 0x07]));

    uplink_non_ue_nrppa(&gnb, routing(), vec![0x20, 0x08]).await;
    let (path, data, part) = lmf.next().await;
    assert_eq!(path, "n2");
    assert_eq!(data["n2NotifySubscriptionId"], id.as_str());
    assert_eq!(data["n2InfoContainer"]["nrppaInfo"]["nfId"], LMF_ID);
    assert_eq!(data["ranNodeId"], this_gnb());
    assert_eq!(part, [0x20, 0x08]);

    // To no gNB the AMF knows.
    let (status, body) = post_parts(
        &core,
        "/namf-comm/v1/non-ue-n2-messages/transfer",
        transfer(vec![elsewhere]),
        &pdu,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["nrppaErrorInfo"][0]["cause"], "NG_RAN_NODE_UNKNOWN");

    let path = format!("/namf-comm/v1/non-ue-n2-messages/subscriptions/{id}");
    assert_eq!(
        ask_amf(&core, Method::DELETE, &path, None).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        ask_amf(&core, Method::DELETE, &path, None).await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn without_a_subscription_the_lmfs_profile_says_where_to_notify() {
    let core = Core::start("000000000000", 6).await;
    let mut lmf = FakeLmf::start().await;
    let profile = json!({
        "nfInstanceId": LMF_ID,
        "nfType": "LMF",
        "nfStatus": "REGISTERED",
        "ipv4Addresses": ["127.0.0.1"],
        "defaultNotificationSubscriptions": [
            { "notificationType": "N1_MESSAGES", "callbackUri": format!("{}/n1", lmf.root), "n1MessageClass": "LPP" },
            { "notificationType": "N2_INFORMATION", "callbackUri": format!("{}/n2", lmf.root), "n2InformationClass": "NRPPa" },
        ],
    });
    let (status, body) = ask_at(
        core.nrf.api_root.clone(),
        Method::PUT,
        &format!("/nnrf-nfm/v1/nf-instances/{LMF_ID}"),
        Some(profile),
    )
    .await;
    assert!(status.is_success(), "{body}");
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;

    ul_lpp(&gnb, &mut ue, amf_id, RAN_ID, &[0x93, 0x02], Some(routing())).await;
    let (path, data, part) = lmf.next().await;
    assert_eq!(path, "n1");
    assert_eq!(data["n1MessageContainer"]["nfId"], LMF_ID);
    assert_eq!(part, [0x93, 0x02]);

    uplink_non_ue_nrppa(&gnb, routing(), vec![0x20, 0x09]).await;
    let (path, data, _) = lmf.next().await;
    assert_eq!(path, "n2");
    assert_eq!(data["n2NotifySubscriptionId"], LMF_ID);
}
