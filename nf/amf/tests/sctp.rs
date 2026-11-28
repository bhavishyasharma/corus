//! N2 over real SCTP (Linux only): a gNB connects, sends the NG SETUP
//! REQUEST that PacketRusher sent (from the NGAP corpus), and gets the
//! response on stream 0 with the NGAP payload protocol identifier.
//!
//! The kernel needs SCTP (`sudo modprobe sctp`). Without it the test is
//! skipped, unless `CORUS_REQUIRE_SCTP` is set, as in CI.
#![cfg(target_os = "linux")]

use std::time::Duration;

use corus_amf::{Amf, Config};
use oxirush_sctp::{NotificationOrData, SendOptions, Socket, SocketToAssociation};

/// PacketRusher's NG SETUP REQUEST: PLMN 208/93, TAC 000001.
const NG_SETUP_REQUEST: &str = "0015003a000004001b00080002f839100000080052400e05805061636b65745275736865720066001000000000010002f839000010080102030015400140";

#[tokio::test]
async fn ng_setup_over_sctp() {
    let mut config = Config::default();
    config.guami.mcc = "208".into();
    config.guami.mnc = "93".into();
    config.ausf.api_root = Some("http://127.0.0.1:1".into());
    let amf = Amf::new(config).unwrap();

    let (addr, associations) = match corus_amf::sctp::listen("127.0.0.1:0".parse().unwrap()).await {
        Ok(listening) => listening,
        Err(e) if std::env::var_os("CORUS_REQUIRE_SCTP").is_none() => {
            eprintln!("skipping: no SCTP in this kernel ({e:#})");
            return;
        }
        Err(e) => panic!("SCTP is required: {e:#}"),
    };
    tokio::spawn(corus_amf::serve(amf, associations, std::future::pending()));

    let gnb = Socket::new_v4(SocketToAssociation::OneToOne).unwrap();
    let association = gnb.connect(addr).await.unwrap();
    let request = hex::decode(NG_SETUP_REQUEST).unwrap();
    association
        .send(&request, SendOptions::new().stream(0).ppid(60))
        .await
        .unwrap();

    let response = loop {
        let received = tokio::time::timeout(Duration::from_secs(5), association.recv())
            .await
            .expect("the AMF answers")
            .unwrap()
            .expect("association open");
        if let NotificationOrData::Data(data) = received {
            break data;
        }
    };
    assert_eq!((response.stream, response.ppid), (0, 60));
    let pdu = corus_ngap::decode(&response.payload).unwrap();
    assert!(
        matches!(
            pdu,
            corus_ngap::NGAP_PDU::SuccessfulOutcome(corus_ngap::SuccessfulOutcome {
                value: corus_ngap::SuccessfulOutcomeValue::Id_NGSetup(_),
                ..
            })
        ),
        "{pdu:?}"
    );
}
