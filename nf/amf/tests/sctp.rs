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

/// A stopping AMF tells its gNBs its GUAMI is unavailable, then closes
/// their associations, so that a gNB that does not act on AMF STATUS
/// INDICATION still sends it no more UEs (TS 23.501 §5.21.2.2.1).
#[tokio::test]
async fn a_stopping_amf_closes_its_associations() {
    let mut config = Config::default();
    config.guami.mcc = "208".into();
    config.guami.mnc = "93".into();
    config.ausf.api_root = Some("http://127.0.0.1:1".into());
    let amf = Amf::new(config).unwrap();

    let (close_tx, close) = tokio::sync::watch::channel(false);
    let (addr, associations) = match corus_amf::sctp::listen_until("127.0.0.1:0".parse().unwrap(), close).await {
        Ok(listening) => listening,
        Err(e) if std::env::var_os("CORUS_REQUIRE_SCTP").is_none() => {
            eprintln!("skipping: no SCTP in this kernel ({e:#})");
            return;
        }
        Err(e) => panic!("SCTP is required: {e:#}"),
    };
    let (stop_tx, stop) = tokio::sync::oneshot::channel::<()>();
    let served = tokio::spawn(corus_amf::serve(amf, associations, async move {
        let _ = stop.await;
    }));

    let gnb = Socket::new_v4(SocketToAssociation::OneToOne).unwrap();
    let association = gnb.connect(addr).await.unwrap();
    let request = hex::decode(NG_SETUP_REQUEST).unwrap();
    association
        .send(&request, SendOptions::new().stream(0).ppid(60))
        .await
        .unwrap();
    let next = || async {
        tokio::time::timeout(Duration::from_secs(5), association.recv())
            .await
            .expect("the AMF answers or closes")
    };
    loop {
        if let Ok(Some(NotificationOrData::Data(_))) = next().await {
            break; // NG SETUP RESPONSE
        }
    }

    // The AMF stops: AMF STATUS INDICATION, then its associations close.
    stop_tx.send(()).unwrap();
    served.await.unwrap();
    close_tx.send(true).unwrap();
    // The AMF waits for that before its process exits. The gNB's kernel
    // may acknowledge the indication 200 ms late, and the association does
    // not shut down before: here it has, so all of it is there to read.
    tokio::time::timeout(Duration::from_secs(5), close_tx.closed())
        .await
        .expect("the associations close");
    let mut told = false;
    loop {
        let received = tokio::time::timeout(Duration::from_millis(100), association.recv())
            .await
            .expect("the association had closed when the AMF was done waiting");
        match received {
            Ok(Some(NotificationOrData::Data(data))) => {
                let pdu = corus_ngap::decode(&data.payload).unwrap();
                told |= matches!(
                    pdu,
                    corus_ngap::NGAP_PDU::InitiatingMessage(corus_ngap::InitiatingMessage {
                        value: corus_ngap::InitiatingMessageValue::Id_AMFStatusIndication(_),
                        ..
                    })
                );
            }
            // The association's shutdown, once told.
            Ok(Some(NotificationOrData::Notification(_))) if told => break,
            Ok(Some(NotificationOrData::Notification(_))) => {}
            // Its end.
            Ok(None) | Err(_) => break,
        }
    }
    assert!(
        told,
        "the gNB was told the AMF's GUAMI is unavailable before the association closed"
    );
}
