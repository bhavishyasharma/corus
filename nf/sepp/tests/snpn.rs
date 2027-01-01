//! SEPPs of stand-alone non-public networks (ADR 0027): with a PLMN's that
//! has the same PLMN ID, and with another SNPN's.

mod common;

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::{Network, Nf, Scratch, network, network_of, plmn};
use corus_sbi::client::SbiClient;
use corus_sbi::interconnect::PlmnAnchors;
use corus_sbi::tls::Tls;
use http::{Method, StatusCode};
use serde_json::{Value, json};

const NID: &str = "000007ed9d5";
const OTHER_NID: &str = "200007ed9d6";
const PURPOSE: (&str, &str) = ("3gpp-sbi-interplmn-purpose", "SNPN_INTERCONNECT: AMF");
const ORIGIN: &str = "3gpp-sbi-originating-network-id";
const PATH: &str = "/nausf-auth/v1/x";

async fn get(from: &Network, to: &Network, headers: &[(&'static str, &str)]) -> (StatusCode, Value) {
    let (status, _, body) = Nf::new(from, to).send(Method::GET, PATH, headers, None).await;
    (status, body)
}

fn refused(answer: &(StatusCode, Value)) -> (u16, &str) {
    (answer.0.as_u16(), answer.1["cause"].as_str().unwrap_or_default())
}

/// An access token whose claims are `claims`, unsigned: the SEPP reads it.
fn token(claims: &Value) -> String {
    format!("Bearer e30.{}.AA", URL_SAFE_NO_PAD.encode(claims.to_string()))
}

/// Both ways between two networks, by the IDs of either; and what neither
/// may say it is.
async fn interconnected(mut a: Network, mut b: Network) {
    let (ca, cb) = (a.config(&b), b.config(&a));
    let sepp_a = a.start(ca).await;
    let sepp_b = b.start(cb).await;
    for (from, to) in [(&a, &b), (&b, &a)] {
        let (status, body) = get(from, to, &[PURPOSE]).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["headers"][ORIGIN], from.id().to_string());
        // Without its purpose a request is for roaming (TS 29.500 §6.14.3).
        assert_eq!(
            refused(&get(from, to, &[]).await),
            (403, "REQUESTED_PURPOSE_NOT_ALLOWED")
        );
        // The same PLMN ID is another network.
        let mut ids = vec![to.id().to_string(), "999-399-000007ed9d5".to_string()];
        if from.nid.is_some() {
            ids.push(plmn(from.mnc).to_string());
        }
        for id in ids {
            assert_eq!(
                refused(&get(from, to, &[PURPOSE, (ORIGIN, &id)]).await),
                (403, "ORIGINATING_NETWORK_ID_MISMATCH"),
                "{id}"
            );
        }
        let claim = |of: &Network| {
            if of.nid.is_some() {
                "consumerSnpnId"
            } else {
                "consumerPlmnId"
            }
        };
        let its = token(&json!({ claim(from): from.id() }));
        assert_eq!(
            get(from, to, &[PURPOSE, ("authorization", &its)]).await.0,
            StatusCode::OK
        );
        let others = token(&json!({ claim(to): to.id() }));
        let cause = if to.nid.is_some() {
            "SNPNID_MISMATCH"
        } else {
            "PLMNID_MISMATCH"
        };
        assert_eq!(
            refused(&get(from, to, &[PURPOSE, ("authorization", &others)]).await),
            (403, cause)
        );
    }
    let (at_a, at_b) = (sepp_a.peer().context().unwrap(), sepp_b.peer().context().unwrap());
    assert_eq!(
        (at_a.plmns.clone(), at_b.plmns.clone()),
        (vec![b.id().domain().unwrap()], vec![a.id().domain().unwrap()])
    );
    assert_eq!(
        (&at_a.purposes, &at_b.purposes),
        (&vec!["SNPN_INTERCONNECT".to_string()], &at_a.purposes)
    );
    sepp_a.stop().await;
    sepp_b.stop().await;
}

#[tokio::test]
async fn an_snpn_and_the_plmn_with_its_id() {
    let scratch = Scratch::new();
    interconnected(
        network_of("310", Some(NID), &scratch).await,
        network("310", &scratch).await,
    )
    .await;
}

#[tokio::test]
async fn two_snpns_with_one_plmn_id() {
    let scratch = Scratch::new();
    interconnected(
        network_of("320", Some(NID), &scratch).await,
        network_of("320", Some(OTHER_NID), &scratch).await,
    )
    .await;
}

/// In the handshake, a partner is what its certificate says, and no other
/// with the same PLMN ID.
#[tokio::test]
async fn a_partner_is_no_other_network() {
    let scratch = Scratch::new();
    let mut a = network("330", &scratch).await;
    let b = network_of("330", Some(NID), &scratch).await;
    let mut config = a.config(&b);
    config.peers[0].initiate = false;
    let sepp = a.start(config).await;
    corus_sbi::client::learn(&a.fqdn(), "127.0.0.1".parse().unwrap());
    let url = format!(
        "https://{}:{}/n32c-handshake/v1/exchange-capability",
        a.fqdn(),
        a.n32_port
    );
    let client = |tls: corus_sbi::tls::TlsConfig| {
        let ca = a.ca.certificate();
        let anchors = PlmnAnchors::new(&[(vec![a.id().domain().unwrap()], ca.as_str())]).unwrap();
        let tls = Tls::load_by_plmn(tls, Arc::new(anchors)).unwrap();
        SbiClient::with_tls(Duration::from_secs(5), Some(&tls)).unwrap()
    };
    let partner = client(b.tls.clone());
    let exchange = async |change: Value| {
        let good = json!({
            "sender": b.fqdn(),
            "supportedSecCapabilityList": ["TLS"],
            "3GppSbiTargetApiRootSupported": true,
            "snpnIdList": [b.id()],
            "targetPlmnId": a.id(),
            "intendedUsagePurpose": [{ "usagePurpose": "SNPN_INTERCONNECT" }],
        });
        let request = corus_sbi::apply_merge_patch(&good, &change).unwrap();
        let body = Some(("application/json", request.to_string().into_bytes()));
        let (status, _, body) = partner.send_raw(Method::POST, &url, body, &[]).await.unwrap();
        (status, serde_json::from_slice::<Value>(&body).unwrap())
    };
    let other = json!({ "mcc": "999", "mnc": "330", "nid": OTHER_NID });
    for change in [
        json!({ "snpnIdList": null, "plmnIdList": [a.id()] }),
        json!({ "plmnIdList": [a.id()] }),
        json!({ "snpnIdList": [other] }),
        json!({ "targetPlmnId": null, "targetSnpnId": b.id() }),
    ] {
        let answer = exchange(change.clone()).await;
        assert_eq!(refused(&answer), (403, "NEGOTIATION_NOT_ALLOWED"), "{change}");
    }
    // Roaming is not between them.
    let roaming = json!({ "intendedUsagePurpose": [{ "usagePurpose": "ROAMING" }] });
    assert_eq!(
        refused(&exchange(roaming).await),
        (403, "REQUESTED_PURPOSE_NOT_ALLOWED")
    );
    assert!(sepp.peer().context().is_none());
    let (status, answer) = exchange(json!({})).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["plmnIdList"], json!([a.id()]));
    assert!(answer.get("snpnIdList").is_none());

    // The SNPN's CA does not vouch for another SNPN, nor for the PLMN.
    for (i, network) in [plmn("331"), serde_json::from_value(other).unwrap()].iter().enumerate() {
        let name = format!("sepp.5gc.{}.3gppnetwork.org", network.domain().unwrap());
        let forged = client(b.ca.write(&scratch.0.join(format!("forged{i}")), &[&name], None));
        assert!(forged.send_raw(Method::GET, &url, None, &[]).await.is_err(), "{name}");
    }
}
