//! The MMTel AS's supplementary services, called through an S-CSCF:
//! CDIV (TS 24.604), ICB and OCB (TS 24.611), OIP and OIR (TS 24.607).

mod common;

use common::{cdiv, next, pcscf, ringing_pcscf, simservs, start};
use corus_ims_test::Subscriber;
use corus_sip::Method;
use std::time::Duration;
use tokio::time::timeout;

fn three() -> (Subscriber, Subscriber, Subscriber) {
    (
        Subscriber::numbered(1),
        Subscriber::numbered(2),
        Subscriber::numbered(3),
    )
}

/// The History-Info of a diverted request names the cause.
fn diverted(request: &corus_sip::Request, cause: u16) -> bool {
    request
        .headers
        .list("History-Info")
        .any(|h| h.contains(&format!("cause={cause}")))
}

#[tokio::test]
async fn unconditional_diversion() {
    let (a, b, c) = three();
    let net = start(&[a.clone(), b.clone(), c.clone()], |_| {}).await;
    net.store(&b, 0, &simservs(&cdiv(None, &[("cfu", "", &c.impu())])))
        .await;
    let (pa, _) = pcscf(486).await;
    let (pb, mut at_b) = pcscf(200).await;
    let (pc, mut at_c) = pcscf(486).await;
    let _ues = (
        net.registered(&a, pa).await,
        net.registered(&b, pb).await,
        net.registered(&c, pc).await,
    );
    net.holds(&b.impu(), Some(0)).await;

    assert_eq!(net.call(&a, &b.impu(), "").await.status, 486, "C's answer");
    let at = next(&mut at_c).await;
    assert!(at.headers.list("History-Info").any(|h| h.contains(&c.impu())), "to C");
    assert!(
        diverted(&at, 302),
        "CFU in History-Info: {:?}",
        at.headers.get_all("History-Info").collect::<Vec<_>>()
    );
    assert!(at_b.try_recv().is_err(), "B never rings");
}

#[tokio::test]
async fn diversion_when_busy() {
    let (a, b, c) = three();
    let net = start(&[a.clone(), b.clone(), c.clone()], |_| {}).await;
    net.store(&b, 0, &simservs(&cdiv(None, &[("cfb", "<busy/>", &c.impu())])))
        .await;
    let (pa, _) = pcscf(486).await;
    let (pb, mut at_b) = pcscf(486).await;
    let (pc, mut at_c) = pcscf(480).await;
    let _ues = (
        net.registered(&a, pa).await,
        net.registered(&b, pb).await,
        net.registered(&c, pc).await,
    );
    net.holds(&b.impu(), Some(0)).await;

    assert_eq!(net.call(&a, &b.impu(), "").await.status, 480, "C's answer");
    assert_eq!(next(&mut at_b).await.method, Method::Invite, "B first");
    let at = next(&mut at_c).await;
    assert!(at.headers.list("History-Info").any(|h| h.contains(&c.impu())), "to C");
    assert!(diverted(&at, 486));
}

#[tokio::test]
async fn diversion_on_no_reply() {
    let (a, b, c) = three();
    let net = start(&[a.clone(), b.clone(), c.clone()], |_| {}).await;
    net.store(&b, 0, &simservs(&cdiv(Some(1), &[("cfnr", "<no-answer/>", &c.impu())])))
        .await;
    let (pa, _) = pcscf(486).await;
    let (pb, mut at_b) = ringing_pcscf().await;
    let (pc, mut at_c) = pcscf(486).await;
    let _ues = (
        net.registered(&a, pa).await,
        net.registered(&b, pb).await,
        net.registered(&c, pc).await,
    );
    net.holds(&b.impu(), Some(0)).await;

    assert_eq!(net.call(&a, &b.impu(), "").await.status, 486, "C's answer");
    assert_eq!(next(&mut at_b).await.method, Method::Invite);
    assert_eq!(next(&mut at_b).await.method, Method::Cancel, "B rang out");
    let at = next(&mut at_c).await;
    assert!(at.headers.list("History-Info").any(|h| h.contains(&c.impu())), "to C");
    assert!(diverted(&at, 408));
}

#[tokio::test]
async fn diversion_when_not_logged_in() {
    let (a, b, c) = three();
    let net = start(&[a.clone(), b.clone(), c.clone()], |_| {}).await;
    net.store(
        &b,
        0,
        &simservs(&cdiv(None, &[("cfnl", "<not-registered/>", &c.impu())])),
    )
    .await;
    let (pa, _) = pcscf(486).await;
    let (pc, mut at_c) = pcscf(486).await;
    let _ues = (net.registered(&a, pa).await, net.registered(&c, pc).await);

    assert_eq!(net.call(&a, &b.impu(), "").await.status, 486, "C's answer");
    let at = next(&mut at_c).await;
    assert!(at.headers.list("History-Info").any(|h| h.contains(&c.impu())), "to C");
    assert!(diverted(&at, 404));
}

#[tokio::test]
async fn anonymous_callers_barred() {
    let (a, b) = (Subscriber::numbered(1), Subscriber::numbered(2));
    let net = start(&[a.clone(), b.clone()], |_| {}).await;
    let icb = r#"<incoming-communication-barring active="true"><cp:ruleset>
        <cp:rule id="anon"><cp:conditions><anonymous/></cp:conditions><cp:actions><allow>false</allow></cp:actions></cp:rule>
        </cp:ruleset></incoming-communication-barring>"#;
    net.store(&b, 0, &simservs(icb)).await;
    let (pa, _) = pcscf(486).await;
    let (pb, mut at_b) = pcscf(486).await;
    let _ues = (net.registered(&a, pa).await, net.registered(&b, pb).await);
    net.holds(&b.impu(), Some(0)).await;

    assert_eq!(net.call(&a, &b.impu(), "Privacy: id\r\n").await.status, 603);
    assert!(at_b.try_recv().is_err(), "B never rings");
    assert_eq!(
        net.call(&a, &b.impu(), "").await.status,
        486,
        "a known caller gets through"
    );
    next(&mut at_b).await;
}

#[tokio::test]
async fn international_calls_barred() {
    let (a, b) = (Subscriber::numbered(1), Subscriber::numbered(2));
    let net = start(&[a.clone(), b.clone()], |c| {
        c.services.home_country_code = Some("1".into())
    })
    .await;
    let ocb = r#"<outgoing-communication-barring active="true"><cp:ruleset>
        <cp:rule id="intl"><cp:conditions><international/></cp:conditions><cp:actions><allow>false</allow></cp:actions></cp:rule>
        </cp:ruleset></outgoing-communication-barring>"#;
    net.store(&a, 0, &simservs(ocb)).await;
    let (pa, _) = pcscf(486).await;
    let _ue = net.registered(&a, pa).await;
    net.holds(&a.impu(), Some(0)).await;

    assert_eq!(net.call(&a, "tel:+442079460000", "").await.status, 603);
}

/// With a barred announcement, a barred call goes to the MRF, whose
/// refusal comes back (it plays the announcement as early media first).
#[tokio::test]
async fn barred_calls_hear_the_announcement() {
    let (a, b) = (Subscriber::numbered(1), Subscriber::numbered(2));
    // The MRF: it refuses as a barred announcement ends.
    let (mrf, mut at_mrf) = pcscf(603).await;
    let net = start(&[a.clone(), b.clone()], |c| {
        c.services.barred_announcement = Some(format!("sip:annc@{mrf};play=barred"))
    })
    .await;
    let icb = r#"<incoming-communication-barring active="true"><cp:ruleset>
        <cp:rule id="all"><cp:conditions/><cp:actions><allow>false</allow></cp:actions></cp:rule>
        </cp:ruleset></incoming-communication-barring>"#;
    net.store(&b, 0, &simservs(icb)).await;
    let (pa, _) = pcscf(486).await;
    let (pb, mut at_b) = pcscf(486).await;
    let _ues = (net.registered(&a, pa).await, net.registered(&b, pb).await);
    net.holds(&b.impu(), Some(0)).await;

    assert_eq!(net.call(&a, &b.impu(), "").await.status, 603);
    let invite = next(&mut at_mrf).await;
    assert_eq!(invite.method, Method::Invite);
    let uri = invite.uri.to_string();
    assert!(uri.starts_with("sip:annc@") && uri.contains("play=barred"), "{uri}");
    assert!(at_b.try_recv().is_err(), "B never rings");
}

#[tokio::test]
async fn identity_restricted() {
    let (a, b) = (Subscriber::numbered(1), Subscriber::numbered(2));
    let net = start(&[a.clone(), b.clone()], |_| {}).await;
    let oir = r#"<originating-identity-presentation-restriction active="true">
        <default-behaviour>presentation-restricted</default-behaviour>
        </originating-identity-presentation-restriction>"#;
    net.store(&a, 0, &simservs(oir)).await;
    let (pa, _) = pcscf(486).await;
    let (pb, mut at_b) = pcscf(486).await;
    let _ues = (net.registered(&a, pa).await, net.registered(&b, pb).await);
    net.holds(&a.impu(), Some(0)).await;

    net.call(&a, &b.impu(), "").await;
    let at = timeout(Duration::from_secs(5), at_b.recv()).await.unwrap().unwrap();
    assert!(
        at.headers.list("Privacy").any(|p| p.trim() == "id"),
        "{:?}",
        at.headers.get("Privacy")
    );
}
