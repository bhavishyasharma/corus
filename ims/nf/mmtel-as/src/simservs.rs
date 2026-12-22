//! A user's supplementary service settings: the simservs document of TS
//! 24.623, with the service elements of TS 24.607 (OIP, OIR), TS 24.604
//! (CDIV), TS 24.611 (ICB, OCB) and TS 24.615 (CW). The rules are RFC 4745
//! common policy rulesets.
//!
//! Elements are told apart by local name; a service element's `active`
//! attribute is true when absent. A rule with a condition this AS cannot
//! evaluate never matches, so it can neither bar nor divert a call by
//! mistake.

use roxmltree::{Document, Node};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settings {
    /// OIP (TS 24.607): whether the user is shown who calls. Unless
    /// withdrawn (`active="false"`), it is.
    pub oip: bool,
    /// OIR (TS 24.607): `Some(restricted by default)` when active.
    pub oir: Option<bool>,
    pub cdiv: Option<Diversion>,
    pub icb: Option<Vec<Rule>>,
    pub ocb: Option<Vec<Rule>>,
    /// CW (TS 24.615): whether active.
    pub cw: Option<bool>,
}

/// CDIV, when active.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diversion {
    /// How long to ring before forwarding on no reply, in seconds.
    pub no_reply_timer: Option<u32>,
    pub rules: Vec<Rule>,
}

/// A common policy rule (RFC 4745 §7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub id: String,
    /// All must hold; none: always.
    pub conditions: Vec<Condition>,
    pub action: Action,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Condition {
    /// CDIV: the user is busy (CFB).
    Busy,
    /// CDIV: no answer in time (CFNR).
    NoAnswer,
    /// CDIV: the user cannot be reached (CFNRc).
    NotReachable,
    /// CDIV: the user is not registered (CFNL).
    NotRegistered,
    /// The other party is one of these identities, or of these domains
    /// (`cp:identity`).
    Identity { ids: Vec<String>, domains: Vec<String> },
    /// ICB: the caller is anonymous.
    Anonymous,
    /// OCB: to another country (`international`, `international-exHC`:
    /// the same while corus knows nothing of roaming).
    International,
    /// The session offers this media (`media`).
    Media(String),
    /// Anything else, which never holds.
    Unsupported(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// CDIV: forward to the target.
    ForwardTo(String),
    /// Barring: whether the communication is allowed.
    Allow(bool),
    None,
}

fn local<'a>(node: &Node<'a, '_>) -> &'a str {
    node.tag_name().name()
}

fn child<'a, 'input>(node: Node<'a, 'input>, name: &str) -> Option<Node<'a, 'input>> {
    node.children().find(|c| c.is_element() && local(c) == name)
}

fn active(node: &Node<'_, '_>) -> bool {
    node.attribute("active")
        .is_none_or(|a| a.trim() != "false" && a.trim() != "0")
}

fn text<'a>(node: Option<Node<'a, '_>>) -> Option<&'a str> {
    node.and_then(|n| n.text()).map(str::trim)
}

impl Settings {
    /// Reads a simservs document. A document that is not well formed
    /// gives the settings of a user with none.
    pub fn parse(document: &str) -> Settings {
        let mut settings = Settings {
            oip: true,
            ..Default::default()
        };
        let doc = match Document::parse(document) {
            Ok(d) => d,
            Err(e) => {
                tracing::warn!(error = %e, "a simservs document that is not well formed");
                return settings;
            }
        };
        let root = doc.root_element();
        for service in root.children().filter(Node::is_element) {
            let on = active(&service);
            match local(&service) {
                "originating-identity-presentation" => settings.oip = on,
                "originating-identity-presentation-restriction" if on => {
                    let restricted = text(child(service, "default-behaviour")) == Some("presentation-restricted");
                    settings.oir = Some(restricted);
                }
                "communication-diversion" if on => {
                    settings.cdiv = Some(Diversion {
                        no_reply_timer: text(child(service, "NoReplyTimer")).and_then(|t| t.parse().ok()),
                        rules: rules(service),
                    });
                }
                "incoming-communication-barring" if on => settings.icb = Some(rules(service)),
                "outgoing-communication-barring" if on => settings.ocb = Some(rules(service)),
                "communication-waiting" => settings.cw = Some(on),
                _ => {}
            }
        }
        settings
    }
}

fn rules(service: Node<'_, '_>) -> Vec<Rule> {
    let Some(ruleset) = child(service, "ruleset") else {
        return Vec::new();
    };
    ruleset
        .children()
        .filter(|r| r.is_element() && local(r) == "rule")
        .map(|r| Rule {
            id: r.attribute("id").unwrap_or_default().to_owned(),
            conditions: child(r, "conditions")
                .map(|c| c.children().filter(Node::is_element).map(condition).collect())
                .unwrap_or_default(),
            action: child(r, "actions").map(action).unwrap_or(Action::None),
        })
        .collect()
}

fn condition(c: Node<'_, '_>) -> Condition {
    match local(&c) {
        "busy" => Condition::Busy,
        "no-answer" => Condition::NoAnswer,
        "not-reachable" => Condition::NotReachable,
        "not-registered" => Condition::NotRegistered,
        "anonymous" => Condition::Anonymous,
        "international" | "international-exHC" => Condition::International,
        "media" => Condition::Media(c.text().unwrap_or_default().trim().to_ascii_lowercase()),
        "identity" => {
            let of = |name: &str, attr: &str| -> Vec<String> {
                c.children()
                    .filter(|n| n.is_element() && local(n) == name)
                    .filter_map(|n| n.attribute(attr).map(str::to_owned))
                    .collect()
            };
            Condition::Identity {
                ids: of("one", "id"),
                domains: of("many", "domain"),
            }
        }
        other => Condition::Unsupported(other.to_owned()),
    }
}

fn action(actions: Node<'_, '_>) -> Action {
    if let Some(f) = child(actions, "forward-to") {
        return text(child(f, "target")).map_or(Action::None, |t| Action::ForwardTo(t.to_owned()));
    }
    match text(child(actions, "allow")) {
        Some("true" | "1") => Action::Allow(true),
        Some(_) => Action::Allow(false),
        None => Action::None,
    }
}

/// What a call is, for the conditions.
#[derive(Debug, Clone, Default)]
pub struct Facts<'a> {
    /// The other party's public identity, if known.
    pub other: Option<&'a str>,
    pub anonymous: bool,
    pub international: bool,
    pub busy: bool,
    pub no_answer: bool,
    pub not_reachable: bool,
    pub not_registered: bool,
    /// The media the session offers (SDP `m=` types).
    pub media: Vec<String>,
}

impl Condition {
    pub fn holds(&self, f: &Facts<'_>) -> bool {
        match self {
            Condition::Busy => f.busy,
            Condition::NoAnswer => f.no_answer,
            Condition::NotReachable => f.not_reachable,
            Condition::NotRegistered => f.not_registered,
            Condition::Anonymous => f.anonymous,
            Condition::International => f.international,
            Condition::Media(m) => f.media.iter().any(|x| x == m),
            Condition::Identity { ids, domains } => f.other.is_some_and(|o| {
                ids.iter().any(|i| i.eq_ignore_ascii_case(o))
                    || domains
                        .iter()
                        .any(|d| o.rsplit_once('@').is_some_and(|(_, host)| host.eq_ignore_ascii_case(d)))
            }),
            Condition::Unsupported(_) => false,
        }
    }
}

impl Rule {
    pub fn matches(&self, f: &Facts<'_>) -> bool {
        self.conditions.iter().all(|c| c.holds(f))
    }
}

/// Barring by a ruleset (TS 24.611, RFC 4745 §10.2: the permissions of the
/// matching rules combine by OR): barred when some rule matches and none
/// that matches allows.
pub fn barred(rules: &[Rule], f: &Facts<'_>) -> bool {
    let mut matched = rules.iter().filter(|r| r.matches(f)).peekable();
    matched.peek().is_some() && !matched.any(|r| r.action == Action::Allow(true))
}

/// The first diversion rule that matches, by document order (TS 24.604
/// leaves the order to the rules being exclusive), and its target.
pub fn diversion<'a>(cdiv: &'a Diversion, f: &Facts<'_>) -> Option<&'a str> {
    cdiv.rules.iter().find(|r| r.matches(f)).and_then(|r| match &r.action {
        Action::ForwardTo(t) => Some(t.as_str()),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<simservs xmlns="http://uri.etsi.org/ngn/params/xml/simservs/xcap"
          xmlns:cp="urn:ietf:params:xml:ns:common-policy">
  <originating-identity-presentation-restriction active="true">
    <default-behaviour>presentation-restricted</default-behaviour>
  </originating-identity-presentation-restriction>
  <communication-diversion active="true">
    <NoReplyTimer>15</NoReplyTimer>
    <cp:ruleset>
      <cp:rule id="cfb">
        <cp:conditions><busy/></cp:conditions>
        <cp:actions><forward-to><target>tel:+15550000003</target></forward-to></cp:actions>
      </cp:rule>
      <cp:rule id="off">
        <cp:conditions><rule-deactivated/></cp:conditions>
        <cp:actions><forward-to><target>sip:never@ims</target></forward-to></cp:actions>
      </cp:rule>
    </cp:ruleset>
  </communication-diversion>
  <incoming-communication-barring active="true">
    <cp:ruleset>
      <cp:rule id="anon"><cp:conditions><anonymous/></cp:conditions><cp:actions><allow>false</allow></cp:actions></cp:rule>
      <cp:rule id="friend">
        <cp:conditions><cp:identity><cp:one id="sip:friend@ims"/></cp:identity></cp:conditions>
        <cp:actions><allow>true</allow></cp:actions>
      </cp:rule>
      <cp:rule id="spammers">
        <cp:conditions><cp:identity><cp:many domain="spam.example"/></cp:identity></cp:conditions>
        <cp:actions><allow>false</allow></cp:actions>
      </cp:rule>
    </cp:ruleset>
  </incoming-communication-barring>
  <outgoing-communication-barring active="false">
    <cp:ruleset><cp:rule id="all"><cp:actions><allow>false</allow></cp:actions></cp:rule></cp:ruleset>
  </outgoing-communication-barring>
  <communication-waiting active="true"/>
</simservs>"#;

    #[test]
    fn a_document() {
        let s = Settings::parse(DOC);
        assert!(s.oip);
        assert_eq!(s.oir, Some(true));
        assert_eq!(s.cw, Some(true));
        assert_eq!(s.ocb, None, "inactive");
        let cdiv = s.cdiv.unwrap();
        assert_eq!(cdiv.no_reply_timer, Some(15));
        let busy = Facts {
            busy: true,
            ..Default::default()
        };
        assert_eq!(diversion(&cdiv, &busy), Some("tel:+15550000003"));
        assert_eq!(diversion(&cdiv, &Facts::default()), None);
        assert_eq!(
            cdiv.rules[1].conditions,
            [Condition::Unsupported("rule-deactivated".into())]
        );
    }

    #[test]
    fn barring() {
        let icb = Settings::parse(DOC).icb.unwrap();
        let from = |other: &'static str| Facts {
            other: Some(other),
            ..Default::default()
        };
        assert!(barred(
            &icb,
            &Facts {
                anonymous: true,
                ..Default::default()
            }
        ));
        assert!(barred(&icb, &from("sip:x@spam.example")));
        assert!(!barred(&icb, &from("sip:friend@ims")));
        assert!(!barred(&icb, &from("sip:someone@ims")), "no rule matches");
        // Allow wins among matching rules.
        let all_but = vec![
            Rule {
                id: "all".into(),
                conditions: vec![],
                action: Action::Allow(false),
            },
            Rule {
                id: "friend".into(),
                conditions: vec![Condition::Identity {
                    ids: vec!["sip:friend@ims".into()],
                    domains: vec![],
                }],
                action: Action::Allow(true),
            },
        ];
        assert!(barred(&all_but, &from("sip:x@ims")));
        assert!(!barred(&all_but, &from("sip:friend@ims")));
    }

    #[test]
    fn not_well_formed() {
        assert_eq!(
            Settings::parse("<simservs"),
            Settings {
                oip: true,
                ..Default::default()
            }
        );
    }
}
