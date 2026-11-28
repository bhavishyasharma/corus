//! The GUI's form shapes (`corus-console-form`) on the real TS 29.505
//! schemas the console serves.

use corus_console::spec::{Catalogue, Source};
use corus_console_form::{Property, Schemas, Shape};
use serde_json::{Value, json};

fn catalogue() -> Catalogue {
    let names = corus_subscriber_store::resource::SERVED
        .iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>();
    Catalogue::load(Source::Embedded, &names).unwrap()
}

fn member<'a>(properties: &'a [Property], name: &str) -> &'a Property {
    properties
        .iter()
        .find(|p| p.name == name)
        .unwrap_or_else(|| panic!("no member {name}"))
}

fn object(s: &Schemas, schema: &Value) -> Vec<Property> {
    match s.shape(schema) {
        Shape::Object { properties } => properties,
        other => panic!("not an object: {other:?}"),
    }
}

#[test]
fn every_model_has_a_shape() {
    let c = catalogue();
    for r in c.resources.values() {
        let s = Schemas::new(&r.schema);
        let mut any = Vec::new();
        for (name, def) in r.schema["$defs"].as_object().unwrap() {
            if s.shape(def) == Shape::Any {
                any.push(name.clone());
            }
            // A new value is valid wherever the model allows one.
            let _ = s.initial(def);
        }
        // Few models fall back to raw JSON.
        assert!(
            any.len() * 10 < r.schema["$defs"].as_object().unwrap().len(),
            "{}: {any:?}",
            r.name
        );
    }
}

#[test]
fn served_models() {
    let c = catalogue();

    let auth = &c.get("authentication-subscription").unwrap().schema;
    let s = Schemas::new(auth);
    let members = object(&s, s.root());
    assert!(member(&members, "encPermanentKey").write_only);
    assert!(member(&members, "authenticationMethod").required);
    let Shape::Text { choices, .. } = s.shape(&member(&members, "authenticationMethod").schema) else {
        panic!()
    };
    assert!(choices.contains(&"5G_AKA".to_string()));

    let sm = &c.get("sm-data").unwrap().schema;
    let s = Schemas::new(sm);
    let Shape::Choice { alternatives } = s.shape(s.root()) else {
        panic!()
    };
    let array = s.pick(&alternatives, &json!([]));
    let Shape::Array { items, .. } = s.shape(&alternatives[array]) else {
        panic!()
    };
    let members = object(&s, &items);
    assert!(member(&members, "singleNssai").required);
    let Shape::Map { values } = s.shape(&member(&members, "dnnConfigurations").schema) else {
        panic!()
    };
    let dnn = object(&s, &values);
    let qos = object(&s, &member(&dnn, "5gQosProfile").schema);
    assert_eq!(
        s.shape(&member(&qos, "5qi").schema),
        Shape::Integer {
            minimum: Some(0),
            maximum: Some(255)
        }
    );
    let arp = object(&s, &member(&qos, "arp").schema);
    assert_eq!(
        s.shape(&member(&arp, "priorityLevel").schema),
        Shape::Integer {
            minimum: Some(1),
            maximum: Some(15)
        }
    );
    let types = object(&s, &member(&dnn, "pduSessionTypes").schema);
    let Shape::Text { choices, open } = s.shape(&member(&types, "defaultSessionType").schema) else {
        panic!()
    };
    assert!(open && choices.contains(&"IPV4".to_string()));

    let am = &c.get("am-data").unwrap().schema;
    let s = Schemas::new(am);
    let members = object(&s, s.root());
    let nssai = object(&s, &member(&members, "nssai").schema);
    assert!(member(&nssai, "defaultSingleNssais").required);
}

/// What the GUI starts a new document from passes the console's checks,
/// once required values are filled in.
#[test]
fn initial_documents_validate() {
    let c = catalogue();
    let r = c.get("smf-selection-subscription-data").unwrap();
    let s = Schemas::new(&r.schema);
    let doc = s.initial(s.root());
    assert_eq!(r.violations(&doc, 5), vec![]);
}
