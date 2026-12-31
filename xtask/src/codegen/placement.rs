//! Where the SBI APIs carry what a SEPP must encrypt over N32-f with PRINS:
//! the "NF API data-type placement mapping" (TS 33.501 §13.2.3.3), for
//! `corus-sepp`.
//!
//! The OpenAPI files' schemas name what they are ([`KINDS`]), or a property
//! does ([`FIELDS`]). What has none of it is left out, but for the
//! operations themselves: the SEPP sends no message of one it does not
//! know.
//!
//! The output is a graph, since schemas are recursive. A node has a kind
//! (`k`: all of it is that), or fields (`f`), the items of an array or map
//! (`i`), and named types whose fields it has too (`r`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

use anyhow::Context;
use serde_json::{Map, Value, json};

const UEID: &str = "UEID";
const LOCATION: &str = "LOCATION";
const KEY: &str = "KEY_MATERIAL";
const AUTHENTICATION: &str = "AUTHENTICATION_MATERIAL";
const TOKEN: &str = "AUTHORIZATION_TOKEN";
const OTHER: &str = "OTHER";
/// Not a type of the specification's: a reference to a binary part, which
/// is `OTHER`.
const BINARY: &str = "BINARY";

/// Schemas by what they hold (TS 29.573 Table 6.1.5.3.5-1).
const KINDS: &[(&str, &[&str])] = &[
    (
        UEID,
        &[
            "5GPrukId",
            "AiotDevPermId",
            "ApplicationChargingId",
            "ApplicationlayerId",
            "CMsisdn",
            "CMsisdnRm",
            "ChargingId",
            "Gpsi",
            "GpsiRm",
            "Imsi",
            "Pei",
            "PeiRm",
            "SmfChargingId",
            "Suci",
            "Supi",
            "SupiOrSuci",
            "SupiRm",
            "VarUeId",
            "VarUeIdRm",
        ],
    ),
    (
        LOCATION,
        &[
            "2DRelativeLocation",
            "3DRelativeLocation",
            "Altitude",
            "CellGlobalId",
            "CivicAddress",
            "Ecgi",
            "EcgiRm",
            "EutraCellId",
            "EutraCellIdRm",
            "EutraLocation",
            "EutraLocationRm",
            "GeographicArea",
            "GeographicalCoordinates",
            "Gci",
            "GeraLocation",
            "Gli",
            "GlobalRanNodeId",
            "LocationAreaId",
            "LocationData",
            "MbsrLocationInfo",
            "MotionEventInfo",
            "N3gaLocation",
            "Ncgi",
            "NcgiRm",
            "NgRanTargetId",
            "NrCellId",
            "NrCellIdRm",
            "NrLocation",
            "NrLocationRm",
            "NtnTaiInfo",
            "PhysCellId",
            "RangingSlResult",
            "RoutingAreaId",
            "ServiceAreaId",
            "Tai",
            "TaiRm",
            "UserLocation",
            "UtraLocation",
            "VelocityEstimate",
        ],
    ),
    (
        AUTHENTICATION,
        &[
            "AuthenticationVector",
            "Autn",
            "Auts",
            "Av5GHeAka",
            "Av5gAka",
            "AvEapAkaPrime",
            "AvEpsAka",
            "AvImsGbaEapAka",
            "EapMessage",
            "EapPayload",
            "HssAuthenticationVectors",
            "HxresStar",
            "Nonce1",
            "Nonce2",
            "ProSeAuthData",
            "ProSeAuthenticationVectors",
            "Rand",
            "ResStar",
            "ResynchronizationInfo",
            "Xres",
            "XresStar",
        ],
    ),
    (
        KEY,
        &[
            "ConfidentialityKey",
            "IntegrityKey",
            "Kausf",
            "KeyAmf",
            "KnrProSe",
            "Kseaf",
            "MbsKeyInfo",
            "MbsSecurityContext",
            "Msk",
            "RetrieveKeyRsp",
            "SorInfo",
            "SorTransparentContainer",
            "SteeringContainer",
            "UpuInfo",
            "UpuTransparentContainer",
        ],
    ),
    (OTHER, &["SecuredPacket"]),
];

/// Properties and parameters whose schema is only a string or the like.
const FIELDS: &[(&str, &[&str])] = &[
    (
        UEID,
        &[
            "chargingId",
            "gpsi",
            "gpsiList",
            "gpsis",
            "homeProvidedChargingId",
            "homeProvidedSmfChargingId",
            "imsi",
            "pei",
            "smfChargingId",
            "suci",
            "supi",
            "supiList",
            "supiOrSuci",
            "ueContextId",
            "ueId",
            "ueIdList",
            "unauthenticatedSupi",
        ],
    ),
    (LOCATION, &["geodeticInformation", "geographicalInformation"]),
    (AUTHENTICATION, &["eapPayload"]),
    (
        KEY,
        &[
            "keyVal",
            "keyAmf",
            "nh",
            "sorMacIausf",
            "sorMacIue",
            "sorXmacIue",
            "upuMacIausf",
            "upuMacIue",
            "upuXmacIue",
        ],
    ),
    (TOKEN, &["accessToken", "access_token"]),
    (OTHER, &["smsPayload"]),
];

/// Callbacks whose name does not follow the rule: the API's, `_`, and the
/// callback's in the OpenAPI file (TS 29.500 Annex B, Table B-1).
const CALLBACKS: &[(&str, &str)] = &[
    ("Nsmf_PDUSession_update", "Nsmf_PDUSession_Update"),
    ("Nsmf_PDUSession_statusNotification", "Nsmf_PDUSession_StatusNotify"),
    ("Nudm_SDM_datachangeNotification", "Nudm_SDM_Notification"),
    ("Namf_EventExposure_onEventReport", "Namf_EventExposure_Notify"),
    (
        "Namf_EventExposure_onSubscriptionIdChangeEvtReport",
        "Namf_EventExposure_Notify",
    ),
    (
        "Nnssaaf_NSSAA_reauthenticationNotification",
        "Nnssaaf_NSSAA_ReAuthentication",
    ),
    ("Nnssaaf_NSSAA_revocationNotification", "Nnssaaf_NSSAA_Revocation"),
    (
        "Nudm_UECM_deregistrationNotification",
        "Nudm_UECM_DeregistrationNotification",
    ),
    (
        "Nudm_UECM_pcscfRestorationNotification",
        "Nudm_UECM_PCSCFRestorationNotification",
    ),
    ("Nnrf_NFManagement_onNFStatusEvent", "Nnrf_NFManagement_NFStatusNotify"),
    (
        "Npcf_UEPolicyControl_policyUpdateNotification",
        "Npcf_UEPolicyControl_UpdateNotify",
    ),
    (
        "Npcf_UEPolicyControl_policyAssocitionTerminationRequestNotification",
        "Npcf_UEPolicyControl_UpdateNotify",
    ),
    (
        "Nnssf_NSSAIAvailability_nssaiAvailabilityNotification",
        "Nnssf_NSSAIAvailability_Notification",
    ),
    (
        "Namf_Communication_onAmfStatusChange",
        "Namf_Communication_AMFStatusChangeNotify",
    ),
    (
        "Namf_Communication_OnAmfStatusChange",
        "Namf_Communication_AMFStatusChangeNotify",
    ),
];

/// Binary parts are taken as sensitive (N1 and N2 messages have locations
/// and keys), but for N16's: "there is no sensitive information carried
/// over N16" in them (TS 29.573 Table 6.2.5.2.8-1, NOTE 1).
const PLAIN_BINARIES: &str = "TS29502_Nsmf_PDUSession";

const METHODS: &[&str] = &["get", "put", "post", "patch", "delete", "head", "options"];

fn listed(lists: &[(&'static str, &[&str])], name: &str) -> Option<&'static str> {
    lists
        .iter()
        .find(|(_, names)| names.contains(&name))
        .map(|(kind, _)| *kind)
}

/// Whether a property may have a value of any type, such as that of a patch:
/// it is taken as sensitive, since what it is cannot be known.
fn anything(property: &Value) -> bool {
    property
        .as_object()
        .is_some_and(|p| p.keys().all(|k| k == "description" || k == "nullable"))
}

#[derive(Debug, Default, Clone, PartialEq)]
struct Node {
    kind: Option<&'static str>,
    types: BTreeSet<String>,
    fields: BTreeMap<String, Node>,
    items: Option<Box<Node>>,
}

impl Node {
    fn of(kind: &'static str) -> Node {
        Node {
            kind: Some(kind),
            ..Default::default()
        }
    }

    fn merge(&mut self, other: Node) {
        self.kind = self.kind.or(other.kind);
        self.types.extend(other.types);
        for (name, node) in other.fields {
            self.fields.entry(name).or_default().merge(node);
        }
        if let Some(items) = other.items {
            self.items.get_or_insert_default().merge(*items);
        }
    }

    /// Whether anything in it is sensitive, `types` having what is.
    fn sensitive(&self, types: &BTreeSet<String>) -> bool {
        self.kind.is_some()
            || self.types.iter().any(|t| types.contains(t))
            || self.fields.values().any(|n| n.sensitive(types))
            || self.items.as_ref().is_some_and(|n| n.sensitive(types))
    }

    /// The kind of the first sensitive thing in it.
    fn first(&self, types: &BTreeMap<String, Node>, seen: &mut BTreeSet<String>) -> Option<&'static str> {
        self.kind
            .or_else(|| self.fields.values().find_map(|n| n.first(types, seen)))
            .or_else(|| self.items.as_ref().and_then(|n| n.first(types, seen)))
            .or_else(|| {
                let new = |t: &&String| seen.insert((*t).clone());
                let of: Vec<&String> = self.types.iter().filter(new).collect();
                of.iter().find_map(|t| types.get(*t)?.first(types, seen))
            })
    }

    fn json(&self, types: &BTreeSet<String>) -> Value {
        if let Some(kind) = self.kind {
            return json!({ "k": kind });
        }
        let mut out = Map::new();
        let fields: Map<String, Value> = self
            .fields
            .iter()
            .filter(|(_, n)| n.sensitive(types))
            .map(|(name, n)| (name.clone(), n.json(types)))
            .collect();
        if !fields.is_empty() {
            out.insert("f".into(), fields.into());
        }
        if let Some(items) = self.items.as_ref().filter(|n| n.sensitive(types)) {
            out.insert("i".into(), items.json(types));
        }
        let of: Vec<&String> = self.types.iter().filter(|t| types.contains(*t)).collect();
        if !of.is_empty() {
            out.insert("r".into(), json!(of));
        }
        out.into()
    }
}

struct Files {
    files: BTreeMap<String, Value>,
    types: BTreeMap<String, Node>,
    wanted: VecDeque<(String, String)>,
}

impl Files {
    /// What `reference` in `file` is: its file, its name, and itself.
    fn resolve(&self, file: &str, reference: &str) -> anyhow::Result<(String, String, Value)> {
        let (other, pointer) = reference.split_once('#').context("a $ref without #")?;
        let file = if other.is_empty() {
            file
        } else {
            other.trim_end_matches(".yaml")
        };
        let doc = self.files.get(file).with_context(|| format!("no file {file}"))?;
        let value = doc
            .pointer(pointer)
            .with_context(|| format!("{file} has no {pointer}"))?;
        let name = pointer.rsplit('/').next().unwrap_or_default();
        Ok((file.to_string(), name.to_string(), value.clone()))
    }

    /// `value`, or what it refers to.
    fn follow(&self, file: &str, value: &Value) -> anyhow::Result<(String, Value)> {
        let (mut file, mut value) = (file.to_string(), value.clone());
        while let Some(reference) = value["$ref"].as_str() {
            let (f, _, v) = self.resolve(&file, reference)?;
            (file, value) = (f, v);
        }
        Ok((file, value))
    }

    fn schema(&mut self, file: &str, schema: &Value) -> anyhow::Result<Node> {
        if let Some(reference) = schema["$ref"].as_str() {
            let (other, name, _) = self.resolve(file, reference)?;
            if let Some(kind) = listed(KINDS, &name) {
                return Ok(Node::of(kind));
            }
            if name == "RefToBinaryData" {
                return Ok(if file == PLAIN_BINARIES {
                    Node::default()
                } else {
                    Node::of(BINARY)
                });
            }
            let key = format!("{other}#{name}");
            if !self.types.contains_key(&key) {
                self.types.insert(key.clone(), Node::default());
                self.wanted
                    .push_back((other, reference.split_once('#').unwrap().1.to_string()));
            }
            return Ok(Node {
                types: [key].into(),
                ..Default::default()
            });
        }
        let mut node = Node::default();
        for combined in ["allOf", "anyOf", "oneOf"] {
            for schema in schema[combined].as_array().into_iter().flatten() {
                node.merge(self.schema(file, schema)?);
            }
        }
        for (name, property) in schema["properties"].as_object().into_iter().flatten() {
            let field = match listed(FIELDS, name) {
                Some(kind) => Node::of(kind),
                None if anything(property) => Node::of(OTHER),
                None => self.schema(file, property)?,
            };
            node.fields.entry(name.clone()).or_default().merge(field);
        }
        for items in ["items", "additionalProperties"] {
            if schema[items].is_object() {
                let items = self.schema(file, &schema[items])?;
                node.items.get_or_insert_default().merge(items);
            }
        }
        Ok(node)
    }

    /// The JSON (or form) of a request body or response.
    fn body(&mut self, file: &str, message: &Value) -> anyhow::Result<Node> {
        let (file, message) = self.follow(file, message)?;
        let mut node = Node::default();
        for (media, content) in message["content"].as_object().into_iter().flatten() {
            if media.contains("json") || media == "application/x-www-form-urlencoded" {
                node.merge(self.schema(&file, &content["schema"])?);
            } else if media == "multipart/related" {
                node.merge(self.schema(&file, &content["schema"]["properties"]["jsonData"])?);
            }
        }
        Ok(node)
    }

    fn responses(&mut self, file: &str, operation: &Value) -> anyhow::Result<Node> {
        let mut node = Node::default();
        for response in operation["responses"].as_object().into_iter().flat_map(Map::values) {
            node.merge(self.body(file, response)?);
        }
        Ok(node)
    }

    /// The parameters in `place` ("path" or "query") and what they hold.
    fn parameters(&mut self, file: &str, of: &[&Value], place: &str) -> anyhow::Result<BTreeMap<String, Node>> {
        let mut found = BTreeMap::new();
        for parameter in of.iter().flat_map(|v| v.as_array()).flatten() {
            let (file, parameter) = self.follow(file, parameter)?;
            if parameter["in"] != place {
                continue;
            }
            let name = parameter["name"].as_str().context("a parameter's name")?;
            let mut node = match listed(FIELDS, name) {
                Some(kind) => Node::of(kind),
                None => self.schema(&file, &parameter["schema"])?,
            };
            for content in parameter["content"].as_object().into_iter().flat_map(Map::values) {
                node.merge(self.schema(&file, &content["schema"])?);
            }
            found.insert(name.to_string(), node);
        }
        Ok(found)
    }
}

pub fn generate(spec_dir: &Path, roots: &[String], output: &Path) -> anyhow::Result<()> {
    let roots = super::openapi::expand_roots(spec_dir, roots)?;
    let mut files = Files {
        files: super::openapi::load_closure(spec_dir, &roots)?,
        types: BTreeMap::new(),
        wanted: VecDeque::new(),
    };
    type Operation = (BTreeMap<String, Node>, BTreeMap<String, Node>, Node, Node);
    let mut operations: Vec<(String, String, Operation)> = Vec::new();
    let mut callbacks: BTreeMap<String, (Node, Node)> = BTreeMap::new();
    for file in &roots {
        let doc = files.files[file].clone();
        let api = file.split_once('_').map_or(file.as_str(), |(_, api)| api);
        let base = doc["servers"][0]["url"].as_str().context("the API's URL")?;
        let base = base.find("piRoot}").map_or("", |at| &base[at + "piRoot}".len()..]);
        for (template, item) in doc["paths"].as_object().into_iter().flatten() {
            for method in METHODS {
                let operation = &item[*method];
                if operation.is_null() {
                    continue;
                }
                let parameters = [&item["parameters"], &operation["parameters"]];
                let path = files.parameters(file, &parameters, "path")?;
                let query = files.parameters(file, &parameters, "query")?;
                let request = files.body(file, &operation["requestBody"])?;
                let response = files.responses(file, operation)?;
                operations.push((
                    method.to_uppercase(),
                    format!("{base}{template}"),
                    (path, query, request, response),
                ));
                for (name, callback) in operation["callbacks"].as_object().into_iter().flatten() {
                    let name = format!("{api}_{name}");
                    let name = CALLBACKS.iter().find(|(n, _)| *n == name).map_or(&*name, |(_, n)| n);
                    for item in callback.as_object().into_iter().flat_map(Map::values) {
                        for method in METHODS.iter().filter(|m| !item[**m].is_null()) {
                            let request = files.body(file, &item[*method]["requestBody"])?;
                            let response = files.responses(file, &item[*method])?;
                            let both = callbacks.entry(name.to_string()).or_default();
                            both.0.merge(request);
                            both.1.merge(response);
                        }
                    }
                }
            }
        }
    }
    while let Some((file, pointer)) = files.wanted.pop_front() {
        let schema = files.files[&file].pointer(&pointer).cloned().unwrap_or_default();
        let node = files.schema(&file, &schema)?;
        let name = pointer.rsplit('/').next().unwrap_or_default();
        files.types.insert(format!("{file}#{name}"), node);
    }

    // The types with something sensitive, until there are no more.
    let mut sensitive = BTreeSet::new();
    loop {
        let more: Vec<String> = files
            .types
            .iter()
            .filter(|(name, node)| !sensitive.contains(*name) && node.sensitive(&sensitive))
            .map(|(name, _)| name.clone())
            .collect();
        if more.is_empty() {
            break;
        }
        sensitive.extend(more);
    }
    // A parameter is encrypted whole.
    let whole = |nodes: &BTreeMap<String, Node>| -> Value {
        let mut out = Map::new();
        for (name, node) in nodes.iter().filter(|(_, n)| n.sensitive(&sensitive)) {
            out.insert(name.clone(), json!(node.first(&files.types, &mut BTreeSet::new())));
        }
        out.into()
    };
    let mut lines = Vec::new();
    operations.sort_by(|a, b| (&a.1, &a.0).cmp(&(&b.1, &b.0)));
    for (method, path, (in_path, in_query, request, response)) in &operations {
        lines.push(json!({
            "method": method, "path": path, "in_path": whole(in_path), "in_query": whole(in_query),
            "request": request.json(&sensitive), "response": response.json(&sensitive),
        }));
    }
    let one_a_line = |lines: Vec<String>| lines.join(",\n");
    let operations_json = one_a_line(lines.iter().map(Value::to_string).collect());
    let callbacks_json = callbacks.iter().map(|(name, (request, response))| {
        let both = json!({ "request": request.json(&sensitive), "response": response.json(&sensitive) });
        format!("{}:{both}", json!(name))
    });
    let types_json = sensitive
        .iter()
        .map(|name| format!("{}:{}", json!(name), files.types[name].json(&sensitive)));
    let text = format!(
        "{{\"operations\":[\n{operations_json}\n],\"callbacks\":{{\n{}\n}},\"types\":{{\n{}\n}}}}\n",
        one_a_line(callbacks_json.collect()),
        one_a_line(types_json.collect()),
    );
    serde_json::from_str::<Value>(&text).context("the mapping is JSON")?;
    std::fs::write(output, text).with_context(|| format!("writing {}", output.display()))?;
    eprintln!(
        "placement: {} operations, {} callbacks, {} types",
        operations.len(),
        callbacks.len(),
        sensitive.len()
    );
    Ok(())
}
