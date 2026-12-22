//! Editing a simservs document as XCAP does (RFC 4825): node selectors
//! for elements, and the documents that getting, putting and deleting an
//! element leave.
//!
//! Supported selector steps: a name (with any prefix; names match by
//! local name), `*`, a position (`name[2]`) and an attribute test
//! (`name[@id="x"]`). Attribute and namespace selectors are not.

use roxmltree::{Document, Node};

/// The simservs namespace (ETSI TS 183 023 §6.2, TS 24.623).
pub const SIMSERVS_NS: &str = "http://uri.etsi.org/ngn/params/xml/simservs/xcap";
/// The common policy namespace of the rules (RFC 4745).
pub const COMMON_POLICY_NS: &str = "urn:ietf:params:xml:ns:common-policy";

/// A document with no services, for a first element put.
pub fn empty_document() -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<simservs xmlns=\"{SIMSERVS_NS}\" xmlns:cp=\"{COMMON_POLICY_NS}\">\n</simservs>\n"
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XcapError {
    /// No such node (404).
    NotFound,
    /// The selector cannot be read (404, as XCAP treats a bad selector).
    BadSelector,
    /// The result would not be a simservs document, or the new element
    /// would not be what the selector names (409).
    Conflict(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Step {
    /// Local name, or None for `*`.
    name: Option<String>,
    predicate: Option<Predicate>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Predicate {
    Position(usize),
    Attribute(String, String),
}

/// The steps of a node selector, such as
/// `simservs/communication-diversion/ruleset/rule[@id="cfu"]`.
fn steps(selector: &str) -> Result<Vec<Step>, XcapError> {
    let mut steps = Vec::new();
    let mut current = String::new();
    let mut quote = None;
    for c in selector.chars() {
        match (c, quote) {
            ('"' | '\'', None) => {
                quote = Some(c);
                current.push(c);
            }
            (c, Some(q)) if c == q => {
                quote = None;
                current.push(c);
            }
            ('/', None) => steps.push(step(&std::mem::take(&mut current))?),
            _ => current.push(c),
        }
    }
    steps.push(step(&current)?);
    Ok(steps)
}

fn step(text: &str) -> Result<Step, XcapError> {
    let (name, predicate) = match text.split_once('[') {
        Some((name, rest)) => {
            let inner = rest.strip_suffix(']').ok_or(XcapError::BadSelector)?;
            let predicate = if let Some(test) = inner.strip_prefix('@') {
                let (attribute, value) = test.split_once('=').ok_or(XcapError::BadSelector)?;
                let value = value.trim();
                let value = value
                    .strip_prefix('"')
                    .and_then(|v| v.strip_suffix('"'))
                    .or_else(|| value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
                    .ok_or(XcapError::BadSelector)?;
                Predicate::Attribute(local(attribute.trim()).to_string(), value.to_string())
            } else {
                let n: usize = inner.trim().parse().map_err(|_| XcapError::BadSelector)?;
                if n == 0 {
                    return Err(XcapError::BadSelector);
                }
                Predicate::Position(n)
            };
            (name, Some(predicate))
        }
        None => (text, None),
    };
    if name.is_empty() || name.starts_with('@') || name.starts_with("namespace::") {
        return Err(XcapError::BadSelector);
    }
    Ok(Step {
        name: (name != "*").then(|| local(name).to_string()),
        predicate,
    })
}

fn local(name: &str) -> &str {
    name.rsplit_once(':').map_or(name, |(_, l)| l)
}

fn named<'a, 'i>(node: Node<'a, 'i>, step: &Step) -> bool {
    node.is_element() && step.name.as_deref().is_none_or(|n| node.tag_name().name() == n)
}

fn select<'a, 'i>(parent: Node<'a, 'i>, step: &Step) -> Option<Node<'a, 'i>> {
    let mut candidates = parent.children().filter(|n| named(*n, step));
    match &step.predicate {
        None => candidates.next(),
        Some(Predicate::Position(n)) => candidates.nth(n - 1),
        Some(Predicate::Attribute(a, v)) => candidates.find(|n| n.attribute(a.as_str()) == Some(v.as_str())),
    }
}

/// The element the steps select, if any.
fn resolve<'a, 'i>(doc: &'a Document<'i>, steps: &[Step]) -> Option<Node<'a, 'i>> {
    let (first, rest) = steps.split_first()?;
    let root = doc.root_element();
    if !named(root, first) || first.predicate.as_ref().is_some_and(|p| *p != Predicate::Position(1)) {
        return None;
    }
    rest.iter().try_fold(root, |node, step| select(node, step))
}

fn parse(document: &str) -> Result<Document<'_>, XcapError> {
    Document::parse(document).map_err(|_| XcapError::Conflict("not well-formed XML"))
}

/// A simservs document: well formed, with the simservs root.
pub fn check_document(document: &str) -> Result<(), XcapError> {
    let doc = parse(document)?;
    let root = doc.root_element();
    if root.tag_name().name() != "simservs" || root.tag_name().namespace() != Some(SIMSERVS_NS) {
        return Err(XcapError::Conflict("not a simservs document"));
    }
    Ok(())
}

/// The element the selector names, as it is written in the document.
pub fn get(document: &str, selector: &str) -> Result<String, XcapError> {
    let steps = steps(selector)?;
    let doc = parse(document)?;
    let node = resolve(&doc, &steps).ok_or(XcapError::NotFound)?;
    Ok(document[node.range()].to_string())
}

/// The document with `element` put where the selector names: replacing
/// the element there, or else added as the last child of the parent.
/// Also whether the element is new.
pub fn put(document: &str, selector: &str, element: &str) -> Result<(String, bool), XcapError> {
    let steps = steps(selector)?;
    let element = strip_declaration(element).trim();
    if steps.len() == 1 {
        let replaced = element.to_string();
        check_document(&replaced)?;
        return Ok((replaced, false));
    }
    let doc = parse(document)?;
    let (result, created) = if let Some(node) = resolve(&doc, &steps) {
        let range = node.range();
        (
            format!("{}{element}{}", &document[..range.start], &document[range.end..]),
            false,
        )
    } else {
        let parent = resolve(&doc, &steps[..steps.len() - 1]).ok_or(XcapError::Conflict("no parent"))?;
        (insert(document, parent, element), true)
    };
    check_document(&result)?;
    // The new element is the one the selector names.
    let new = parse(&result)?;
    let node = resolve(&new, &steps).ok_or(XcapError::Conflict("the element is not what the selector names"))?;
    if result[node.range()].trim() != element {
        return Err(XcapError::Conflict("the element is not what the selector names"));
    }
    Ok((result, created))
}

/// The document without the element the selector names.
pub fn delete(document: &str, selector: &str) -> Result<String, XcapError> {
    let steps = steps(selector)?;
    if steps.len() == 1 {
        return Err(XcapError::Conflict("the root is deleted with the document"));
    }
    let doc = parse(document)?;
    let node = resolve(&doc, &steps).ok_or(XcapError::NotFound)?;
    let range = node.range();
    let result = format!("{}{}", &document[..range.start], &document[range.end..]);
    check_document(&result)?;
    Ok(result)
}

/// `element` added as the last child of `parent`.
fn insert(document: &str, parent: Node<'_, '_>, element: &str) -> String {
    let range = parent.range();
    let source = &document[range.clone()];
    if source.ends_with("/>") {
        // An empty element: open it.
        let qname: String = source[1..]
            .chars()
            .take_while(|c| !c.is_whitespace() && *c != '/' && *c != '>')
            .collect();
        let open = range.end - 2;
        return format!(
            "{}>{element}</{qname}>{}",
            document[..open].trim_end(),
            &document[range.end..]
        );
    }
    let close = range.start + source.rfind("</").expect("an element with content has an end tag");
    format!("{}{element}{}", &document[..close], &document[close..])
}

fn strip_declaration(text: &str) -> &str {
    let text = text.trim_start();
    match text.strip_prefix("<?xml") {
        Some(rest) => rest.split_once("?>").map_or(text, |(_, after)| after),
        None => text,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<simservs xmlns="http://uri.etsi.org/ngn/params/xml/simservs/xcap" xmlns:cp="urn:ietf:params:xml:ns:common-policy">
  <originating-identity-presentation active="true"/>
  <communication-diversion active="true">
    <NoReplyTimer>20</NoReplyTimer>
    <cp:ruleset>
      <cp:rule id="cfb"><cp:conditions><busy/></cp:conditions><cp:actions><forward-to><target>tel:+15550000003</target></forward-to></cp:actions></cp:rule>
    </cp:ruleset>
  </communication-diversion>
</simservs>
"#;

    #[test]
    fn selecting() {
        assert_eq!(
            get(DOC, "simservs/originating-identity-presentation").unwrap(),
            r#"<originating-identity-presentation active="true"/>"#
        );
        let rule = get(DOC, r#"simservs/communication-diversion/cp:ruleset/rule[@id="cfb"]"#).unwrap();
        assert!(rule.starts_with(r#"<cp:rule id="cfb">"#));
        assert_eq!(
            get(DOC, "simservs/*[2]/NoReplyTimer").unwrap(),
            "<NoReplyTimer>20</NoReplyTimer>"
        );
        assert_eq!(get(DOC, "simservs/communication-waiting"), Err(XcapError::NotFound));
        assert_eq!(get(DOC, "other/x"), Err(XcapError::NotFound));
        assert_eq!(get(DOC, "simservs/@x"), Err(XcapError::BadSelector));
        assert_eq!(get(DOC, "simservs/x[0]"), Err(XcapError::BadSelector));
    }

    #[test]
    fn putting() {
        // Replace.
        let (doc, created) = put(
            DOC,
            "simservs/communication-diversion/NoReplyTimer",
            "<NoReplyTimer>10</NoReplyTimer>",
        )
        .unwrap();
        assert!(!created);
        assert!(doc.contains("<NoReplyTimer>10</NoReplyTimer>"));
        // Add, with the document's prefixes in scope.
        let rule = r#"<cp:rule id="cfu"><cp:conditions/><cp:actions><forward-to><target>tel:+15550000004</target></forward-to></cp:actions></cp:rule>"#;
        let (doc, created) = put(
            &doc,
            r#"simservs/communication-diversion/ruleset/rule[@id="cfu"]"#,
            rule,
        )
        .unwrap();
        assert!(created);
        assert_eq!(
            get(&doc, r#"simservs/communication-diversion/ruleset/rule[@id="cfu"]"#).unwrap(),
            rule
        );
        // Into an empty element.
        let (doc, _) = put(&doc, "simservs/originating-identity-presentation/x", "<x/>").unwrap();
        assert!(
            doc.contains(
                r#"<originating-identity-presentation active="true"><x/></originating-identity-presentation>"#
            )
        );
        // A service into an empty document.
        let (doc, created) = put(
            &empty_document(),
            "simservs/communication-waiting",
            r#"<communication-waiting active="true"/>"#,
        )
        .unwrap();
        assert!(created);
        check_document(&doc).unwrap();
    }

    #[test]
    fn refusing() {
        // No parent.
        assert!(matches!(
            put(DOC, "simservs/nothing/x", "<x/>"),
            Err(XcapError::Conflict(_))
        ));
        // Not what the selector names.
        assert!(matches!(
            put(
                DOC,
                r#"simservs/communication-diversion/ruleset/rule[@id="cfu"]"#,
                r#"<cp:rule id="other"/>"#
            ),
            Err(XcapError::Conflict(_))
        ));
        assert!(matches!(put(DOC, "simservs/x", "<y/>"), Err(XcapError::Conflict(_))));
        // Not well formed.
        assert!(matches!(put(DOC, "simservs/x", "<x>"), Err(XcapError::Conflict(_))));
        // A root of another kind.
        assert!(matches!(put(DOC, "simservs", "<other/>"), Err(XcapError::Conflict(_))));
    }

    #[test]
    fn deleting() {
        let doc = delete(DOC, r#"simservs/communication-diversion/ruleset/rule[@id="cfb"]"#).unwrap();
        assert_eq!(
            get(&doc, r#"simservs/communication-diversion/ruleset/rule[@id="cfb"]"#),
            Err(XcapError::NotFound)
        );
        assert_eq!(delete(DOC, "simservs/nothing"), Err(XcapError::NotFound));
        assert!(delete(DOC, "simservs").is_err());
    }
}
