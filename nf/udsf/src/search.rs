//! Record search (TS 29.598 §5.2.2.2.4, `SearchExpression` §6.1.6.2.17):
//! conditions on a Record's tags, combined with AND, OR and NOT, or a list
//! of Record IDs.

use std::collections::HashMap;

use serde_json::Value;

/// A parsed `SearchExpression`.
#[derive(Debug, Clone, PartialEq)]
pub enum Expression {
    /// `SearchCondition`: AND, OR or NOT of its units (NOT: none of them).
    Condition(Cond, Vec<Expression>),
    /// `SearchComparison`: a tag's values against a value.
    Comparison { op: Op, tag: String, value: String },
    /// `RecordIdList`.
    Ids(Vec<String>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cond {
    And,
    Or,
    Not,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Eq,
    Neq,
    Gt,
    Gte,
    Lt,
    Lte,
}

impl Expression {
    /// From its JSON; an error says what is wrong.
    pub fn parse(v: &Value) -> Result<Self, String> {
        if let Some(ids) = v.get("recordIdList") {
            let ids: Vec<String> = ids
                .as_array()
                .ok_or("recordIdList is not an array")?
                .iter()
                .map(|i| i.as_str().map(str::to_string).ok_or("a record ID is not a string"))
                .collect::<Result<_, _>>()?;
            if ids.is_empty() {
                return Err("recordIdList is empty".into());
            }
            return Ok(Expression::Ids(ids));
        }
        if let Some(cond) = v.get("cond") {
            let cond = match cond.as_str() {
                Some("AND") => Cond::And,
                Some("OR") => Cond::Or,
                Some("NOT") => Cond::Not,
                other => return Err(format!("unknown cond {other:?}")),
            };
            let units = v["units"].as_array().ok_or("a condition without units")?;
            if units.is_empty() {
                return Err("a condition with no units".into());
            }
            let units = units.iter().map(Expression::parse).collect::<Result<_, _>>()?;
            return Ok(Expression::Condition(cond, units));
        }
        if let Some(op) = v.get("op") {
            let op = match op.as_str() {
                Some("EQ") => Op::Eq,
                Some("NEQ") => Op::Neq,
                Some("GT") => Op::Gt,
                Some("GTE") => Op::Gte,
                Some("LT") => Op::Lt,
                Some("LTE") => Op::Lte,
                other => return Err(format!("unknown op {other:?}")),
            };
            let tag = v["tag"].as_str().ok_or("a comparison without a tag")?.to_string();
            let value = v["value"].as_str().ok_or("a comparison without a value")?.to_string();
            return Ok(Expression::Comparison { op, tag, value });
        }
        Err("not a SearchCondition, SearchComparison or RecordIdList".into())
    }

    /// Whether the Record `id`, with `tags`, matches.
    pub fn matches(&self, id: &str, tags: &HashMap<String, Vec<String>>) -> bool {
        match self {
            Expression::Ids(ids) => ids.iter().any(|i| i == id),
            Expression::Condition(Cond::And, units) => units.iter().all(|u| u.matches(id, tags)),
            Expression::Condition(Cond::Or, units) => units.iter().any(|u| u.matches(id, tags)),
            Expression::Condition(Cond::Not, units) => !units.iter().any(|u| u.matches(id, tags)),
            Expression::Comparison { op, tag, value } => {
                let values = tags.get(tag).map(Vec::as_slice).unwrap_or_default();
                match op {
                    // NEQ: the tag has no value equal to it.
                    Op::Neq => !values.iter().any(|v| v == value),
                    _ => values.iter().any(|v| compare(*op, v, value)),
                }
            }
        }
    }
}

/// `left op right`: as numbers if both are, else as strings.
fn compare(op: Op, left: &str, right: &str) -> bool {
    let ordering = match (left.parse::<f64>(), right.parse::<f64>()) {
        (Ok(l), Ok(r)) => l.partial_cmp(&r),
        _ => Some(left.cmp(right)),
    };
    let Some(o) = ordering else { return false };
    match op {
        Op::Eq => o.is_eq(),
        Op::Neq => o.is_ne(),
        Op::Gt => o.is_gt(),
        Op::Gte => o.is_ge(),
        Op::Lt => o.is_lt(),
        Op::Lte => o.is_le(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn tags(pairs: &[(&str, &[&str])]) -> HashMap<String, Vec<String>> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.iter().map(|s| s.to_string()).collect()))
            .collect()
    }

    #[test]
    fn expressions() {
        let t = tags(&[
            ("supi", &["imsi-1"]),
            ("ueId", &["455345", "455346"]),
            ("count", &["9"]),
        ]);
        let m = |v: Value| Expression::parse(&v).unwrap().matches("rec-1", &t);
        assert!(m(json!({ "op": "EQ", "tag": "supi", "value": "imsi-1" })));
        assert!(
            m(json!({ "op": "EQ", "tag": "ueId", "value": "455346" })),
            "any of its values"
        );
        assert!(!m(json!({ "op": "NEQ", "tag": "ueId", "value": "455346" })));
        assert!(m(json!({ "op": "NEQ", "tag": "ueId", "value": "1" })));
        assert!(
            !m(json!({ "op": "GT", "tag": "count", "value": "10" })),
            "numerically: 9 < 10"
        );
        assert!(m(json!({ "op": "LTE", "tag": "count", "value": "9" })));
        assert!(m(json!({ "cond": "OR", "units": [
            { "op": "EQ", "tag": "supi", "value": "imsi-2" },
            { "op": "EQ", "tag": "ueId", "value": "455345" },
        ] })));
        assert!(!m(json!({ "cond": "AND", "units": [
            { "op": "EQ", "tag": "supi", "value": "imsi-1" },
            { "op": "EQ", "tag": "missing", "value": "x" },
        ] })));
        assert!(m(
            json!({ "cond": "NOT", "units": [{ "op": "EQ", "tag": "supi", "value": "imsi-2" }] })
        ));
        assert!(m(json!({ "recordIdList": ["rec-0", "rec-1"] })));
        assert!(!m(json!({ "recordIdList": ["rec-0"] })));
        for bad in [
            json!({ "cond": "XOR", "units": [] }),
            json!({ "cond": "AND", "units": [] }),
            json!({ "op": "LIKE", "tag": "a", "value": "b" }),
            json!({ "op": "EQ", "tag": "a" }),
            json!({ "recordIdList": [] }),
            json!({}),
        ] {
            assert!(Expression::parse(&bad).is_err(), "{bad}");
        }
    }
}
