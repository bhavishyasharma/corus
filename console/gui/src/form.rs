//! A document editor built from its JSON Schema (TS 29.505 model).
//!
//! A [`Node`] tree mirrors the document. Objects show their required
//! members and the ones the document has; other members are added on
//! demand, so the large 3GPP models stay manageable. Maps (such as
//! `dnnConfigurations`) take keys; lists take elements; extensible
//! enumerations take any text and suggest their values; closed ones are a
//! select. Write-only fields (the keys) start empty and are left out when
//! empty, so the console keeps the stored values. What the form cannot
//! model is edited as JSON. Members the schema does not know are kept.

use corus_console_form::{Property, Schemas, Shape};
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::select::{Select, SelectState};
use gpui_kit::component::{ActiveTheme, IndexPath, Sizable, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use serde_json::{Map, Value};

use crate::ConsoleApp;

/// The optional members operators usually set, by model name
/// (`hints.json`), in the order to offer them.
fn common(model: Option<&str>) -> &'static [String] {
    use std::collections::HashMap;
    use std::sync::OnceLock;
    static HINTS: OnceLock<HashMap<String, Vec<String>>> = OnceLock::new();
    let hints = HINTS.get_or_init(|| {
        let doc: Value = serde_json::from_str(include_str!("../hints.json")).expect("hints.json is JSON");
        doc.as_object()
            .into_iter()
            .flatten()
            .filter_map(|(model, h)| {
                let list = h["common"].as_array()?;
                Some((
                    model.clone(),
                    list.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
                ))
            })
            .collect()
    });
    model.and_then(|m| hints.get(m)).map_or(&[], Vec::as_slice)
}

/// Where a member sorts: required first, then the common ones in hint
/// order, then the rest by name.
fn rank<'p>(p: &'p Property, common: &[String]) -> (u8, usize, &'p str) {
    if p.required {
        (0, 0, &p.name)
    } else if let Some(i) = common.iter().position(|c| *c == p.name) {
        (1, i, &p.name)
    } else {
        (2, 0, &p.name)
    }
}

/// One step from a node to a child.
#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    Member(String),
    Entry(usize),
    Element(usize),
    Chosen,
}

pub enum Node {
    Object {
        /// The model's name, for hints.
        model: Option<String>,
        properties: Vec<Property>,
        members: Vec<(Property, Node)>,
        /// Members the schema does not name, kept as they were.
        unknown: Map<String, Value>,
    },
    Map {
        values: Value,
        entries: Vec<(Entity<InputState>, Node)>,
    },
    Array {
        items: Value,
        elements: Vec<Node>,
    },
    Text {
        input: Entity<InputState>,
        choices: Vec<String>,
        write_only: bool,
    },
    Pick {
        state: Entity<SelectState<Vec<String>>>,
    },
    Integer {
        input: Entity<InputState>,
        minimum: Option<i64>,
        maximum: Option<i64>,
    },
    Number {
        input: Entity<InputState>,
    },
    Boolean {
        value: bool,
    },
    Choice {
        alternatives: Vec<Value>,
        selected: usize,
        node: Box<Node>,
    },
    Json {
        input: Entity<InputState>,
    },
}

fn text_input(value: &str, placeholder: &str, masked: bool, window: &mut Window, cx: &mut App) -> Entity<InputState> {
    let (value, placeholder) = (value.to_string(), placeholder.to_string());
    cx.new(|cx| {
        InputState::new(window, cx)
            .default_value(value)
            .placeholder(placeholder)
            .masked(masked)
    })
}

impl Node {
    /// The editor for `value` (or a new value, if `None`) of `schema`.
    pub fn build(
        s: &Schemas,
        schema: &Value,
        value: Option<&Value>,
        write_only: bool,
        window: &mut Window,
        cx: &mut App,
    ) -> Node {
        let initial;
        let value = match value {
            Some(v) => v,
            None if write_only => &Value::Null,
            None => {
                initial = s.initial(schema);
                &initial
            }
        };
        match s.shape(schema) {
            Shape::Object { properties } => {
                let mut members = Vec::new();
                let mut unknown = value.as_object().cloned().unwrap_or_default();
                for p in &properties {
                    let present = unknown.remove(&p.name);
                    if present.is_some() || p.required {
                        let node = Node::build(s, &p.schema, present.as_ref(), p.write_only, window, cx);
                        members.push((p.clone(), node));
                    }
                }
                Node::Object {
                    model: s.model(schema),
                    properties,
                    members,
                    unknown,
                }
            }
            Shape::Map { values } => {
                let entries = value
                    .as_object()
                    .into_iter()
                    .flatten()
                    .map(|(k, v)| {
                        let key = text_input(k, "key", false, window, cx);
                        (key, Node::build(s, &values, Some(v), false, window, cx))
                    })
                    .collect();
                Node::Map { values, entries }
            }
            Shape::Array { items, .. } => {
                let elements = value
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|v| Node::build(s, &items, Some(v), false, window, cx))
                    .collect();
                Node::Array { items, elements }
            }
            Shape::Text { choices, open } => {
                let current = value.as_str().unwrap_or_default().to_string();
                if !open && !choices.is_empty() && !write_only {
                    let selected = choices.iter().position(|c| *c == current).map(IndexPath::new);
                    let state = cx.new(|cx| SelectState::new(choices, selected, window, cx));
                    Node::Pick { state }
                } else {
                    let placeholder = if write_only {
                        "write-only: leave empty to keep the stored value"
                    } else {
                        ""
                    };
                    Node::Text {
                        input: text_input(&current, placeholder, write_only, window, cx),
                        choices,
                        write_only,
                    }
                }
            }
            Shape::Integer { minimum, maximum } => {
                let range = match (minimum, maximum) {
                    (Some(a), Some(b)) => format!("{a} to {b}"),
                    (Some(a), None) => format!("at least {a}"),
                    (None, Some(b)) => format!("at most {b}"),
                    (None, None) => "an integer".into(),
                };
                Node::Integer {
                    input: text_input(&number_text(value), &range, false, window, cx),
                    minimum,
                    maximum,
                }
            }
            Shape::Number => Node::Number {
                input: text_input(&number_text(value), "a number", false, window, cx),
            },
            Shape::Boolean => Node::Boolean {
                value: value.as_bool().unwrap_or(false),
            },
            Shape::Choice { alternatives } => {
                let selected = s.pick(&alternatives, value);
                let node = Node::build(s, &alternatives[selected], Some(value), false, window, cx);
                Node::Choice {
                    alternatives,
                    selected,
                    node: Box::new(node),
                }
            }
            Shape::Any => Node::Json {
                input: text_input(
                    &if value.is_null() {
                        String::new()
                    } else {
                        value.to_string()
                    },
                    "JSON",
                    false,
                    window,
                    cx,
                ),
            },
        }
    }

    /// The value, or (JSON pointer, problem). `None` for an empty
    /// write-only field.
    pub fn value(&self, pointer: &str, cx: &App) -> Result<Option<Value>, (String, String)> {
        let bad = |why: String| Err((pointer.to_string(), why));
        Ok(Some(match self {
            Node::Object { members, unknown, .. } => {
                let mut out = unknown.clone();
                for (p, node) in members {
                    if let Some(v) = node.value(&format!("{pointer}/{}", p.name), cx)? {
                        out.insert(p.name.clone(), v);
                    }
                }
                Value::Object(out)
            }
            Node::Map { entries, .. } => {
                let mut out = Map::new();
                for (key, node) in entries {
                    let key = key.read(cx).value().trim().to_string();
                    if key.is_empty() {
                        return bad("an entry has no key".into());
                    }
                    if out.contains_key(&key) {
                        return bad(format!("key {key} is used twice"));
                    }
                    if let Some(v) = node.value(&format!("{pointer}/{key}"), cx)? {
                        out.insert(key, v);
                    }
                }
                Value::Object(out)
            }
            Node::Array { elements, .. } => {
                let mut out = Vec::new();
                for (i, node) in elements.iter().enumerate() {
                    out.extend(node.value(&format!("{pointer}/{i}"), cx)?);
                }
                Value::Array(out)
            }
            Node::Text { input, write_only, .. } => {
                let v = input.read(cx).value().to_string();
                if *write_only && v.is_empty() {
                    return Ok(None);
                }
                Value::String(v)
            }
            Node::Pick { state } => match state.read(cx).selected_value() {
                Some(v) => Value::String(v.clone()),
                None => return bad("choose a value".into()),
            },
            Node::Integer {
                input,
                minimum,
                maximum,
            } => {
                let text = input.read(cx).value().trim().to_string();
                let Ok(n) = text.parse::<i64>() else {
                    return bad(format!("{text:?} is not an integer"));
                };
                if minimum.is_some_and(|m| n < m) || maximum.is_some_and(|m| n > m) {
                    return bad(format!("{n} is out of range"));
                }
                Value::from(n)
            }
            Node::Number { input } => {
                let text = input.read(cx).value().trim().to_string();
                match text.parse::<f64>().ok().and_then(serde_json::Number::from_f64) {
                    Some(n) => Value::Number(n),
                    None => return bad(format!("{text:?} is not a number")),
                }
            }
            Node::Boolean { value } => Value::Bool(*value),
            Node::Choice { node, .. } => return node.value(pointer, cx),
            Node::Json { input } => {
                let text = input.read(cx).value().to_string();
                match serde_json::from_str(&text) {
                    Ok(v) => v,
                    Err(e) => return bad(format!("not JSON: {e}")),
                }
            }
        }))
    }

    pub fn at_mut(&mut self, path: &[Step]) -> Option<&mut Node> {
        let Some((step, rest)) = path.split_first() else {
            return Some(self);
        };
        let child = match (self, step) {
            (Node::Object { members, .. }, Step::Member(name)) => {
                &mut members.iter_mut().find(|(p, _)| p.name == *name)?.1
            }
            (Node::Map { entries, .. }, Step::Entry(i)) => &mut entries.get_mut(*i)?.1,
            (Node::Array { elements, .. }, Step::Element(i)) => elements.get_mut(*i)?,
            (Node::Choice { node, .. }, Step::Chosen) => node,
            _ => return None,
        };
        child.at_mut(rest)
    }
}

fn number_text(v: &Value) -> String {
    match v {
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

/// A change to the form.
#[derive(Debug, Clone)]
pub enum Edit {
    AddMember(String),
    RemoveMember(String),
    AddEntry,
    RemoveEntry(usize),
    AddElement,
    RemoveElement(usize),
    Choose(usize),
    Toggle(bool),
    SetText(String),
}

impl Node {
    pub fn apply(&mut self, edit: Edit, s: &Schemas, window: &mut Window, cx: &mut App) {
        match (self, edit) {
            (
                Node::Object {
                    properties, members, ..
                },
                Edit::AddMember(name),
            ) => {
                if let Some(p) = properties.iter().find(|p| p.name == name)
                    && !members.iter().any(|(m, _)| m.name == name)
                {
                    let node = Node::build(s, &p.schema, None, p.write_only, window, cx);
                    members.push((p.clone(), node));
                }
            }
            (Node::Object { members, .. }, Edit::RemoveMember(name)) => members.retain(|(p, _)| p.name != name),
            (Node::Map { values, entries }, Edit::AddEntry) => {
                let key = text_input("", "key", false, window, cx);
                entries.push((key, Node::build(s, values, None, false, window, cx)));
            }
            (Node::Map { entries, .. }, Edit::RemoveEntry(i)) if i < entries.len() => {
                entries.remove(i);
            }
            (Node::Array { items, elements }, Edit::AddElement) => {
                elements.push(Node::build(s, items, None, false, window, cx));
            }
            (Node::Array { elements, .. }, Edit::RemoveElement(i)) if i < elements.len() => {
                elements.remove(i);
            }
            (
                Node::Choice {
                    alternatives,
                    selected,
                    node,
                },
                Edit::Choose(i),
            ) if i < alternatives.len() && i != *selected => {
                *selected = i;
                **node = Node::build(s, &alternatives[i], None, false, window, cx);
            }
            (Node::Boolean { value }, Edit::Toggle(v)) => *value = v,
            (Node::Text { input, .. }, Edit::SetText(v)) => {
                input.update(cx, |state, cx| state.set_value(v, window, cx));
            }
            _ => {}
        }
    }
}

/// A short label for an alternative: its model's name.
fn alternative_label(s: &Schemas, alt: &Value, i: usize) -> String {
    if let Some(name) = alt
        .get("$ref")
        .and_then(Value::as_str)
        .and_then(|r| r.rsplit('.').next())
    {
        return name.to_string();
    }
    match s.shape(alt) {
        Shape::Array { .. } => "list".into(),
        Shape::Object { .. } => "object".into(),
        Shape::Text { .. } => "text".into(),
        _ => format!("option {}", i + 1),
    }
}

fn first_sentence(d: &str) -> String {
    let line = d.lines().next().unwrap_or_default().trim();
    let end = line.find(". ").map_or(line.len(), |i| i + 1);
    let mut out: String = line[..end].chars().take(160).collect();
    if out.len() < line[..end].len() {
        out.push('…');
    }
    out
}

/// What the renderer needs besides the node.
pub struct Ctx<'a> {
    pub schemas: Schemas<'a>,
    pub errors: &'a [(String, String)],
    /// Objects (by JSON pointer) whose uncommon members are offered too.
    pub expanded: &'a std::collections::HashSet<String>,
}

fn edit_button(id: SharedString, label: &str, path: Vec<Step>, edit: Edit, cx: &mut Context<ConsoleApp>) -> Button {
    Button::new(id)
        .ghost()
        .xsmall()
        .label(label.to_string())
        .on_click(cx.listener(move |this, _, window, cx| this.edit_form(&path, edit.clone(), window, cx)))
}

pub fn render(node: &Node, path: Vec<Step>, pointer: String, c: &Ctx, cx: &mut Context<ConsoleApp>) -> AnyElement {
    let theme = cx.theme().clone();
    let id = |what: &str| SharedString::from(format!("{what}{pointer}"));
    let errors: Vec<AnyElement> = c
        .errors
        .iter()
        .filter(|(p, _)| *p == pointer)
        .map(|(_, why)| {
            div()
                .text_xs()
                .text_color(theme.danger)
                .child(why.clone())
                .into_any_element()
        })
        .collect();
    let body: AnyElement = match node {
        Node::Object {
            model,
            properties,
            members,
            ..
        } => {
            let common = common(model.as_deref());
            let mut rows = v_flex().gap_2();
            let mut ordered: Vec<&(Property, Node)> = members.iter().collect();
            ordered.sort_by(|a, b| rank(&a.0, common).cmp(&rank(&b.0, common)));
            for (p, child) in ordered {
                let mut child_path = path.clone();
                child_path.push(Step::Member(p.name.clone()));
                let child_pointer = format!("{pointer}/{}", p.name);
                let mut label = h_flex().gap_2().items_center().child(div().text_sm().child(format!(
                    "{}{}",
                    p.name,
                    if p.required { " *" } else { "" }
                )));
                if !p.required {
                    label = label.child(edit_button(
                        id(&format!("rm/{}", p.name)),
                        "remove",
                        path.clone(),
                        Edit::RemoveMember(p.name.clone()),
                        cx,
                    ));
                }
                let description = c.schemas.description(&p.schema).map(|d| {
                    div()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(first_sentence(&d))
                });
                rows = rows.child(v_flex().gap_1().child(label).children(description).child(render(
                    child,
                    child_path,
                    child_pointer,
                    c,
                    cx,
                )));
            }
            let mut absent: Vec<&Property> = properties
                .iter()
                .filter(|p| !members.iter().any(|(m, _)| m.name == p.name))
                .collect();
            absent.sort_by(|a, b| rank(a, common).cmp(&rank(b, common)));
            let expanded = c.expanded.contains(&pointer) || common.is_empty();
            let (shown, more): (Vec<&Property>, Vec<&Property>) =
                absent.into_iter().partition(|p| expanded || common.contains(&p.name));
            if !shown.is_empty() || !more.is_empty() {
                let mut add = h_flex()
                    .flex_wrap()
                    .gap_1()
                    .child(div().text_xs().text_color(theme.muted_foreground).child("Add:"));
                for p in shown {
                    add = add.child(edit_button(
                        id(&format!("add/{}", p.name)),
                        &p.name,
                        path.clone(),
                        Edit::AddMember(p.name.clone()),
                        cx,
                    ));
                }
                if !more.is_empty() {
                    let at = pointer.clone();
                    add = add.child(
                        Button::new(id("more"))
                            .ghost()
                            .xsmall()
                            .label(format!("More ({})", more.len()))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.expanded.insert(at.clone());
                                cx.notify();
                            })),
                    );
                }
                rows = rows.child(add);
            }
            boxed(rows, &theme, !path.is_empty()).into_any_element()
        }
        Node::Map { entries, .. } => {
            let mut rows = v_flex().gap_2();
            for (i, (key, child)) in entries.iter().enumerate() {
                let mut child_path = path.clone();
                child_path.push(Step::Entry(i));
                let key_text = key.read(cx).value().to_string();
                rows = rows.child(
                    v_flex()
                        .gap_1()
                        .child(
                            h_flex()
                                .gap_2()
                                .items_center()
                                .child(div().w(px(240.)).child(Input::new(key).small()))
                                .child(edit_button(
                                    id(&format!("rm#{i}")),
                                    "remove",
                                    path.clone(),
                                    Edit::RemoveEntry(i),
                                    cx,
                                )),
                        )
                        .child(render(child, child_path, format!("{pointer}/{key_text}"), c, cx)),
                );
            }
            rows = rows.child(h_flex().child(edit_button(
                id("add-entry"),
                "+ entry",
                path.clone(),
                Edit::AddEntry,
                cx,
            )));
            boxed(rows, &theme, true).into_any_element()
        }
        Node::Array { elements, .. } => {
            let mut rows = v_flex().gap_2();
            for (i, child) in elements.iter().enumerate() {
                let mut child_path = path.clone();
                child_path.push(Step::Element(i));
                rows = rows.child(
                    v_flex()
                        .gap_1()
                        .child(
                            h_flex()
                                .gap_2()
                                .items_center()
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(format!("#{i}")),
                                )
                                .child(edit_button(
                                    id(&format!("rm[{i}]")),
                                    "remove",
                                    path.clone(),
                                    Edit::RemoveElement(i),
                                    cx,
                                )),
                        )
                        .child(render(child, child_path, format!("{pointer}/{i}"), c, cx)),
                );
            }
            rows = rows.child(h_flex().child(edit_button(
                id("add-element"),
                "+ element",
                path.clone(),
                Edit::AddElement,
                cx,
            )));
            boxed(rows, &theme, true).into_any_element()
        }
        Node::Text { input, choices, .. } => {
            let mut col = v_flex().gap_1().child(Input::new(input).small());
            if !choices.is_empty() {
                let mut chips = h_flex().flex_wrap().gap_1();
                for (i, choice) in choices.iter().enumerate() {
                    chips = chips.child(edit_button(
                        id(&format!("choice{i}")),
                        choice,
                        path.clone(),
                        Edit::SetText(choice.clone()),
                        cx,
                    ));
                }
                col = col.child(chips);
            }
            col.into_any_element()
        }
        Node::Pick { state } => Select::new(state).small().into_any_element(),
        Node::Integer { input, .. } | Node::Number { input } | Node::Json { input } => div()
            .max_w(px(360.))
            .child(Input::new(input).small())
            .into_any_element(),
        Node::Boolean { value } => {
            let p = path.clone();
            Checkbox::new(id("check"))
                .checked(*value)
                .on_click(cx.listener(move |this, checked: &bool, window, cx| {
                    this.edit_form(&p, Edit::Toggle(*checked), window, cx)
                }))
                .into_any_element()
        }
        Node::Choice {
            alternatives,
            selected,
            node,
        } => {
            let mut tabs = h_flex().gap_1();
            for (i, alt) in alternatives.iter().enumerate() {
                let label = alternative_label(&c.schemas, alt, i);
                let p = path.clone();
                let mut b = Button::new(id(&format!("alt{i}")))
                    .xsmall()
                    .label(label)
                    .on_click(cx.listener(move |this, _, window, cx| this.edit_form(&p, Edit::Choose(i), window, cx)));
                b = if i == *selected { b.primary() } else { b.ghost() };
                tabs = tabs.child(b);
            }
            let mut child_path = path.clone();
            child_path.push(Step::Chosen);
            v_flex()
                .gap_1()
                .child(tabs)
                .child(render(node, child_path, pointer.clone(), c, cx))
                .into_any_element()
        }
    };
    v_flex().gap_1().child(body).children(errors).into_any_element()
}

fn boxed(content: Div, theme: &gpui_kit::component::Theme, nested: bool) -> Div {
    if nested {
        div().pl_3().border_l_2().border_color(theme.border).child(content)
    } else {
        content
    }
}
