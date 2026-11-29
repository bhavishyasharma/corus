//! corus operator console, in the browser.
//!
//! A gpui-kit application compiled to WebAssembly and served by
//! `corus-console` (`gui-dir`). It calls the console's `/api/v1` on the
//! page's own origin with the operator's bearer token, which it keeps in
//! memory only.
//!
//! It lists subscribers, creates them from credentials and a service
//! profile, deletes them, and edits each of a subscriber's documents in a
//! form built from the document's TS 29.505 schema ([`form`]). The console
//! never returns the keys.

mod form;

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use corus_console_form::Schemas;
use futures::AsyncReadExt;
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::theme::Theme;
use gpui_kit::component::{ActiveTheme, Sizable, h_flex, v_flex};
use gpui_kit::http_client::{AsyncBody, HttpClient, http};
use gpui_kit::prelude::*;
use gpui_kit::*;
use serde_json::{Value, json};
use wasm_bindgen::prelude::*;

thread_local! {
    static APPLICATION: RefCell<Option<ApplicationHandle>> = const { RefCell::new(None) };
}

/// Start the console in the page's canvas. `origin` is the page's origin,
/// where the console's API is.
#[wasm_bindgen]
pub fn run(origin: String) -> Result<(), JsValue> {
    console_error_panic_hook::set_once();
    let _ = console_log::init_with_level(log::Level::Info);
    gpui_kit::platform::web_init();

    use gpui_kit::web::{CanvasFontFallback, WebBackendPreference, WebPlatform};
    let platform = std::rc::Rc::new(WebPlatform::new_with_backend_and_font_fallback(
        false,
        WebBackendPreference::Auto,
        CanvasFontFallback::EmojiAndCjk,
    ));
    let http_client = Arc::new(platform.fetch_http_client());
    let app = Application::with_platform(platform).with_http_client(http_client);

    let launch = move |cx: &mut App| {
        gpui_kit::init(cx);
        cx.text_system()
            .add_fonts(vec![
                Cow::Borrowed(include_bytes!("../fonts/IBMPlexSans-Regular.ttf").as_slice()),
                Cow::Borrowed(include_bytes!("../fonts/JetBrainsMono-Regular.ttf").as_slice()),
            ])
            .expect("embedded fonts load");
        Theme::update(cx, |theme| {
            theme.font_family = "IBM Plex Sans".into();
            theme.mono_font_family = "JetBrains Mono".into();
        });
        gpui_kit::open_window(WindowOptions::default(), cx, move |window, cx| {
            cx.new(|cx| ConsoleApp::new(origin, window, cx))
        })
        .expect("the window opens");
        cx.activate(true);
    };
    APPLICATION.with(|a| *a.borrow_mut() = Some(app.run_embedded(launch)));
    Ok(())
}

/// A response from the console: status and JSON body (`Null` if none).
struct Reply {
    status: u16,
    body: Value,
}

impl Reply {
    fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// The problem details as one line, with any invalid parameters.
    fn problem(&self) -> String {
        let mut out = self.body["detail"]
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| format!("HTTP {}", self.status));
        for p in self.body["invalidParams"].as_array().into_iter().flatten() {
            out.push_str(&format!(
                "; {}: {}",
                p["param"].as_str().unwrap_or("?"),
                p["reason"].as_str().unwrap_or("invalid")
            ));
        }
        out
    }
}

async fn call(
    client: Arc<dyn HttpClient>,
    method: &str,
    url: String,
    token: String,
    body: Option<Value>,
) -> anyhow::Result<Reply> {
    let builder = http::Request::builder()
        .method(method)
        .uri(url)
        .header("authorization", format!("Bearer {token}"));
    let request = match body {
        Some(b) => builder
            .header("content-type", "application/json")
            .body(AsyncBody::from(serde_json::to_vec(&b)?))?,
        None => builder.body(AsyncBody::empty())?,
    };
    let mut response = client.send(request).await?;
    let status = response.status().as_u16();
    let mut bytes = Vec::new();
    response.body_mut().read_to_end(&mut bytes).await?;
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Ok(Reply { status, body })
}

/// The new-subscriber form.
struct NewForm {
    supi: Entity<InputState>,
    k: Entity<InputState>,
    opc: Entity<InputState>,
    slices: Entity<InputState>,
    dnns: Entity<InputState>,
    ue_ambr: Entity<InputState>,
    session_ambr: Entity<InputState>,
    categories: Entity<InputState>,
    msisdn: Entity<InputState>,
}

impl NewForm {
    fn new(window: &mut Window, cx: &mut App) -> Self {
        let field = |placeholder: &str, value: &str, masked: bool, window: &mut Window, cx: &mut App| {
            let (placeholder, value) = (placeholder.to_string(), value.to_string());
            cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(placeholder)
                    .default_value(value)
                    .masked(masked)
            })
        };
        NewForm {
            supi: field("imsi-001010000000001", "", false, window, cx),
            k: field("K: 32 hex digits", "", true, window, cx),
            opc: field("OPc: 32 hex digits", "", true, window, cx),
            slices: field("Slices, such as 1, 1:00000a", "1", false, window, cx),
            dnns: field("DNNs, the first is the default", "internet", false, window, cx),
            ue_ambr: field("UE-AMBR", "1 Gbps", false, window, cx),
            session_ambr: field("Session-AMBR", "1 Gbps", false, window, cx),
            categories: field("Subscriber categories, such as gold", "", false, window, cx),
            msisdn: field("MSISDN, such as 15551230001", "", false, window, cx),
        }
    }

    fn body(&self, cx: &App) -> Value {
        let text = |e: &Entity<InputState>| e.read(cx).value().trim().to_string();
        let list = |e: &Entity<InputState>| -> Vec<String> {
            text(e)
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        };
        json!({
            "supi": text(&self.supi),
            "k": text(&self.k),
            "opc": text(&self.opc),
            "slices": list(&self.slices),
            "dnns": list(&self.dnns),
            "ueAmbr": text(&self.ue_ambr),
            "sessionAmbr": text(&self.session_ambr),
            "subscriberCategories": list(&self.categories),
            "msisdn": text(&self.msisdn),
        })
    }
}

enum Pane {
    Empty,
    Subscriber { supi: String, documents: Value },
    New,
}

/// One document being edited.
struct Editor {
    resource: String,
    schema: Value,
    root: form::Node,
    /// Whether the subscriber has this document.
    exists: bool,
    /// (JSON pointer in the document, problem), from the form or the console.
    errors: Vec<(String, String)>,
}

struct ConsoleApp {
    api: String,
    token: Option<String>,
    token_input: Entity<InputState>,
    subscribers: Vec<String>,
    pane: Pane,
    form: NewForm,
    busy: bool,
    message: Option<(bool, String)>,
    /// The provisionable resources and their schemas.
    resources: Vec<String>,
    schemas: HashMap<String, Value>,
    editor: Option<Editor>,
    /// A document to (re)open in the editor at the next render, which has
    /// the window that building inputs needs.
    want_editor: Option<String>,
    /// Objects in the form (by JSON pointer) whose uncommon members are
    /// offered too.
    expanded: HashSet<String>,
    /// A destructive action waiting for the operator to confirm it.
    confirm: Option<Confirm>,
    /// The subscriber list's search box.
    search: Entity<InputState>,
    /// Where the next page of the list starts, if there is one.
    next: Option<String>,
    /// Bumped by each new search, so replies to older ones are dropped.
    list_generation: u64,
    _search_changed: Subscription,
}

#[derive(Debug, Clone, PartialEq)]
enum Confirm {
    DeleteSubscriber(String),
    RemoveDocument,
}

/// Subscribers per page of the list.
const PAGE: usize = 50;

/// `s` for a URL query value.
fn query_value(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

impl ConsoleApp {
    fn new(origin: String, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let token_input = cx.new(|cx| InputState::new(window, cx).placeholder("Operator token").masked(true));
        let search = cx.new(|cx| InputState::new(window, cx).placeholder("Search SUPI"));
        let search_changed = cx.subscribe(&search, |this, _, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                this.refresh(cx);
            }
        });
        ConsoleApp {
            expanded: HashSet::new(),
            confirm: None,
            search,
            next: None,
            list_generation: 0,
            _search_changed: search_changed,
            api: format!("{}/api/v1", origin.trim_end_matches('/')),
            token: None,
            token_input,
            subscribers: Vec::new(),
            pane: Pane::Empty,
            form: NewForm::new(window, cx),
            busy: false,
            message: None,
            resources: Vec::new(),
            schemas: HashMap::new(),
            editor: None,
            want_editor: None,
        }
    }

    /// Send a request; `done` gets the reply on the UI thread.
    fn request(
        &mut self,
        method: &'static str,
        path: String,
        token: String,
        body: Option<Value>,
        cx: &mut Context<Self>,
        done: impl FnOnce(&mut Self, Reply, &mut Context<Self>) + 'static,
    ) {
        let client = cx.http_client();
        let url = format!("{}{path}", self.api);
        self.busy = true;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let reply = call(client, method, url, token, body).await;
            this.update(cx, |this, cx| {
                this.busy = false;
                match reply {
                    Ok(reply) => done(this, reply, cx),
                    Err(e) => this.message = Some((true, format!("cannot reach the console: {e}"))),
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn sign_in(&mut self, cx: &mut Context<Self>) {
        let token = self.token_input.read(cx).value().trim().to_string();
        if token.is_empty() {
            return;
        }
        self.request(
            "GET",
            "/resources".into(),
            token.clone(),
            None,
            cx,
            move |this, reply, cx| {
                if reply.ok() {
                    this.resources = reply.body["resources"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|r| r["name"].as_str().map(str::to_string))
                        .collect();
                    this.token = Some(token.clone());
                    this.message = None;
                    for name in this.resources.clone() {
                        let path = format!("/resources/{name}/schema");
                        this.request("GET", path, token.clone(), None, cx, move |this, reply, _| {
                            if reply.ok() {
                                this.schemas.insert(name, reply.body);
                            }
                        });
                    }
                    this.refresh(cx);
                } else if reply.status == 401 {
                    this.message = Some((true, "the token was not accepted".into()));
                } else {
                    this.message = Some((true, reply.problem()));
                }
            },
        );
    }

    /// The SUPI prefix to list: the search text, with `imsi-` added to
    /// bare digits.
    fn prefix(&self, cx: &App) -> String {
        let text = self.search.read(cx).value().trim().to_string();
        if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
            format!("imsi-{text}")
        } else {
            text
        }
    }

    /// The first page of the list, for the current search.
    fn refresh(&mut self, cx: &mut Context<Self>) {
        self.list_generation += 1;
        self.load_page(None, cx);
    }

    fn load_more(&mut self, cx: &mut Context<Self>) {
        let after = self.next.clone();
        if after.is_some() {
            self.load_page(after, cx);
        }
    }

    fn load_page(&mut self, after: Option<String>, cx: &mut Context<Self>) {
        let Some(token) = self.token.clone() else { return };
        let generation = self.list_generation;
        let mut path = format!("/subscribers?limit={PAGE}&prefix={}", query_value(&self.prefix(cx)));
        if let Some(after) = &after {
            path.push_str(&format!("&after={}", query_value(after)));
        }
        self.request("GET", path, token, None, cx, move |this, reply, _| {
            if generation != this.list_generation {
                return;
            }
            if reply.ok() {
                let page = reply.body["subscribers"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|s| s.as_str().map(str::to_string));
                if after.is_none() {
                    this.subscribers.clear();
                }
                this.subscribers.extend(page);
                this.next = reply.body["next"].as_str().map(str::to_string);
            } else {
                this.message = Some((true, reply.problem()));
            }
        });
    }

    fn open(&mut self, supi: String, cx: &mut Context<Self>) {
        let Some(token) = self.token.clone() else { return };
        self.request(
            "GET",
            format!("/subscribers/{supi}"),
            token,
            None,
            cx,
            move |this, reply, _| {
                if reply.ok() {
                    // Reopening the same subscriber (after a save) keeps the
                    // document open, rebuilt from what the console stored.
                    let same = matches!(&this.pane, Pane::Subscriber { supi: s, .. } if *s == supi);
                    this.pane = Pane::Subscriber {
                        supi,
                        documents: reply.body,
                    };
                    this.confirm = None;
                    if same {
                        this.want_editor = this.editor.as_ref().map(|e| e.resource.clone());
                    } else {
                        this.editor = None;
                        this.message = None;
                        this.expanded.clear();
                    }
                } else {
                    this.message = Some((true, reply.problem()));
                }
            },
        );
    }

    fn create(&mut self, cx: &mut Context<Self>) {
        let Some(token) = self.token.clone() else { return };
        let body = self.form.body(cx);
        let supi = body["supi"].as_str().unwrap_or_default().to_string();
        self.request(
            "POST",
            "/subscribers".into(),
            token,
            Some(body),
            cx,
            move |this, reply, cx| {
                if reply.ok() {
                    this.message = Some((false, format!("created {supi}")));
                    this.refresh(cx);
                    this.open(supi, cx);
                } else {
                    this.message = Some((true, reply.problem()));
                }
            },
        );
    }

    fn delete(&mut self, supi: String, cx: &mut Context<Self>) {
        let Some(token) = self.token.clone() else { return };
        self.request(
            "DELETE",
            format!("/subscribers/{supi}"),
            token,
            None,
            cx,
            move |this, reply, cx| {
                if reply.ok() {
                    this.message = Some((false, format!("deleted {supi}")));
                    this.pane = Pane::Empty;
                    this.editor = None;
                    this.refresh(cx);
                } else {
                    this.message = Some((true, reply.problem()));
                }
            },
        );
    }

    /// Build the editor for `resource` of the open subscriber.
    fn build_editor(&mut self, resource: String, window: &mut Window, cx: &mut Context<Self>) {
        let Pane::Subscriber { documents, .. } = &self.pane else {
            return;
        };
        let Some(schema) = self.schemas.get(&resource).cloned() else {
            self.message = Some((true, format!("the {resource} schema has not loaded")));
            return;
        };
        let document = documents.get(&resource).cloned();
        let s = Schemas::new(&schema);
        if self.editor.as_ref().is_none_or(|e| e.resource != resource) {
            self.expanded.clear();
        }
        self.confirm = None;
        let root = form::Node::build(&s, s.root(), document.as_ref(), false, window, cx);
        self.editor = Some(Editor {
            resource,
            exists: document.is_some(),
            schema,
            root,
            errors: Vec::new(),
        });
    }

    pub(crate) fn edit_form(
        &mut self,
        path: &[form::Step],
        edit: form::Edit,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(Editor { schema, root, .. }) = &mut self.editor {
            let s = Schemas::new(schema);
            if let Some(node) = root.at_mut(path) {
                node.apply(edit, &s, window, cx);
            }
        }
        cx.notify();
    }

    fn save_document(&mut self, cx: &mut Context<Self>) {
        let (Some(token), Pane::Subscriber { supi, .. }) = (self.token.clone(), &self.pane) else {
            return;
        };
        let supi = supi.clone();
        let Some(editor) = &mut self.editor else { return };
        let value = match editor.root.value("", cx) {
            Ok(v) => v.unwrap_or(Value::Null),
            Err(problem) => {
                editor.errors = vec![problem];
                cx.notify();
                return;
            }
        };
        let resource = editor.resource.clone();
        let path = format!("/subscribers/{supi}/{resource}");
        self.request("PUT", path, token, Some(value), cx, move |this, reply, cx| {
            if reply.ok() {
                this.message = Some((false, format!("saved {resource}")));
                if let Some(e) = &mut this.editor {
                    e.errors.clear();
                }
                this.open(supi, cx);
            } else {
                this.message = Some((true, reply.body["detail"].as_str().unwrap_or("not saved").to_string()));
                let prefix = format!("{resource}/");
                let errors = reply.body["invalidParams"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|p| {
                        let param = p["param"].as_str().unwrap_or_default();
                        // Rules across documents name the resource first.
                        let pointer = match param.strip_prefix(&prefix) {
                            Some(rest) => format!("/{rest}"),
                            None => param.to_string(),
                        };
                        (pointer, p["reason"].as_str().unwrap_or("invalid").to_string())
                    })
                    .collect();
                if let Some(e) = &mut this.editor {
                    e.errors = errors;
                }
            }
        });
    }

    fn remove_document(&mut self, cx: &mut Context<Self>) {
        let (Some(token), Pane::Subscriber { supi, .. }, Some(editor)) = (self.token.clone(), &self.pane, &self.editor)
        else {
            return;
        };
        let (supi, resource) = (supi.clone(), editor.resource.clone());
        let path = format!("/subscribers/{supi}/{resource}");
        self.request("DELETE", path, token, None, cx, move |this, reply, cx| {
            if reply.ok() {
                this.message = Some((false, format!("removed {resource}")));
                this.open(supi, cx);
            } else {
                this.message = Some((true, reply.problem()));
            }
        });
    }

    fn render_message(&self, cx: &Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        div().children(self.message.as_ref().map(|(error, text)| {
            div()
                .text_sm()
                .text_color(if *error { theme.danger } else { theme.muted_foreground })
                .child(text.clone())
        }))
    }

    fn render_sign_in(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        div().size_full().flex().items_center().justify_center().child(
            v_flex()
                .w(px(360.))
                .gap_3()
                .child(div().text_xl().child("corus console"))
                .child(Input::new(&self.token_input))
                .child(
                    Button::new("sign-in")
                        .primary()
                        .label("Sign in")
                        .loading(self.busy)
                        .on_click(cx.listener(|this, _, _, cx| this.sign_in(cx))),
                )
                .child(self.render_message(cx)),
        )
    }

    fn render_list(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let selected = match &self.pane {
            Pane::Subscriber { supi, .. } => Some(supi.clone()),
            _ => None,
        };
        v_flex()
            .w(px(280.))
            .h_full()
            .border_r_1()
            .border_color(theme.border)
            .child(
                h_flex()
                    .p_3()
                    .gap_2()
                    .justify_between()
                    .child(div().text_lg().child("Subscribers"))
                    .child(
                        Button::new("new")
                            .primary()
                            .label("New")
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.form = NewForm::new(window, cx);
                                this.pane = Pane::New;
                                this.message = None;
                                cx.notify();
                            })),
                    ),
            )
            .child(div().px_3().pb_2().child(Input::new(&self.search).small()))
            .child(
                v_flex()
                    .id("subscribers")
                    .flex_1()
                    .overflow_y_scroll()
                    .children(self.subscribers.iter().enumerate().map(|(i, supi)| {
                        let s = supi.clone();
                        div()
                            .id(("subscriber", i))
                            .px_3()
                            .py_1()
                            .font_family(theme.mono_font_family.clone())
                            .text_sm()
                            .when(selected.as_deref() == Some(supi.as_str()), |d| d.bg(theme.accent))
                            .hover(|d| d.bg(theme.secondary_hover))
                            .child(supi.clone())
                            .on_click(cx.listener(move |this, _, _, cx| this.open(s.clone(), cx)))
                    }))
                    .when(self.subscribers.is_empty(), |list| {
                        list.child(
                            div()
                                .px_3()
                                .py_1()
                                .text_sm()
                                .text_color(theme.muted_foreground)
                                .child("No subscribers"),
                        )
                    })
                    .when(self.next.is_some(), |list| {
                        list.child(
                            div().px_3().py_2().child(
                                Button::new("load-more")
                                    .ghost()
                                    .small()
                                    .label("Load more")
                                    .on_click(cx.listener(|this, _, _, cx| this.load_more(cx))),
                            ),
                        )
                    }),
            )
    }

    fn render_form(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let row = |label: &str, input: &Entity<InputState>| {
            v_flex()
                .gap_1()
                .child(div().text_sm().child(label.to_string()))
                .child(Input::new(input))
        };
        let f = &self.form;
        v_flex()
            .gap_3()
            .max_w(px(560.))
            .child(div().text_xl().child("New subscriber"))
            .child(row("SUPI", &f.supi))
            .child(row("K", &f.k))
            .child(row("OPc", &f.opc))
            .child(row("Slices (sst or sst:sd, comma-separated)", &f.slices))
            .child(row("DNNs (comma-separated; the first is the default)", &f.dnns))
            .child(row("UE-AMBR", &f.ue_ambr))
            .child(row("Session-AMBR", &f.session_ambr))
            .child(row(
                "Subscriber categories, for policy (comma-separated)",
                &f.categories,
            ))
            .child(row("MSISDN (for SMS; optional)", &f.msisdn))
            .child(
                h_flex().gap_2().child(
                    Button::new("create")
                        .primary()
                        .label("Create")
                        .loading(self.busy)
                        .on_click(cx.listener(|this, _, _, cx| this.create(cx))),
                ),
            )
    }

    fn render_subscriber(&self, supi: &str, documents: &Value, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let s = supi.to_string();
        let mut tabs = h_flex().gap_1().flex_wrap();
        for name in &self.resources {
            let selected = self.editor.as_ref().is_some_and(|e| e.resource == *name);
            let present = documents.get(name).is_some();
            let n = name.clone();
            let mut tab = Button::new(SharedString::from(format!("tab-{name}")))
                .small()
                .label(if present {
                    name.clone()
                } else {
                    format!("{name} (none)")
                })
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.want_editor = Some(n.clone());
                    this.message = None;
                    cx.notify();
                }));
            tab = if selected { tab.primary() } else { tab.ghost() };
            tabs = tabs.child(tab);
        }
        let mut header = h_flex().gap_3().items_center().child(
            div()
                .text_xl()
                .font_family(theme.mono_font_family.clone())
                .child(supi.to_string()),
        );
        if self.confirm == Some(Confirm::DeleteSubscriber(supi.to_string())) {
            header = header
                .child(
                    div()
                        .text_sm()
                        .text_color(theme.danger)
                        .child("Delete this subscriber and all of its data?"),
                )
                .child(
                    Button::new("delete-confirmed")
                        .danger()
                        .small()
                        .label("Delete")
                        .loading(self.busy)
                        .on_click(cx.listener(move |this, _, _, cx| this.delete(s.clone(), cx))),
                )
                .child(cancel_button(cx));
        } else {
            header = header.child(
                Button::new("delete")
                    .danger()
                    .small()
                    .label("Delete subscriber")
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.confirm = Some(Confirm::DeleteSubscriber(s.clone()));
                        cx.notify();
                    })),
            );
        }
        let mut pane = v_flex().gap_3().child(header).child(tabs);
        match &self.editor {
            None => {
                pane = pane.child(
                    div()
                        .text_color(theme.muted_foreground)
                        .child("Choose a document to edit."),
                );
            }
            Some(editor) => {
                let unplaced: Vec<String> = editor
                    .errors
                    .iter()
                    .map(|(p, why)| {
                        if p.is_empty() {
                            why.clone()
                        } else {
                            format!("{p}: {why}")
                        }
                    })
                    .collect();
                let mut actions = h_flex().gap_2().child(
                    Button::new("save")
                        .primary()
                        .small()
                        .label(if editor.exists { "Save" } else { "Create" })
                        .loading(self.busy)
                        .on_click(cx.listener(|this, _, _, cx| this.save_document(cx))),
                );
                if editor.exists && self.confirm == Some(Confirm::RemoveDocument) {
                    actions = actions
                        .child(
                            div()
                                .text_sm()
                                .text_color(theme.danger)
                                .child(format!("Remove {} from this subscriber?", editor.resource)),
                        )
                        .child(
                            Button::new("remove-confirmed")
                                .danger()
                                .small()
                                .label("Remove")
                                .loading(self.busy)
                                .on_click(cx.listener(|this, _, _, cx| this.remove_document(cx))),
                        )
                        .child(cancel_button(cx));
                } else if editor.exists {
                    actions = actions.child(
                        Button::new("remove-document")
                            .ghost()
                            .small()
                            .label("Remove document")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.confirm = Some(Confirm::RemoveDocument);
                                cx.notify();
                            })),
                    );
                }
                let ctx = form::Ctx {
                    schemas: Schemas::new(&editor.schema),
                    errors: &editor.errors,
                    expanded: &self.expanded,
                };
                pane = pane
                    .child(actions)
                    .children(
                        unplaced
                            .into_iter()
                            .map(|e| div().text_xs().text_color(theme.danger).child(e)),
                    )
                    .child(form::render(&editor.root, Vec::new(), String::new(), &ctx, cx));
            }
        }
        pane
    }
}

fn cancel_button(cx: &mut Context<ConsoleApp>) -> Button {
    Button::new("cancel")
        .ghost()
        .small()
        .label("Cancel")
        .on_click(cx.listener(|this, _, _, cx| {
            this.confirm = None;
            cx.notify();
        }))
}

impl Render for ConsoleApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if let Some(resource) = self.want_editor.take() {
            self.build_editor(resource, window, cx);
        }
        let theme = cx.theme().clone();
        let root = div()
            .size_full()
            .bg(theme.background)
            .text_color(theme.foreground)
            .font_family(theme.font_family.clone());
        if self.token.is_none() {
            return root.child(self.render_sign_in(cx)).into_any_element();
        }
        let pane = match &self.pane {
            Pane::Empty => div()
                .text_color(theme.muted_foreground)
                .child("Select a subscriber, or create one.")
                .into_any_element(),
            Pane::New => self.render_form(cx).into_any_element(),
            Pane::Subscriber { supi, documents } => {
                let (supi, documents) = (supi.clone(), documents.clone());
                self.render_subscriber(&supi, &documents, cx).into_any_element()
            }
        };
        root.child(
            h_flex().size_full().child(self.render_list(cx)).child(
                v_flex()
                    .id("pane")
                    .flex_1()
                    .h_full()
                    .p_4()
                    .gap_3()
                    .overflow_y_scroll()
                    .child(self.render_message(cx))
                    .child(pane),
            ),
        )
        .into_any_element()
    }
}
