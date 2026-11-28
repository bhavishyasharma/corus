//! corus operator console, in the browser.
//!
//! A gpui-kit application compiled to WebAssembly and served by
//! `corus-console` (`gui-dir`). It calls the console's `/api/v1` on the
//! page's own origin with the operator's bearer token, which it keeps in
//! memory only.
//!
//! This first version lists subscribers, shows a subscriber's documents
//! (the console never returns the keys), creates subscribers from
//! credentials and a service profile, and deletes them.

use std::borrow::Cow;
use std::cell::RefCell;
use std::sync::Arc;

use futures::AsyncReadExt;
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::theme::Theme;
use gpui_kit::component::{ActiveTheme, h_flex, v_flex};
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
        })
    }
}

enum Pane {
    Empty,
    Subscriber { supi: String, documents: Value },
    New,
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
}

impl ConsoleApp {
    fn new(origin: String, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let token_input = cx.new(|cx| InputState::new(window, cx).placeholder("Operator token").masked(true));
        ConsoleApp {
            api: format!("{}/api/v1", origin.trim_end_matches('/')),
            token: None,
            token_input,
            subscribers: Vec::new(),
            pane: Pane::Empty,
            form: NewForm::new(window, cx),
            busy: false,
            message: None,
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
                    this.token = Some(token);
                    this.message = None;
                    this.refresh(cx);
                } else if reply.status == 401 {
                    this.message = Some((true, "the token was not accepted".into()));
                } else {
                    this.message = Some((true, reply.problem()));
                }
            },
        );
    }

    fn refresh(&mut self, cx: &mut Context<Self>) {
        let Some(token) = self.token.clone() else { return };
        self.request(
            "GET",
            "/subscribers?limit=1000".into(),
            token,
            None,
            cx,
            |this, reply, _| {
                if reply.ok() {
                    this.subscribers = reply.body["subscribers"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|s| s.as_str().map(str::to_string))
                        .collect();
                } else {
                    this.message = Some((true, reply.problem()));
                }
            },
        );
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
                    this.pane = Pane::Subscriber {
                        supi,
                        documents: reply.body,
                    };
                    this.message = None;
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
                    this.refresh(cx);
                } else {
                    this.message = Some((true, reply.problem()));
                }
            },
        );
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
            .child(v_flex().id("subscribers").flex_1().overflow_y_scroll().children(
                self.subscribers.iter().enumerate().map(|(i, supi)| {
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
                }),
            ))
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
        let mono = cx.theme().mono_font_family.clone();
        let text = serde_json::to_string_pretty(documents).unwrap_or_default();
        let s = supi.to_string();
        v_flex()
            .gap_3()
            .child(
                h_flex()
                    .gap_3()
                    .child(div().text_xl().font_family(mono.clone()).child(supi.to_string()))
                    .child(
                        Button::new("delete")
                            .danger()
                            .label("Delete")
                            .loading(self.busy)
                            .on_click(cx.listener(move |this, _, _, cx| this.delete(s.clone(), cx))),
                    ),
            )
            .child(
                div()
                    .text_sm()
                    .text_color(cx.theme().muted_foreground)
                    .child("Keys are write-only and are not shown."),
            )
            .child(
                v_flex()
                    .font_family(mono)
                    .text_sm()
                    .children(text.lines().map(|l| div().child(l.replace(' ', "\u{00a0}")))),
            )
    }
}

impl Render for ConsoleApp {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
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
