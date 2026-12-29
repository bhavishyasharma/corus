//! The Interrogating-CSCF (TS 23.228 §4.6.3, TS 24.229 §5.3).
//!
//! The home network's SIP entry point. It keeps no state about users: it
//! asks the HSS (TS 29.562, no Cx) which S-CSCF serves one, and routes
//! there.
//! - REGISTER: Authorize (`Nhss_imsUECM`) says whether an S-CSCF is
//!   assigned; if not, what to choose one by ([`select`]). An S-CSCF
//!   that does not answer a first registration is replaced by the next
//!   (§5.3.1.3).
//! - Requests to a user (terminating): the S-CSCF from the location data
//!   (`Nhss_imsSDM`); for a user with none, one chosen to serve its
//!   unregistered services (§5.3.2.1). A tel URI the HSS does not know
//!   goes to the BGCF, if one is configured, with the Request-URI
//!   unchanged (§5.3.2.1: the HSS is the translation that failed).

pub mod config;
pub mod managed;
pub mod select;

use std::future::Future;
use std::sync::Arc;

use anyhow::Context;
use corus_cscf::hss::{HssClient, HssError};
use corus_cscf::proxy::overloaded;
use corus_cscf::{ForwardOptions, Locator, Proxy, ProxyConfig, Target, public_identity, reply};
use corus_sbi::client::SbiClient;
use corus_sbi::nrf::NrfClient;
use corus_sip::auth::Auth;
use corus_sip::ims::{VisitedNetwork, expires};
use corus_sip::{Contacts, Endpoint, Inbound, Method, NameAddr, Request, Response, ServerHandle, Uri};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use uuid::Uuid;

pub use config::Config;

#[derive(Debug)]
pub struct Icscf {
    pub config: Config,
    pub proxy: Proxy,
    pub hss: HssClient,
    /// The Route to the BGCF, if configured.
    pub bgcf: Option<NameAddr>,
}

/// The final responses from an S-CSCF after which another is tried: it
/// did not answer, or could not serve.
fn try_another(response: &Response, _answered: bool) -> bool {
    matches!(response.status, 408 | 500 | 503 | 504)
}

impl Icscf {
    /// Whether a URI is a home domain (a REGISTER's Request-URI).
    fn serves_domain(&self, uri: &Uri) -> bool {
        let Uri::Sip(u) = uri else {
            return false;
        };
        u.user.is_none() && self.home(&u.host.to_string())
    }

    fn home(&self, host: &str) -> bool {
        self.config.domains.is_empty() || self.config.domains.iter().any(|d| d.eq_ignore_ascii_case(host))
    }

    /// Whether a Request-URI names a user of the home network.
    fn names_user(&self, uri: &Uri) -> bool {
        match uri {
            Uri::Tel(_) => true,
            Uri::Sip(u) => u.user.is_some() && self.home(&u.host.to_string()),
            Uri::Other(_) => false,
        }
    }

    async fn request(self: Arc<Self>, server: ServerHandle) {
        let Some(_admission) = self.proxy.admit() else {
            server.respond(overloaded(server.request()));
            return;
        };
        if server.request().method == Method::Cancel {
            self.proxy.cancel(server);
            return;
        }
        let mut request = server.request().clone();
        if let Err(r) = self.proxy.validate(&request) {
            server.respond(r);
            return;
        }
        if self.proxy.preprocess_route(&mut request).is_err() {
            server.respond(reply(&request, 400, "Bad Request"));
            return;
        }
        // Routed through: on to the next Route.
        if request.headers.contains("Route") {
            self.proxy
                .forward(server, request, vec![Target::as_is()], &ForwardOptions::default())
                .await;
            return;
        }
        match request.method {
            Method::Register if self.serves_domain(&request.uri) => self.register(server, request).await,
            Method::Register => server.respond(reply(&request, 403, "Forbidden")),
            _ if self.names_user(&request.uri) => self.terminating(server, request).await,
            Method::Options if self.proxy.is_me(&request.uri) => server.respond(reply(&request, 200, "OK")),
            _ => server.respond(reply(&request, 404, "Not Found")),
        }
    }

    /// A REGISTER (TS 24.229 §5.3.1).
    async fn register(&self, server: ServerHandle, request: Request) {
        let Ok(to) = request.to() else {
            server.respond(reply(&request, 400, "Bad Request"));
            return;
        };
        let impu = public_identity(&to.uri);
        let impi = request
            .headers
            .get("Authorization")
            .and_then(|a| Auth::parse(a).ok())
            .and_then(|a| a.username().map(str::to_owned));
        let mut body = json!({
            "authorizationType": if deregistration(&request) { "DEREGISTRATION" } else { "REGISTRATION" },
        });
        if let Some(impi) = &impi {
            body["impi"] = json!(impi);
        }
        if let Some(visited) = VisitedNetwork::from_headers(&request.headers)
            .ok()
            .and_then(|v| v.into_iter().next())
        {
            body["visitedNetworkIdentifier"] = json!(visited.name);
        }
        let answer = match self.hss.post("nhss-ims-uecm", &impu, "authorize", &body).await {
            Ok(a) => a,
            Err(e) => {
                server.respond(refused(&request, &impu, &e, 403));
                return;
            }
        };
        let candidates = match answer["authorizationResult"].as_str() {
            Some("SUBSEQUENT_REGISTRATION") => answer["cscfServerName"]
                .as_str()
                .map(|n| vec![n.to_owned()])
                .unwrap_or_default(),
            _ => select::candidates(&answer["scscfSelectionAssistanceInfo"], &self.config.scscfs),
        };
        tracing::debug!(%impu, ?candidates, result = ?answer["authorizationResult"], "S-CSCF for registration");
        self.to_scscf(server, request, candidates).await;
    }

    /// A request to a user (TS 24.229 §5.3.2.1).
    async fn terminating(&self, server: ServerHandle, request: Request) {
        let impu = public_identity(&request.uri);
        let location = self
            .hss
            .get("nhss-ims-sdm", &impu, "ims-data/location-data/server-name")
            .await;
        if let Err(HssError::Refused(cause)) = &location
            && cause == "USER_NOT_FOUND"
            && matches!(request.uri, Uri::Tel(_))
            && let Some(bgcf) = &self.bgcf
        {
            tracing::info!(%impu, method = %request.method, "not a user here: to the BGCF");
            let target = Target::as_is().via_routes(vec![bgcf.clone()]);
            self.proxy
                .forward(server, request, vec![target], &ForwardOptions::default())
                .await;
            return;
        }
        let candidates = match location {
            Ok(location) => location["scscfName"]
                .as_str()
                .map(|n| vec![n.to_owned()])
                .unwrap_or_default(),
            // No S-CSCF assigned: choose one for the unregistered services.
            Err(HssError::Refused(cause)) if cause == "DATA_NOT_FOUND" => match self
                .hss
                .get(
                    "nhss-ims-sdm",
                    &impu,
                    "ims-data/location-data/scscf-selection-assistance-info",
                )
                .await
            {
                Ok(info) => select::candidates(&info, &self.config.scscfs),
                Err(HssError::Refused(_)) => select::candidates(&Value::Null, &self.config.scscfs),
                Err(e) => {
                    server.respond(refused(&request, &impu, &e, 404));
                    return;
                }
            },
            Err(e) => {
                server.respond(refused(&request, &impu, &e, 404));
                return;
            }
        };
        tracing::debug!(%impu, ?candidates, method = %request.method, "S-CSCF for terminating request");
        self.to_scscf(server, request, candidates).await;
    }

    /// Forwards to the first S-CSCF that answers. An INVITE goes to the
    /// first only: its provisional responses go upstream as they come.
    async fn to_scscf(&self, mut server: ServerHandle, request: Request, candidates: Vec<String>) {
        let routes: Vec<NameAddr> = candidates.iter().filter_map(|n| scscf_route(n)).collect();
        if routes.is_empty() {
            server.respond(reply(&request, 480, "Temporarily Unavailable"));
            return;
        }
        let last = if request.method == Method::Invite {
            0
        } else {
            routes.len() - 1
        };
        for (i, route) in routes.into_iter().enumerate().take(last + 1) {
            let target = Target::as_is().via_routes(vec![route]);
            let retry = if i < last { try_another } else { |_: &Response, _| false };
            match self
                .proxy
                .forward_or_return(server, request.clone(), vec![target], &ForwardOptions::default(), retry)
                .await
            {
                Ok(_) => return,
                Err(returned) => {
                    tracing::info!(
                        scscf = candidates[i],
                        status = returned.response.status,
                        "S-CSCF failed; trying the next"
                    );
                    server = returned.server;
                }
            }
        }
    }
}

/// Whether a REGISTER removes every binding it names (Expires 0).
fn deregistration(request: &Request) -> bool {
    let default = expires(&request.headers).ok().flatten();
    match request.contacts() {
        Ok(Some(Contacts::Wildcard)) => true,
        Ok(Some(Contacts::List(list))) if !list.is_empty() => list.iter().all(|c| {
            c.params
                .value("expires")
                .and_then(|e| e.trim().parse::<u64>().ok())
                .or(default.map(u64::from))
                == Some(0)
        }),
        _ => false,
    }
}

/// The Route to an S-CSCF (or the BGCF) by its name.
fn scscf_route(name: &str) -> Option<NameAddr> {
    match Uri::parse(name).ok()? {
        Uri::Sip(mut u) => {
            u.params.set("lr", None);
            Some(NameAddr::new(Uri::Sip(u)))
        }
        _ => None,
    }
}

/// The answer to an HSS failure: `refused` (403 for a REGISTER, 404 for
/// a request to a user) when the HSS refuses, 480 when it cannot be
/// reached (TS 24.229 §5.3.1.2, §5.3.2.1).
fn refused(request: &Request, impu: &str, error: &HssError, refused: u16) -> Response {
    match error {
        HssError::Refused(cause) => {
            tracing::info!(%impu, %cause, method = %request.method, "refused by the HSS");
            let reason = if refused == 403 { "Forbidden" } else { "Not Found" };
            reply(request, refused, reason)
        }
        HssError::Unavailable(e) => {
            tracing::warn!(%impu, error = %e, "HSS unavailable");
            reply(request, 480, "Temporarily Unavailable")
        }
    }
}

/// Binds the SIP endpoint and serves until `shutdown` completes.
pub async fn run<F>(config: Config, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let (endpoint, inbound) = Endpoint::bind(corus_sip::Config::new(config.sip.bind))
        .await
        .with_context(|| format!("binding SIP on {}", config.sip.bind))?;
    serve(endpoint, inbound, config, shutdown).await
}

/// Serves on a bound SIP endpoint until `shutdown` completes, registering
/// with the NRF (if configured) meanwhile.
pub async fn serve<F>(
    endpoint: Endpoint,
    mut inbound: mpsc::Receiver<Inbound>,
    config: Config,
    shutdown: F,
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let Uri::Sip(uri) = Uri::parse(&config.name).context("the I-CSCF name must be a SIP URI")? else {
        anyhow::bail!("the I-CSCF name must be a sip: URI");
    };
    let sip = endpoint
        .local_addr(corus_sip::Transport::Udp)
        .context("no UDP address")?;
    let mut proxy_config = ProxyConfig::new(uri);
    proxy_config.aliases = config.sip.aliases.clone();
    let locator = Arc::new(Locator::new(config.sip.hosts.clone()));
    let proxy = Proxy::new(endpoint, locator, proxy_config);

    let client = SbiClient::for_nf("ICSCF", config.nrf.as_ref())?;
    let nf_instance_id = config
        .nrf
        .as_ref()
        .and_then(|n| n.nf_instance_id)
        .unwrap_or_else(Uuid::new_v4);
    let nrf = config.nrf.as_ref().map(|n| NrfClient::new(client.clone(), &n.api_root));
    let registration = config.nrf.as_ref().zip(nrf.clone()).map(|(nrf_config, nrf)| {
        let profile = corus_cscf::nrf::profile(nf_instance_id, corus_cscf::nrf::ICSCF, nrf_config, sip, &[]);
        corus_cscf::nrf::register(nrf, profile)
    });
    let bgcf = config
        .bgcf
        .as_deref()
        .map(|n| scscf_route(n).with_context(|| format!("the BGCF {n}: not a SIP URI")))
        .transpose()?;
    let icscf = Arc::new(Icscf {
        hss: HssClient::new(client, nrf, config.hss.api_root.clone(), "ICSCF"),
        bgcf,
        config,
        proxy,
    });

    let tu = icscf.clone();
    let sip_task = tokio::spawn(async move {
        while let Some(item) = inbound.recv().await {
            let i = tu.clone();
            tokio::spawn(async move {
                match item {
                    Inbound::Request(server) => i.request(server).await,
                    Inbound::Ack(ack, _) => {
                        if let Err(e) = i.proxy.forward_ack(ack).await {
                            tracing::debug!(error = %e, "ACK not forwarded");
                        }
                    }
                    Inbound::Response(r, _) => {
                        if let Err(e) = i.proxy.forward_response(r).await {
                            tracing::debug!(error = %e, "response not forwarded");
                        }
                    }
                }
            });
        }
    });
    tracing::info!(%sip, name = icscf.config.name, %nf_instance_id, "I-CSCF serving");
    shutdown.await;
    sip_task.abort();
    if let Some(registration) = registration {
        registration.stop().await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn register(contact: &str, extra: &str) -> Request {
        let text = format!(
            "REGISTER sip:ims.example SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bKx\r\n\
             From: <sip:a@ims.example>;tag=1\r\nTo: <sip:a@ims.example>\r\nCall-ID: c\r\n\
             CSeq: 1 REGISTER\r\nContact: {contact}\r\n{extra}Content-Length: 0\r\n\r\n"
        );
        match corus_sip::Message::parse_datagram(text.as_bytes()).unwrap() {
            corus_sip::Message::Request(r) => r,
            _ => unreachable!(),
        }
    }

    #[test]
    fn deregistrations() {
        assert!(deregistration(&register("*", "Expires: 0\r\n")));
        assert!(deregistration(&register("<sip:a@192.0.2.1>;expires=0", "")));
        assert!(deregistration(&register("<sip:a@192.0.2.1>", "Expires: 0\r\n")));
        assert!(!deregistration(&register(
            "<sip:a@192.0.2.1>;expires=600",
            "Expires: 0\r\n"
        )));
        assert!(!deregistration(&register("<sip:a@192.0.2.1>", "")));
        assert_eq!(
            scscf_route("sip:scscf.ims.example:6060").unwrap().to_string(),
            "<sip:scscf.ims.example:6060;lr>"
        );
    }
}
