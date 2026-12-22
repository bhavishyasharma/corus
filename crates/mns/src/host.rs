//! Running an NF from its managed objects (ADR 0006 §4): the NF starts
//! with only its bootstrap, serves the provisioning MnS, and runs once its
//! EM has created its `ManagedElement` and function MOI. Its runtime
//! configuration is derived from those MOIs and nothing else.

use std::fmt::Debug;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, Weak};

use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::sync::oneshot;
use uuid::Uuid;

use crate::tree::{Ldn, Tree};
use crate::{ManagedNf, Mns, MnsConfig, MnsError, Store};

pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

/// A function MOI with its LDN.
type Located = (Ldn, Map<String, Value>);

/// An NF's bootstrap file: what it has before its EM configures it. In a
/// VNF package this comes from day-0 configuration; here from a TOML file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Bootstrap {
    pub mns: MnsConfig,
    /// The NRF's API root, provisioned into the NF (TS 23.003 §28.3.2.3.1
    /// allows this). Without it, the NF self-constructs the PLMN-level NRF
    /// FQDN from its PLMN.
    pub nrf_api_root: Option<String>,
    /// The NF's own deployment settings, which are not managed objects:
    /// e.g. where the UDR keeps subscriber data. In a VNF package these are
    /// internal to the VNF (ADR 0006 §6).
    #[serde(default)]
    pub deployment: toml::Table,
    /// How the NF listens on the addresses its managed objects give it.
    #[serde(default)]
    pub listen: Listen,
    /// The NF's certificates (ADR 0006 §3).
    #[serde(default)]
    pub tls: TlsFiles,
}

/// Where the NF's certificates are: delegation-mode certificate management
/// puts them in a Secret, which the chart mounts as files (ADR 0006 §3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct TlsFiles {
    /// The VNFCI certificate, for mutually authenticated TLS on the SBI
    /// (TS 33.501 §13.1.0). It names the NF Instance ID (TS 33.310
    /// §6.1.3c.3). Without it the SBI is cleartext (h2c).
    pub sbi: Option<corus_sbi::tls::TlsConfig>,
    /// The VNF OAM certificate, for mutually authenticated TLS on the
    /// provisioning MnS and its notifications (ADR 0006 §7; IFA026
    /// §5.2.4.1). Without it the MnS is cleartext.
    pub mns: Option<corus_sbi::tls::TlsConfig>,
    /// The MMTel AS's certificate on Ut, for HTTPS with UEs, which
    /// authenticate with AKMA rather than certificates (TS 33.535 Annex
    /// B.1.2). Without it Ut is cleartext.
    pub ut: Option<corus_sbi::tls::TlsConfig>,
}

impl TlsFiles {
    /// The certificates of interfaces other than the SBI and the MnS, by
    /// interface name.
    pub fn interfaces(&self) -> std::collections::BTreeMap<String, corus_sbi::tls::TlsConfig> {
        self.ut.iter().map(|c| ("ut".to_string(), c.clone())).collect()
    }
}

impl Bootstrap {
    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        Ok(toml::from_str(text)?)
    }

    /// The settings other than the MnS's own.
    pub fn settings(&self) -> Settings {
        Settings {
            nrf_api_root: self.nrf_api_root.clone(),
            deployment: self.deployment.clone(),
            listen: self.listen.clone(),
            nf_instance_id: None,
            tls: self.tls.interfaces(),
        }
    }
}

/// How an NF listens on the addresses of its managed objects (an `sAP`, an
/// `EP_N2`'s `localAddress`).
///
/// By default it listens on exactly those addresses. In a VNF's pod they are
/// its Services' addresses, which the EM learns from the VNF's external
/// connection points, not the pod's own: there the NF listens on all
/// addresses at the managed port, and still advertises the managed address
/// (`any`). The VNFD fixes each Service's port, so the managed objects
/// must use it (`ports`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Listen {
    /// Listen on all addresses instead of the managed ones.
    #[serde(default)]
    pub any: bool,
    /// The port of each interface (`sbi`, `n2`, …) as the VNFD declares it.
    #[serde(default)]
    pub ports: std::collections::BTreeMap<String, u16>,
    /// This worker's own address, where it is reached alone rather than
    /// through a Service (the AMF's TNL association per worker). In a pod,
    /// the pod's address: [`main`] takes it from `CORUS_WORKER_ADDRESS`.
    #[serde(default)]
    pub worker: Option<std::net::IpAddr>,
    /// This worker's own DNS name, which its SBI certificate covers where
    /// the address is not in it (one certificate for every worker, issued
    /// before their pods have addresses). In a pod, [`main`] makes it from
    /// the address and `CORUS_WORKER_DOMAIN`: `10-42-0-7.<domain>`, the
    /// cluster DNS's name for a headless Service's endpoint.
    #[serde(default)]
    pub worker_name: Option<String>,
}

/// What a hosted NF has besides its managed objects: its bootstrap without
/// the MnS's own settings.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    /// The NRF's API root, provisioned into the NF.
    pub nrf_api_root: Option<String>,
    /// The bootstrap's `[deployment]` table.
    pub deployment: toml::Table,
    pub listen: Listen,
    /// The NF Instance ID its certificate names (TS 33.310 §6.1.3c.3): the
    /// operator assigns the identity and the certificate proves it. Without
    /// one, the first worker to start the NF assigns it.
    pub nf_instance_id: Option<Uuid>,
    /// The certificates of interfaces other than the SBI and the MnS
    /// ([`TlsFiles::interfaces`]).
    pub tls: std::collections::BTreeMap<String, corus_sbi::tls::TlsConfig>,
}

/// What an NF's runtime configuration is derived from.
#[derive(Debug, Clone)]
pub struct Context<'a> {
    /// The function MOI, e.g. `AmfFunction`, and its LDN.
    pub function: &'a Map<String, Value>,
    pub ldn: &'a Ldn,
    /// The NF instance ID: assigned once, kept in the tree as the read-only
    /// `managedNFProfile.nfInstanceID` (TS 28.541).
    pub nf_instance_id: Uuid,
    /// The NRF's API root: provisioned into the NF, or self-constructed
    /// from the function's PLMN (TS 23.003 §28.3.2.3). `None` if neither.
    pub nrf_api_root: Option<String>,
    /// The bootstrap's `[deployment]` table.
    pub deployment: &'a toml::Table,
    /// How the NF listens on its managed addresses.
    pub listen: &'a Listen,
    /// The certificates of interfaces other than the SBI and the MnS, by
    /// interface name, from the bootstrap.
    pub tls: &'a std::collections::BTreeMap<String, corus_sbi::tls::TlsConfig>,
}

impl Context<'_> {
    /// Where to listen for `interface` (`sbi`, `n2`, …), whose managed
    /// address is `managed`; see [`Listen`]. `attribute` names the managed
    /// attribute for errors.
    pub fn listen(
        &self,
        interface: &str,
        attribute: &str,
        managed: std::net::SocketAddr,
    ) -> Result<std::net::SocketAddr, MnsError> {
        if let Some(&port) = self.listen.ports.get(interface)
            && managed.port() != port
        {
            return Err(MnsError::validation(format!(
                "{attribute}: the port must be {port}, the {interface} port this VNF's descriptor declares, not {}",
                managed.port()
            ))
            .with_bad("badAttributes", vec![attribute.to_string()]));
        }
        Ok(if self.listen.any {
            let any = match managed {
                std::net::SocketAddr::V4(_) => std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                std::net::SocketAddr::V6(_) => std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            };
            std::net::SocketAddr::new(any, managed.port())
        } else {
            managed
        })
    }

    /// The `[deployment]` table read as `T`.
    pub fn deployment<T: serde::de::DeserializeOwned>(&self) -> Result<T, MnsError> {
        toml::Value::Table(self.deployment.clone())
            .try_into()
            .map_err(|e| MnsError::limitation(format!("the bootstrap's [deployment]: {e}")))
    }
}

/// One kind of NF, run from its managed objects.
pub trait Function: Send + Sync + 'static {
    type Config: Debug + Clone + Send + Sync + 'static;
    /// The function's class, e.g. `AmfFunction` (TS 28.541).
    const CLASS: &'static str;
    /// The NF's short name, e.g. `amf`: its vendor data type is
    /// `corus-amf`.
    const NF: &'static str;
    /// Whether the NF registers with the NRF, so needs to find it.
    const USES_NRF: bool = true;

    /// The runtime configuration from the managed objects.
    fn derive(&self, ctx: &Context) -> Result<Self::Config, MnsError>;

    /// Run the NF until `stop` completes.
    fn run(&self, config: Self::Config, stop: BoxFuture<()>) -> BoxFuture<anyhow::Result<()>>;

    /// Run the NF until `stop` completes, as one of the workers on `store`
    /// ([`crate::peers`]). By default [`Function::run`]: the workers share
    /// nothing but the managed objects.
    fn run_on(&self, config: Self::Config, stop: BoxFuture<()>, store: Store) -> BoxFuture<anyhow::Result<()>> {
        let _ = store;
        self.run(config, stop)
    }

    /// Whether a running NF can take `new` without a restart. By default
    /// only an unchanged configuration is accepted.
    fn can_update(&self, running: &Self::Config, new: &Self::Config) -> Result<(), MnsError> {
        if format!("{running:?}") == format!("{new:?}") {
            Ok(())
        } else {
            Err(MnsError::not_allowed(format!(
                "this {} cannot take the change while running",
                Self::CLASS
            )))
        }
    }

    /// Apply `new` to the running NF; `can_update` accepted it.
    fn update(&self, _new: &Self::Config) {}
}

struct Running<C> {
    config: C,
    stop: oneshot::Sender<()>,
}

/// Hosts a [`Function`] behind its provisioning MnS.
pub struct Host<F: Function> {
    function: F,
    settings: Settings,
    /// Assigned at the first start; reported into the tree.
    nf_instance_id: Mutex<Option<Uuid>>,
    running: Mutex<Option<Running<F::Config>>>,
    mns: OnceLock<Weak<Mns>>,
    /// The NF's store, for what its workers share besides the tree.
    store: OnceLock<Store>,
}

impl<F: Function> std::fmt::Debug for Host<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Host").field("class", &F::CLASS).finish_non_exhaustive()
    }
}

/// The NRF's API root for a PLMN, self-constructed as TS 23.003
/// §28.3.2.3.2 specifies: `nrf.5gc.mnc<MNC>.mcc<MCC>.3gppnetwork.org`.
/// The three-digit MNC is zero-padded.
///
/// TS 23.003 §28.3.2.3.3 has the "https" scheme on its default port, 443:
/// so it is with the SBI's TLS identity installed. Without one (a lab or
/// test core in cleartext) it is "http" on port 80.
pub fn nrf_api_root(mcc: &str, mnc: &str) -> String {
    format!(
        "{}://nrf.5gc.mnc{mnc:0>3}.mcc{mcc}.3gppnetwork.org",
        corus_sbi::tls::scheme()
    )
}

/// The operator's authorization policy for an NF (TS 33.501 §13.3.0), in
/// its function's `managedNFProfile` (TS 28.541 `ManagedNFProfile`): the
/// NF's `allowedNfTypes`, and each service's in `nfServiceList`, by its
/// `serviceName`, with whether it requires OAuth 2.0 access tokens
/// (`oauth2Required`, TS 33.501 §13.4.1). Every type must be a TS 29.510
/// `NFType`; the services' allowed operations
/// (`allowedOperationsPerNfType`, `allowedOperationsPerNfInstance`) must
/// name their additional scopes ([`corus_sbi::scopes`]).
pub fn policy_of(function: &Map<String, Value>) -> Result<corus_sbi::authz::Policy, MnsError> {
    let bad = |why: String| {
        MnsError::validation(format!("managedNFProfile: {why}"))
            .with_bad("badAttributes", vec!["managedNFProfile".to_string()])
    };
    let types = |at: &str, v: &Value| -> Result<Vec<String>, MnsError> {
        let list = v
            .as_array()
            .ok_or_else(|| bad(format!("{at} must be a list of NF types")))?;
        list.iter()
            .map(|t| {
                let t = t.as_str().unwrap_or_default();
                serde_json::from_value::<corus_sbi_models::NnrfNfManagementNfTypeKnown>(json!(t))
                    .map(|_| t.to_string())
                    .map_err(|_| bad(format!("{at}: {t:?} is not an NF type")))
            })
            .collect()
    };
    let mut policy = corus_sbi::authz::Policy::default();
    let Some(profile) = crate::attributes(function).get("managedNFProfile") else {
        return Ok(policy);
    };
    if let Some(v) = profile.get("allowedNfTypes") {
        policy.nf = Some(types("allowedNfTypes", v)?);
    }
    for (key, service) in profile["nfServiceList"].as_object().into_iter().flatten() {
        let oauth2 = match service.get("oauth2Required") {
            None => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err(bad(format!("nfServiceList.{key}.oauth2Required must be true or false"))),
        };
        let allowed = service.get("allowedNfTypes");
        let operations = corus_sbi::scopes::OperationRules::from_service(service)
            .map_err(|e| bad(format!("nfServiceList.{key}: {e}")))?;
        if allowed.is_none() && !oauth2 && operations.is_none() {
            continue;
        }
        let name = service["serviceName"]
            .as_str()
            .ok_or_else(|| bad(format!("nfServiceList.{key} needs its serviceName")))?;
        if oauth2 {
            policy.oauth2.insert(name.to_string());
        }
        if let Some(operations) = operations {
            for (nf_type, scopes) in &operations.per_nf_type {
                types(
                    &format!("nfServiceList.{key}.allowedOperationsPerNfType"),
                    &json!([nf_type]),
                )?;
                if let Some(s) = scopes
                    .iter()
                    .find(|s| !corus_sbi::scopes::of_service(name).contains(s.as_str()))
                {
                    return Err(bad(format!("nfServiceList.{key}: {s:?} is not one of {name}'s scopes")));
                }
            }
            for scopes in operations.per_nf_instance.values() {
                if let Some(s) = scopes
                    .iter()
                    .find(|s| !corus_sbi::scopes::of_service(name).contains(s.as_str()))
                {
                    return Err(bad(format!("nfServiceList.{key}: {s:?} is not one of {name}'s scopes")));
                }
            }
            policy.operations.insert(name.to_string(), operations);
        }
        let Some(allowed) = allowed else {
            continue;
        };
        policy.services.insert(
            name.to_string(),
            types(&format!("nfServiceList.{key}.allowedNfTypes"), allowed)?,
        );
    }
    Ok(policy)
}

/// The PLMN of a function MOI: the first of `pLMNInfoList` (or
/// `plmnInfoList`, `plmnIdList`), else of `managedNFProfile.plmnList`.
pub fn plmn(function: &Map<String, Value>) -> Option<(String, String)> {
    let attrs = crate::attributes(function);
    let id = attrs
        .get("pLMNInfoList")
        .or_else(|| attrs.get("plmnInfoList"))
        .and_then(|l| l.get(0))
        .map(|p| &p["plmnId"])
        .or_else(|| attrs.get("plmnIdList").and_then(|l| l.get(0)))
        .or_else(|| attrs.get("managedNFProfile").and_then(|p| p["plmnList"].get(0)))?;
    Some((id["mcc"].as_str()?.to_string(), id["mnc"].as_str()?.to_string()))
}

impl<F: Function> Host<F> {
    pub fn new(function: F, settings: Settings) -> Self {
        Host {
            function,
            settings,
            nf_instance_id: Mutex::new(None),
            running: Mutex::new(None),
            mns: OnceLock::new(),
            store: OnceLock::new(),
        }
    }

    /// The function MOI, if the tree has one: exactly one `ManagedElement`
    /// with exactly one function of this class.
    fn locate(tree: &Tree) -> Result<Option<Located>, MnsError> {
        let found = crate::find(tree, F::CLASS);
        match found.as_slice() {
            [] => Ok(None),
            [(ldn, node)] if ldn.len() == 2 && ldn[0].class == "ManagedElement" => {
                Ok(Some((ldn.clone(), (*node).clone())))
            }
            [(ldn, _)] => Err(MnsError::tree_mismatch(format!(
                "{} must be contained by a ManagedElement, not at {}",
                F::CLASS,
                crate::tree::dn(ldn)
            ))),
            _ => Err(MnsError::tree_mismatch(format!(
                "this NF runs one {}, not {}",
                F::CLASS,
                found.len()
            ))),
        }
    }

    fn reported_id(function: &Map<String, Value>) -> Option<Uuid> {
        crate::attributes(function)
            .get("managedNFProfile")
            .and_then(|p| p["nfInstanceID"].as_str())
            .and_then(|s| s.parse().ok())
    }

    /// The certificate's, else the one in the tree, else a new one.
    fn nf_instance_id(&self, function: &Map<String, Value>) -> Uuid {
        let mut id = self.nf_instance_id.lock().expect("host lock");
        *id.get_or_insert_with(|| {
            self.settings
                .nf_instance_id
                .or_else(|| Self::reported_id(function))
                .unwrap_or_else(Uuid::new_v4)
        })
    }

    fn derive(&self, ldn: &Ldn, function: &Map<String, Value>) -> Result<F::Config, MnsError> {
        let nf_instance_id = self.nf_instance_id(function);
        if let Some(written) = Self::reported_id(function)
            && written != nf_instance_id
        {
            return Err(MnsError::not_allowed("managedNFProfile.nfInstanceID is read-only")
                .with_reason("ATTRIBUTE_NOT_WRITABLE")
                .with_bad("badAttributes", vec!["managedNFProfile".into()]));
        }
        // An NRF provisioned into the NF, else self-constructed from its
        // PLMN. Without either, the NF runs without an NRF.
        let nrf_api_root = match &self.settings.nrf_api_root {
            Some(root) => Some(root.clone()),
            None if F::USES_NRF => plmn(function).map(|(mcc, mnc)| nrf_api_root(&mcc, &mnc)),
            None => None,
        };
        self.function.derive(&Context {
            function,
            ldn,
            nf_instance_id,
            nrf_api_root,
            deployment: &self.settings.deployment,
            listen: &self.settings.listen,
            tls: &self.settings.tls,
        })
    }

    fn apply_policy(function: &Map<String, Value>) {
        match policy_of(function) {
            Ok(policy) => {
                if corus_sbi::authz::set_policy(policy.clone()) {
                    tracing::info!(?policy, "authorization policy");
                }
            }
            Err(e) => tracing::error!(error = %e, "the authorization policy cannot apply"),
        }
    }

    fn report_id(&self, ldn: Ldn) {
        let Some(mns) = self.mns.get().and_then(Weak::upgrade) else {
            return;
        };
        let id = *self.nf_instance_id.lock().expect("host lock");
        let Some(id) = id else { return };
        tokio::spawn(async move {
            let mut profile = mns
                .tree()
                .get(&ldn)
                .and_then(|f| crate::attributes(f).get("managedNFProfile").cloned())
                .unwrap_or_else(|| json!({}));
            if profile["nfInstanceID"] == id.to_string().as_str() {
                return;
            }
            profile["nfInstanceID"] = json!(id.to_string());
            let mut attrs = Map::new();
            attrs.insert("managedNFProfile".into(), profile);
            if let Err(e) = mns.report(&ldn, attrs).await {
                tracing::warn!(error = %e, "reporting the NF instance ID failed");
            }
        });
    }
}

impl<F: Function> ManagedNf for Host<F> {
    /// Assign the NF instance ID in the change that creates the function,
    /// so every worker of the NF runs as the same NF instance.
    fn prepare(&self, proposed: &mut Tree) {
        let Ok(Some((ldn, function))) = Self::locate(proposed) else {
            return;
        };
        if Self::reported_id(&function).is_some() {
            return;
        }
        let id = self.nf_instance_id(&function);
        let mut node = function;
        let attrs = node.entry("attributes").or_insert_with(|| json!({}));
        let mut profile = attrs.get("managedNFProfile").cloned().unwrap_or_else(|| json!({}));
        profile["nfInstanceID"] = json!(id.to_string());
        attrs["managedNFProfile"] = profile;
        let _ = proposed.put(&ldn, node);
    }

    fn check(&self, _current: &Tree, proposed: &Tree) -> Result<(), MnsError> {
        let Some((ldn, function)) = Self::locate(proposed)? else {
            return Ok(());
        };
        let config = self.derive(&ldn, &function)?;
        policy_of(&function)?;
        if let Some(running) = self.running.lock().expect("host lock").as_ref() {
            self.function.can_update(&running.config, &config)?;
        }
        Ok(())
    }

    fn apply(&self, tree: &Tree) {
        let located = match Self::locate(tree) {
            Ok(l) => l,
            Err(e) => {
                tracing::error!(error = %e, "the stored managed objects cannot run");
                return;
            }
        };
        let mut running = self.running.lock().expect("host lock");
        match (located, running.as_mut()) {
            (None, None) => {}
            (None, Some(_)) => {
                tracing::info!(class = F::CLASS, "function deleted: stopping");
                corus_sbi::authz::set_policy(Default::default());
                let r = running.take().expect("running");
                let _ = r.stop.send(());
            }
            (Some((ldn, function)), None) => match self.derive(&ldn, &function) {
                Ok(config) => {
                    Self::apply_policy(&function);
                    tracing::info!(class = F::CLASS, dn = %crate::tree::dn(&ldn), "configured: starting");
                    let (tx, rx) = oneshot::channel::<()>();
                    let stop: BoxFuture<()> = Box::pin(async move {
                        let _ = rx.await;
                    });
                    let store = self.store.get().cloned().unwrap_or_else(Store::memory);
                    let task = self.function.run_on(config.clone(), stop, store);
                    tokio::spawn(async move {
                        if let Err(e) = task.await {
                            tracing::error!(error = %format_args!("{e:#}"), "the NF stopped with an error");
                        }
                    });
                    *running = Some(Running { config, stop: tx });
                    drop(running);
                    self.report_id(ldn);
                }
                Err(e) => tracing::error!(error = %e, "the stored managed objects cannot run"),
            },
            (Some((ldn, function)), Some(r)) => {
                // The policy applies at once, whatever the NF takes live.
                Self::apply_policy(&function);
                if let Ok(config) = self.derive(&ldn, &function)
                    && format!("{:?}", r.config) != format!("{config:?}")
                {
                    self.function.update(&config);
                    r.config = config;
                }
            }
        }
    }
}

/// Run an NF from its bootstrap: serve its provisioning MnS and run the NF
/// whenever its managed objects say so, until `shutdown`.
pub async fn run<F, S>(function: F, bootstrap: Bootstrap, shutdown: S) -> anyhow::Result<()>
where
    F: Function,
    S: Future<Output = ()> + Send + 'static,
{
    // The store first: until it is open the NF serves nothing, and an
    // unbound MnS port tells probes so.
    let mut settings = bootstrap.settings();
    if let Some(files) = &bootstrap.tls.sbi {
        let tls = corus_sbi::tls::Tls::load(files.clone())?;
        settings.nf_instance_id = tls.nf_instance_id();
        tracing::info!(
            certificate = %files.certificate.display(),
            nf_instance_id = ?settings.nf_instance_id,
            "the SBI uses mutually authenticated TLS"
        );
        match corus_sbi::tls::install(tls) {
            Ok(()) => {}
            Err(_) if corus_sbi::tls::installed().map(|t| t.config()) == Some(files) => {}
            Err(_) => anyhow::bail!("this process already has another SBI certificate"),
        }
    }
    let key = bootstrap.mns.store_key.clone().unwrap_or_else(|| F::NF.to_string());
    let store = open_store(&bootstrap.mns.store, &key).await;
    let tls = bootstrap.tls.mns.clone().map(corus_sbi::tls::Tls::load).transpose()?;
    let reload = tls.as_ref().map(|tls| {
        tracing::info!(certificate = %tls.config().certificate.display(), "the MnS uses mutually authenticated TLS");
        tls.watch()
    });
    let listener = tokio::net::TcpListener::bind(bootstrap.mns.bind).await?;
    let result = serve(
        function,
        settings,
        store,
        listener,
        bootstrap.mns.uri.clone(),
        tls,
        shutdown,
    )
    .await;
    if let Some(reload) = reload {
        reload.abort();
    }
    result
}

/// The NF's store, waiting until it can be reached: in a VNF it is
/// another VNFC, which may start later or be restarting (ADR 0006 §6). The
/// NF serves nothing until then.
async fn open_store(config: &crate::StoreConfig, key: &str) -> Store {
    let mut delay = std::time::Duration::from_millis(500);
    loop {
        match Store::open(config, key).await {
            Ok(store) => return store,
            Err(e) => {
                tracing::warn!(error = %e, "the store cannot be reached; retrying");
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(std::time::Duration::from_secs(10));
            }
        }
    }
}

/// [`run`] on a bound listener with an open store. `uri` is the MnS root as
/// consumers reach it, for the `href` of notifications; by default the
/// listener's address. `tls` is the VNF OAM certificate, if the MnS has
/// one.
pub async fn serve<F, S>(
    function: F,
    settings: Settings,
    store: Store,
    listener: tokio::net::TcpListener,
    uri: Option<String>,
    tls: Option<corus_sbi::tls::Tls>,
    shutdown: S,
) -> anyhow::Result<()>
where
    F: Function,
    S: Future<Output = ()> + Send + 'static,
{
    let local = listener.local_addr()?;
    let scheme = if tls.is_some() { "https" } else { "http" };
    let uri = uri.unwrap_or_else(|| format!("{scheme}://{local}{}", crate::BASE_PATH));
    let host = Arc::new(Host::new(function, settings));
    let _ = host.store.set(store.clone());
    let mns = Mns::start(host.clone(), store, uri.trim_end_matches('/').to_string(), tls.clone()).await?;
    let _ = host.mns.set(Arc::downgrade(&mns));
    // A tree loaded from the store started the NF; report its ID too.
    if let Ok(Some((ldn, _))) = Host::<F>::locate(&mns.tree()) {
        host.report_id(ldn);
    }
    tracing::info!(class = F::CLASS, %local, "provisioning MnS ready");
    crate::serve(listener, mns.clone(), tls, shutdown).await?;
    // Other workers of this NF still serving keep its NRF registration.
    match mns.other_workers().await {
        Ok(0) => {}
        Ok(others) => {
            tracing::info!(others, "other workers of this NF serve on");
            corus_sbi::nrf::keep_registered_on_stop();
        }
        Err(e) => tracing::warn!(error = %e, "counting the NF's other workers failed"),
    }
    if let Some(r) = host.running.lock().expect("host lock").take() {
        let _ = r.stop.send(());
    }
    Ok(())
}

/// The socket address of a function's SBI: the service access point
/// (`sAP`) of its `ManagedNFService`s, which must all be the same (corus
/// serves all of an NF's services on one SAP). The host must be an IP
/// address.
pub fn sbi_sap(function: &Map<String, Value>) -> Result<std::net::SocketAddr, MnsError> {
    let mut saps = crate::children(function, "ManagedNFService")
        .into_iter()
        .map(|s| crate::attributes(s).get("sAP").cloned());
    let first = saps
        .next()
        .flatten()
        .ok_or_else(|| MnsError::validation("a ManagedNFService with a sAP is needed to serve the SBI"))?;
    if saps.any(|s| s.as_ref() != Some(&first)) {
        return Err(MnsError::not_allowed(
            "all ManagedNFService sAPs of this NF must be the same",
        ));
    }
    let host = first["host"].as_str().unwrap_or_default();
    let port = first["port"]
        .as_u64()
        .filter(|p| *p <= u16::MAX as u64)
        .ok_or_else(|| MnsError::validation("sAP.port is missing or out of range"))?;
    let ip: std::net::IpAddr = host
        .parse()
        .map_err(|_| MnsError::validation(format!("sAP.host {host:?} must be an IP address")))?;
    Ok(std::net::SocketAddr::new(ip, port as u16))
}

/// The `localAddress` of the endpoint MOI `class` (e.g. `EP_N2`) under a
/// function, if there is one.
pub fn endpoint(function: &Map<String, Value>, class: &str) -> Result<Option<std::net::SocketAddr>, MnsError> {
    let eps = crate::children(function, class);
    let Some(ep) = eps.first() else { return Ok(None) };
    let addr = &crate::attributes(ep)["localAddress"];
    let ip = addr["addressWithVlan"]["iPAddress"]
        .as_str()
        .and_then(|s| s.parse::<std::net::IpAddr>().ok())
        .ok_or_else(|| {
            MnsError::validation(format!(
                "{class}.localAddress.addressWithVlan.iPAddress must be an IP address"
            ))
        })?;
    let port = addr["port"].as_u64().filter(|p| *p <= u16::MAX as u64).unwrap_or(0) as u16;
    Ok(Some(std::net::SocketAddr::new(ip, port)))
}

/// Every endpoint MOI of `class`: its id, `localAddress` and
/// `remoteAddress`.
pub fn endpoints(
    function: &Map<String, Value>,
    class: &str,
) -> Result<Vec<(String, std::net::SocketAddr, Option<std::net::IpAddr>)>, MnsError> {
    crate::children(function, class)
        .into_iter()
        .map(|ep| {
            let id = ep.get("id").and_then(Value::as_str).unwrap_or_default().to_string();
            let attrs = crate::attributes(ep);
            let addr = &attrs["localAddress"];
            let ip = addr["addressWithVlan"]["iPAddress"]
                .as_str()
                .and_then(|s| s.parse::<std::net::IpAddr>().ok())
                .ok_or_else(|| {
                    MnsError::validation(format!(
                        "{class} {id}: localAddress.addressWithVlan.iPAddress must be an IP address"
                    ))
                })?;
            let port = addr["port"].as_u64().filter(|p| *p <= u16::MAX as u64).unwrap_or(0) as u16;
            let remote = attrs
                .get("remoteAddress")
                .map(|v| {
                    v.as_str().and_then(|s| s.parse().ok()).ok_or_else(|| {
                        MnsError::validation(format!("{class} {id}: remoteAddress must be an IP address"))
                    })
                })
                .transpose()?;
            Ok((id, std::net::SocketAddr::new(ip, port), remote))
        })
        .collect()
}

/// The `remoteAddress` of the endpoint MOI `class`, if there is one.
pub fn remote(function: &Map<String, Value>, class: &str) -> Result<Option<std::net::IpAddr>, MnsError> {
    let eps = crate::children(function, class);
    let Some(ep) = eps.first() else { return Ok(None) };
    crate::attributes(ep)
        .get("remoteAddress")
        .map(|v| {
            v.as_str()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| MnsError::validation(format!("{class}.remoteAddress must be an IP address")))
        })
        .transpose()
}

/// The `[nrf]` settings of a function: register at the NRF found from the
/// context, as this NF instance, reachable at `advertise` and by its
/// `sBIFqdn` (TS 28.541), which must be an FQDN, or the SCP by its
/// `address` if that is one; through `scp` if the NF is configured with a
/// serving SCP (TS 23.501 §6.3.16).
pub fn nrf_config(
    ctx: &Context,
    advertise: std::net::IpAddr,
    scp: Option<String>,
) -> Result<Option<corus_sbi::nrf::NrfConfig>, MnsError> {
    let attrs = crate::attributes(ctx.function);
    let sbi_fqdn = attrs.get("sBIFqdn").and_then(Value::as_str).filter(|f| !f.is_empty());
    if let Some(fqdn) = sbi_fqdn
        && !corus_sbi::nrf::is_fqdn(fqdn)
    {
        return Err(MnsError::validation(format!("sBIFqdn: {fqdn:?} is not an FQDN"))
            .with_bad("badAttributes", vec!["sBIFqdn".to_string()]));
    }
    // `ScpFunction.address`: an IP address or an FQDN (TS 28.541 Host).
    let fqdn = sbi_fqdn
        .or_else(|| {
            attrs
                .get("address")
                .and_then(Value::as_str)
                .filter(|a| corus_sbi::nrf::is_fqdn(a))
        })
        .map(str::to_string);
    let Some(api_root) = ctx.nrf_api_root.clone() else {
        return Ok(None);
    };
    Ok(Some(corus_sbi::nrf::NrfConfig {
        api_root,
        nf_instance_id: Some(ctx.nf_instance_id),
        advertise: Some(advertise),
        scp,
        fqdn,
    }))
}

/// An NF's `main`: `corus-<nf> --config <bootstrap.toml>`, logging per
/// `RUST_LOG` (default `info`), until Ctrl-C or SIGTERM.
pub async fn main<F: Function>(function: F) -> anyhow::Result<()> {
    use anyhow::Context as _;
    tracing_subscriber_init();
    let usage = || anyhow::anyhow!("usage: corus-{} --config <bootstrap.toml>", F::NF);
    let mut args = std::env::args_os().skip(1);
    let path: std::path::PathBuf = match (args.next(), args.next(), args.next()) {
        (Some(flag), Some(path), None) if flag == "--config" => path.into(),
        _ => return Err(usage()),
    };
    let text = std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let mut bootstrap = Bootstrap::from_toml(&text).with_context(|| format!("parsing {}", path.display()))?;
    if let Some(address) = std::env::var_os("CORUS_WORKER_ADDRESS") {
        let address = address.to_string_lossy();
        bootstrap.listen.worker = Some(
            address
                .parse()
                .with_context(|| format!("CORUS_WORKER_ADDRESS: not an IP address: {address}"))?,
        );
    }
    if let (Some(address), Ok(domain)) = (bootstrap.listen.worker, std::env::var("CORUS_WORKER_DOMAIN"))
        && !domain.is_empty()
    {
        bootstrap.listen.worker_name = Some(worker_name(address, &domain));
    }
    // The NRF's notifications for this worker's subscriptions come to it
    // (corus_sbi::nfstatus): by its name (which the shared certificate
    // covers), else in cleartext its address, at the VNFD's SBI port; else
    // to the NF's apiRoot.
    if let (Some(address), Some(port)) = (bootstrap.listen.worker, bootstrap.listen.ports.get("sbi")) {
        corus_sbi::nfstatus::set_worker(
            bootstrap.listen.worker_name.as_deref(),
            std::net::SocketAddr::new(address, *port),
        );
    }
    run(function, bootstrap, shutdown_signal()).await
}

/// A worker's name in `domain`, from its address: `10-42-0-7.<domain>`
/// (`fd00--7.<domain>` for IPv6).
pub fn worker_name(address: std::net::IpAddr, domain: &str) -> String {
    let label = address.to_string().replace(['.', ':'], "-");
    format!("{label}.{domain}")
}

fn tracing_subscriber_init() {
    use tracing_subscriber::EnvFilter;
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();
}

/// Complete on Ctrl-C or SIGTERM.
pub async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = term => {}
    }
    tracing::info!("shutting down");
}

/// Check a `ManagedElement` (as an EM would PUT it) against the NRM and
/// derive `F`'s configuration from it, as the NF would: for tests of
/// seeds and mappings.
pub fn derive_seed<F: Function>(function: F, me: &Value, deployment: &toml::Table) -> Result<F::Config, MnsError> {
    derive_seed_with(
        function,
        me,
        Settings {
            deployment: deployment.clone(),
            ..Settings::default()
        },
    )
}

/// [`derive_seed`] with all of an NF's [`Settings`].
pub fn derive_seed_with<F: Function>(function: F, me: &Value, settings: Settings) -> Result<F::Config, MnsError> {
    let id = me["id"]
        .as_str()
        .ok_or_else(|| MnsError::validation("the ManagedElement needs an id"))?;
    let mut tree = Tree::default();
    let ldn = vec![crate::tree::Rdn {
        class: "ManagedElement".into(),
        id: id.into(),
    }];
    let node = crate::tree::normalize(me).map_err(MnsError::validation)?;
    tree.put(&ldn, node)
        .map_err(|_| MnsError::validation("bad ManagedElement"))?;
    for (ldn, node) in tree.walk() {
        let class = &ldn.last().expect("walked MOIs have an LDN").class;
        crate::validate::check_class(class, &Value::Object(node.clone()))
            .map_err(|e| MnsError::validation(format!("{}: {e}", crate::tree::dn(&ldn))))?;
    }
    let host = Host::new(function, settings);
    let (ldn, node) = Host::<F>::locate(&tree)?.ok_or_else(|| MnsError::validation(format!("no {}", F::CLASS)))?;
    host.derive(&ldn, &node)
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_worker_is_named_by_its_address() {
        assert_eq!(
            super::worker_name("10.42.0.7".parse().unwrap(), "corus-amf-workers.vnf-amf.svc"),
            "10-42-0-7.corus-amf-workers.vnf-amf.svc"
        );
        assert_eq!(super::worker_name("fd00::7".parse().unwrap(), "w.svc"), "fd00--7.w.svc");
    }

    #[test]
    fn the_fqdn_is_the_sbi_fqdn_or_the_scps_address() {
        let config = |attributes: serde_json::Value| {
            let function = serde_json::json!({ "id": "1", "attributes": attributes });
            let function = function.as_object().unwrap();
            let listen = super::Listen::default();
            let ctx = super::Context {
                function,
                ldn: &Vec::new(),
                nf_instance_id: uuid::Uuid::new_v4(),
                nrf_api_root: Some("https://nrf.example.org".into()),
                deployment: &toml::Table::new(),
                listen: &listen,
                tls: &Default::default(),
            };
            super::nrf_config(&ctx, "10.0.0.7".parse().unwrap(), None)
        };
        let fqdn = |attributes| config(attributes).unwrap().unwrap().fqdn;
        assert_eq!(
            fqdn(serde_json::json!({ "sBIFqdn": "udm.5gc.mnc001.mcc001.3gppnetwork.org" })).as_deref(),
            Some("udm.5gc.mnc001.mcc001.3gppnetwork.org")
        );
        assert_eq!(
            fqdn(serde_json::json!({ "address": "scp.5gc.mnc001.mcc001.3gppnetwork.org" })).as_deref(),
            Some("scp.5gc.mnc001.mcc001.3gppnetwork.org")
        );
        assert_eq!(fqdn(serde_json::json!({ "address": "10.0.0.9" })), None);
        assert_eq!(fqdn(serde_json::json!({})), None);
        let refused = config(serde_json::json!({ "sBIFqdn": "udm" })).unwrap_err();
        assert!(refused.to_string().contains("sBIFqdn"), "{refused}");
    }

    #[test]
    fn the_policy_is_the_managed_nf_profiles() {
        let policy = |profile: serde_json::Value| {
            let function = serde_json::json!({ "id": "1", "attributes": { "managedNFProfile": profile } });
            super::policy_of(function.as_object().unwrap())
        };
        let p = policy(serde_json::json!({
            "allowedNfTypes": ["AMF", "SMF"],
            "nfServiceList": {
                "ueau": { "serviceInstanceId": "ueau", "serviceName": "nudm-ueau", "allowedNfTypes": ["AUSF"] },
                "sdm": { "serviceInstanceId": "sdm", "serviceName": "nudm-sdm", "oauth2Required": true },
            },
        }))
        .unwrap();
        assert_eq!(p.oauth2.iter().collect::<Vec<_>>(), ["nudm-sdm"]);
        assert_eq!(p.nf, Some(vec!["AMF".to_string(), "SMF".to_string()]));
        assert_eq!(p.services.len(), 1);
        assert_eq!(p.services["nudm-ueau"], ["AUSF"]);
        assert_eq!(
            policy(serde_json::json!({ "nfInstanceID": "x" })).unwrap(),
            Default::default()
        );
        let refused = policy(serde_json::json!({ "allowedNfTypes": ["AMFF"] })).unwrap_err();
        assert!(refused.to_string().contains("AMFF"), "{refused}");
        assert!(policy(serde_json::json!({ "nfServiceList": { "x": { "allowedNfTypes": ["AMF"] } } })).is_err());
        // Allowed operations: scopes of the service's, for NF types.
        let p = policy(serde_json::json!({ "nfServiceList": { "comm": {
            "serviceName": "namf-comm",
            "allowedOperationsPerNfType": { "SMF": ["namf-comm:n1-n2-messages"] },
        } } }))
        .unwrap();
        assert_eq!(p.operations["namf-comm"].allowed("SMF", uuid::Uuid::nil()).len(), 1);
        for wrong in [
            serde_json::json!({ "SMF": ["nudm-sdm:x:read"] }),
            serde_json::json!({ "SMFF": ["namf-comm:n1-n2-messages"] }),
            serde_json::json!(["namf-comm:n1-n2-messages"]),
        ] {
            let refused = policy(serde_json::json!({ "nfServiceList": { "comm": {
                "serviceName": "namf-comm", "allowedOperationsPerNfType": wrong,
            } } }));
            assert!(refused.is_err(), "{refused:?}");
        }
    }
}
