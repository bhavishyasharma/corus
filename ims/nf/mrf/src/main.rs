//! Multimedia Resource Function: announcements and conferences for the
//! IMS.
//!
//! `corus-mrf --config <bootstrap.toml>`: serves its provisioning MnS and
//! runs once its EM has created its managed objects (ADR 0006). Set
//! `RUST_LOG` to change logging (default `info`).

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    corus_mns::host::main(corus_mrf::managed::Mrf).await
}
