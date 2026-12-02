//! Network Repository Function.
//!
//! `corus-nrf --config <bootstrap.toml>`: the NRF serves its provisioning
//! MnS and runs once its EM has created its `NrfFunction` (ADR 0006). Set
//! `RUST_LOG` to change logging (default `info`).

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    corus_mns::host::main(corus_nrf::managed::Nrf).await
}
