//! N2 over SCTP (TS 38.412): one association per gNB, NGAP with payload
//! protocol identifier 60. Linux only.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context;
use oxirush_sctp::{
    ConnectedSocket, NotificationOrData, SackInfo, SendOptions, Socket, SocketOptions, SocketToAssociation,
};
use tokio::sync::{mpsc, watch};

use crate::{Association, N2Out};

/// The SCTP payload protocol identifier of NGAP (TS 38.412 §7).
pub const NGAP_PPID: u32 = 60;

/// Send at once and acknowledge at once. NGAP is request and response
/// with little in flight: with Nagle-like bundling and delayed SACKs, a
/// gNB's second message in a row (such as the uplink NAS after an INITIAL
/// CONTEXT SETUP RESPONSE) waits for the AMF's SACK of the first, some
/// 200 ms (`net.sctp.sack_timeout`).
fn prompt(options: SocketOptions<'_>, what: &str) {
    if let Err(e) = options.set_nodelay(true) {
        tracing::warn!(error = %e, what, "setting SCTP_NODELAY failed");
    }
    let sack = SackInfo {
        frequency: 1,
        ..Default::default()
    };
    if let Err(e) = options.set_sack_info(sack) {
        tracing::warn!(error = %e, what, "turning delayed SACK off failed");
    }
}

/// Listen on `addr` and yield an [`Association`] for each gNB that connects.
/// Returns the address bound (useful with port 0) and the associations.
pub async fn listen(addr: SocketAddr) -> anyhow::Result<(SocketAddr, mpsc::Receiver<Association>)> {
    // Its sender dropped: never closed.
    listen_until(addr, watch::channel(false).1).await
}

/// How long a gNB has to close its side of an association that the AMF
/// closes.
pub const CLOSE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(3);

/// [`listen`], closing every association, and accepting no more, once
/// `close` turns true: the AMF stops, and its gNBs select another AMF of
/// its set for its UEs (TS 23.501 §5.21.2.2.1). Every receiver of `close`
/// is dropped once all of them have closed, which `close`'s sender can
/// wait for ([`watch::Sender::closed`]).
pub async fn listen_until(
    addr: SocketAddr,
    close: watch::Receiver<bool>,
) -> anyhow::Result<(SocketAddr, mpsc::Receiver<Association>)> {
    let socket = if addr.is_ipv4() {
        Socket::new_v4(SocketToAssociation::OneToOne)
    } else {
        Socket::new_v6(SocketToAssociation::OneToOne)
    }
    .context("creating an SCTP socket (is the sctp kernel module loaded?)")?;
    prompt(socket.options(), "listener");
    socket.bind(addr).with_context(|| format!("binding SCTP {addr}"))?;
    let listener = socket.listen(16).context("listening on SCTP")?;
    let local = listener.local_addr()?;
    let (tx, rx) = mpsc::channel(16);
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                accepted = listener.accept() => accepted,
                () = closed(close.clone()) => break,
            };
            match accepted {
                Ok((connection, peer)) => {
                    prompt(connection.options(), "association");
                    tokio::spawn(association(Arc::new(connection), peer, tx.clone(), close.clone()));
                }
                Err(e) => {
                    tracing::warn!(error = %e, "accepting an SCTP association failed");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }
        }
    });
    Ok((local, rx))
}

/// Complete once `close` turns true; never if its sender is gone first.
async fn closed(mut close: watch::Receiver<bool>) {
    if close.wait_for(|close| *close).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Bridge one SCTP association and its [`Association`] channels, until
/// either end closes it.
async fn association(
    connection: Arc<ConnectedSocket>,
    peer: SocketAddr,
    associations: mpsc::Sender<Association>,
    close: watch::Receiver<bool>,
) {
    let (in_tx, in_rx) = mpsc::channel(64);
    let (out_tx, mut out_rx) = mpsc::channel::<N2Out>(64);
    let assoc = Association {
        peer: peer.to_string(),
        rx: in_rx,
        tx: out_tx,
    };
    if associations.send(assoc).await.is_err() {
        return;
    }

    // Held until the association has closed.
    let _open = close.clone();
    let writer = {
        let connection = connection.clone();
        tokio::spawn(async move {
            while let Some(out) = out_rx.recv().await {
                let options = SendOptions::new().stream(out.stream).ppid(NGAP_PPID);
                if let Err(e) = connection.send(&out.pdu, options).await {
                    tracing::warn!(%peer, error = %e, "SCTP send failed");
                    break;
                }
            }
        })
    };

    let mut closing = std::pin::pin!(closed(close));
    let mut stopping = false;
    loop {
        let received = tokio::select! {
            received = connection.recv() => received,
            () = &mut closing => {
                tracing::info!(%peer, "closing the N2 association: the AMF stops");
                stopping = true;
                break;
            }
        };
        match received {
            Ok(Some(NotificationOrData::Data(data))) => {
                if data.ppid != NGAP_PPID {
                    tracing::debug!(%peer, ppid = data.ppid, "non-NGAP payload ignored");
                    continue;
                }
                if in_tx.send(data.payload).await.is_err() {
                    break;
                }
            }
            Ok(Some(NotificationOrData::Notification(notification))) => {
                tracing::debug!(%peer, ?notification, "SCTP notification");
            }
            Ok(None) => break,
            Err(e) => {
                tracing::warn!(%peer, error = %e, "SCTP receive failed");
                break;
            }
        }
    }
    writer.abort();
    if !stopping {
        return;
    }
    // SCTP shuts down only once the gNB has acknowledged what it was sent,
    // which it may delay by 200 ms: a process that exits before that takes
    // the association with it, and the gNB is not told.
    let _ = writer.await;
    if let Some(connection) = Arc::into_inner(connection)
        && let Err(e) = connection.close(CLOSE_DEADLINE).await
    {
        tracing::warn!(%peer, error = %e, "the N2 association did not close in order");
    }
}
