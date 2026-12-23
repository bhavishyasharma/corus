//! Conferences (RFC 4240 §5): `sip:conf=<id>@<mrf>`. The first call to
//! an id opens its room; each call joins it; the room closes when the
//! last leaves. Every packet time, each member's next frame comes out of
//! its jitter buffer (silence if none), and each member is sent the mix
//! of everyone else's.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use corus_media::codec::Codec;
use corus_media::jitter::{JitterBuffer, Playout};
use corus_media::mixer::mix;
use corus_media::session::{Received, RtpReceiver, RtpSender};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio::time::{MissedTickBehavior, interval};

/// Samples a mixing tick: 20 ms.
const FRAME: usize = 160;
const TICK: Duration = Duration::from_millis(20);
/// Packets a member's jitter buffer holds before it plays.
const DEPTH: usize = 3;

struct Member {
    codec: Codec,
    jitter: JitterBuffer,
    sender: RtpSender,
}

impl std::fmt::Debug for Member {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Member")
            .field("codec", &self.codec)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct Room {
    members: Mutex<BTreeMap<u64, Member>>,
    mixer: std::sync::Mutex<Option<JoinHandle<()>>>,
}

/// The open conferences.
#[derive(Debug)]
pub struct Rooms {
    rooms: Mutex<HashMap<String, Arc<Room>>>,
    next: AtomicU64,
    max_members: usize,
}

/// A call's place in a room, until it leaves.
#[derive(Debug)]
pub struct Membership {
    room: String,
    id: u64,
    receiving: JoinHandle<()>,
}

/// The room is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Full;

impl Rooms {
    pub fn new(max_members: usize) -> Rooms {
        Rooms {
            rooms: Mutex::new(HashMap::new()),
            next: AtomicU64::new(1),
            max_members: max_members.max(2),
        }
    }

    /// Joins `room` with a call's media.
    pub async fn join(&self, room: &str, sender: RtpSender, mut receiver: RtpReceiver) -> Result<Membership, Full> {
        let mut rooms = self.rooms.lock().await;
        let r = rooms
            .entry(room.to_string())
            .or_insert_with(|| {
                let r = Arc::new(Room {
                    members: Mutex::new(BTreeMap::new()),
                    mixer: std::sync::Mutex::new(None),
                });
                *r.mixer.lock().expect("mixer") = Some(tokio::spawn(mixing(r.clone())));
                tracing::info!(conference = room, "conference opened");
                r
            })
            .clone();
        let mut members = r.members.lock().await;
        if members.len() >= self.max_members {
            return Err(Full);
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let codec = sender.negotiated().codec;
        members.insert(
            id,
            Member {
                codec,
                jitter: JitterBuffer::new(DEPTH),
                sender,
            },
        );
        tracing::info!(conference = room, members = members.len(), "joined");
        drop(members);
        let into = r.clone();
        let receiving = tokio::spawn(async move {
            loop {
                match receiver.recv().await {
                    Ok(Received::Audio(p)) => {
                        if let Some(m) = into.members.lock().await.get_mut(&id) {
                            m.jitter.push(p);
                        }
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        });
        Ok(Membership {
            room: room.to_string(),
            id,
            receiving,
        })
    }

    /// Leaves; the last to leave closes the room.
    pub async fn leave(&self, m: Membership) {
        m.receiving.abort();
        let mut rooms = self.rooms.lock().await;
        let Some(r) = rooms.get(&m.room).cloned() else {
            return;
        };
        let mut members = r.members.lock().await;
        if let Some(member) = members.remove(&m.id) {
            let _ = member.sender.bye().await;
        }
        tracing::info!(conference = m.room, members = members.len(), "left");
        if members.is_empty() {
            rooms.remove(&m.room);
            if let Some(mixer) = r.mixer.lock().expect("mixer").take() {
                mixer.abort();
            }
            tracing::info!(conference = m.room, "conference closed");
        }
    }

    /// The number of members of `room`, if it is open.
    pub async fn members(&self, room: &str) -> Option<usize> {
        let r = self.rooms.lock().await.get(room).cloned()?;
        Some(r.members.lock().await.len())
    }
}

async fn mixing(room: Arc<Room>) {
    let mut tick = interval(TICK);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let mut members = room.members.lock().await;
        let frames: Vec<(u64, Vec<i16>)> = members
            .iter_mut()
            .map(|(&id, m)| {
                let frame = match m.jitter.pop() {
                    Playout::Packet(p) => m.codec.decode(&p.payload),
                    Playout::Lost | Playout::Waiting => vec![0; FRAME],
                };
                (id, frame)
            })
            .collect();
        for (id, out) in mix(&frames, FRAME) {
            if let Some(m) = members.get_mut(&id)
                && let Err(e) = m.sender.send(&out).await
            {
                tracing::debug!(error = %e, "conference media not sent");
            }
        }
    }
}
