//! PFCP (TS 29.244): the N4 protocol between the SMF and the UPF.
//!
//! - [`Message`] is a header and a tree of [`Ie`]s. Grouped IEs (those TS
//!   29.244 defines by a table) hold their own IEs; others hold octets. Any
//!   message decodes and re-encodes exactly as it came.
//! - [`ies`] reads and writes the IE values the core uses.
//! - [`types`] holds the message and IE type values of TS 29.244 V19.6.0,
//!   generated from its tables.

pub mod atsss;
pub mod ies;
pub mod tsn;
pub mod types;

/// The UDP port of PFCP (TS 29.244 §4.2.2).
pub const PORT: u16 = 8805;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("PFCP message truncated")]
    Truncated,
    #[error("PFCP version {0} is not supported")]
    Version(u8),
    #[error("invalid PFCP value: {0}")]
    Invalid(&'static str),
    #[error("PFCP IE {0} missing")]
    Missing(&'static str),
}

/// The PFCP header (TS 29.244 §7.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub message_type: u8,
    /// Present for session-related messages (the S flag).
    pub seid: Option<u64>,
    /// 24 bits.
    pub sequence_number: u32,
    /// Message priority (4 bits), if the MP flag is set.
    pub priority: Option<u8>,
    /// Follow on: another message follows in the same datagram.
    pub follow_on: bool,
}

/// One IE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ie {
    pub ty: u16,
    /// For vendor-specific IE types (type ≥ 32768).
    pub enterprise_id: Option<u16>,
    pub value: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Octets(Vec<u8>),
    Grouped(Vec<Ie>),
}

/// A PFCP message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub header: Header,
    pub ies: Vec<Ie>,
}

impl Ie {
    pub fn new(ty: u16, octets: impl Into<Vec<u8>>) -> Self {
        Ie {
            ty,
            enterprise_id: None,
            value: Value::Octets(octets.into()),
        }
    }

    pub fn grouped(ty: u16, ies: Vec<Ie>) -> Self {
        Ie {
            ty,
            enterprise_id: None,
            value: Value::Grouped(ies),
        }
    }

    /// The octets of a non-grouped IE.
    pub fn octets(&self) -> Option<&[u8]> {
        match &self.value {
            Value::Octets(o) => Some(o),
            Value::Grouped(_) => None,
        }
    }

    /// The IEs of a grouped IE.
    pub fn children(&self) -> &[Ie] {
        match &self.value {
            Value::Grouped(ies) => ies,
            Value::Octets(_) => &[],
        }
    }

    /// The first child IE of a type.
    pub fn child(&self, ty: u16) -> Option<&Ie> {
        self.children().iter().find(|ie| ie.ty == ty)
    }

    /// Every child of type `ty`, in order.
    pub fn all(&self, ty: u16) -> impl Iterator<Item = &Ie> {
        self.children().iter().filter(move |ie| ie.ty == ty)
    }

    pub fn name(&self) -> Option<&'static str> {
        types::ie_name(self.ty)
    }

    fn decode_list(mut buf: &[u8]) -> Result<Vec<Ie>, Error> {
        let mut out = Vec::new();
        while !buf.is_empty() {
            if buf.len() < 4 {
                return Err(Error::Truncated);
            }
            let ty = u16::from_be_bytes([buf[0], buf[1]]);
            let len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
            let body = buf.get(4..4 + len).ok_or(Error::Truncated)?;
            buf = &buf[4 + len..];
            let (enterprise_id, body) = if ty & 0x8000 != 0 {
                if body.len() < 2 {
                    return Err(Error::Truncated);
                }
                (Some(u16::from_be_bytes([body[0], body[1]])), &body[2..])
            } else {
                (None, body)
            };
            let value = if enterprise_id.is_none() && types::GROUPED.contains(&ty) {
                Value::Grouped(Ie::decode_list(body)?)
            } else {
                Value::Octets(body.to_vec())
            };
            out.push(Ie {
                ty,
                enterprise_id,
                value,
            });
        }
        Ok(out)
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        out.extend_from_slice(&self.ty.to_be_bytes());
        let at = out.len();
        out.extend_from_slice(&[0, 0]);
        if let Some(e) = self.enterprise_id {
            out.extend_from_slice(&e.to_be_bytes());
        }
        match &self.value {
            Value::Octets(o) => out.extend_from_slice(o),
            Value::Grouped(ies) => {
                for ie in ies {
                    ie.encode(out)?;
                }
            }
        }
        let len = u16::try_from(out.len() - at - 2).map_err(|_| Error::Invalid("IE too long"))?;
        out[at..at + 2].copy_from_slice(&len.to_be_bytes());
        Ok(())
    }
}

impl Message {
    pub fn new(message_type: u8, seid: Option<u64>, sequence_number: u32, ies: Vec<Ie>) -> Self {
        Message {
            header: Header {
                message_type,
                seid,
                sequence_number: sequence_number & 0x00ff_ffff,
                priority: None,
                follow_on: false,
            },
            ies,
        }
    }

    pub fn message_type(&self) -> u8 {
        self.header.message_type
    }

    /// The first IE of a type.
    pub fn ie(&self, ty: u16) -> Option<&Ie> {
        self.ies.iter().find(|ie| ie.ty == ty)
    }

    /// All IEs of a type.
    pub fn all(&self, ty: u16) -> impl Iterator<Item = &Ie> {
        self.ies.iter().filter(move |ie| ie.ty == ty)
    }

    /// Decode one message; returns it and the octets after it (when the
    /// follow-on flag says another message follows).
    pub fn decode(octets: &[u8]) -> Result<(Self, &[u8]), Error> {
        if octets.len() < 4 {
            return Err(Error::Truncated);
        }
        let flags = octets[0];
        let version = flags >> 5;
        if version != 1 {
            return Err(Error::Version(version));
        }
        let follow_on = flags & 0x04 != 0;
        let mp = flags & 0x02 != 0;
        let s = flags & 0x01 != 0;
        let message_type = octets[1];
        let len = usize::from(u16::from_be_bytes([octets[2], octets[3]]));
        let body = octets.get(4..4 + len).ok_or(Error::Truncated)?;
        let rest = &octets[4 + len..];
        let (seid, body) = if s {
            if body.len() < 8 {
                return Err(Error::Truncated);
            }
            (
                Some(u64::from_be_bytes(body[..8].try_into().expect("8 octets"))),
                &body[8..],
            )
        } else {
            (None, body)
        };
        if body.len() < 4 {
            return Err(Error::Truncated);
        }
        let sequence_number = u32::from_be_bytes([0, body[0], body[1], body[2]]);
        let priority = mp.then_some(body[3] >> 4);
        let ies = Ie::decode_list(&body[4..])?;
        let header = Header {
            message_type,
            seid,
            sequence_number,
            priority,
            follow_on,
        };
        Ok((Message { header, ies }, rest))
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let h = &self.header;
        let flags = (1 << 5)
            | (u8::from(h.follow_on) << 2)
            | (u8::from(h.priority.is_some()) << 1)
            | u8::from(h.seid.is_some());
        let mut out = vec![flags, h.message_type, 0, 0];
        if let Some(seid) = h.seid {
            out.extend_from_slice(&seid.to_be_bytes());
        }
        out.extend_from_slice(&h.sequence_number.to_be_bytes()[1..]);
        out.push(h.priority.map_or(0, |p| p << 4));
        for ie in &self.ies {
            ie.encode(&mut out)?;
        }
        let len = u16::try_from(out.len() - 4).map_err(|_| Error::Invalid("message too long"))?;
        out[2..4].copy_from_slice(&len.to_be_bytes());
        Ok(out)
    }
}

/// Is this message type a request (TS 29.244 Table 7.3-1)? Node messages
/// 1–10 are requests when odd; type 11 (Version Not Supported Response)
/// breaks the pattern, so from Node Report (12) on, node messages are
/// requests when even, as are session messages (50 on).
pub fn is_request(message_type: u8) -> bool {
    match message_type {
        t if t <= 10 => t % 2 == 1,
        types::message::VERSION_NOT_SUPPORTED_RESPONSE => false,
        t => t % 2 == 0,
    }
}
