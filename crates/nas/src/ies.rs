//! The optional part of a NAS message: IEs identified by an IEI (TS 24.007
//! §11.2.4, TS 24.501 clause 8).
//!
//! Each message has a table of the IEs TS 24.501 defines for it
//! ([`crate::ie_tables`]), which gives each IEI its format. An IEI that is
//! not in the table is read by the general rules of TS 24.007 §11.2.4 for
//! the 5GS: a set bit 8 is a type 1 (half-octet) IE, 7x is TLV-E, and
//! anything else is TLV. Such IEs are kept, and written back as they came.

use crate::Error;
use crate::buf::{Reader, put_lv, put_lve};

/// The format of an IE with an IEI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Type 1: the IEI in bits 5–8 and the value in bits 1–4 of one octet.
    Half,
    /// TV with a fixed-length value.
    Tv,
    /// TLV, with a one-octet length.
    Tlv,
    /// TLV-E, with a two-octet length.
    TlvE,
}

/// An IE as a message content table of TS 24.501 defines it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IeSpec {
    /// The IEI; for [`Format::Half`], in bits 5–8 with bits 1–4 zero.
    pub iei: u8,
    pub name: &'static str,
    pub format: Format,
    /// Length in octets, IEI included.
    pub min: usize,
    /// Greatest length in octets, if bounded.
    pub max: Option<usize>,
}

/// One optional IE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ie {
    /// The IEI; for a half-octet IE, in bits 5–8 with bits 1–4 zero.
    pub iei: u8,
    pub format: Format,
    /// The value: for a half-octet IE, one octet holding bits 1–4.
    pub value: Vec<u8>,
}

/// The optional IEs of a message, in the order they came or were set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ies {
    table: &'static [IeSpec],
    list: Vec<Ie>,
}

impl Ies {
    /// No IEs, for a message whose IEs are described by `table`.
    pub(crate) fn new(table: &'static [IeSpec]) -> Self {
        Ies {
            table,
            list: Vec::new(),
        }
    }

    /// The table this message's IEs come from.
    pub fn table(&self) -> &'static [IeSpec] {
        self.table
    }

    fn spec(&self, iei: u8) -> Option<&'static IeSpec> {
        let half = iei & 0x80 != 0;
        self.table.iter().find(|s| {
            if s.format == Format::Half {
                half && s.iei == iei & 0xf0
            } else {
                s.iei == iei
            }
        })
    }

    pub(crate) fn decode(r: &mut Reader<'_>, table: &'static [IeSpec]) -> Result<Self, Error> {
        let mut ies = Ies::new(table);
        while !r.is_empty() {
            let iei = r.u8()?;
            let format = match ies.spec(iei) {
                Some(spec) => spec.format,
                None if iei & 0x80 != 0 => Format::Half,
                None if iei & 0xf0 == 0x70 => Format::TlvE,
                None => Format::Tlv,
            };
            let ie = match format {
                Format::Half => Ie {
                    iei: iei & 0xf0,
                    format,
                    value: vec![iei & 0x0f],
                },
                Format::Tv => {
                    let len = ies.spec(iei).map_or(0, |s| s.min.saturating_sub(1));
                    Ie {
                        iei,
                        format,
                        value: r.take(len)?.to_vec(),
                    }
                }
                Format::Tlv => Ie {
                    iei,
                    format,
                    value: r.lv()?.to_vec(),
                },
                Format::TlvE => Ie {
                    iei,
                    format,
                    value: r.lve()?.to_vec(),
                },
            };
            ies.list.push(ie);
        }
        Ok(ies)
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        for ie in &self.list {
            match ie.format {
                Format::Half => out.push(ie.iei | (ie.value.first().copied().unwrap_or(0) & 0x0f)),
                Format::Tv => {
                    out.push(ie.iei);
                    out.extend_from_slice(&ie.value);
                }
                Format::Tlv => {
                    out.push(ie.iei);
                    put_lv(out, &ie.value)?;
                }
                Format::TlvE => {
                    out.push(ie.iei);
                    put_lve(out, &ie.value)?;
                }
            }
        }
        Ok(())
    }

    pub fn iter(&self) -> impl Iterator<Item = &Ie> {
        self.list.iter()
    }

    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// The value of the IE with this IEI.
    pub fn get(&self, iei: u8) -> Option<&[u8]> {
        self.list.iter().find(|ie| ie.iei == iei).map(|ie| ie.value.as_slice())
    }

    /// The value (bits 1–4) of the half-octet IE with this IEI (bits 5–8).
    pub fn half(&self, iei: u8) -> Option<u8> {
        self.get(iei).and_then(|v| v.first().copied())
    }

    /// The name TS 24.501 gives the IE with this IEI in this message.
    pub fn name(&self, iei: u8) -> Option<&'static str> {
        self.spec(iei).map(|s| s.name)
    }

    /// IEs this message's table does not define.
    pub fn unknown(&self) -> impl Iterator<Item = &Ie> {
        self.list.iter().filter(|ie| self.spec(ie.iei).is_none())
    }

    /// Set an IE defined for this message, replacing any with the same IEI.
    /// A new IE is placed in the order of TS 24.501. For a half-octet IE,
    /// `value` holds bits 1–4.
    pub fn set(&mut self, iei: u8, value: impl Into<Vec<u8>>) -> Result<(), Error> {
        let spec = self.spec(iei).ok_or(Error::UnknownIe(iei))?;
        let value = value.into();
        let len_ok = match spec.format {
            Format::Half => value.len() == 1 && value[0] <= 0x0f,
            Format::Tv => value.len() + 1 == spec.min,
            Format::Tlv | Format::TlvE => true,
        };
        if !len_ok {
            return Err(Error::Invalid(spec.name));
        }
        let ie = Ie {
            iei: spec.iei,
            format: spec.format,
            value,
        };
        if let Some(existing) = self.list.iter_mut().find(|e| e.iei == spec.iei) {
            *existing = ie;
            return Ok(());
        }
        let rank = |iei: u8| self.table.iter().position(|s| s.iei == iei).unwrap_or(usize::MAX);
        let new_rank = rank(spec.iei);
        let at = self
            .list
            .iter()
            .position(|e| rank(e.iei) > new_rank)
            .unwrap_or(self.list.len());
        self.list.insert(at, ie);
        Ok(())
    }

    /// Remove the IE with this IEI.
    pub fn remove(&mut self, iei: u8) -> Option<Ie> {
        let at = self.list.iter().position(|ie| ie.iei == iei)?;
        Some(self.list.remove(at))
    }
}
