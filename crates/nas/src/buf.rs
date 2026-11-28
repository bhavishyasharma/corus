//! Reading and writing NAS octets.

use crate::Error;

pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    pub(crate) fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&e| e <= self.buf.len())
            .ok_or(Error::Truncated {
                at: self.pos,
                needed: n,
            })?;
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        Ok(self.take(N)?.try_into().expect("took N octets"))
    }

    /// A value with a one-octet length (LV).
    pub(crate) fn lv(&mut self) -> Result<&'a [u8], Error> {
        let n = self.u8()? as usize;
        self.take(n)
    }

    /// A value with a two-octet length (LV-E).
    pub(crate) fn lve(&mut self) -> Result<&'a [u8], Error> {
        let n = u16::from_be_bytes(self.array()?) as usize;
        self.take(n)
    }

    pub(crate) fn rest(&mut self) -> &'a [u8] {
        let out = &self.buf[self.pos.min(self.buf.len())..];
        self.pos = self.buf.len();
        out
    }
}

pub(crate) fn put_lv(out: &mut Vec<u8>, value: &[u8]) -> Result<(), Error> {
    let n = u8::try_from(value.len()).map_err(|_| Error::TooLong(value.len()))?;
    out.push(n);
    out.extend_from_slice(value);
    Ok(())
}

pub(crate) fn put_lve(out: &mut Vec<u8>, value: &[u8]) -> Result<(), Error> {
    let n = u16::try_from(value.len()).map_err(|_| Error::TooLong(value.len()))?;
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(value);
    Ok(())
}
