//! LDAP messages on a byte stream (RFC 4511 §5.1): each is one BER
//! `LDAPMessage`, a SEQUENCE with a definite length.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::ldap::LdapMessage;
use crate::{Error, Result};

/// The largest message accepted. Ud carries one subscriber's data at a
/// time, so this is generous.
pub const MAX_MESSAGE: usize = 4 * 1024 * 1024;

/// The length of the message at the start of `buf`, header included, once
/// enough of the header is there; None until then.
pub fn frame_len(buf: &[u8]) -> Result<Option<usize>> {
    let Some(&tag) = buf.first() else {
        return Ok(None);
    };
    // LDAPMessage ::= SEQUENCE (universal, constructed, 16).
    if tag != 0x30 {
        return Err(Error::Decode(format!("message starts with tag {tag:#04x}")));
    }
    let Some(&first) = buf.get(1) else {
        return Ok(None);
    };
    let (header, len) = if first < 0x80 {
        (2, usize::from(first))
    } else {
        let n = usize::from(first & 0x7f);
        // 0x80 is the indefinite form, which RFC 4511 §5.1 rules out.
        if n == 0 || n > 4 {
            return Err(Error::Decode(format!("length form {first:#04x}")));
        }
        let Some(bytes) = buf.get(2..2 + n) else {
            return Ok(None);
        };
        (2 + n, bytes.iter().fold(0usize, |acc, b| acc << 8 | usize::from(*b)))
    };
    let total = header + len;
    if total > MAX_MESSAGE {
        return Err(Error::TooLarge(total));
    }
    Ok(Some(total))
}

pub fn encode(message: &LdapMessage) -> Result<Vec<u8>> {
    rasn::ber::encode(message).map_err(|e| Error::Encode(e.to_string()))
}

pub fn decode(bytes: &[u8]) -> Result<LdapMessage> {
    rasn::ber::decode(bytes).map_err(|e| Error::Decode(e.to_string()))
}

/// Reads messages from a stream, keeping what arrives past each one.
#[derive(Debug)]
pub struct Reader<R> {
    inner: R,
    buf: Vec<u8>,
}

impl<R: AsyncRead + Unpin> Reader<R> {
    pub fn new(inner: R) -> Self {
        Reader {
            inner,
            buf: Vec::with_capacity(4096),
        }
    }

    /// The next message; None when the stream ends between messages.
    pub async fn next(&mut self) -> Result<Option<LdapMessage>> {
        loop {
            if let Some(len) = frame_len(&self.buf)?
                && self.buf.len() >= len
            {
                let message = decode(&self.buf[..len]);
                self.buf.drain(..len);
                return message.map(Some);
            }
            if self.inner.read_buf(&mut self.buf).await? == 0 {
                return if self.buf.is_empty() {
                    Ok(None)
                } else {
                    Err(Error::Closed)
                };
            }
        }
    }
}

pub async fn write<W: AsyncWrite + Unpin>(writer: &mut W, message: &LdapMessage) -> Result<()> {
    writer.write_all(&encode(message)?).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ldap::{DelRequest, ProtocolOp};

    #[test]
    fn frames_short_and_long_lengths() {
        assert_eq!(frame_len(&[]).unwrap(), None);
        assert_eq!(frame_len(&[0x30]).unwrap(), None);
        assert_eq!(frame_len(&[0x30, 0x05]).unwrap(), Some(7));
        assert_eq!(frame_len(&[0x30, 0x82, 0x01]).unwrap(), None);
        assert_eq!(frame_len(&[0x30, 0x82, 0x01, 0x00]).unwrap(), Some(4 + 256));
        assert!(frame_len(&[0x30, 0x80]).is_err(), "indefinite length");
        assert!(frame_len(&[0x04, 0x00]).is_err());
        assert!(matches!(
            frame_len(&[0x30, 0x84, 0xff, 0, 0, 0]),
            Err(Error::TooLarge(_))
        ));
    }

    #[test]
    fn matches_the_wire_format_of_other_implementations() {
        use crate::ldap::{AuthenticationChoice, BindRequest, LdapResult, ResultCode, SearchResultDone};
        // An anonymous LDAPv3 bind, as `ldapsearch -x` sends it.
        let bind = LdapMessage::new(
            1,
            ProtocolOp::BindRequest(BindRequest::new(
                3,
                "".into(),
                AuthenticationChoice::Simple(Vec::new().into()),
            )),
        );
        let wire = [
            0x30, 0x0c, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00,
        ];
        assert_eq!(encode(&bind).unwrap(), wire);
        assert_eq!(decode(&wire).unwrap(), bind);
        // searchResDone, success, as slapd answers.
        let wire = [
            0x30, 0x0c, 0x02, 0x01, 0x02, 0x65, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00,
        ];
        let done = LdapMessage::new(
            2,
            ProtocolOp::SearchResDone(SearchResultDone(LdapResult::new(
                ResultCode::Success,
                "".into(),
                "".into(),
            ))),
        );
        assert_eq!(decode(&wire).unwrap(), done);
        assert_eq!(encode(&done).unwrap(), wire);
    }

    #[tokio::test]
    async fn reads_messages_split_and_joined() {
        let a = LdapMessage::new(1, ProtocolOp::DelRequest(DelRequest("cn=a".into())));
        let b = LdapMessage::new(2, ProtocolOp::DelRequest(DelRequest("cn=b".into())));
        let mut bytes = encode(&a).unwrap();
        bytes.extend(encode(&b).unwrap());
        // Delivered one octet at a time.
        let (mut tx, rx) = tokio::io::duplex(1);
        tokio::spawn(async move {
            tx.write_all(&bytes).await.unwrap();
        });
        let mut reader = Reader::new(rx);
        assert_eq!(reader.next().await.unwrap(), Some(a));
        assert_eq!(reader.next().await.unwrap(), Some(b));
        assert_eq!(reader.next().await.unwrap(), None);
    }
}
