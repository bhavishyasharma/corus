//! Bit rates as TS 29.571 writes them (`BitRate`, §5.5.2): a number and a
//! unit, such as `100 Mbps` or `1.5 Gbps`.

/// A bit rate string in bit/s, or `None` if it is not one.
pub fn parse(s: &str) -> Option<u64> {
    let (number, unit) = s.trim().split_once(' ')?;
    let scale: u64 = match unit {
        "bps" => 1,
        "Kbps" => 1_000,
        "Mbps" => 1_000_000,
        "Gbps" => 1_000_000_000,
        "Tbps" => 1_000_000_000_000,
        _ => return None,
    };
    let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
    if whole.is_empty() || !whole.bytes().all(|b| b.is_ascii_digit()) || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut bps = whole.parse::<u64>().ok()?.checked_mul(scale)?;
    let mut place = scale;
    for d in fraction.bytes().take(12) {
        place /= 10;
        bps = bps.checked_add(u64::from(d - b'0') * place)?;
    }
    Some(bps)
}

#[cfg(test)]
mod tests {
    use super::parse;

    #[test]
    fn bit_rates() {
        assert_eq!(parse("1 Gbps"), Some(1_000_000_000));
        assert_eq!(parse("1.5 Mbps"), Some(1_500_000));
        assert_eq!(parse("64 Kbps"), Some(64_000));
        assert_eq!(parse("0.25 Kbps"), Some(250));
        assert_eq!(parse("1Gbps"), None);
        assert_eq!(parse("1 gbps"), None);
        assert_eq!(parse("-1 Mbps"), None);
    }
}
