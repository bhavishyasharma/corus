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

/// A bit rate in bit/s as TS 29.571 writes it, in the largest unit that
/// keeps it exact, such as `100 Mbps`.
pub fn format(bps: u64) -> String {
    let units = [
        (1_000_000_000_000, "Tbps"),
        (1_000_000_000, "Gbps"),
        (1_000_000, "Mbps"),
        (1_000, "Kbps"),
    ];
    for (scale, unit) in units {
        if bps >= scale && bps.is_multiple_of(scale) {
            return format!("{} {unit}", bps / scale);
        }
    }
    format!("{bps} bps")
}

#[cfg(test)]
mod tests {
    use super::{format, parse};

    #[test]
    fn formatted_bit_rates() {
        assert_eq!(format(1_000_000_000), "1 Gbps");
        assert_eq!(format(1_500_000), "1500 Kbps");
        assert_eq!(format(64_000), "64 Kbps");
        assert_eq!(format(250), "250 bps");
        assert_eq!(format(0), "0 bps");
        for bps in [1, 999, 1_000, 123_456_000, 5_000_000_000_000] {
            assert_eq!(parse(&format(bps)), Some(bps));
        }
    }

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
