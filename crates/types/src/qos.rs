//! QoS characteristics (TS 23.501 §5.7.4).

/// Whether a standardised 5QI is of the GBR or delay-critical GBR resource
/// type (TS 23.501 Table 5.7.4-1). Other values, operator-specific ones
/// included, are taken as non-GBR.
pub fn is_gbr(five_qi: u8) -> bool {
    matches!(five_qi, 1..=4 | 65..=67 | 71..=76 | 82..=90)
}

#[cfg(test)]
mod tests {
    #[test]
    fn resource_types() {
        assert!(super::is_gbr(1) && super::is_gbr(82));
        assert!(!super::is_gbr(9) && !super::is_gbr(5) && !super::is_gbr(69));
    }
}
