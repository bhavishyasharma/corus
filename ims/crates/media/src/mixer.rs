//! A conference mixer: each participant hears the sum of everyone
//! else's frame, not its own, clipped to 16 bits.

/// One tick's frames, each participant's own (silence if it sent
/// nothing), to each participant's mix. Frames shorter than `len` are
/// treated as padded with silence.
pub fn mix<K: Clone>(frames: &[(K, Vec<i16>)], len: usize) -> Vec<(K, Vec<i16>)> {
    let mut total = vec![0i32; len];
    for (_, frame) in frames {
        for (t, &s) in total.iter_mut().zip(frame) {
            *t += i32::from(s);
        }
    }
    frames
        .iter()
        .map(|(k, own)| {
            let out = total
                .iter()
                .enumerate()
                .map(|(i, &t)| {
                    let own = own.get(i).copied().map_or(0, i32::from);
                    (t - own).clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16
                })
                .collect();
            (k.clone(), out)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn everyone_but_oneself() {
        let frames = vec![("a", vec![100, 200]), ("b", vec![10, 20]), ("c", vec![1])];
        let out = mix(&frames, 2);
        assert_eq!(out[0], ("a", vec![11, 20]));
        assert_eq!(out[1], ("b", vec![101, 200]));
        assert_eq!(out[2], ("c", vec![110, 220]));
    }

    #[test]
    fn alone_is_silence_and_loud_sums_clip() {
        assert_eq!(mix(&[(1, vec![500; 3])], 3), [(1, vec![0; 3])]);
        let out = mix(&[(1, vec![30000]), (2, vec![30000]), (3, vec![30000])], 1);
        assert_eq!(out[0].1, [i16::MAX]);
        let out = mix(&[(1, vec![-30000]), (2, vec![-30000]), (3, vec![0])], 1);
        assert_eq!(out[2].1, [i16::MIN]);
    }
}
