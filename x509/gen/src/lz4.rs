/*++

Licensed under the Apache-2.0 license.

File Name:

    lz4.rs

Abstract:

    Standard LZ4 block compressor and prefix-dictionary builder for
    X.509 TBS template code generation.

--*/

use std::collections::HashSet;

const MIN_MATCH: usize = 4;
const LAST_LITERALS: usize = 5;
const MIN_DICT_SUBSTR: usize = 6;
const MAX_DICT_SUBSTR: usize = 120;
const PLACEHOLDER_BYTE: u8 = 0x5f;

fn push_ext_len(out: &mut Vec<u8>, len: usize) {
    if len >= 15 {
        let mut rem = len - 15;
        while rem >= 255 {
            out.push(255);
            rem -= 255;
        }
        out.push(rem as u8);
    }
}

/// Compress `src` into standard LZ4 block format using `dict` as a prefix
/// dictionary (virtual window `dict || src`).
pub fn compress_with_dict(src: &[u8], dict: &[u8]) -> Vec<u8> {
    let buf: Vec<u8> = dict.iter().chain(src.iter()).copied().collect();
    let mut out = Vec::new();
    let (mut anchor, mut i) = (dict.len(), dict.len());

    while i + LAST_LITERALS < buf.len() {
        let start = i.saturating_sub(u16::MAX as usize);
        let (mut best_len, mut best_pos) = (0usize, 0usize);

        for j in (start..i).rev() {
            if buf[j..j + MIN_MATCH] == buf[i..i + MIN_MATCH] {
                let mut ml = MIN_MATCH;
                while i + ml + LAST_LITERALS < buf.len() && buf[j + ml] == buf[i + ml] {
                    ml += 1;
                }
                if ml > best_len {
                    best_len = ml;
                    best_pos = j;
                }
            }
        }

        if best_len >= MIN_MATCH {
            let lit_len = i - anchor;
            let match_len = best_len - MIN_MATCH;
            out.push(((lit_len.min(15) as u8) << 4) | (match_len.min(15) as u8));
            push_ext_len(&mut out, lit_len);
            out.extend_from_slice(&buf[anchor..i]);
            out.extend_from_slice(&((i - best_pos) as u16).to_le_bytes());
            push_ext_len(&mut out, match_len);
            i += best_len;
            anchor = i;
        } else {
            i += 1;
        }
    }

    let lit_len = buf.len() - anchor;
    out.push((lit_len.min(15) as u8) << 4);
    push_ext_len(&mut out, lit_len);
    out.extend_from_slice(&buf[anchor..]);
    out
}

/// Decompress standard LZ4 block `src` with prefix dictionary `dict` to verify
/// generated templates at codegen time.
pub fn decompress_with_dict(src: &[u8], dict: &[u8], out_len: usize) -> Vec<u8> {
    let mut dst = Vec::with_capacity(out_len);
    let mut ip = 0;

    while ip < src.len() {
        let token = src[ip];
        ip += 1;

        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            while ip < src.len() {
                let b = src[ip];
                ip += 1;
                lit_len += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        dst.extend_from_slice(&src[ip..ip + lit_len]);
        ip += lit_len;

        if ip >= src.len() {
            break;
        }
        let offset = u16::from_le_bytes([src[ip], src[ip + 1]]) as usize;
        ip += 2;
        assert!(offset != 0, "invalid zero LZ4 match offset");

        let mut match_len = (token & 0x0f) as usize + MIN_MATCH;
        if (token & 0x0f) == 15 {
            while ip < src.len() {
                let b = src[ip];
                ip += 1;
                match_len += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        for _ in 0..match_len {
            let b = if offset <= dst.len() {
                dst[dst.len() - offset]
            } else {
                dict[dict.len() + dst.len() - offset]
            };
            dst.push(b);
        }
    }

    assert_eq!(dst.len(), out_len, "LZ4 decompressed length mismatch");
    dst
}

fn split_non_placeholders(data: &[u8]) -> Vec<Vec<u8>> {
    let mut chunks = Vec::new();
    let (mut i, mut start) = (0, 0);
    while i < data.len() {
        if data[i] == PLACEHOLDER_BYTE {
            let mut j = i;
            while j < data.len() && data[j] == PLACEHOLDER_BYTE {
                j += 1;
            }
            if j - i >= MIN_MATCH {
                if i - start >= MIN_DICT_SUBSTR {
                    chunks.push(data[start..i].to_vec());
                }
                start = j;
            }
            i = j;
        } else {
            i += 1;
        }
    }
    if data.len() - start >= MIN_DICT_SUBSTR {
        chunks.push(data[start..].to_vec());
    }
    chunks
}

fn count_non_overlapping(haystack: &[u8], needle: &[u8]) -> usize {
    let mut count = 0;
    let mut i = 0;
    while i + needle.len() <= haystack.len() {
        if &haystack[i..i + needle.len()] == needle {
            count += 1;
            i += needle.len();
        } else {
            i += 1;
        }
    }
    count
}

fn split_excluding(haystack: &[u8], needle: &[u8]) -> Vec<Vec<u8>> {
    let mut parts = Vec::new();
    let (mut start, mut i) = (0, 0);
    while i + needle.len() <= haystack.len() {
        if &haystack[i..i + needle.len()] == needle {
            if i - start >= MIN_DICT_SUBSTR {
                parts.push(haystack[start..i].to_vec());
            }
            i += needle.len();
            start = i;
        } else {
            i += 1;
        }
    }
    if haystack.len() - start >= MIN_DICT_SUBSTR {
        parts.push(haystack[start..].to_vec());
    }
    parts
}

/// Build a compact prefix dictionary by greedily selecting repeated
/// non-placeholder substrings that yield a net byte savings across `templates`.
pub fn build_dict(templates: &[&[u8]]) -> Vec<u8> {
    let mut chunks: Vec<Vec<u8>> = templates
        .iter()
        .flat_map(|t| split_non_placeholders(t))
        .collect();
    let mut dict = Vec::new();

    loop {
        let mut best_gain = 0isize;
        let mut best_sub: Option<Vec<u8>> = None;
        let mut seen = HashSet::new();

        for chunk in &chunks {
            let max_len = chunk.len().min(MAX_DICT_SUBSTR);
            for len in (MIN_DICT_SUBSTR..=max_len).rev() {
                for start in 0..=chunk.len() - len {
                    let sub = &chunk[start..start + len];
                    if !seen.insert(sub) {
                        continue;
                    }
                    let occ: isize = chunks
                        .iter()
                        .map(|c| count_non_overlapping(c, sub) as isize)
                        .sum();
                    if occ >= 2 {
                        let gain = occ * (len as isize - 3) - len as isize;
                        if gain > best_gain {
                            best_gain = gain;
                            best_sub = Some(sub.to_vec());
                        }
                    }
                }
            }
        }

        if best_gain <= 4 {
            break;
        }
        let sub = best_sub.unwrap();
        dict.extend_from_slice(&sub);
        chunks = chunks
            .iter()
            .flat_map(|c| split_excluding(c, &sub))
            .collect();
    }

    dict
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_roundtrip_with_dict_and_rle() {
        let a = [
            b"Caliptra 2.1 Cert Header ".as_slice(),
            &[0x5f; 300],
            b" EndA!",
        ]
        .concat();
        let b = [
            b"Caliptra 2.1 Cert Header ".as_slice(),
            &[0x5f; 120],
            b" EndB!",
        ]
        .concat();
        let dict = build_dict(&[&a, &b]);
        assert!(!dict.is_empty());

        for sample in [&a, &b] {
            let comp = compress_with_dict(sample, &dict);
            assert!(comp.len() < sample.len());
            assert_eq!(decompress_with_dict(&comp, &dict, sample.len()), *sample);
        }
    }
}
