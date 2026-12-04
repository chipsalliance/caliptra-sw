/*++

Licensed under the Apache-2.0 license.

File Name:

    lz4.rs

Abstract:

    Minimal, safe, no_std LZ4 block decompressor with prefix dictionary
    support for X.509 TBS templates.

--*/

pub mod dicts {
    include!("../build/lz4_dicts.rs");
}

#[inline(never)]
pub const fn decompress(src: &[u8], dict: &[u8], dst: &mut [u8]) {
    let mut ip = 0;
    let mut op = 0;

    while ip < src.len() {
        let token = src[ip];
        ip += 1;

        let mut is_match = false;
        let mut offset = 0usize;
        loop {
            let mut len = if !is_match {
                (token >> 4) as usize
            } else {
                (token & 0x0f) as usize
            };
            if len == 15 {
                while ip < src.len() {
                    let b = src[ip];
                    ip += 1;
                    len += b as usize;
                    if b != 255 {
                        break;
                    }
                }
            }
            if is_match {
                len += 4;
            }
            while len > 0 && op < dst.len() {
                let b = if !is_match {
                    if ip >= src.len() {
                        return;
                    }
                    let v = src[ip];
                    ip += 1;
                    v
                } else if offset <= op {
                    dst[op - offset]
                } else {
                    let idx = dict.len().wrapping_add(op).wrapping_sub(offset);
                    if idx < dict.len() {
                        dict[idx]
                    } else {
                        0
                    }
                };
                dst[op] = b;
                op += 1;
                len -= 1;
            }
            if is_match {
                break;
            }
            if ip >= src.len() {
                return;
            }
            let lo = src[ip] as usize;
            ip += 1;
            if ip >= src.len() {
                return;
            }
            let hi = src[ip] as usize;
            ip += 1;
            offset = lo | (hi << 8);
            if offset == 0 {
                return;
            }
            is_match = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::decompress;

    #[test]
    fn test_literals_only() {
        // 5 literals: token = (5 << 4) | 0
        let src = [0x50, b'h', b'e', b'l', b'l', b'o'];
        let mut dst = [0u8; 5];
        decompress(&src, &[], &mut dst);
        assert_eq!(&dst, b"hello");
    }

    #[test]
    fn test_rle_overlap_and_extended_length() {
        // 1 literal (0x5f), then match offset=1, len = 4 + 15 + 255 + 10 = 284 => 285 total bytes of 0x5f
        // followed by 5 trailing literals "12345"
        let src = [
            0x1f, 0x5f, 0x01, 0x00, 0xff, 10, // 1 lit + 284 match
            0x50, b'1', b'2', b'3', b'4', b'5', // 5 trailing lits
        ];
        let mut dst = [0u8; 290];
        decompress(&src, &[], &mut dst);
        assert_eq!(&dst[..285], &[0x5f; 285]);
        assert_eq!(&dst[285..], b"12345");
    }

    #[test]
    fn test_dict_backreference() {
        let dict = b"Caliptra 2.1 ";
        // 0 literals, match offset = 13 (start of dict), len = 13 (4 + 9)
        // then 5 literals "LDev!"
        let src = [
            0x09, 13, 0, // 0 lits, match from dict[0..13]
            0x50, b'L', b'D', b'e', b'v', b'!',
        ];
        let mut dst = [0u8; 18];
        decompress(&src, dict, &mut dst);
        assert_eq!(&dst, b"Caliptra 2.1 LDev!");
    }
}
