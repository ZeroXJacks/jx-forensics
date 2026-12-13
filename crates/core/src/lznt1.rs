//! LZNT1 decompression: the format NTFS stores compressed streams in.
//!
//! A compressed NTFS stream is a run of compression units. Each unit is
//! `2^compression_unit` clusters of the stream, and each unit's bytes are an
//! LZNT1 stream of at most that many bytes of plaintext. This module turns one
//! unit's bytes back into plaintext and nothing else: where the units are, and
//! which clusters are holes, is `crate::scan`'s job.
//!
//! The format is the one Microsoft documents as LZNT1, and the details that
//! matter are these, because getting any of them wrong produces plausible
//! garbage rather than an error:
//!
//! * a stream is a series of chunks, each at most 4096 bytes of plaintext;
//! * a chunk starts with a 16-bit header: bit 15 says whether the chunk is
//!   compressed, bits 12 and 13 are always set (the signature a decoder can use
//!   to tell an LZNT1 stream from bytes that merely have a compressed flag), and
//!   bits 0..11 are the chunk's stored size minus one - in *both* cases, so an
//!   uncompressed chunk can be shorter than 4096 bytes;
//! * inside a compressed chunk, a flag byte introduces up to eight tokens,
//!   least significant bit first: a clear bit means one literal byte, a set bit
//!   means a two-byte symbol;
//! * a symbol is a back-reference whose field widths grow with the distance
//!   already written in the chunk, which is why a decoder has to track the
//!   chunk's own output length rather than the stream's;
//! * each chunk's plaintext is one 4096-byte slot of the unit, and the slots are
//!   laid out in order. A chunk may stop short of its slot - a stretch of zeros
//!   is often written as no bytes at all - and the rest of the slot is zeros.
//!
//! The fourth rule is the one that catches an implementation out: the length and
//! offset fields are not fixed width, and the widths change at every power of
//! two past 16 bytes. The fifth is the one that caught this one out: a decoder
//! that appends each chunk's plaintext where the last one ended, instead of at
//! its own slot boundary, puts every byte after a short chunk in the wrong
//! place, and the file it writes looks recovered.

use crate::error::{Error, Result};

/// The most plaintext one LZNT1 chunk can hold.
const CHUNK_BYTES: usize = 4096;

/// The bits a chunk header carries when it is an LZNT1 header at all.
const SIGNATURE: u16 = 0x3000;

/// Decompress one LZNT1 stream into the plaintext of the unit it came from.
///
/// `limit` is the compression unit's plaintext size. What comes back is the
/// unit's plaintext by slot, so its length is a whole number of 4096-byte slots
/// and never more than `limit`: a chunk that stopped short of its slot is
/// followed by the zeros the format says are there. A stream that would write
/// past its last slot is not this unit's stream, and saying so is better than
/// handing back the extra.
///
/// The caller trims: an NTFS compression unit is a whole frame of plaintext,
/// and the record's data size - not the stream - says where the file ends inside
/// the last one.
pub fn decompress(stream: &[u8], limit: usize) -> Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let mut at = 0usize;
    let mut chunks = 0usize;
    while at < stream.len() {
        // A compression unit is stored in whole clusters, so the stream is
        // followed by zero padding. Zeros are not a chunk header and never can
        // be, which is what makes them safe to read as "the stream ended".
        if out.len() >= limit || stream[at..].iter().all(|b| *b == 0) {
            break;
        }
        if at + 2 > stream.len() {
            return Err(Error::Malformed(
                "LZNT1: the stream ends in the middle of a chunk header".to_string(),
            ));
        }
        let header = u16::from_le_bytes([stream[at], stream[at + 1]]);
        at += 2;
        if header == 0 {
            // A zero header is the end of the stream, which is how both readers
            // that ship in an operating system treat it. A stream whose *first*
            // header is zero has no chunk in it at all, and that is the shape of
            // a file carrying the compressed flag that was never compressed.
            if chunks == 0 {
                return Err(Error::Malformed(
                    "LZNT1: the stream begins with a zero chunk header, so there is no chunk in \
                     it and these bytes were never compressed"
                        .to_string(),
                ));
            }
            break;
        }
        if header & SIGNATURE != SIGNATURE {
            return Err(Error::Malformed(format!(
                "LZNT1: chunk header {header:#06x} is missing the 0x3000 signature, so these \
                 bytes are not an LZNT1 stream"
            )));
        }
        let size = (header & 0x0FFF) as usize + 1;
        if at + size > stream.len() {
            return Err(Error::Malformed(format!(
                "LZNT1: a chunk of {size} bytes runs past the {} bytes of stream",
                stream.len()
            )));
        }
        let chunk = &stream[at..at + size];
        at += size;
        // This chunk's plaintext is one slot of the unit, and it starts where
        // the last slot ended, not where the last chunk's output ended.
        let slot_start = out.len();
        let slot_end = (slot_start + CHUNK_BYTES).min(limit);
        if header & 0x8000 == 0 {
            // Stored, not compressed. The size field is still the length.
            if size > slot_end - slot_start {
                return Err(Error::Malformed(format!(
                    "LZNT1: a stored chunk of {size} bytes does not fit the {} bytes of its slot",
                    slot_end - slot_start
                )));
            }
            out.extend_from_slice(chunk);
        } else {
            decompress_chunk(chunk, &mut out, slot_end)?;
        }
        if out.len() < slot_end {
            out.resize(slot_end, 0);
        }
        chunks += 1;
    }
    Ok(out)
}

/// One compressed chunk, into the slot that starts at `out.len()`.
///
/// The back-references of this chunk may only reach into this chunk's own bytes,
/// and its output may not run past `slot_end`.
fn decompress_chunk(chunk: &[u8], out: &mut Vec<u8>, slot_end: usize) -> Result<()> {
    let start = out.len();
    let mut at = 0usize;
    'chunk: while at < chunk.len() {
        let flags = chunk[at];
        at += 1;
        for bit in 0..8 {
            // A slot holds one chunk's plaintext and nothing more: once it is
            // full, whatever is left of this chunk is padding and is skipped,
            // rather than read as more tokens.
            if out.len() >= slot_end {
                break 'chunk;
            }
            if at >= chunk.len() {
                break;
            }
            if flags >> bit & 1 == 0 {
                out.push(chunk[at]);
                at += 1;
                continue;
            }
            if at + 2 > chunk.len() {
                return Err(Error::Malformed(
                    "LZNT1: a chunk ends in the middle of a back-reference".to_string(),
                ));
            }
            let symbol = u16::from_le_bytes([chunk[at], chunk[at + 1]]);
            at += 2;
            // The field widths grow with how far into the chunk the reference
            // can point: 12 bits of length and 4 of offset up to 16 bytes of
            // output, then one bit fewer each time the output doubles.
            let mut length_mask: u16 = 0x0FFF;
            let mut offset_shift: u16 = 12;
            // The widths are chosen from the highest distance the chunk could
            // reference, which is one less than the bytes it has produced: with
            // 16 bytes written the furthest byte back is 15, so the narrow
            // widths still apply.
            let mut reach = out.len().saturating_sub(start).saturating_sub(1);
            while reach >= 0x10 {
                length_mask >>= 1;
                offset_shift -= 1;
                reach >>= 1;
            }
            let length = (symbol & length_mask) as usize + 3;
            let offset = (symbol >> offset_shift) as usize + 1;
            let available = out.len() - start;
            if offset > available {
                return Err(Error::Malformed(format!(
                    "LZNT1: a back-reference points {offset} bytes back, past the {available} \
                     bytes the chunk has produced"
                )));
            }
            if out.len() + length > slot_end {
                return Err(Error::Malformed(format!(
                    "LZNT1: a back-reference of {length} bytes would run past the {CHUNK_BYTES} \
                     bytes of the chunk's slot"
                )));
            }
            // The copy may overlap itself: a run of one repeated byte is stored
            // as a reference to the byte just written, and each byte pushed
            // becomes the source of the next.
            for _ in 0..length {
                let byte = out[out.len() - offset];
                out.push(byte);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Streams produced by an implementation that is not this one: the `lznt1`
    /// Python package (you0708/lznt1, version 0.2, Apache-2.0), which implements
    /// the same Microsoft format on its own. The plaintexts are built here, so
    /// only the compressed bytes need to be carried: if this decoder is wrong
    /// about a field width or a chunk header, these tests fail.
    ///
    /// The first stream is four compressed chunks and 12,344 bytes of
    /// plaintext. The second is one chunk that did not shrink, which the writer
    /// stored rather than compressed, and whose length comes from the header.
    const COMPRESSED_MIXED: &str = concat!(
        "12b2006c696e6520303a20007468652071756963006b2062726f776e2000666f78206a756d70",
        "4073206f76657202786c00617a7920646f670a5502cc3130cc3230663330333455303335b019",
        "36b01937b019385db01939b1e93282718231b1823155f18231318331718331b18331d5f18331",
        "3184317184323e429106ff3e4291063e4291063e4291063e429106ff3e4291063e4291063e42",
        "91063e429106ff3e42f1b13e4291063e4291063e429106ff3e4291063e4291063e4291063e42",
        "91067f3e4291063e4291061e214e034e0320ce341e214e034e0320341e214e03394e0320341e",
        "214e034e032034e71e214e034e0320341e214e034e039c20341e214e034e0320341e21734e03",
        "4e0320341e214e034e0320ce341e214e034e0320341e214e03394e0320351e214e034e032035",
        "e71e214e034e0320351e214e034e039c20351e214e034e0320351e21734e034e0320351e214e",
        "034e0320ce351e214e034e0320351e214e03394e0320351e214e034e032035e71e214e034e03",
        "20361e214e034e039c20361e214e034e0320361e21734e034e0320361e214e034e0320ce361e",
        "214e034e0320361e214e03394e0320361e214e034e032036e71e214e034e0320361e214e034e",
        "039c20361e214e034e0320371e21734e034e0320371e214e034e0320ce371e214e034e032037",
        "1e214e03394e0320371e214e034e032037e71e214e034e0320371e214e034e030420371e216e",
        "200eb200666f78206a756d700073206f7665722074006865206c617a792000646f670a6c696e",
        "65102037383a025471756900636b2062726f776e4a201fd03930683830313431553134323134",
        "33311a34311a35b5311a36311a37311a7184387184aa397184397184397184397184aa397184",
        "397184397184393e429f91063e4291063e42900631305e42ffb2067e42b2069e42b206be42b2",
        "06de42ffb206fe42b2061e43b2063e43b2065e43f7b2067e43b106317e43b2067e43b206ff7e",
        "43b2067e43b2067e43b2067e43b206ffbe215e035e035003be215e035e0350037fbe215e035e",
        "035003be215e035e0320fc3132be215e035e035003be215e03ff5e035003be215e035e035003",
        "be215e03ff5e035003be215e035e035003be215e03ff5e035003be215e035e035003be215e03",
        "ff5e035003be215e035e035003be215e03f15e03203133be215e035e035003ffbe215e035e03",
        "5003be215e035e035003ffbe215e035e035003be215e035e035003ffbe215e035e035003be21",
        "5e035e035003ffbe215e035e035003be215e035e035003c7be215e035e03203134be215e03ff",
        "5e035003be215e035e035003be215e03ff5e035003be215e035e035003be215e03ff5e035003",
        "be215e035e035003be215e03ff5e035003be215e035e035003be215e031f5e035003be215e03",
        "5e03203135ffbe215e035e035003be215e035e0350033fbe215e035e035003be215c037261b2",
        "0020746865206c617a007920646f670a6c69806e65203135343a02b000717569636b20627200",
        "6f776e20666f7820006a756d7073206f7654657212d435326a3632353795323538323539b11a",
        "3630b21a6a31b21a32b21a33b21af2863655f28636f28636f28636f2863655f28637f28637f2",
        "8637f28637ff7e43b2067e43b2067e43b2067e43b206bf7e43b2067e43b2067e43b106387e43",
        "ffb2067e43b2067e43b2067e43b2067e43ffb2067e43b2067e43b2067e43b2067e43f7b2067e",
        "43b106397e43b2067e435e03ff5103be215e035e035003be215e035e03ff5003be215e035e03",
        "5003be215e035e03ff5003be215e035e035003be215e035e03ff5003be215e035e035003be21",
        "5e035a0300dc0465aa1fad1d5a00dae5ac1b1e5f137000796cfd10ff19af60001d04acb41d02",
        "2b460078733af2df5faeb7000859d1ee3910cb480095b5cc892911ff0600b6622edf3cf935fd",
        "207461696c2090256162d6632f0026000a6202316e026e02dd6102326e026e026102336e026e",
        "02dd6102346e026e026102356e026e02dd6102366e026e026102376e026e02dd6102386e026e",
        "026102396e026e02ffe2156e187e0273027e187e0273028e18ff7e0273029e187e027302ae18",
        "7e027302ffbe187e027302ce187e027302de187e02ff7302ee187e027302fe187e02732cfe18",
        "ff7e027302fe187e027302fe187e027302fffe187e027302fe187e027302fe187e02ff7302fe",
        "187e027302fe187e027302fe18ff7e027302fe187e020343fe187e027302fffe187e027302fe",
        "187e027302fe187e02ff7302fe187e027302fe187e027302fe183f7e027302fe187e027302fe",
        "186316b00861626309200a746169c06c2033393a200cc00c08000a"
    );
    const COMPRESSED_STORED: &str = concat!(
        "ff30dc0465aa1fad1d5adae5ac1b1e5f1370796cfd10ff19af601d04acb41d022b4678733af2",
        "df5faeb70859d1ee3910cb4895b5cc892911ff06b6622edf3cf935fd4b9428ca097c44b3025e",
        "965fb3ea6dacd42d816e69afe0e6874c9c04e7d2365d2c60c9eaf479f686a0eb9326e46212d5",
        "0dcbb377156a6a3a68ba8edb7408469ef3ceb30af8d0dd68bbf85ffa24f2d2fc1887fb5c87ba",
        "b43832a59b1b3d107cf778d67fe26df81191297e9395cb12c557ce5af1d41618d719bc045b7e",
        "9965f1a29471c42aac6aa938c475c7ad3238021f053b2c991afceb15decf68bae07cbcd61e97",
        "1b9a0b9dbe9763d392fcafdfa28c97234562ebdd076570ff58896acff7ca"
    );

    /// The pseudo-random bytes the Python writer was given, from the same
    /// generator: multiply, mask to 31 bits, take the third byte.
    fn lcg(n: usize, mut x: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345) & 0x7FFF_FFFF;
            out.push(((x >> 16) & 0xFF) as u8);
        }
        out
    }

    fn mixed_plaintext() -> Vec<u8> {
        let mut out = Vec::new();
        for i in 0..200 {
            out.extend_from_slice(
                format!("line {i}: the quick brown fox jumps over the lazy dog\n").as_bytes(),
            );
        }
        out.extend_from_slice(&lcg(64, 12_345));
        for i in 0..40 {
            out.extend_from_slice(format!("tail {i}: abcabcabcabcabcabcabcabcabcabc\n").as_bytes());
        }
        out
    }

    fn from_hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text
            .bytes()
            .filter(|b| b.is_ascii_hexdigit())
            .map(|b| match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                _ => b - b'A' + 10,
            })
            .collect();
        digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
    }

    /// The plaintext of a unit is its chunks' slots in order, so what comes back
    /// is padded to the last slot the stream used: the caller trims to the data
    /// size, which is where the file actually ends.
    const SLOT: usize = 4096;

    #[test]
    fn a_stream_written_by_another_implementation_comes_back_byte_for_byte() {
        let plain = mixed_plaintext();
        assert_eq!(plain.len(), 12_344);
        let out = decompress(&from_hex(COMPRESSED_MIXED), 16 * 1024).expect("decodes");
        assert_eq!(out.len(), 4 * SLOT, "four chunks, four slots");
        assert_eq!(&out[..plain.len()], &plain[..]);
        assert!(out[plain.len()..].iter().all(|b| *b == 0));
    }

    #[test]
    fn a_chunk_the_writer_stored_rather_than_compressed_comes_back_too() {
        let plain = lcg(256, 12_345);
        let out = decompress(&from_hex(COMPRESSED_STORED), SLOT).expect("decodes");
        assert_eq!(out.len(), SLOT);
        assert_eq!(&out[..plain.len()], &plain[..]);
    }

    #[test]
    fn an_empty_stream_decompresses_to_nothing() {
        assert!(decompress(&[], 4096).expect("nothing to decode").is_empty());
    }

    #[test]
    fn bytes_that_are_not_an_lznt1_stream_are_refused() {
        // A chunk header without the signature bits is the shape of a stream
        // that carries the compressed flag but was never compressed.
        let err = decompress(&[0x2b, 0xa8, 0xff, 0xff], 4096).expect_err("not LZNT1");
        assert!(format!("{err}").contains("signature"), "{err}");
        // And a stream whose first header is zero has no chunk in it at all,
        // which is the same trap wearing the end-of-stream marker.
        let err = decompress(&[0x00, 0x00, 0xff, 0xff], 4096).expect_err("no chunk");
        assert!(format!("{err}").contains("zero chunk header"), "{err}");
    }

    #[test]
    fn a_truncated_stream_is_refused_rather_than_half_decoded() {
        // A header claiming 16 bytes with only 4 behind it.
        let err = decompress(&[0x0f, 0xb0, 1, 2, 3, 4], 4096).expect_err("short chunk");
        assert!(format!("{err}").contains("runs past"), "{err}");
    }

    #[test]
    fn a_back_reference_before_the_start_of_the_chunk_is_refused() {
        // A three-byte compressed chunk (header 0xb002): a flag byte whose
        // first token is a back-reference, then a symbol that points one byte
        // back in a chunk that has produced nothing at all.
        let err = decompress(&[0x02, 0xb0, 0x01, 0xff, 0x0f], 4096).expect_err("bad offset");
        assert!(format!("{err}").contains("back-reference"), "{err}");
    }

    #[test]
    fn a_chunk_that_does_not_fit_its_slot_is_refused() {
        // A stored chunk of 4 bytes into a unit that has 2 bytes left.
        let err = decompress(&[0x03, 0x30, b'a', b'b', b'c', b'd'], 2).expect_err("over slot");
        assert!(format!("{err}").contains("does not fit"), "{err}");
    }

    #[test]
    fn a_stored_chunk_fills_its_slot_and_the_header_says_how_much_is_data() {
        // The stored form is what a chunk that does not shrink is written as,
        // and its length is in the low twelve bits like any other. What it
        // declares is the data; the rest of the slot is zeros.
        let out = decompress(&[0x03, 0x30, b'a', b'b', b'c', b'd'], SLOT).expect("stored chunk");
        assert_eq!(out.len(), SLOT);
        assert_eq!(&out[..4], b"abcd");
        assert!(out[4..].iter().all(|b| *b == 0));
    }

    #[test]
    fn a_reference_to_the_byte_just_written_repeats_it() {
        // One literal 'a', then a back-reference of length 3 at offset 1, which
        // has to repeat 'a' rather than read the byte before it.
        // flags: bit 0 clear is a literal, bit 1 set is a reference.
        // symbol: the offset field is 0 (so offset 1) and the length field 0
        // (so length 3) once the chunk has written fewer than 16 bytes.
        let mut chunk = vec![0x02u8, b'a', 0x00, 0x00];
        let mut stream = (0xb000u16 | (chunk.len() as u16 - 1))
            .to_le_bytes()
            .to_vec();
        stream.append(&mut chunk);
        let out = decompress(&stream, SLOT).expect("a run of one byte");
        assert_eq!(&out[..4], b"aaaa");
        assert_eq!(out.len(), SLOT);
    }

    /// A chunk that stops short of its slot does not move the next chunk. A
    /// decoder that appended the next chunk where the last one ended would put
    /// every byte of the unit after it in the wrong place, and the file it
    /// wrote would look recovered.
    #[test]
    fn a_short_chunk_leaves_the_next_one_at_its_own_slot() {
        // Chunk 0: two literals, 'a' and 'b'.
        let mut stream = (0xb000u16 | 2).to_le_bytes().to_vec();
        stream.extend_from_slice(&[0x00, b'a', b'b']);
        // Chunk 1: two literals, 'X' and 'Y'.
        stream.extend_from_slice(&(0xb000u16 | 2).to_le_bytes());
        stream.extend_from_slice(&[0x00, b'X', b'Y']);

        let out = decompress(&stream, 2 * SLOT).expect("two short chunks");
        assert_eq!(out.len(), 2 * SLOT);
        assert_eq!(&out[..2], b"ab");
        assert!(out[2..SLOT].iter().all(|b| *b == 0), "the slot is zeros");
        assert_eq!(&out[SLOT..SLOT + 2], b"XY");
        assert!(out[SLOT + 2..].iter().all(|b| *b == 0));
    }

    /// A zero header ends the stream, which is how the readers in the operating
    /// systems treat it: the clusters after a stream are padding.
    #[test]
    fn a_zero_header_ends_the_stream() {
        let mut stream = (0xb000u16 | 1).to_le_bytes().to_vec();
        stream.extend_from_slice(&[0x00, b'a']);
        stream.extend_from_slice(&[0x00, 0x00, 0xde, 0xad, 0xbe, 0xef]);

        let out = decompress(&stream, SLOT).expect("a stream and its padding");
        assert_eq!(out.len(), SLOT);
        assert_eq!(out[0], b'a');
        assert!(out[1..].iter().all(|b| *b == 0));
    }

    /// A chunk whose output fills its slot exactly stops there: what is left of
    /// its bytes is padding, not another token.
    #[test]
    fn a_chunk_that_fills_its_slot_skips_what_is_left_of_it() {
        // One literal 'a', then a back-reference of length 4095 at offset 1,
        // which fills the 4096-byte slot with 'a'. Two junk bytes follow inside
        // the same chunk; read as tokens they would run past the slot.
        let mut chunk = vec![0x02u8, b'a', 0xfc, 0x0f, 0xaa, 0xbb];
        let mut stream = (0xb000u16 | (chunk.len() as u16 - 1))
            .to_le_bytes()
            .to_vec();
        stream.append(&mut chunk);

        let out = decompress(&stream, SLOT).expect("the slot fills and the rest is skipped");
        assert_eq!(out.len(), SLOT);
        assert!(
            out.iter().all(|b| *b == b'a'),
            "a slot of one repeated byte"
        );
    }
}
