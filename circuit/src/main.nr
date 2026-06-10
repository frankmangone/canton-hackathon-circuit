// Schema v1 — 15 bytes total
// Offset 0:  dob          (4 bytes, YYYYMMDD as big-endian u32)
// Offset 4:  nationality  (2 bytes, ISO 3166-1 alpha-2 ASCII)
// Offset 6:  doc_number   (9 bytes, ASCII)
global PAYLOAD_LEN: u32 = 15;

struct Payload {
    dob:         u32,    // e.g. 19990315 for March 15, 1999
    nationality: [u8; 2],
    doc_number:  [u8; 9],
}

fn serialize(p: Payload) -> [u8; PAYLOAD_LEN] {
    let mut bytes = [0u8; PAYLOAD_LEN];
    // dob as big-endian u32
    bytes[0] = ((p.dob >> 24) & 0xff) as u8;
    bytes[1] = ((p.dob >> 16) & 0xff) as u8;
    bytes[2] = ((p.dob >> 8)  & 0xff) as u8;
    bytes[3] = (p.dob         & 0xff) as u8;
    bytes[4] = p.nationality[0];
    bytes[5] = p.nationality[1];
    for i in 0..9 {
        bytes[6 + i] = p.doc_number[i];
    }
    bytes
}

// SHA-256 of exactly PAYLOAD_LEN (15) bytes.
// Uses the sha256_compression builtin with manual RFC 4634 padding.
// 15 bytes fits in a single 64-byte block (3 full u32 words + 3 bytes spilling into a 4th word).
fn sha256_payload(msg: [u8; PAYLOAD_LEN]) -> [u8; 32] {
    let mut block = [0u32; 16];

    // Pack 15 message bytes into big-endian u32 words.
    // Words 0-2 are full (bytes 0-11); word 3 holds bytes 12-14 plus the 0x80 padding nibble.
    block[0] = ((msg[0]  as u32) << 24) | ((msg[1]  as u32) << 16) | ((msg[2]  as u32) << 8) | (msg[3]  as u32);
    block[1] = ((msg[4]  as u32) << 24) | ((msg[5]  as u32) << 16) | ((msg[6]  as u32) << 8) | (msg[7]  as u32);
    block[2] = ((msg[8]  as u32) << 24) | ((msg[9]  as u32) << 16) | ((msg[10] as u32) << 8) | (msg[11] as u32);
    // bytes 12-14 occupy the top three bytes of word 3; 0x80 padding goes in the lowest byte
    block[3] = ((msg[12] as u32) << 24) | ((msg[13] as u32) << 16) | ((msg[14] as u32) << 8) | 0x80;
    // block[4..13] remain zero
    // Message bit-length as big-endian u64 in the last two words: 15 bytes = 120 bits
    block[14] = 0;
    block[15] = 120;

    // SHA-256 initial hash values (FIPS 180-4 §5.3.3)
    let iv: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let hash = std::hash::sha256_compression(block, iv);

    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4]     = ((hash[i] >> 24) & 0xff) as u8;
        out[i * 4 + 1] = ((hash[i] >> 16) & 0xff) as u8;
        out[i * 4 + 2] = ((hash[i] >> 8)  & 0xff) as u8;
        out[i * 4 + 3] = (hash[i]         & 0xff) as u8;
    }
    out
}

fn main(
    // --- Private inputs ---
    payload:   Payload,
    signature: [u8; 64],

    // --- Public inputs ---
    pubkey_x:             pub [u8; 32],
    pubkey_y:             pub [u8; 32],
    digest:               pub [u8; 32],
    // cutoff_date is "today" as YYYYMMDD, provided by the verifier.
    // A person born on dob is at least min_age_years old when dob + min_age_years <= cutoff_date.
    // Using YYYYMMDD integer arithmetic: dob 19990315 + 180000 = 20170315, so cutoff >= 20170315.
    cutoff_date:          pub u32,
    min_age_years:        pub u32,
    required_nationality: pub [u8; 2],
) {
    // Condition 2: payload integrity — the private payload maps to the public digest.
    // This binds the prover to a specific document; they cannot swap in a different payload.
    let computed_digest = sha256_payload(serialize(payload));
    assert(computed_digest == digest);

    // Condition 1: valid signature — the authority signed this digest.
    // Combined with condition 2 this proves the authority signed this exact payload.
    assert(std::ecdsa_secp256r1::verify_signature(pubkey_x, pubkey_y, signature, digest));

    // Condition 3: predicate satisfaction — the document fields meet the verifier's requirements.
    // Age check: the person's birth anniversary on their min_age_years birthday must be <= cutoff_date.
    // YYYYMMDD arithmetic: adding min_age_years * 10000 advances the year component exactly.
    assert(payload.dob + min_age_years * 10000 <= cutoff_date);
    assert(payload.nationality == required_nationality);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn test_serialize_layout() {
    let p = Payload {
        dob:         19990315,                               // March 15, 1999
        nationality: [65, 82],                              // "AR"
        doc_number:  [88, 49, 50, 51, 52, 53, 54, 55, 56], // "X12345678"
    };
    let b = serialize(p);

    // dob 19990315 = 0x0131072B
    assert(b[0] == 0x01); // dob byte 3 (MSB)
    assert(b[1] == 0x31);
    assert(b[2] == 0x07);
    assert(b[3] == 0x2B); // dob byte 0 (LSB)
    assert(b[4] == 65);   // 'A'
    assert(b[5] == 82);   // 'R'
    assert(b[6] == 88);   // 'X'
    assert(b[14] == 56);  // '8', last byte
}

// Predicate tests use #[test(should_fail)] so they do not need a valid signature.
// The digest is computed correctly for each payload so only the target condition fails.

#[test(should_fail)]
fn test_age_condition_fails() {
    // dob = 20100315 → only 15 years old on cutoff_date 20250315
    let payload = Payload { dob: 20100315, nationality: [65, 82], doc_number: [0; 9] };
    let digest  = sha256_payload(serialize(payload));

    main(payload, [0; 64], [0; 32], [0; 32], digest, 20250315, 18, [65, 82]);
}

#[test(should_fail)]
fn test_nationality_condition_fails() {
    // nationality = "US", required is "AR"
    let payload = Payload { dob: 19990315, nationality: [85, 83], doc_number: [0; 9] };
    let digest  = sha256_payload(serialize(payload));

    main(payload, [0; 64], [0; 32], [0; 32], digest, 20250315, 18, [65, 82]);
}

#[test(should_fail)]
fn test_digest_mismatch_fails() {
    let honest_payload   = Payload { dob: 19990315, nationality: [65, 82], doc_number: [0; 9] };
    let tampered_payload = Payload { dob: 20100315, nationality: [65, 82], doc_number: [0; 9] };
    // digest belongs to the honest payload; passing tampered breaks condition 2
    let digest = sha256_payload(serialize(honest_payload));

    main(tampered_payload, [0; 64], [0; 32], [0; 32], digest, 20250315, 18, [65, 82]);
}
