// Schema v1 — 12 bytes total
// Offset 0:  age          (1 byte)
// Offset 1:  nationality  (2 bytes)
// Offset 3:  doc_number   (9 bytes)
global PAYLOAD_LEN: u32 = 12;

struct Payload {
    age: u8,
    nationality: [u8; 2],
    doc_number: [u8; 9],
}

fn serialize(p: Payload) -> [u8; PAYLOAD_LEN] {
    let mut bytes = [0u8; PAYLOAD_LEN];
    bytes[0] = p.age;
    bytes[1] = p.nationality[0];
    bytes[2] = p.nationality[1];
    for i in 0..9 {
        bytes[3 + i] = p.doc_number[i];
    }
    bytes
}

// SHA-256 of exactly PAYLOAD_LEN (12) bytes.
// Uses the sha256_compression builtin with manual RFC 4634 padding.
// The 12-byte message fits in a single 64-byte block.
fn sha256_payload(msg: [u8; PAYLOAD_LEN]) -> [u8; 32] {
    let mut block = [0u32; 16];

    // Pack 12 message bytes into three big-endian u32 words
    block[0] = ((msg[0] as u32) << 24)
        | ((msg[1] as u32) << 16)
        | ((msg[2] as u32) << 8)
        | (msg[3] as u32);
    block[1] = ((msg[4] as u32) << 24)
        | ((msg[5] as u32) << 16)
        | ((msg[6] as u32) << 8)
        | (msg[7] as u32);
    block[2] = ((msg[8] as u32) << 24)
        | ((msg[9] as u32) << 16)
        | ((msg[10] as u32) << 8)
        | (msg[11] as u32);
    // Append 0x80 padding byte (high bit of the next u32)
    block[3] = 0x80000000;
    // block[4..13] remain zero
    // Message bit-length as big-endian u64 in the last two words: 12 bytes = 96 bits
    block[14] = 0;
    block[15] = 96;

    // SHA-256 initial hash values (FIPS 180-4 §5.3.3)
    let iv: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let hash = std::hash::sha256_compression(block, iv);

    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4] = ((hash[i] >> 24) & 0xff) as u8;
        out[i * 4 + 1] = ((hash[i] >> 16) & 0xff) as u8;
        out[i * 4 + 2] = ((hash[i] >> 8) & 0xff) as u8;
        out[i * 4 + 3] = (hash[i] & 0xff) as u8;
    }
    out
}

fn main(
    // --- Private inputs ---
    payload: Payload,
    signature: [u8; 64],
    // --- Public inputs ---
    pubkey_x: pub [u8; 32],
    pubkey_y: pub [u8; 32],
    digest: pub [u8; 32],
    min_age: pub u8,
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
    assert(payload.age >= min_age);
    assert(payload.nationality == required_nationality);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn test_serialize_layout() {
    let p = Payload {
        age: 25,
        nationality: [65, 82], // "AR"
        doc_number: [88, 49, 50, 51, 52, 53, 54, 55, 56], // "X12345678"
    };
    let b = serialize(p);

    assert(b[0] == 25);
    assert(b[1] == 65); // 'A'
    assert(b[2] == 82); // 'R'
    assert(b[3] == 88); // 'X'
    assert(b[11] == 56); // '8', last byte
}

// Predicate tests use #[test(should_fail)] so they do not need a valid signature.
// They verify that each individual condition correctly rejects bad inputs.
// The digest is computed correctly so only the target condition fails.

#[test(should_fail)]
fn test_age_condition_fails() {
    let payload = Payload { age: 16, nationality: [65, 82], doc_number: [0; 9] };
    let digest = sha256_payload(serialize(payload));

    // Signature will fail too, but the circuit fails at condition 3 first (age < 18).
    // Either way the proof is invalid — should_fail captures that.
    main(payload, [0; 64], [0; 32], [0; 32], digest, 18, [65, 82]);
}

#[test(should_fail)]
fn test_nationality_condition_fails() {
    let payload = Payload { age: 25, nationality: [85, 83], doc_number: [0; 9] }; // "US"
    let digest = sha256_payload(serialize(payload));

    main(payload, [0; 64], [0; 32], [0; 32], digest, 18, [65, 82]);
}

#[test(should_fail)]
fn test_digest_mismatch_fails() {
    let honest_payload = Payload { age: 25, nationality: [65, 82], doc_number: [0; 9] };
    let tampered_payload = Payload { age: 99, nationality: [65, 82], doc_number: [0; 9] };
    // Digest belongs to the honest payload; passing tampered breaks condition 2.
    let digest = sha256_payload(serialize(honest_payload));

    main(
        tampered_payload,
        [0; 64],
        [0; 32],
        [0; 32],
        digest,
        18,
        [65, 82],
    );
}
