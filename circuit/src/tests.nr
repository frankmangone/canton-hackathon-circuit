use crate::{Payload, serialize, sha256_payload, main};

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
