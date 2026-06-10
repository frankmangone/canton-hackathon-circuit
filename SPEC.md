# ZK Identity Verification — Circuit Specification

## Overview

This document specifies a zero-knowledge circuit for identity verification. It allows a **prover** to demonstrate that a document issued by a trusted authority satisfies certain conditions — without revealing the document's contents.

The intended audience is teams integrating with or building on top of this system who may not have a background in zero-knowledge proofs. The goal of this document is to make the design decisions explicit and the security guarantees precise.

---

## What Problem Are We Solving?

A user holds a signed identity document (e.g. an age credential, a nationality record, a KYC result). A verifier wants to confirm that the document satisfies some conditions — for example, that the user is over 18 and holds a specific nationality — without the user having to reveal any other information from the document.

Classical approaches require either:
- Revealing the full document (privacy violation), or
- Trusting the authority to answer queries on the user's behalf (availability and trust dependency).

A ZK circuit solves both: the user generates a proof locally, and the verifier checks the proof. No raw document data is ever transmitted.

---

## System Roles

| Role | Description |
|---|---|
| **Authority** | Issues and signs identity documents. Holds a private signing key. Its public key is known to all verifiers. |
| **Prover (User)** | Holds a signed document. Runs the circuit to generate a proof satisfying a verifier's conditions. |
| **Verifier** | Holds the authority's public key and a set of conditions. Checks the ZK proof without seeing the document. |

---

## Document Model

### Payload

An identity document is a **fixed-schema byte payload**: an ordered, contiguous serialization of a known set of fields. The schema — field names, their types, and their byte positions — is agreed upon in advance by all parties.

**Example schema (v1):**

| Field | Type | Bytes | Offset | Notes |
|---|---|---|---|---|
| `dob` | `u32` | 4 | 0 | Date of birth as `YYYYMMDD`, big-endian |
| `nationality` | `[u8; 2]` | 2 | 4 | ISO 3166-1 alpha-2 ASCII (e.g. `"AR"`) |
| `doc_number` | `[u8; 9]` | 9 | 6 | ASCII |

The serialized payload is the concatenation of all field bytes in order:

```
payload = dob_bytes || nationality_bytes || doc_number_bytes
          (4 bytes)     (2 bytes)            (9 bytes)
```

**Total: 15 bytes for the v1 schema.** The circuit is compiled against a specific schema version; changing the schema requires recompiling the circuit.

#### Why date of birth instead of age

Storing a pre-computed `age` would require the authority to reissue the document every year as the holder ages, or accept that the value becomes stale. Date of birth is a static, immutable fact. The age predicate is evaluated inside the circuit at proof time, against a `cutoff_date` supplied by the verifier — making the document permanently valid while keeping the age check current.

### Digest

The **digest** is the SHA-256 hash of the serialized payload:

```
digest = SHA256(payload)
```

The authority signs the digest, not the raw payload. This is standard practice and means the authority need not store the payload after signing.

### Signature

The authority signs the digest using **ECDSA over secp256r1** (also known as P-256). This produces a 64-byte signature `(r, s)`.

```
signature = ECDSA_Sign(authority_private_key, digest)
```

---

## What the Circuit Proves

The circuit takes a mix of **public** and **private** inputs and asserts three conditions. If all three hold, a valid proof is generated. A verifier accepting the proof gains the following guarantees:

### Condition 1 — Valid Signature

> The digest was signed by the authority whose public key is known to the verifier.

**Formal statement:**
```
ECDSA_Verify(authority_pubkey, digest, signature) == true
```

**Public inputs:** `authority_pubkey`, `digest`
**Private inputs:** `signature`

**What this guarantees:** The digest was produced or endorsed by the legitimate authority. No other party could have produced a valid signature without the authority's private key.

### Condition 2 — Payload Integrity

> The private payload the prover holds is the exact document that was signed — not a forged or modified one.

**Formal statement:**
```
SHA256(payload) == digest
```

**Public inputs:** `digest`
**Private inputs:** `payload`

**What this guarantees:** Conditions 1 and 2 together form a chain of trust: `authority signed digest` AND `digest = hash(payload)` implies `authority signed payload`. The prover cannot substitute a different payload that satisfies the predicate conditions without breaking either the hash or the signature.

### Condition 3 — Predicate Satisfaction

> The contents of the document satisfy the verifier's conditions.

**Formal statement (example):**
```
payload.dob + min_age_years * 10000 <= cutoff_date
payload.nationality == required_nationality
```

**Public inputs:** `cutoff_date`, `min_age_years`, `required_nationality`
**Private inputs:** `payload`

**What this guarantees:** The document fields meet the stated criteria. Combined with Condition 2, this means the *authority-endorsed* fields meet the criteria — not just any values the prover claims.

#### Age arithmetic

Dates are encoded as `YYYYMMDD` integers (e.g. `19990315` for March 15, 1999). Adding `N * 10000` to a date advances its year component by exactly N years, landing on the same month and day. The inequality `dob + min_age_years * 10000 <= cutoff_date` is therefore exact — it passes on the precise birthday and every day after, with no leap-year approximation. The verifier supplies `cutoff_date` (typically today's date); if they supply a past or future date, they only relax or tighten their own constraint.

#### Which conditions are checked is fixed per circuit

The set of predicates in Condition 3 is **compiled into the circuit** and cannot be toggled at runtime. A verifier that needs to check age but not nationality uses a different compiled circuit than one that checks both.

This is a deliberate design choice. The alternative — runtime activation flags — would allow a prover to disable checks by flipping a public input, making the trust model harder to reason about. With one circuit per policy, the verification key itself is the authoritative statement of what is being proved: a verifier selects which circuit to accept proofs from, and that selection encodes their full policy.

For this implementation, the current circuit checks **both age and nationality**. Additional circuits (e.g. age-only, nationality-only) can be compiled from the same codebase by adjusting the `main` function and recompiling. Each produces a distinct verification key.

---

## Input Summary

| Input | Visibility | Description |
|---|---|---|
| `payload` | **Private** | Serialized document bytes |
| `signature` | **Private** | ECDSA signature over the digest |
| `pubkey_x`, `pubkey_y` | **Public** | The authority's known public key (x, y coordinates) |
| `digest` | **Public** | SHA-256 hash of the payload |
| `cutoff_date` | **Public** | Reference date as `YYYYMMDD`, supplied by verifier |
| `min_age_years` | **Public** | Minimum age in years |
| `required_nationality` | **Public** | Required ISO 3166-1 alpha-2 code |

"Public" here means the verifier sees this value and uses it to check the proof. "Private" means it is known only to the prover and is never revealed.

---

## Security Assumptions

1. **SHA-256 collision resistance.** An adversary cannot find two payloads with the same digest. If they could, Condition 2 would be bypassable.
2. **ECDSA unforgeability.** An adversary without the authority's private key cannot produce a valid signature for a new digest.
3. **Honest authority.** The authority only signs payloads that correspond to real identity documents. The circuit cannot detect a corrupt authority that signs false data.
4. **Correct circuit compilation.** The proof is only as strong as the circuit. Both prover and verifier must use the same compiled circuit (identified by its verification key).

---

## Future Extension: Hash-Based Keys

The current design uses a **fixed positional schema**: field names are implicit in the byte offsets. This is simple and efficient, but requires schema coordination at compile time.

A more flexible future design could use **hash-based key identifiers**:

- Each field is represented as a `(key_hash, value)` pair, where `key_hash = SHA256("field_name")`.
- The payload is a sorted list of such pairs.
- A condition can reference a field by its key hash, without the circuit needing to know the field name directly.

This would enable:
- Schema evolution without circuit recompilation (fields can be added without invalidating proofs for older conditions).
- Selective disclosure of individual fields without revealing which other fields exist.

The tradeoff is circuit complexity: the prover must demonstrate that a given key hash appears in the payload at the correct position, which requires either a fixed-length merkle structure or a sorted array with membership proofs.

For the current hackathon implementation, the fixed schema is the right choice. The hash-based approach is noted here so that the design can evolve without a rearchitecture.

---

## Cryptographic Primitives

| Primitive | Purpose | Noir stdlib |
|---|---|---|
| SHA-256 | Payload → digest | `std::hash::sha256` |
| ECDSA / secp256r1 | Signature verification | `std::ecdsa_secp256r1` |

---

## Circuit Interface (Noir)

```
fn main(
    // Private inputs
    payload:              Payload,   // { dob: u32, nationality: [u8;2], doc_number: [u8;9] }
    signature:            [u8; 64],
    // Public inputs
    pubkey_x:             pub [u8; 32],
    pubkey_y:             pub [u8; 32],
    digest:               pub [u8; 32],
    cutoff_date:          pub u32,   // YYYYMMDD, e.g. 20250610
    min_age_years:        pub u32,   // e.g. 18
    required_nationality: pub [u8; 2],
)
```

---

## Test Vector (Example)

```toml
# Prover.toml — example values for testing

# Document: dob=19990315 (March 15, 1999), nationality="AR", doc_number="X12345678"
# Verifier conditions: at least 18 years old as of 2025-06-10, nationality must be "AR"

cutoff_date = 20250610
min_age_years = 18
required_nationality = [65, 82]   # "AR" in ASCII
```

The `digest`, `pubkey_x`, `pubkey_y`, and `signature` are derived from the test authority keypair and the payload above. See the test suite for the full values.
