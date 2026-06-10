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

| Field | Type | Bytes | Offset |
|---|---|---|---|
| `age` | `u8` | 1 | 0 |
| `nationality` | `[u8; 2]` | 2 | 1 |
| `doc_number` | `[u8; 9]` | 9 | 3 |

The serialized payload is the concatenation of all field bytes in order:

```
payload = age_byte || nationality_bytes || doc_number_bytes
          (1 byte)     (2 bytes)            (9 bytes)
```

**Total: 12 bytes for the v1 schema.** The circuit is compiled against a specific schema version; changing the schema requires recompiling the circuit.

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
payload.age >= min_age
payload.nationality == required_nationality
```

**Public inputs:** `min_age`, `required_nationality`
**Private inputs:** `payload`

**What this guarantees:** The document fields meet the stated criteria. Combined with Condition 2, this means the *authority-endorsed* fields meet the criteria — not just any values the prover claims.

---

## Input Summary

| Input | Visibility | Description |
|---|---|---|
| `payload` | **Private** | Serialized document bytes |
| `signature` | **Private** | ECDSA signature over the digest |
| `authority_pubkey` | **Public** | The authority's known public key (x, y coordinates) |
| `digest` | **Public** | SHA-256 hash of the payload |
| `min_age` | **Public** | Minimum age condition |
| `required_nationality` | **Public** | Required nationality code |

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
    payload:    [u8; 12],
    signature:  [u8; 64],
    // Public inputs
    pubkey_x:            pub [u8; 32],
    pubkey_y:            pub [u8; 32],
    digest:              pub [u8; 32],
    min_age:             pub u8,
    required_nationality: pub [u8; 2],
)
```

---

## Test Vector (Example)

```toml
# Prover.toml — example values for testing

# Payload bytes for: age=25, nationality="AR", doc_number="X12345678"
# (constructed and signed by the test authority keypair)

min_age = 18
required_nationality = [65, 82]  # "AR" in ASCII
```

The `digest`, `pubkey_x`, `pubkey_y`, and `signature` are derived from the test authority keypair and the payload above. See the test suite for the full values.
