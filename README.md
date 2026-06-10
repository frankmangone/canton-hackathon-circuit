# ZK Identity Verification — Canton APA Hackathon

Zero-knowledge proof of identity. A user proves that a document issued by a trusted authority satisfies certain conditions (age, nationality) without revealing the document contents.

For the full design rationale, security assumptions, and cryptographic details see [SPEC.md](./SPEC.md).

---

## How it works

The circuit enforces three conditions simultaneously:

1. **Valid signature** — the document digest was signed by the authority's known public key.
2. **Payload integrity** — the private document the prover holds hashes to that digest.
3. **Predicate satisfaction** — the document fields meet the verifier's conditions (minimum age, required nationality).

A valid proof means all three hold at once. The verifier learns nothing about the document beyond the fact that it passed.

---

## Prerequisites

### 1. Noir (`nargo`)

```bash
curl -L https://noirup.dev | bash
```

### 2. Barretenberg (`bb`)

```bash
curl -L https://raw.githubusercontent.com/AztecProtocol/aztec-packages/master/barretenberg/bbup/install | bash
~/.bb/bbup
```

### 3. Add both to your PATH

```bash
cp .env.example .env
source .env
```

Or add these lines permanently to your shell config (`~/.zshrc`, `~/.bashrc`, `~/.config/fish/config.fish`):

```bash
export PATH="${HOME}/.nargo/bin:${PATH}"
export PATH="${HOME}/.bb:${PATH}"
```

Verify the installs:

```bash
nargo --version   # nargo version = 1.0.0-beta.22
bb --version      # 5.0.0-nightly.*
```

---

## Proving system

The pipeline uses **UltraHonk**, Barretenberg's default proving system for EVM targets. UltraHonk is a PLONK-based system with no trusted setup requirement. The `evm` target configures it to use keccak as the hash function, which makes the proof natively verifiable by a Solidity contract on any EVM chain.

---

## Running the proof pipeline

```bash
./prove.sh
```

This runs six steps end-to-end:

| Step | Tool | Output |
|---|---|---|
| Compile circuit | `nargo compile` | `circuit/target/circuit.json` |
| Generate witness | `nargo execute` | `circuit/target/circuit.gz` |
| Write verification key | `bb write_vk` | `circuit/target/vk/vk` |
| Generate proof | `bb prove` | `circuit/target/proof/proof` |
| Verify proof | `bb verify` | prints `Proof verified successfully` |
| Write Solidity verifier | `bb write_solidity_verifier` | `circuit/target/Verifier.sol` |

The Solidity verifier at `circuit/target/Verifier.sol` is generated on every run by default. To skip it:

```bash
./prove.sh --no-contract
```

---

## Project structure

```
.
├── prove.sh              # end-to-end proof pipeline script
├── .env.example          # PATH setup for nargo and bb
├── SPEC.md               # full circuit specification
├── README.md             # this file
└── circuit/
    ├── Nargo.toml        # package manifest
    ├── Prover.toml       # witness inputs (document + verifier conditions)
    └── src/
        ├── main.nr       # circuit: Payload struct, sha256, main()
        └── tests.nr      # unit tests
```

---

## Customising the inputs

Edit `circuit/Prover.toml` to change the document or the verifier conditions.

**Document fields** (private — known only to the prover):

| Field | Example | Notes |
|---|---|---|
| `payload.dob` | `19990315` | Date of birth as `YYYYMMDD` |
| `payload.nationality` | `[65, 82]` | ISO 3166-1 alpha-2 in ASCII bytes (`"AR"`) |
| `payload.doc_number` | `[88, 49, ...]` | 9-byte ASCII document number |
| `signature` | `[104, 120, ...]` | 64-byte ECDSA signature over `digest` |

**Verifier conditions** (public — visible to the verifier):

| Field | Example | Notes |
|---|---|---|
| `cutoff_date` | `20250610` | Reference date as `YYYYMMDD` (typically today) |
| `min_age_years` | `18` | Minimum age in years |
| `required_nationality` | `[65, 82]` | Required nationality in ASCII bytes |

**Cryptographic inputs** (public — derived from the document and authority keypair):

| Field | Notes |
|---|---|
| `digest` | `SHA-256(serialize(payload))` — compute with the keygen script |
| `pubkey_x`, `pubkey_y` | Authority's secp256r1 public key coordinates |

If you change the document contents you must recompute `digest`, `pubkey_x`, `pubkey_y`, and `signature` using the authority keypair. See the Python snippet in the spec test vector section.

---

## On-chain verification

`circuit/target/Verifier.sol` is a self-contained Solidity contract generated from the circuit's verification key. Deploy it to any EVM chain and call:

```solidity
function verify(bytes calldata proof, bytes32[] calldata publicInputs) external view returns (bool)
```

The `proof` bytes come from `circuit/target/proof/proof` and `publicInputs` from `circuit/target/proof/public_inputs`.

> **Note:** The Solidity verifier is tied to a specific compiled circuit. If you recompile after changing `main.nr`, you must redeploy the contract — the verification key changes.

---

## Running the tests

```bash
cd circuit && nargo test
```
