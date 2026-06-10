#!/usr/bin/env bash
# End-to-end ZK proof pipeline for the identity circuit.
#
# Steps:
#   1. Compile Noir circuit → ACIR bytecode
#   2. Execute circuit with Prover.toml inputs → witness
#   3. Write verification key (EVM target, keccak hash)
#   4. Generate proof
#   5. Verify proof natively
#   6. Write Solidity verifier contract
#
# Usage:
#   ./prove.sh              # run everything
#   ./prove.sh --no-contract  # skip Solidity verifier generation

set -euo pipefail

# Load .env if present (adds nargo and bb to PATH)
if [[ -f "$(dirname "$0")/.env" ]]; then
  # shellcheck source=/dev/null
  source "$(dirname "$0")/.env"
fi

BB="${HOME}/.bb/bb"

# Dependency checks
if ! command -v nargo &>/dev/null; then
  echo "Error: nargo not found. Install it with: curl -L https://noirup.dev | bash"
  echo "Then add ~/.nargo/bin to your PATH (see .env.example)."
  exit 1
fi
if [[ ! -x "${BB}" ]]; then
  echo "Error: bb not found at ${BB}. Install it with: curl -L https://raw.githubusercontent.com/AztecProtocol/aztec-packages/master/barretenberg/bbup/install | bash && ~/.bb/bbup"
  echo "Then add ~/.bb to your PATH (see .env.example)."
  exit 1
fi
CIRCUIT_DIR="$(cd "$(dirname "$0")/circuit" && pwd)"
OUT_DIR="${CIRCUIT_DIR}/target"
TARGET="evm"  # keccak hash, ZK-enabled; produces an EVM-compatible proof and Solidity verifier

BYTECODE="${OUT_DIR}/circuit.json"
WITNESS="${OUT_DIR}/circuit.gz"
VK_DIR="${OUT_DIR}/vk"
VK="${VK_DIR}/vk"
PROOF_DIR="${OUT_DIR}/proof"
PROOF="${PROOF_DIR}/proof"
PUBLIC_INPUTS="${PROOF_DIR}/public_inputs"
CONTRACT="${OUT_DIR}/Verifier.sol"

SKIP_CONTRACT=false
if [[ "${1:-}" == "--no-contract" ]]; then
  SKIP_CONTRACT=true
fi

echo "==> [1/6] Compiling circuit"
nargo compile --program-dir "${CIRCUIT_DIR}"

echo "==> [2/6] Executing circuit (generating witness from Prover.toml)"
nargo execute --program-dir "${CIRCUIT_DIR}"

echo "==> [3/6] Writing verification key"
"${BB}" write_vk \
  --bytecode_path "${BYTECODE}" \
  --output_path   "${VK_DIR}" \
  --verifier_target "${TARGET}"

echo "==> [4/6] Generating proof"
"${BB}" prove \
  --bytecode_path "${BYTECODE}" \
  --witness_path  "${WITNESS}" \
  --vk_path       "${VK}" \
  --output_path   "${PROOF_DIR}" \
  --verifier_target "${TARGET}"

echo "==> [5/6] Verifying proof"
"${BB}" verify \
  --proof_path         "${PROOF}" \
  --public_inputs_path "${PUBLIC_INPUTS}" \
  --vk_path            "${VK}" \
  --verifier_target    "${TARGET}"

if [[ "${SKIP_CONTRACT}" == false ]]; then
  echo "==> [6/6] Writing Solidity verifier"
  "${BB}" write_solidity_verifier \
    --vk_path       "${VK}" \
    --output_path   "${CONTRACT}" \
    --verifier_target "${TARGET}" \
    --optimized
  echo "    Contract written to: ${CONTRACT}"
else
  echo "==> [6/6] Skipping Solidity verifier (--no-contract)"
fi

echo ""
echo "Done. Artifacts in ${OUT_DIR}:"
ls -lh "${OUT_DIR}"
