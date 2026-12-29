#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p artifacts
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
url=https://circom.info/pot28_bls12381_0008_prepared_14.ptau
expected=c74e0651cacee1b36aa895a3473411382247ecd62e1c41a8ab0dc608d7e34821012be81e0fc749bc7094ffece53012c2292ffcaf0b999634e11cb347dde92b83
curl -fL --max-time 180 "$url" -o "$tmp/setup.ptau"
echo "$expected  $tmp/setup.ptau" | b2sum -c -
node_modules/.bin/snarkjs powersoftau verify "$tmp/setup.ptau"
npm run build:circuit
node_modules/.bin/snarkjs plonk setup artifacts/batch.r1cs "$tmp/setup.ptau" artifacts/batch.zkey
node_modules/.bin/snarkjs zkey export verificationkey artifacts/batch.zkey artifacts/verification_key.json
echo "dea28b7c42797ea429f4c64061073c245775aa6989c8efd83163b5a903bbfa7c  artifacts/verification_key.json" | sha256sum -c -
sha256sum artifacts/verification_key.json artifacts/batch.r1cs artifacts/batch.zkey artifacts/batch_js/batch.wasm
