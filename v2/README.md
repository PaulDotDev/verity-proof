# Verity Proof v2 — deployable real-data verification
**Real-data verification release candidate for controlled pilots.**

Validated using actual U.S. Census 2020 population figures: 88,884,977 across three selected states, with an 80-million threshold verified and a 90-million threshold contradicted. See [example source](examples/README.md) and [measured test results](TEST-RESULTS.md). Independent cryptographic and application security review is required before sensitive or public use.

Verity verifies an exact numerical assertion over data committed and signed by an enrolled issuer. It uses Circom constraints, PLONK on BLS12-381, upstream Poseidon parameters and Ed25519 signatures. No AI model, blockchain transaction, external inference service or private-data upload is needed. Unlike v1, the zero-knowledge circuit actually computes the sum of private input rows and constrains the comparison to the signed threshold.

## Supported real-world statement
"According to an enrolled issuer, the sum of this exact batch of 1–32 unsigned 32-bit integer observations is at least the stated threshold." Examples: inventory unit totals, financial amounts in an explicitly declared fixed-point unit (e.g., cents), aggregate quality checks and population counts. Values must be nonnegative whole units fitting 0..4,294,967,295 per row. The threshold is bounded to 0..137,438,953,471. The maximum valid sum is 137,438,953,440. Use one fixed threshold per signed attestation. Large datasets can be partitioned into independently signed 32-row batches; **this release does not prove one confidential aggregate over an arbitrary number of batches.** Negative, floating-point, unstructured text, photos, video and arbitrary news claims are not supported.

### Trust model
- The issuer validates the local CSV and signs the commitment, exact metric, unit, period, batch, row count, threshold, source reference, issue/expiry times and key ID.
- The private witness is the ordered numeric values and randomized 128-bit salt. The proof demonstrates range bounds, canonical zero padding after the signed row count, in-circuit sum, exact comparison bit, and matching commitment. It never transmits the witness or raw CSV to the verifier.
- The verifier uses an out-of-band trusted issuer public-key registry, release-pinned verification key and caller's **independently supplied expected claim**. The issuer must be allowed to attest that metric/unit. Revocation, expiration and context mismatch are distinct verdicts. Mathematical contradiction is returned only for a valid proof of the opposite predicate; missing evidence is not false information.
- CSV record identifiers are validated and checked for uniqueness by the source importer, but the circuit commits the ordered **values**, not individual record IDs or the original PDF/CSV bytes. The signed scope identifies the batch. A dishonest or compromised trusted issuer can sign false data. This is not universal truth detection, content provenance for arbitrary media, or independent source verification.
- Threshold and result bit are public; repeated issuer-created thresholds can disclose the private count by inference. Implement business policy limiting issuance, use a fresh salt for every attestation, never issue multiple ranges over the same confidential dataset without privacy review.

## Build, proof and verify locally
Node 24+ (tested Node 24.24.0). Linux/macOS shell with curl and GNU b2sum/sha256sum (or corresponding equivalents). No production server credentials needed.

```bash
cd v2
npm ci --ignore-scripts
bash scripts/setup.sh
npm test
node scripts/demo-public.mjs
node cli.mjs verify examples/claim.json examples/packet.json examples/trust.json \
  "$(sha256sum artifacts/verification_key.json | cut -d' ' -f1)"
```

Setup downloads the official BLS12-381 2^14 prepared powers-of-tau ceremony from the snarkjs documentation, validates the published BLAKE2b-512 digest, verifies the public ceremony transcript using snarkjs, compiles the exact circuit and derives PLONK proving/verification keys. The prepared artifact has eight contributions according to upstream. No locally generated trusted setup is used. Generated artifacts and the 35 MB proving key are not committed; inspect hashes and verify the release pin and independently approve the key at deployment. `artifacts/HASHES.txt` records the built artifacts. Generate proving artifacts yourself from pinned lockfile and verify hash before using any supplied proof infrastructure. Package script generates BLS-specific Poseidon constants from circomlibjs 0.2.0 and reuses the pinned circomlib 2.0.5 circuit template. No custom elliptic curve or permutation implementation.

### Real source onboarding
To use real data:
1. An authorized operator creates and securely stores an Ed25519 key. `node cli.mjs keygen issuer.pem issuer.pub.pem` creates keys without overwriting files. Use authorized KMS/HSM or offline key custody for sensitive deployments; do not commit or share private PEM.
2. Build a small CSV exactly `record_id,value`, one to 32 lines, unique ASCII IDs matching [A-Za-z0-9_.:-], canonical unsigned decimal values. Never include PII in IDs. See examples.
3. Create a claim JSON matching `examples/claim.json`, with unique batch ID and meaningful source reference, exact unit and date range, declared row count, one threshold as a decimal string.
4. `node cli.mjs issue claim.json data.csv issuer.pem your-key-id packet.json`. The default packet TTL is 24h. Source signing and proof generation are local; it creates a private-mode proof packet, not a witness file. Do not upload the CSV to the verifier.
5. An independent verifier operator enrolls only known public keys in the trust config (schema, issuer, key ID, PEM, validity window, revocation boolean, allowed metric/unit list). Verify identity out of band. Trust file must not be client-supplied.
6. Verify using the expected claim obtained independently and the packet, with `node cli.mjs verify claim.json packet.json trust.json APPROVED_VKEY_SHA256`.

The public demonstration uses actual U.S. Census Bureau 2020 Table 2 data for California, Texas, New York (88,884,977), imported and attested by a locally generated example importer key, **not signed by the Census Bureau**. See examples/README.md. The demo packet is regenerated as required and expires automatically.

## Deployment
The verifier API never receives source private keys or raw observations and does not generate proofs. Requires a separately managed pinned verification key and trust registry, 32+ character strong operator API token, per-process 60/minute global request limit, max two concurrent isolated verifiers, 12s verification deadline, 32KiB body limit, no payload logs, no client-controlled URLs or file paths, fail-closed startup, context and signature checks before proof verification. Remote callers must provide an exact expected claim and signed packet. HTTP is local-loopback by default. Container runs as nonroot and requires read-only config.

```bash
# Use public demo first; for production use an independently enrolled trust registry.
mkdir -p config
cp examples/trust.json config/trust.json
cp artifacts/verification_key.json config/verification_key.json
export VERITY_TRUST_FILE="$PWD/config/trust.json"
export VERITY_VKEY_FILE="$PWD/config/verification_key.json"
export VERITY_VKEY_SHA256="$(sha256sum config/verification_key.json | cut -d' ' -f1)"
export VERITY_API_TOKEN="$(openssl rand -hex 32)"
npm start
```

`GET /healthz` readiness. `POST /v2/verify` JSON `{"claim":{...},"packet":{...}}` with Authorization: Bearer token. Example calling from a second shell with its operator's token:
```bash
node -e 'const f=require("fs");console.log(JSON.stringify({claim:JSON.parse(f.readFileSync("examples/claim.json")),packet:JSON.parse(f.readFileSync("examples/packet.json"))}))' |
  curl --fail-with-body http://127.0.0.1:8080/v2/verify -H "Authorization: Bearer $VERITY_API_TOKEN" -H 'Content-Type: application/json' --data-binary @-
```
See openapi.yaml. Docker Compose offers local port binding, resource caps, non-root read-only deployment, no capabilities and healthchecks; container runtime was unavailable in this test environment, so it has not been executed. Verify configuration readability under the container UID.

## Production acceptance gates (do not skip)
- This is a functional **release candidate** not an audited production cryptosystem. Independently review the circuit, generated Poseidon constants/field configuration, library security, proof shape, canonical signed fields and trust/issuer governance. Check trusted setup transcript/hash and exact verification key against an independently rebuilt release. BLS12-381 selected following current snarkjs guidance against BN254 for new projects.
- Pin and scan container base image digest and dependency lock; enforce TLS through a private network/reverse proxy and managed identity, authorization per tenant/source, distributed rate limiting, rotation, revocation reload/change control, monitoring without sensitive payloads, and disaster recovery. Current API is a single-operator/tenant verifier; not a multi-tenant SaaS.
- Review source authenticity separately, completeness/selection and units. Validate issuer key control and attestation statement definition. External issuer integrations and signed document provenance need independent verification. No live production deployment authorized or performed.
- Perform independent protocol review, load, resource-exhaustion, side-channel, malformed packet/fuzzing, SRS and key provenance tests. The proving process holds private rows in memory; consider secure execution, process isolation, confidential-data policies and memory management. Do not point the demo trust registry at real sensitive data.
- Verification results are implementation tests, not an AI judge benchmark. Any model evaluation requires an independent labeled dataset, blind matched comparisons, appropriate controls, and measured accuracy and abstention.

## Primary references
- [snarkjs upstream docs and public ceremony](https://github.com/iden3/snarkjs/blob/master/README.md)
- [Circom documentation](https://docs.circom.io/)
- [circomlib circuits](https://github.com/iden3/circomlib)
- [circomlibjs](https://github.com/iden3/circomlibjs)
- [NIST ZK proofs](https://csrc.nist.gov/Projects/pec/zkproof)
- [RFC 8032 Ed25519](https://www.rfc-editor.org/rfc/rfc8032)
