# Verity Proof

**Cryptographic evidence verification for real-world numerical claims.**

Verity enables an organization to prove that a numerical assertion follows from an authenticated dataset without disclosing the underlying records to the verifier. It combines zero-knowledge proofs (PLONK on BLS12-381), Circom arithmetic constraints, salted Poseidon commitments and Ed25519 source signatures.

The current implementation is a functional release candidate for controlled real-data pilots. It includes a local data-ingestion and proving CLI, an authenticated verification API, reproducible proof infrastructure and a tested public-data example. No generative AI, blockchain or external inference service is required.

## Evidence retrieval for publications and quotations

[Try the public Evidence Explorer](https://verity-proof-explorer.heartylime65536.chatgpt.site) — browser-local, no account needed, with live Federal Register discovery, real NASA examples, local text input and integrity receipts. The public browser explorer is separate from the private Python indexing engine and numerical ZK verifier; it does not expose their server or store visitor text.

The [text evidence engine](evidence/README.md) adds public source discovery, verified Federal Register metadata and GPO publication ingestion, NASA PDF ingestion, local text and authorized PDF import, persistent passage and exact quotation search, chronology and counter-evidence, and independently checkable SHA-256 Merkle inclusion receipts. It is separate from the numerical PLONK verifier: cryptographic integrity is not automatic truth or speaker attribution.

Two real NASA records were tested: a pre-event Federal Register notice and the subsequently published meeting minutes. The engine found their exact wording, correctly withheld confirmation before the event, rejected altered wording within the indexed corpus, and validated receipt integrity. A 10,000-document generated capacity test indexed 26.1 million characters; the exact quotation and lexical retrieval succeeded. See [the measured results, use instructions and limitations](evidence/README.md).

## Real-data validation

The included [CSV extract](v2/examples/census-2020.csv) is drawn from the [U.S. Census Bureau's 2020 apportionment population table](https://www2.census.gov/programs-surveys/decennial/2020/data/apportionment/apportionment-2020-table02.pdf), with resident population as of April 1, 2020.

| State | Resident population |
| --- | ---: |
| California | 39,538,223 |
| Texas | 29,145,505 |
| New York | 20,201,249 |
| **Total** | **88,884,977** |

Two independently generated proofs were tested against these values:

| Claim | Verified result |
| --- | --- |
| Combined population is at least 80,000,000 | `VERIFIED` |
| Combined population is at least 90,000,000 | `CONTRADICTED` |

The local importer signs the three-row extract, not the Census Bureau itself. The original table remains available for independent verification. The proof confirms the arithmetic and threshold comparison over the committed values, not the authenticity of the original PDF or completeness of the table.

**Measured results:** Official ceremony digest and transcript verified; BLS12-381 circuit compiled; real-data threshold tests, maximum 32-row numeric boundary, malformed/tampered proof rejection, issuer revocation, expiration, scope checks and live local HTTP integration all passed. The three-row proof took approximately 20 seconds and the packet was approximately 3.5 KB on the test environment. [Baseline test results](v2/TEST-RESULTS.md). The [extended validation](v2/validation/README.md) also passed four actual PLONK proofs covering all 52 Census areas in independent 32- and 20-row batches, including exact-threshold and one-above comparisons, mutated proofs and 11 rejected circuit witnesses.

## How it works

1. **Ingest** authorized data from a local CSV, using explicit units, unique record identifiers and a scoped claim.
2. **Commit and prove** the sum and threshold comparison inside a zero-knowledge circuit. The issuer retains the source values and private key.
3. **Attest** the commitment, metric, unit, period, batch, threshold, source reference and validity window with an enrolled issuer's signature.
4. **Verify** the proof against a pinned verification key, independent claim and trusted issuer registry.
5. **Return** a deterministic verdict with a reason, without receiving the raw observations.

| Verdict | Meaning |
| --- | --- |
| `VERIFIED` | Valid evidence establishes the stated predicate. |
| `CONTRADICTED` | Valid evidence establishes the complement. |
| `INSUFFICIENT_EVIDENCE` | Required evidence is absent. |
| `INVALID_EVIDENCE` | Signature, proof or format is invalid. |
| `CONTEXT_MISMATCH` | Evidence describes a different claim. |
| `UNTRUSTED_SOURCE` | Issuer/key is not authorized or trusted. |
| `STALE_EVIDENCE` | Evidence is expired or issued outside the allowed time. |

## Run locally

Requires Node.js 24+, curl, a POSIX shell, and GNU checksum utilities (or equivalents).

```bash
cd v2
npm ci --ignore-scripts
bash scripts/setup.sh
npm test
node scripts/demo-public.mjs
node cli.mjs verify examples/claim.json examples/packet.json examples/trust.json \
  "$(sha256sum artifacts/verification_key.json | cut -d' ' -f1)"
```

The setup script downloads and verifies the upstream public BLS12-381 ceremony, compiles the circuit and derives the proving artifacts. The example command issues a fresh proof from the Census extract.

For your own data, read [issuer onboarding and CSV format](v2/README.md#real-source-onboarding). Run the [verification service](v2/README.md#deployment) with an independently enrolled trust registry and API token. The [OpenAPI specification](v2/openapi.yaml) describes the HTTP interface.

## Potential applications

- Privacy-preserving financial and inventory threshold reporting, with declared nonnegative integer or fixed-point units.
- Evidence-backed research and quality-assurance metrics.
- Verification of numerical assertions made by AI systems, rather than relying on the model's confidence or prose.
- Independent checks of public statistics against a defined source and scope.

## Scope and deployment status

This version verifies a single aggregate threshold over 1–32 private unsigned 32-bit integer observations per signed batch. It commits the ordered numeric values; it does not cryptographically bind original file bytes or individual row IDs. Multiple batches may be verified independently, but private cross-batch aggregation is not implemented.

Cryptographic validity is not a universal truth detector: a malicious or compromised trusted issuer could sign inaccurate source data. Missing evidence is not proof of falsehood. The numerical ZK circuit does not support unstructured text, images, video or arbitrary news claims. The separate text evidence engine retrieves and validates passages; it does not prove arbitrary claims. No frontier-model accuracy or headroom has been measured.

The local CLI and HTTP verification tests have passed. The Docker/Compose configuration is supplied but has not been exercised in a container runtime. No public service is deployed, and the circuit and application have not undergone independent security review. Before sensitive or public deployment, complete the [production acceptance gates](v2/README.md#production-acceptance-gates-do-not-skip), including key custody, source governance, TLS, access controls, load testing and independent cryptographic review.

## Repository guide

- [Implementation, setup and deployment](v2/README.md)
- [Real source and example](v2/examples/README.md)
- [Release candidate verification report](v2/TEST-RESULTS.md)
- [Zero-knowledge circuit](v2/circuit/batch.circom)
- [API contract](v2/openapi.yaml)
- [Integration tests](v2/tests/integration.test.mjs)
- [Historical v1 regression fixtures](sample/README.md): retained for reproducibility; separate from the current real-data implementation.

## Technical references

- [snarkjs](https://github.com/iden3/snarkjs)
- [Circom](https://docs.circom.io/)
- [NIST Zero-Knowledge Proofs](https://csrc.nist.gov/Projects/pec/zkproof)
- [RFC 8032: Ed25519](https://www.rfc-editor.org/rfc/rfc8032)
