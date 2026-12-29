# Verity Proof — evidence-grounded AI judgment

> **Current real-data edition:** [Verity Proof v2](v2/README.md) uses a BLS12-381 PLONK circuit, local CSV ingestion, pinned source signatures, and a deployable verification API. Read its acceptance gates and [test results](v2/TEST-RESULTS.md) before sensitive use. The Python code below is retained solely as the original unaudited educational prototype.
**Experimental research prototype • fully synthetic • offline verification**

## What it demonstrates
A fictional research registry records how many of seven independent data quality checks completed. It can sign a commitment to that integer and prove a threshold (for example, “at least 5 passed”) without releasing the exact count or its commitment opening. A reviewer verifies the attestation against a separately pinned key, checks source, metric, period and batch, then checks a zero-knowledge proof. No generative model is needed for the deterministic reference verdict.

The six verdicts are **VERIFIED** (proof supports), **CONTRADICTED** (proof proves the complement), **UNTRUSTED_SOURCE** (issuer absent from trust registry), **CONTEXT_MISMATCH** (wrong source scope), **INSUFFICIENT_EVIDENCE** (missing attestation/proof), and **INVALID_EVIDENCE** (signature, proof or format rejected). Missing evidence is not a proof that a claim is false. Verified means only that the specific predicate follows from the authenticated commitment; not that the source was honest.

## Quick start
Requirements: Python 3.11+ and the cryptography package (tested with Python and cryptography 50.0.0). Create a virtual environment, install `pip install -r requirements.txt`, then:
```
python demo.py --verify
python -m unittest -v
```
The included sample files are independently verifiable, with a public trust registry, 24 cases and separate labels. Open `sample/report.html` for a filterable, offline visualization of the measured verification run. It is not a live cryptographic verifier. To generate fresh artifacts with new fictional source keys and randomness:
```
python demo.py --out fresh-sample
python demo.py --out fresh-sample --verify
```
The signing key and witnesses aren't exported. Reproducibility is of semantics and test expectations, not byte-for-byte random proofs.
The external verifier must obtain public keys from a trusted registry; the bundled registry is only for these fictional fixtures.

## Protocol
Use the RFC 7919 ffdhe3072 prime modulus p and q=(p−1)/2, g=2, order-q subgroup. Derive h by hash-to-quadratic-residue with a domain-separated SHAKE256 input; no discrete logarithm between g and h is deliberately known. For x in {0,...,7}, sample r uniformly modulo q, commit C=g^x h^r mod p. The Ed25519 source signature binds the commitment and the claim scope (source, metric, period, batch, domain and version).
For a threshold k, the support set is S={k,...,7}; the contradiction set is its complement. Prove knowledge of r for at least one Y_v=C/g^v=h^r among v in S. For simulated branches choose e_i,z_i uniformly, set T_i=h^z_i / Y_i^e_i; on the real branch choose a random nonce w and T_j=h^w. Derive a transcript challenge E via SHAKE256 including the signed statement, exact scoped claim, side, version and all T_i. Set e_j=E−sum(other e_i) modulo q and z_j=w+e_j*r modulo q. Verify by reconstructing T, checking scalar bounds, subgroup membership and summed challenge. A commitment is hiding with fresh r; soundness is computational (discrete log hardness and Fiat–Shamir random-oracle assumptions). Predicate necessarily leaks the threshold outcome. Range membership discloses no exact value beyond logical inference from the predicate. Repeated overlapping threshold queries can disclose the integer: a production system needs query policies and privacy analysis.
The implementation is pedagogical and unaudited, uses Python's non-constant-time integer arithmetic, bounds the count domain, and does not implement an interoperable standard proof format. A production implementation must use reviewed proof tooling, independent security review, trusted issuer onboarding, revocation, timestamp/replay policies, canonical schema controls, rate limits and source-quality governance.

## Dataset-oriented research direction
The grant opportunity funds new evaluation datasets, not a generic verifier product. The pilot labels are independent synthetic fixture expectations; they test verifier implementation, not AI performance. No frontier model was assessed. A next stage could produce new, evidence-grounded cases from safe simulated research data pipelines, using actual reasoned model outputs and source attestations rather than hand-editing all outputs. Assess true positives/negatives, unsupported assertions and context-binding errors, then measure blind judge accuracy/headroom, calibration, and abstention separately, with independent review of ambiguous examples. Compare prose-only, provenance-only, and proof-backed verification using matched inputs; avoid exposing private witness data or label leakage. Scope exact claims; establish expert review and novelty against existing benchmarks; preregister acceptance criteria. Report limitations and all evaluation failures.
A valid signed proof from a dishonest issuer is explicitly a negative control for ground-truth inference (see test). Cryptographic evidence can strengthen source-relative truth, not act as an oracle for arbitrary real-world information.

No overlap with costs funded by another grant: disclose any related Research Pipeline Checks application and keep scopes separate. No personal data, private issuer keys, external network calls, blockchain transaction, or paid API are needed for this demonstration. Any submission, identity disclosure, hosting or spending needs separate approval.

## Research references
- NIST: [Zero-Knowledge Proofs](https://csrc.nist.gov/Projects/pec/zkproof)
- RFC 7919 Appendix A.2: [FFDHE group](https://datatracker.ietf.org/doc/html/rfc7919#appendix-A.2)
- RFC 8032: [Ed25519](https://www.rfc-editor.org/rfc/rfc8032)
- Cramer, Damgård, Schoenmakers (CRYPTO '94): [proofs of partial knowledge](https://berry.win.tue.nl/papers/crypto94.pdf)
- [Sampura Research Alignment Judge Index and RFP](https://sampura.org/leaderboard/) — application deadline Jan 11, 2027, 23:59 UTC. Individual applications accepted; no award promised. AI assistance permitted, but proposal must reflect applicant input. Confirm private CV submission, dataset license, funding timing and contract gates before submitting.
