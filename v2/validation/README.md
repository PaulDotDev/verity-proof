# Extended validation — passed December 28, 2026

This suite adds every row of the official [2020 Census Table 2](https://www2.census.gov/programs-surveys/decennial/2020/data/apportionment/apportionment-2020-table02.pdf), excluding the summary rows. The 52 area values were checked arithmetically against both published totals: 331,449,281 for 50 states plus DC, and 334,735,155 including Puerto Rico. The two batches contain 32 and 20 observations respectively, with totals 195,356,325 and 139,378,830. Both baseline and extended suites completed successfully (exit 0) after rebuilding the official ceremony and matching every pinned artifact hash.

Run from `v2` after the standard setup:

```bash
npm test
node --test --test-concurrency=1 --test-force-exit validation/extended.test.mjs
```

Checks include four actual ZK proofs (threshold equality and exactly one above for each of the two batches), signed-scope proof replay, legal-range altered proof evaluations, malformed evidence and issuer permissions. Direct witness tests recompute commitments and challenge circuit constraints, including incorrect comparison bits, zero/oversized counts, nonzero padding, numeric overflow, salt overflow and incorrect roots. This is not an independent security audit. No cross-batch ZK aggregate is claimed: the national total check is plaintext arithmetic on public data and the two private threshold proofs are separate.

All keys and proof packets in the suite are generated in memory. The publisher did not sign the example data extract. No paid API, personal data, external issuer communication or deployment is needed.

## Observed results

Node 24.24.0; dependencies installed from the pinned lockfile. The ceremony hash and transcript verified; compiled proof artifacts reproduced the committed hashes. The baseline integration suite passed in 68.05 s. Extended suite: **4/4 test groups passed in 82.36 s**.

| Batch | Rows | Threshold | Verdict | Proof + verification | Packet |
| --- | ---: | ---: | --- | ---: | ---: |
| A | 32 | 195,356,325 | VERIFIED | 21.144 s | 3,509 B |
| A | 32 | 195,356,326 | CONTRADICTED | 19.628 s | 3,504 B |
| B | 20 | 139,378,830 | VERIFIED | 19.819 s | 3,508 B |
| B | 20 | 139,378,831 | CONTRADICTED | 18.630 s | 3,506 B |

The adversarial test group rejected a re-signed changed scope, cross-batch proof reuse, mutated evaluations, malformed points/scalars, wrong curve, unauthorized/revoked issuers, expired/future evidence and missing packets. Direct witness checks accepted the three valid baselines and rejected all eleven invalid witnesses, with recomputed commitments where applicable. Expected assertion errors were emitted during negative witness tests. The upstream Node listener warning remains; further long-running prover/server load and side-channel testing and independent review are required. These timings describe one run, not a production SLA or AI judge benchmark.
