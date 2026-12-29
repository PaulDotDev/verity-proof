# Extended validation (execution pending)

This suite adds every row of the official [2020 Census Table 2](https://www2.census.gov/programs-surveys/decennial/2020/data/apportionment/apportionment-2020-table02.pdf), excluding the summary rows. The 52 area values were checked arithmetically against both published totals: 331,449,281 for 50 states plus DC, and 334,735,155 including Puerto Rico. The two batches contain 32 and 20 observations respectively, with totals 195,356,325 and 139,378,830. The source data arithmetic has been checked; expanded cryptographic and adversarial tests are not yet reported as passed.

Run from `v2` after the standard setup:

```bash
npm test
node --test --test-concurrency=1 --test-force-exit validation/extended.test.mjs
```

Checks include four actual ZK proofs (threshold equality and exactly one above for each of the two batches), signed-scope proof replay, legal-range altered proof evaluations, malformed evidence and issuer permissions. Direct witness tests recompute commitments and challenge circuit constraints, including incorrect comparison bits, zero/oversized counts, nonzero padding, numeric overflow, salt overflow and incorrect roots. This is not an independent security audit. No cross-batch ZK aggregate is claimed: the national total check is plaintext arithmetic on public data and the two private threshold proofs are separate.

All keys and proof packets in the suite are generated in memory. The publisher did not sign the example data extract. No paid API, personal data, external issuer communication or deployment is needed.
