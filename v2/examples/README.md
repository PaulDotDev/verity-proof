# Real public-data verification

**Source:** [U.S. Census Bureau, 2020 Census apportionment Table 2](https://www2.census.gov/programs-surveys/decennial/2020/data/apportionment/apportionment-2020-table02.pdf), resident population on April 1, 2020.

| State | Population |
| --- | ---: |
| California | 39,538,223 |
| Texas | 29,145,505 |
| New York | 20,201,249 |
| Total | 88,884,977 |

The [included CSV](census-2020.csv) is a three-row extract. Two threshold predicates were tested and independently verified by the integration suite:

- At least 80 million: `VERIFIED`.
- At least 90 million: `CONTRADICTED`.

The local example importer signs the committed extract; the packet is not signed by the Census Bureau. The proof establishes the aggregate comparison over the committed ordered values. It does not establish the publisher's signature, complete table coverage, cryptographic row identity, or independent source truth. Verify the published table before relying on source authenticity.

After building the artifacts, run `node scripts/demo-public.mjs` in the `v2` directory to generate a fresh 24-hour packet supporting the 80-million claim and its local trust registry. Run `npm test` to exercise both thresholds and the failure cases. See [test measurements](../TEST-RESULTS.md).

These particular numbers are public. The same protocol can verify a bounded aggregate over private numeric inputs while the confidential observations remain with the issuer. No source network calls are made by the prover or verifier.
