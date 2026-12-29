# Verity Evidence — source-linked text retrieval

The evidence layer complements the numerical ZK verifier in `v2/`. It retrieves and indexes authorized publication text, finds exact quotations, provides source/date/context, and creates independently checkable SHA-256 Merkle inclusion receipts over local document snapshots. The receipt proves that a disclosed passage belongs to a pinned snapshot; it is **not a zero-knowledge proof, a publisher signature, an attribution guarantee, or a determination of whether the underlying statement is true.**

## Run the local engine

Python 3.11+ with SQLite FTS5 and trigram tokenizer support (tested Python 3.12.16, SQLite 3.55.0); Poppler `pdftotext` for optional PDF ingestion. No model, account or paid API required.

```bash
python -m unittest discover -s evidence/tests -v
python -m evidence.cli --db evidence.sqlite discover-fr "NASA Advisory Council Aeronautics Committee" --limit 5
python -m evidence.cli --db evidence.sqlite ingest-fr 2024-26515
python -m evidence.cli --db evidence.sqlite assess occurrence "NASA Aeronautics Committee November 20 2024" --phrase "Wednesday, November 20, 2024" --event-date 2024-11-20 --as-of 2024-11-15
python -m evidence.cli --db evidence.sqlite ingest-nasa-pdf 'https://www.nasa.gov/wp-content/uploads/2025/02/minutes-nov-20-2024-nac-aero.pdf?emrc=b7ec73' 'NASA Advisory Council Aeronautics Committee November 20 2024 meeting minutes'
python -m evidence.cli --db evidence.sqlite assess quote "NASA Aeronautics Committee" --phrase "This meeting was conducted in a hybrid style" --exhaustive-quote
```

Other entry points:
- `discover-news QUERY`: GDELT article title/URL discovery, never treated as full text; check source independently. The live service returned HTTP 503 during the release check, so this adapter remains unverified.
- `ingest-text FILE METADATA.json` and `ingest-pdf FILE METADATA.json`: operator-supplied authorized source only. Example metadata: `{"url":"https://example.org/document","title":"Document title","publisher":"Declared publisher","published":"2024-01-01","kind":"transcript","rights":"user-provided"}`. Do not falsely assign a publisher or date.
- `ingest-manifest MANIFEST.jsonl --root APPROVED_DIRECTORY`: stream one manifest entry at a time, each same fields plus `file` relative to the root. Repeated unchanged snapshots deduplicate. A record failure stops the run; prior commits remain.
- `search QUERY`, `quote PHRASE --exhaustive`, `assess KIND QUERY --counter-query QUERY`. Query public topics, not private people’s travel/location or confidential documents on external discovery APIs. No external calls during local assessment.
- `receipt DOCUMENT_ID SPAN_INDEX` and `check-receipt RECEIPT.json EXPECTED_DOCUMENT_ID`: validate the disclosed span against an independently obtained trusted snapshot ID. Do not accept a self-reported ID as independent evidence. `audit DOCUMENT_ID` also checks all retained bytes, text, boundaries and commitment.

## Architecture for large corpora

1. **Source discovery separate from ingestion.** Document identifiers and publication metadata from the Federal Register API resolve to authoritative Government Publishing Office HTML/PDF. NASA public PDFs can be fetched by explicit agency URL. Discovery hits are candidates; GDELT coverage is incomplete. Local text/PDF inputs handle authorized publications, transcripts, and licensed documents. No paywall bypass, arbitrary URL crawler or private-person tracking.
2. **Preserve before interpreting.** Retain original bytes, extracted text, provenance metadata, acquisition time, SHA-256 digests and immutable content-scoped IDs. Exact duplicate text is grouped; changed versions receive new IDs. Manual metadata is an operator declaration, not independently verified. PDF extraction can alter reading order; the original bytes remain available. The Federal Register advisory warns its informational edition is not the official legal edition; the GPO publication is linked.
3. **Index without stuffing a model context.** Persistent SQLite WAL database, FTS5 BM25 lexical ranking, and trigram substring indexing over overlapping text spans. Each document is bounded at 16 MiB, but bounded JSONL records allow an arbitrarily longer collection subject to storage and indexing capacity. Span positions refer to Unicode code-point offsets in the retained extracted text, not PDF byte/page offsets.
4. **Use a second verification lane.** Exact character/punctuation matching, allowing only whitespace differences, is checked against original extracted text. Exhaustive mode scans eligible full documents and handles phrases across span boundaries, including very large whitespace spans. Search limits and corpus coverage are reported. A negative search is not proof that words were never said.
5. **Chronology and competing evidence.** Specify claim type (quote, plan, occurrence, fact), target date, cutoff and a separate counter-query. Candidate retrieval never automatically establishes entailment or speaker attribution. Unknown publication dates use observation date; an as-of filter is not proof of contemporary availability. Future/same-day occurrence stays unconfirmed. Later publication may report that an event happened, but still requires source review.
6. **Commitment receipts.** Domain-separated SHA-256 Merkle tree over ordered spans binds index, offset and content hash; snapshot ID commits document metadata, original and extracted hashes, span count and root. Verify against independently pinned snapshot ID. Audit recomputes all spans and hashes. This is transparent integrity verification; it does not hide the revealed span. The existing PLONK circuit remains for numerical predicates over committed inputs.

### Research direction: evidence coverage ledger

Instead of repeatedly summarizing more text into a single model prompt, track which source search, claim, cutoff, index and counter-query produced each cited span. The implemented coverage object records indexed/eligible snapshot counts, query and counter-query, candidate caps, quote search mode and whether exhaustive scan ended. Next experiments: query decomposition into entity, action, time and location; citation graph linking later corrections to prior versions; near-duplicate shingle lineage to separate syndicated reporting from genuinely independent sources; multilingual lexical/dense retrieval and independently calibrated entailment over compact evidence packets; benchmark recall, exact quote attribution and abstention against human labels. These are directions, not claimed novel algorithms or measured model accuracy.

Research basis: [Lost in the Middle](https://aclanthology.org/2024.tacl-1.9/) documents long-context position bias; [SQLite FTS5](https://www.sqlite.org/fts5.html) provides lexical/trigram indexing; [W3C PROV](https://www.w3.org/TR/prov-o/) informs traceable source derivation. Source documentation: [Federal Register API](https://www.federalregister.gov/developers/documentation/api/v1), [GDELT DOC API](https://blog.gdeltproject.org/gdelt-doc-2-0-api-debuts/). Europe PMC open-access full-text and licensed publisher feeds are potential additional adapters, not implemented.

## Verified real-data example

- Official [NASA meeting notice](https://www.govinfo.gov/content/pkg/FR-2024-11-14/html/2024-26515.htm), published November 14, 2024, actual Federal Register metadata checked and matching GPO HTML ingested.
- Official [NASA meeting minutes](https://www.nasa.gov/wp-content/uploads/2025/02/minutes-nov-20-2024-nac-aero.pdf?emrc=b7ec73), downloaded from NASA's [meeting archive](https://www.nasa.gov/nasa-advisory-council-aeronautics-committee/), actual PDF extracted. The minutes document labels the meeting date November 20, 2024; exact publication date not independently known and recorded as unknown.
- As-of November 15, the announcement date quote was located and occurrence was unconfirmed; the later minutes were excluded. Current assessment located the exact minutes passage about a hybrid meeting and surfaced it as source-review evidence. Changing that wording to an invented alternative did not match; exhaustive search completed over two documents. Receipt validated; tampered receipt rejected; full snapshot audit passed. Human reading of minutes provides evidence it occurred; the automatic verifier deliberately does not turn that into universal truth.
- Federal Register live discovery returned results; GDELT returned 503. Source bodies, private data, database, and credentials are not committed.

## Tests and capacity

10 automated local tests passed, including boundary coverage, whitespace, Unicode, exact quote case, false attribution, duplicate/version grouping, date cutoff, tampered proofs and stored snapshot, URL allowlist and safe search syntax. Live two-document acquisition and assessment verified separately.

```bash
python -m evidence.benchmark --documents 10000
```

One measured run: **10,000 generated stress documents, 26,100,036 characters, 20,000 spans**, ingest 8.721 seconds, exact quotation 2.71 ms, lexical lookup 0.85 ms, database 231,227,392 bytes. A deliberately buried quotation was retrieved, and its receipt verified. This is a repeatable capacity test on repetitive generated text, not a production SLA, diverse real-world retrieval benchmark or AI accuracy evaluation.

## Deployment limits

Local single-operator release candidate; no public backend or user authentication. Source queries are explicit and external; do not send private text or personal information. Only ingest authorized materials and respect licensing/retention policies; public government documents may contain third-party content. The local DB and receipts can contain source excerpts and must not be distributed without permission. Restrict access, storage encryption, backups and deletion policies before sensitive deployment. PDF parsing is an explicit local operator action; isolate parsers in a hardened process/container before accepting untrusted public uploads. Network adapters reject redirects, enforce fixed source hosts, time/size limits, and fail on throttling rather than bypassing it. Independent security review, robust source/time policy, varied corpus benchmarks, language/attribution evaluation, and multi-user controls are outstanding.
