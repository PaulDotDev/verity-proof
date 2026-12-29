"""Deterministic capacity/needle retrieval check; not a factual accuracy benchmark."""
import argparse,json,tempfile,time
from pathlib import Path
from .index import EvidenceIndex,check_receipt

def benchmark(documents):
    start=time.perf_counter()
    with tempfile.TemporaryDirectory() as td:
        file=Path(td)/'bench.sqlite';index=EvidenceIndex(file)
        total=0;needle='Evidence anchor Zephyr Vortex 92417.';target=documents//2
        for k in range(documents):
            text=('A public record contains procedural information and descriptive details. '*17)+'\n'+('Research discussion and contextual statements are recorded here for reference. '*17)+f'\nRecord identifier {k:05d}.'
            if k==target:text=text[:len(text)//2]+needle+text[len(text)//2:]
            total+=len(text)
            index.ingest_text(text.encode(),dict(url=f'https://example.org/benchmark/{k}',
              title=f'Benchmark document {k}',publisher='Test harness',published='2024-01-01',
              kind='other',rights='user-provided'))
        elapsed=time.perf_counter()-start;t=time.perf_counter()
        hits,_=index.quote(needle);quote_ms=(time.perf_counter()-t)*1000
        assert len(hits)==1 and hits[0]['url'].endswith('/'+str(target))
        t=time.perf_counter();found=index.retrieve('Zephyr Vortex 92417');search_ms=(time.perf_counter()-t)*1000
        assert found[0]['url'].endswith('/'+str(target))
        receipt=index.receipt(hits[0]['id'],hits[0]['span'])
        assert check_receipt(receipt,hits[0]['id'])
        spans=index.db.execute('SELECT count(*) FROM spans').fetchone()[0];index.close()
        return dict(documents=documents,characters=total,spans=spans,ingest_seconds=round(elapsed,3),
                    exact_quote_ms=round(quote_ms,2),lexical_search_ms=round(search_ms,2),
                    database_bytes=file.stat().st_size,needle_found=True,receipt_valid=True)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--documents',type=int,default=2000);a=p.parse_args()
    if not 1<=a.documents<=10000:p.error('documents must be 1–10000')
    print(json.dumps(benchmark(a.documents),indent=2))
