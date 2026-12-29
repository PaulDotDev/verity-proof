"""Run from repository root: python -m evidence.cli --help"""
import argparse
import json
import os
import sys
import subprocess
from pathlib import Path
from .index import EvidenceIndex, read_bounded, check_receipt
from .sources import fr_discover, news_discover, ingest_govinfo, ingest_fr, ingest_pdf_bytes, ingest_nasa_pdf

def main(argv=None):
    os.umask(0o077)
    p=argparse.ArgumentParser(description="Search and verify source-linked text; no automatic factual truth verdicts")
    p.add_argument("--db",default="evidence.sqlite")
    s=p.add_subparsers(dest="cmd",required=True)
    ingest=s.add_parser("ingest-text");ingest.add_argument("file");ingest.add_argument("metadata")
    pdf=s.add_parser("ingest-pdf");pdf.add_argument("file");pdf.add_argument("metadata")
    nasa=s.add_parser("ingest-nasa-pdf");nasa.add_argument("url");nasa.add_argument("title");nasa.add_argument("--published")
    bulk=s.add_parser("ingest-manifest");bulk.add_argument("manifest");bulk.add_argument("--root",required=True)
    for cmd in ("discover-fr","discover-news"):
        t=s.add_parser(cmd);t.add_argument("query");t.add_argument("--limit",type=int,default=10)
        if cmd=="discover-fr":t.add_argument("--page",type=int,default=1)
    s.add_parser("ingest-fr").add_argument("document_number")
    g=s.add_parser("ingest-govinfo")
    for arg in ("document_number","publication_date","title","publisher"):g.add_argument(arg)
    for cmd in ("search","quote"):
        t=s.add_parser(cmd);t.add_argument("query");t.add_argument("--limit",type=int,default=12);t.add_argument("--as-of")
        if cmd=="quote":t.add_argument("--exhaustive",action="store_true")
    a=s.add_parser("assess");a.add_argument("--exhaustive-quote",action="store_true");a.add_argument("kind",choices=["quote","plan","occurrence","fact"]);a.add_argument("query")
    for arg in ("phrase","event-date","as-of","counter-query"):a.add_argument("--"+arg)
    s.add_parser("audit").add_argument("document_id")
    r=s.add_parser("receipt");r.add_argument("document_id");r.add_argument("span",type=int)
    r=s.add_parser("check-receipt");r.add_argument("file");r.add_argument("expected_document_id")
    x=p.parse_args(argv)
    if x.cmd=="discover-fr":return fr_discover(x.query,x.limit,x.page)
    if x.cmd=="discover-news":return news_discover(x.query,x.limit)
    if x.cmd=="check-receipt":
        return {"integrity_valid":check_receipt(json.loads(read_bounded(x.file,128*1024)),x.expected_document_id)}
    idx=EvidenceIndex(x.db)
    try:
        if x.cmd=="ingest-text":return idx.ingest_text(read_bounded(x.file),json.loads(read_bounded(x.metadata,65536)))
        if x.cmd=="ingest-pdf":return ingest_pdf_bytes(idx,read_bounded(x.file),json.loads(read_bounded(x.metadata,65536)))
        if x.cmd=="ingest-nasa-pdf":return ingest_nasa_pdf(idx,x.url,x.title,x.published)
        if x.cmd=="ingest-fr":return ingest_fr(idx,x.document_number)
        if x.cmd=="ingest-govinfo":return ingest_govinfo(idx,x.document_number,x.publication_date,x.title,x.publisher)
        if x.cmd=="search":return {"candidates":idx.retrieve(x.query,x.limit,x.as_of)}
        if x.cmd=="quote":
            hits,complete=idx.quote(x.query,x.limit,x.as_of,x.exhaustive)
            return {"matches":hits,"exhaustive":complete,"warning":"Exact text match alone does not prove attribution or truth."}
        if x.cmd=="assess":return idx.assess(x.kind,x.query,x.phrase,x.event_date,x.as_of,x.counter_query,x.exhaustive_quote)
        if x.cmd=="audit":return {"document_id":x.document_id,"integrity_valid":idx.audit_snapshot(x.document_id)}
        if x.cmd=="receipt":return idx.receipt(x.document_id,x.span)
        if x.cmd=="ingest-manifest":
            root=Path(x.root).resolve();count=duplicates=0
            with open(x.manifest,"rb") as f:
                while line:=f.readline(65537):
                    if len(line)>65536:raise ValueError("Manifest record exceeds 64 KiB")
                    if not line.strip():continue
                    rec=json.loads(line); path=(root/rec.pop("file")).resolve()
                    if not path.is_relative_to(root):raise ValueError("Manifest path escapes authorized root")
                    out=idx.ingest_text(read_bounded(path),rec);count+=1;duplicates+=out["duplicate"]
            return {"processed":count,"already_indexed":duplicates}
    finally:idx.close()

if __name__=="__main__":
    try: print(json.dumps(main(),ensure_ascii=False,indent=2))
    except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError) as e:
        print("Evidence operation failed: "+str(e),file=sys.stderr);sys.exit(1)
