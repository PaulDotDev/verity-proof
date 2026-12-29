"""Explicit public-source adapters. No arbitrary URL fetch, credentials or crawling."""
import json
import re
import urllib.request
import subprocess
import tempfile
from pathlib import Path
import urllib.parse
from datetime import date
from html.parser import HTMLParser
from .index import MAX_DOCUMENT, digest

HOSTS={"www.federalregister.gov","www.govinfo.gov","api.gdeltproject.org","www.nasa.gov"}
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

def get(url, *, limit=MAX_DOCUMENT, accept="application/json"):
    u=urllib.parse.urlsplit(url)
    if (u.scheme!="https" or u.hostname not in HOSTS or u.port not in (None,443)
        or u.username or u.password or u.fragment):
        raise ValueError("Source URL is not on the fixed public hostname allowlist")
    opener=urllib.request.build_opener(NoRedirect())
    req=urllib.request.Request(url,headers={"User-Agent":"VerityProof/0.1 (public-source research)",
                                  "Accept":accept,"Accept-Encoding":"identity"})
    with opener.open(req,timeout=20) as r:
        if r.headers.get("Content-Encoding","identity").lower()!="identity":
            raise ValueError("Compressed responses not accepted")
        if int(r.headers.get("Content-Length","0"))>limit:
            raise ValueError("Source response oversized")
        body=r.read(limit+1)
        if len(body)>limit:raise ValueError("Source response oversized")
        return body,r.headers.get_content_type()

def get_json(url):
    raw,kind=get(url,limit=4*1024*1024)
    if kind!="application/json":raise ValueError("Expected JSON source response")
    return json.loads(raw)

FR="https://www.federalregister.gov/api/v1/documents"
def fr_discover(query,limit=10,page=1):
    if not isinstance(query,str) or not 1<=len(query)<=500 or not 1<=limit<=25 or not 1<=page<=80:
        raise ValueError("Invalid public discovery query")
    fields=["document_number","title","publication_date","html_url","pdf_url","agencies"]
    args=urllib.parse.urlencode([("conditions[term]",query),("per_page",limit),("page",page)]+[("fields[]",f) for f in fields])
    data=get_json(FR+".json?"+args)
    return {"source":"Federal Register discovery API (informational edition)",
            "count":data.get("count"),"page":page,"records":data.get("results",[]),
            "notice":"Search results are metadata, not evidence of claims. Retrieve official GPO text separately."}

def news_discover(query,limit=10):
    if not isinstance(query,str) or not 1<=len(query)<=500 or not 1<=limit<=25:
        raise ValueError("Invalid public discovery query")
    args=urllib.parse.urlencode({"query":query,"maxrecords":limit,"mode":"artlist","format":"json","timespan":"1week"})
    data=get_json("https://api.gdeltproject.org/api/v2/doc/doc?"+args)
    # Discover titles and source links only; do not crawl arbitrary publisher URLs.
    return {"source":"GDELT discovery (coverage incomplete; seen date is not publication)",
        "records":[{k:r.get(k) for k in ("url","title","domain","seendate","language")}
                   for r in (data.get("articles") or [])[:limit]],
        "notice":"Candidate URLs only. Retrieve text using authorized publisher/source integrations."}

class PreText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True);self.depth=0;self.parts=[];self.seen=False
    def handle_starttag(self,tag,attrs):
        if tag=="pre":self.depth+=1;self.seen=True
        if self.depth and tag=="br":self.parts.append("\n")
    def handle_endtag(self,tag):
        if tag=="pre" and self.depth:self.depth-=1;self.parts.append("\n")
    def handle_data(self,data):
        if self.depth:self.parts.append(data)

def ingest_govinfo(index, document_number, publication_date, title, publisher, discovery=None):
    # Stable, independently selected GPO publication identifier; no redirect.
    if not re.fullmatch(r"(?:C[1-9]-)?\d{4}-\d{4,6}",document_number):
        raise ValueError("Invalid Federal Register document number")
    if date.fromisoformat(publication_date).isoformat()!=publication_date:
        raise ValueError("Invalid publication date")
    root="https://www.govinfo.gov/content/pkg/FR-"+publication_date
    url=root+"/html/"+document_number+".htm"
    raw,kind=get(url,accept="text/html")
    if kind not in ("text/html","application/xhtml+xml"):raise ValueError("Expected GovInfo HTML")
    parser=PreText();parser.feed(raw.decode("utf-8","strict"));parser.close()
    text="".join(parser.parts)
    if not parser.seen or not text.strip() or document_number not in text[:3000]:
        raise ValueError("No expected GovInfo publication text found")
    return index.ingest(raw,text,{"url":url,"title":title,"publisher":publisher,
        "published":publication_date,"source_pdf":root+"/pdf/"+document_number+".pdf",
        "kind":"official-publication","rights":"public-government-text","extraction":"govinfo-pre-text-v1",**(discovery or {})})

def ingest_fr(index, document_number):
    """Validate official metadata, then ingest the corresponding GPO text."""
    if not re.fullmatch(r"(?:C[1-9]-)?\d{4}-\d{4,6}",document_number):
        raise ValueError("Invalid Federal Register document number")
    fields=["document_number","publication_date","title","agencies","pdf_url"]
    url=FR+"/"+document_number+".json?"+urllib.parse.urlencode([("fields[]",f) for f in fields])
    raw,typ=get(url,limit=1024*1024)
    if typ!="application/json":raise ValueError("Expected Federal Register metadata JSON")
    data=json.loads(raw)
    if data.get("document_number")!=document_number:raise ValueError("Mismatched document ID")
    published=data["publication_date"]
    if date.fromisoformat(published).isoformat()!=published:raise ValueError("Invalid publication date")
    canonical_pdf="https://www.govinfo.gov/content/pkg/FR-"+published+"/pdf/"+document_number+".pdf"
    if data.get("pdf_url")!=canonical_pdf:raise ValueError("Metadata does not match official publication URL")
    names=[a["name"] for a in data.get("agencies",[]) if isinstance(a.get("name"),str)]
    if not names:raise ValueError("No named publishing agency")
    return ingest_govinfo(index,document_number,published,data["title"],"; ".join(names),
                          {"metadata_url":url,"metadata_sha256":digest(raw)})

def ingest_pdf_bytes(index, raw, metadata):
    """Bounded operator-invoked extraction via Poppler; never a public upload endpoint."""
    if len(raw)>MAX_DOCUMENT or not raw.startswith(b"%PDF-"):
        raise ValueError("Expected PDF within 16 MiB")
    # Reject oversized extracted text after the child exits. Use an
    # isolated parser container before accepting unauthenticated public uploads.
    with tempfile.TemporaryDirectory(prefix="verity-pdf-") as td:
        src=Path(td)/"source.pdf";out=Path(td)/"source.txt";src.write_bytes(raw)
        subprocess.run(["pdftotext","-enc","UTF-8","-layout",str(src),str(out)],
                       check=True,timeout=30,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        with out.open("rb") as f: b=f.read(MAX_DOCUMENT+1)
        if len(b)>MAX_DOCUMENT:raise ValueError("Extracted PDF text too large")
        return index.ingest(raw,b.decode("utf-8","strict"),{**metadata,"extraction":"poppler-layout-utf8-v1"})

def ingest_nasa_pdf(index, url, title, published=None):
    u=urllib.parse.urlsplit(url)
    if u.hostname!="www.nasa.gov" or not re.fullmatch(r"/wp-content/uploads/[^?]+\.pdf",u.path,re.I):
        raise ValueError("Expected an explicit NASA public publication PDF URL")
    raw,kind=get(url,accept="application/pdf")
    if kind!="application/pdf":raise ValueError("Expected NASA PDF")
    return ingest_pdf_bytes(index,raw,{"url":url,"title":title,"publisher":"NASA",
      "published":published,"kind":"official-publication","rights":"public-government-text"})
