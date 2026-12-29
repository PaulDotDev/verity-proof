"""Local, provenance-preserving text retrieval. No model or network required."""
import hashlib
import json
import re
import sqlite3
from datetime import date, datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

MAX_DOCUMENT = 16 * 1024 * 1024
CHUNK_SIZE = 2200
OVERLAP = 512
MAX_QUOTE = 240
SCHEMA = 1
RIGHTS = {"public-domain", "licensed", "user-provided", "public-government-text"}
KINDS = {"official-publication", "interview", "transcript", "announcement",
         "article", "research", "other"}

def canonical(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")

def digest(data):
    return hashlib.sha256(data).hexdigest()

def commit(domain, obj):
    return digest(domain.encode("ascii") + b"\0" + canonical(obj))

def date_check(value):
    if value is not None and (not isinstance(value, str) or
          date.fromisoformat(value).isoformat() != value):
        raise ValueError("Expected YYYY-MM-DD or null")
    return value

def normalize(text):
    # Exact characters/case/punctuation preserved; only whitespace collapsed.
    return re.sub(r"\s+", " ", text).strip()

def spans(text):
    """Bounded overlapping spans, offsets in Unicode code points."""
    start = 0
    while start < len(text):
        hard_end = min(len(text), start + CHUNK_SIZE)
        end = hard_end
        if hard_end < len(text):
            boundary = text.rfind("\n", start + CHUNK_SIZE // 2, hard_end)
            if boundary != -1:
                end = boundary + 1
        yield start, end, text[start:end]
        if end == len(text):
            break
        start = end - OVERLAP

def leaf(index, start, end, body):
    return commit("verity/evidence/span/v1", [index, start, end, digest(body.encode("utf-8"))])

def node(left, right):
    return commit("verity/evidence/node/v1", [left, right])

def layers(leaves):
    if not leaves:
        raise ValueError("Empty document")
    result = [list(leaves)]
    while len(result[-1]) > 1:
        current = result[-1]
        result.append([node(current[i], current[min(i+1, len(current)-1)])
                       for i in range(0, len(current), 2)])
    return result

def path_for(tree, index):
    result = []
    for level in tree[:-1]:
        sibling = index ^ 1
        result.append(level[min(sibling, len(level)-1)])
        index //= 2
    return result

def check_receipt(receipt, pinned_document_id):
    """The expected ID MUST come independently from a trusted catalog."""
    try:
        m = receipt["manifest"]
        if commit("verity/evidence/document/v1", m) != pinned_document_id:
            return False
        i, a, b, body = (receipt[k] for k in ("index", "start", "end", "body"))
        count = m["span_count"]
        if not (type(i) is int and type(count) is int and 0 <= i < count and
                type(a) is int and type(b) is int and 0 <= a < b <= m["text_length"] and
                len(body) == b-a):
            return False
        current = leaf(i,a,b,body)
        siblings = receipt["siblings"]
        if len(siblings) != (count-1).bit_length():
            return False
        for sibling in siblings:
            if not isinstance(sibling,str) or not re.fullmatch("[0-9a-f]{64}",sibling):
                return False
            if count % 2 and i == count - 1 and sibling != current:
                return False
            current = node(sibling,current) if i % 2 else node(current,sibling)
            i //= 2
            count = (count+1)//2
        return count == 1 and current == m["root"]
    except (KeyError, TypeError, ValueError, OverflowError):
        return False

def field(value, maxlen):
    if not isinstance(value,str) or not value.strip() or len(value)>maxlen or any(ord(c)<32 for c in value):
        raise ValueError("Invalid metadata field")
    return value

def validate_metadata(meta):
    allowed={"url","title","publisher","published","kind","rights","extraction","source_pdf","metadata_url","metadata_sha256"}
    if not isinstance(meta,dict) or set(meta)-allowed:
        raise ValueError("Unexpected metadata fields")
    m=dict(meta)
    for k,n in (("url",2048),("title",512),("publisher",256),("kind",64),("rights",64),("extraction",64)):
        field(m.get(k), n)
    u=urlsplit(m["url"])
    if u.scheme != "https" or not u.hostname or u.username or u.password or u.fragment:
        raise ValueError("Source URL must be HTTPS, without credentials or fragment")
    if m["kind"] not in KINDS or m["rights"] not in RIGHTS:
        raise ValueError("Invalid source kind or rights")
    date_check(m.get("published"))
    m["published"]=m.get("published")
    if m.get("source_pdf"):
        p=urlsplit(field(m["source_pdf"],2048))
        if p.scheme!="https" or not p.hostname or p.username or p.password or p.fragment:
            raise ValueError("Invalid canonical publication URL")
    if m.get("metadata_url"):
        u=urlsplit(field(m["metadata_url"],2048))
        if u.scheme!="https" or not u.hostname or u.username or u.password or u.fragment:
            raise ValueError("Invalid metadata URL")
        if not re.fullmatch("[0-9a-f]{64}",m.get("metadata_sha256","")):
            raise ValueError("Invalid metadata digest")
    return m

class EvidenceIndex:
    def __init__(self, filename):
        self.db=sqlite3.connect(filename, timeout=10)
        self.db.row_factory=sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA busy_timeout=10000")
        version=self.db.execute("PRAGMA user_version").fetchone()[0]
        if version not in (0,SCHEMA):
            raise ValueError("Unsupported database version")
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS documents(
          id TEXT PRIMARY KEY, manifest TEXT NOT NULL, raw BLOB NOT NULL,
          body TEXT NOT NULL, content_hash TEXT NOT NULL, published TEXT,
          observed_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS spans(
          id INTEGER PRIMARY KEY, doc_id TEXT NOT NULL REFERENCES documents(id),
          idx INTEGER NOT NULL, start INTEGER NOT NULL, end INTEGER NOT NULL,
          body TEXT NOT NULL, leaf TEXT NOT NULL, UNIQUE(doc_id,idx));
        CREATE VIRTUAL TABLE IF NOT EXISTS terms USING fts5(body, title, tokenize='unicode61 remove_diacritics 2');
        CREATE VIRTUAL TABLE IF NOT EXISTS quotes USING fts5(body, tokenize='trigram');
        CREATE INDEX IF NOT EXISTS documents_content ON documents(content_hash);
        CREATE INDEX IF NOT EXISTS documents_date ON documents(published);
        PRAGMA user_version=1;
        """)
    def close(self):
        self.db.close()
    def ingest(self, raw, text, metadata):
        if not isinstance(raw,bytes) or len(raw)>MAX_DOCUMENT or len(text.encode("utf-8"))>MAX_DOCUMENT:
            raise ValueError("Document limit 16 MiB; partition using explicit section metadata")
        if not text.strip() or "\0" in text:
            raise ValueError("No usable text")
        m=validate_metadata(metadata)
        chunks=list(spans(text))
        leaves=[leaf(i,a,b,t) for i,(a,b,t) in enumerate(chunks)]
        m.update({"schema":"verity-evidence-v1","raw_sha256":digest(raw),
                  "text_sha256":digest(text.encode("utf-8")), "text_length":len(text),
                  "span_count":len(chunks), "root":layers(leaves)[-1][0]})
        mid=commit("verity/evidence/document/v1",m)
        with self.db:
            if self.db.execute("SELECT 1 FROM documents WHERE id=?",(mid,)).fetchone():
                return {"id":mid,"duplicate":True,"spans":len(chunks)}
            self.db.execute("INSERT INTO documents VALUES(?,?,?,?,?,?,?)",
                (mid,canonical(m).decode(),raw,text,m["text_sha256"],m["published"],
                 datetime.now(timezone.utc).isoformat()))
            for i,(a,b,t) in enumerate(chunks):
                sid=self.db.execute("INSERT INTO spans(doc_id,idx,start,end,body,leaf) VALUES(?,?,?,?,?,?)",
                    (mid,i,a,b,t,leaves[i])).lastrowid
                self.db.execute("INSERT INTO terms(rowid,body,title) VALUES(?,?,?)",(sid,t,m["title"]))
                self.db.execute("INSERT INTO quotes(rowid,body) VALUES(?,?)",(sid,normalize(t)))
        return {"id":mid,"duplicate":False,"spans":len(chunks)}
    def ingest_text(self, raw, meta):
        return self.ingest(raw,raw.decode("utf-8","strict"),{**meta,"extraction":"utf8-verbatim-v1"})
    def _candidate(self,row, a=None,b=None):
        m=json.loads(row["manifest"])
        doc_id=row["doc_id"]
        assert row["body"]
        result={"id":doc_id,"span":row["idx"],"start":row["start"],"end":row["end"],
                "url":m["url"],"title":m["title"],"publisher":m["publisher"],
                "published":m["published"],"retrieved_at":row["observed_at"],
                "kind":m["kind"],"source_pdf":m.get("source_pdf"),
                "content_group":m["text_sha256"],
                "excerpt":row["body"],"integrity":"local snapshot; publisher signature not checked"}
        if a is not None:
            result.update({"quote_start":row["start"]+a,"quote_end":row["start"]+b,
                           "quote":row["body"][a:b], "excerpt":row["body"][max(0,a-80):min(len(row["body"]),b+80)]})
        return result
    def retrieve(self, query, limit=12, as_of=None):
        date_check(as_of)
        if not 1<=limit<=50 or not isinstance(query,str) or len(query)>1000:
            raise ValueError("Invalid search parameters")
        words=list(dict.fromkeys(re.findall(r"[^\W_]+",query,re.UNICODE)))[:24]
        if not words:
            raise ValueError("Search needs letters or numbers")
        fts=" OR ".join('"'+word+'"' for word in words)
        sql="""SELECT s.*,d.manifest,d.observed_at FROM terms
        JOIN spans s ON s.id=terms.rowid JOIN documents d ON d.id=s.doc_id
        WHERE terms MATCH ? AND (? IS NULL OR COALESCE(d.published,substr(d.observed_at,1,10))<=?)
        ORDER BY bm25(terms,1.0,2.0),s.id LIMIT ?"""
        found=[]; seen=set()
        for row in self.db.execute(sql,(fts,as_of,as_of,min(limit*12,600))):
            item=self._candidate(row)
            if item["content_group"] in seen: continue
            seen.add(item["content_group"]);found.append(item)
            if len(found)>=limit: break
        return found
    def quote(self, phrase, limit=12, as_of=None, exhaustive=False):
        date_check(as_of)
        q=normalize(phrase)
        if not 3<=len(q)<=MAX_QUOTE or not 1<=limit<=50:
            raise ValueError("Exact quote 3–240 normalized characters")
        # FTS trigram finds substring candidates; independently check exact raw
        # characters (whitespace may differ). Exhaustive mode scans all documents.
        pattern=re.compile(r"\s+".join(re.escape(x) for x in q.split(" ")))
        if exhaustive:
            rows=self.db.execute("""SELECT id AS doc_id, body, manifest, observed_at
              FROM documents WHERE (? IS NULL OR COALESCE(published,substr(observed_at,1,10))<=?) ORDER BY id""",(as_of,as_of))
            results=[]; seen=set()
            for row in rows:
                for hit in pattern.finditer(row["body"]):
                    group=json.loads(row["manifest"])["text_sha256"]
                    if group in seen: break
                    # Locate a covering indexed span, if there is one. A very large
                    # whitespace run may need a cross-span citation (no single receipt).
                    a,b=hit.span()
                    span=self.db.execute("""SELECT s.*,d.manifest,d.observed_at FROM spans s
                    JOIN documents d ON d.id=s.doc_id WHERE s.doc_id=? AND s.start<=? AND s.end>=?
                    ORDER BY s.idx LIMIT 1""",(row["doc_id"],a,b)).fetchone()
                    if span:
                        item=self._candidate(span,a-span["start"],b-span["start"])
                    else:
                        m=json.loads(row["manifest"])
                        item={"id":row["doc_id"],"span":None,"quote_start":a,"quote_end":b,
                              "url":m["url"],"title":m["title"],"publisher":m["publisher"],
                              "published":m["published"],"kind":m["kind"],"source_pdf":m.get("source_pdf"),
                              "content_group":group,"quote":hit.group(),
                              "integrity":"cross-span text match; no single-span receipt",
                              "excerpt":row["body"][max(0,a-80):b+80]}
                    results.append(item);seen.add(group)
                    if len(results)>=limit:return results,False
                    break
            return results,True
        fts='"'+q.replace('"','""')+'"'
        sql="""SELECT s.*,d.manifest,d.observed_at FROM quotes
          JOIN spans s ON s.id=quotes.rowid JOIN documents d ON d.id=s.doc_id
          WHERE quotes MATCH ? AND (? IS NULL OR COALESCE(d.published,substr(d.observed_at,1,10))<=?)
          ORDER BY s.id LIMIT 601"""
        results=[];seen=set()
        n=0
        for row in self.db.execute(sql,(fts,as_of,as_of)):
            n+=1
            if n>600: return results,False
            hit=pattern.search(row["body"])
            if not hit: continue
            item=self._candidate(row,*hit.span())
            if item["content_group"] in seen:continue
            results.append(item);seen.add(item["content_group"])
            if len(results)>=limit:return results,False
        # Fast mode is never an exhaustive proof of absence.
        return results,False
    def receipt(self, doc_id, idx):
        d=self.db.execute("SELECT manifest FROM documents WHERE id=?",(doc_id,)).fetchone()
        if d is None: raise ValueError("Unknown document")
        rows=self.db.execute("SELECT * FROM spans WHERE doc_id=? ORDER BY idx",(doc_id,)).fetchall()
        if type(idx) is not int or not 0<=idx<len(rows):raise ValueError("Invalid span")
        tree=layers([row["leaf"] for row in rows]);row=rows[idx]
        return {"manifest":json.loads(d["manifest"]),"document_id":doc_id,
                "index":idx,"start":row["start"],"end":row["end"],"body":row["body"],
                "siblings":path_for(tree,idx)}
    def audit_snapshot(self, doc_id):
        d=self.db.execute("SELECT * FROM documents WHERE id=?",(doc_id,)).fetchone()
        if d is None:raise ValueError("Unknown document")
        m=json.loads(d["manifest"])
        try:
            chunks=spans(d["body"])
            stored=self.db.execute("SELECT * FROM spans WHERE doc_id=? ORDER BY idx",(doc_id,)).fetchall()
            expected=[(a,b,t,leaf(i,a,b,t)) for i,(a,b,t) in enumerate(chunks)]
            return (commit("verity/evidence/document/v1",m)==doc_id and
                m["raw_sha256"]==digest(d["raw"]) and m["text_sha256"]==digest(d["body"].encode("utf-8")) and
                m["text_length"]==len(d["body"]) and m["span_count"]==len(stored)==len(expected) and
                all((r["start"],r["end"],r["body"],r["leaf"])==e and r["idx"]==i
                    for i,(r,e) in enumerate(zip(stored,expected))) and
                layers([e[3] for e in expected])[-1][0]==m["root"])
        except (KeyError,TypeError,ValueError):return False
    def assess(self, kind, query, phrase=None, event_date=None, as_of=None, counter_query=None, exhaustive_quote=False):
        if kind not in {"quote","plan","occurrence","fact"}:
            raise ValueError("Unsupported claim type")
        as_of=as_of or datetime.now(timezone.utc).date().isoformat()
        date_check(as_of);date_check(event_date)
        matches=[]; exhaustive=False
        if phrase:
            matches,exhaustive=self.quote(phrase,as_of=as_of,exhaustive=exhaustive_quote)
        candidates=self.retrieve(query,as_of=as_of)
        counter=self.retrieve(counter_query,as_of=as_of) if counter_query else []
        if kind=="quote":
            verdict="EXACT_TEXT_FOUND" if matches else ("NO_EXACT_MATCH_IN_INDEX" if exhaustive else "NO_EXACT_MATCH_IN_RETRIEVED_SPANS")
        elif kind=="occurrence" and event_date and event_date>=as_of:
            verdict="FUTURE_OR_SAME_DAY_OCCURRENCE_UNCONFIRMED"
        else:
            verdict="SOURCE_REVIEW_REQUIRED"
        total=self.db.execute("SELECT count(*) FROM documents").fetchone()[0]
        eligible=self.db.execute("SELECT count(*) FROM documents WHERE COALESCE(published,substr(observed_at,1,10))<=?",(as_of,)).fetchone()[0]
        return {"claim_type":kind,"verdict":verdict,"as_of":as_of,"event_date":event_date,
                "exact_text_matches":matches,"candidates":candidates,
                "counter_candidates":counter,"exhaustive":exhaustive,
                "coverage":{"indexed_snapshots":total,"date_eligible_snapshots":eligible,
                    "lexical_query":query,"counter_query":counter_query,"exact_quote":phrase,
                    "lexical_candidate_limit":12,"lexical_span_scan_cap":144,
                    "quote_mode":"exhaustive" if exhaustive_quote else "trigram-candidates",
                    "quote_exhaustive_completed":exhaustive,
                    "web_wide_coverage":False},
                "warning":"Text occurrence is not speaker attribution, plan fulfillment, or factual truth. Candidate retrieval is not entailment. Duplicate text is grouped, not independent corroboration. As-of filters declared publication dates (retrieval date when unknown), not historical availability; later retrieval is distinguished. Same-day chronology is not proved."}

def read_bounded(path, limit=MAX_DOCUMENT):
    with open(path,"rb") as f:
        b=f.read(limit+1)
    if len(b)>limit:raise ValueError("Input exceeds size limit")
    return b
