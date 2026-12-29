import copy
import tempfile
import unittest
from pathlib import Path
from datetime import date
from evidence.index import EvidenceIndex, check_receipt, spans, normalize
from evidence.sources import get, PreText

def meta(**kw):
    return dict(url="https://example.org/public-notice",title="Public event schedule",
                publisher="Example test source",published="2024-02-01",kind="announcement",
                rights="user-provided",**kw)

class IndexTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.idx=EvidenceIndex(Path(self.tmp.name)/"db.sqlite")
    def tearDown(self):
        self.idx.close();self.tmp.cleanup()
    def add(self,text, **kw):
        return self.idx.ingest_text(text.encode(),{**meta(),**kw})
    def test_coverage_and_exact_quote_cross_boundary(self):
        quote="An unmistakable passage appears in the middle."
        text="x " * 1093+quote+" y"*2400
        chunks=list(spans(text))
        self.assertEqual(chunks[0][0],0); self.assertEqual(chunks[-1][1],len(text))
        for prev,next_ in zip(chunks,chunks[1:]):
            self.assertGreaterEqual(prev[1],next_[0]);self.assertGreater(next_[0],prev[0])
        self.add(text); hits,_=self.idx.quote(quote)
        self.assertEqual(len(hits),1);hit=hits[0]
        self.assertEqual(text[hit["quote_start"]:hit["quote_end"]],quote)
    def test_whitespace_and_unicode(self):
        text="Élodie said: “Café\n  et thé.” Chinese: 文字驗證內容"
        self.add(text);hits,_=self.idx.quote("Café et thé.")
        self.assertEqual(hits[0]["quote"],"Café\n  et thé.")
        self.assertEqual(self.idx.quote("café et thé.")[0],[])
        self.assertEqual(len(self.idx.quote("驗證內容")[0]),1)
    def test_versions_and_duplicate_groups(self):
        one=self.add("A planning document. Next meeting May 10.")
        self.assertTrue(self.add("A planning document. Next meeting May 10.")["duplicate"])
        mirror=self.add("A planning document. Next meeting May 10.",url="https://example.net/mirror")
        later=self.add("A planning document. Next meeting May 11.")
        self.assertNotEqual(one["id"],mirror["id"])
        self.assertNotEqual(one["id"],later["id"])
        self.assertEqual(len(self.idx.retrieve("planning document")),2)
        self.assertEqual(len(self.idx.quote("Next meeting May 10.")[0]),1)
    def test_dates_and_future_occurrence(self):
        self.add("The space agency announces the meeting will be held on March 15.")
        self.add("The space agency later said the meeting was canceled.", published="2024-03-16")
        self.add("Undated announcement",published=None)
        result=self.idx.assess("occurrence","space agency meeting",event_date="2024-03-15",as_of="2024-03-01",counter_query="canceled")
        self.assertEqual(result["verdict"],"FUTURE_OR_SAME_DAY_OCCURRENCE_UNCONFIRMED")
        self.assertTrue(all(x["published"]<="2024-03-01" for x in result["candidates"]))
        self.assertEqual(result["counter_candidates"],[])
        later=self.idx.assess("occurrence","space agency meeting",event_date="2024-03-15",as_of="2024-03-17",counter_query="canceled")
        self.assertEqual(later["verdict"],"SOURCE_REVIEW_REQUIRED")
        self.assertTrue(later["counter_candidates"])
    def test_quote_is_not_attribution(self):
        self.add("Commentary: the actor never said 'I will visit New York.'")
        result=self.idx.assess("quote","visit New York",phrase="I will visit New York.",as_of="2024-03-01")
        self.assertEqual(result["verdict"],"EXACT_TEXT_FOUND")
        self.assertIn("not speaker attribution",result["warning"])
        self.assertEqual(self.idx.assess("quote","unrelated",phrase="unknown phrase")["verdict"],"NO_EXACT_MATCH_IN_RETRIEVED_SPANS")
    def test_receipt_and_tampering(self):
        data=self.add("First paragraph.\n"*600)
        for n in (0,data["spans"]-1):
            r=self.idx.receipt(data["id"],n)
            self.assertTrue(check_receipt(r,data["id"]))
            for mutate in (lambda x:x.update(body="x"+x["body"][1:]),
                           lambda x:x.update(start=x["start"]+1),
                           lambda x:x["manifest"].update(publisher="other"),
                           lambda x:x["siblings"].__setitem__(0,"0"*64)):
                b=copy.deepcopy(r);mutate(b);self.assertFalse(check_receipt(b,data["id"]))
            self.assertFalse(check_receipt(r,"0"*64))
    def test_exhaustive_cross_large_whitespace(self):
        body="Unique "+"\n"*6000+"phrase"
        self.add(body)
        self.assertEqual(self.idx.quote("Unique phrase")[0],[])
        hits,complete=self.idx.quote("Unique phrase",exhaustive=True)
        self.assertTrue(complete);self.assertIsNone(hits[0]["span"])
        self.assertEqual(normalize(hits[0]["quote"]),"Unique phrase")
    def test_inputs_and_safe_fts(self):
        self.add("ordinary publication")
        self.assertEqual(self.idx.retrieve('ordinary" OR *'),self.idx.retrieve("ordinary OR"))
        for url in ("http://example.org","https://u:p@example.org","file:///tmp/a"):
            with self.assertRaises(ValueError):self.add("text",url=url)
        for url in ("https://127.0.0.1/","https://www.govinfo.gov.evil.example/","http://www.govinfo.gov/","https://www.govinfo.gov:8443/"):
            with self.assertRaises(ValueError):get(url)
        with self.assertRaises(ValueError):self.idx.quote("ab")
        with self.assertRaises(ValueError):self.add("  ")
        with self.assertRaises(UnicodeDecodeError):self.idx.ingest_text(b"\xff",meta())
    def test_audit_and_coverage(self):
        data=self.add("Original source text.")
        self.assertTrue(self.idx.audit_snapshot(data["id"]))
        res=self.idx.assess("quote","unrelated",phrase="missing exact text",exhaustive_quote=True)
        self.assertEqual(res["verdict"],"NO_EXACT_MATCH_IN_INDEX")
        self.assertTrue(res["coverage"]["quote_exhaustive_completed"])
        self.assertFalse(res["coverage"]["web_wide_coverage"])
        self.idx.db.execute("UPDATE documents SET body='modified' WHERE id=?",(data["id"],))
        self.assertFalse(self.idx.audit_snapshot(data["id"]))
    def test_html_extracts_pre_only(self):
        p=PreText();p.feed("<html><nav>IGNORE</nav><pre>First &amp; second<br>line</pre></html>")
        self.assertEqual("".join(p.parts),"First & second\nline\n")
if __name__=="__main__":unittest.main()
