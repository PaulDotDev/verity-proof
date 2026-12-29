import argparse, collections, copy, hashlib, json, pathlib, time
from verity import *

def create():
    trusted=Ed25519PrivateKey.generate(); unknown=Ed25519PrivateKey.generate()
    trust={"Synthetic Research Registry":public_key(trusted)}
    cases=[]
    def add(label,title,e,expected,why):
        cases.append({"id":f"VP-{len(cases)+1:02d}","category":label,"title":title,"evidence":copy.deepcopy(e),"expected":expected,"ground_truth_reason":why})
    def base(value,threshold,batch,source="Synthetic Research Registry",key=trusted,period="2026-Q4"):
        claim={"source":source,"metric":"completed quality checks (of 7)","period":period,"batch":batch,"threshold":threshold}
        a,r=issue(key,source,claim["metric"],period,batch,value)
        side="supports" if value>=threshold else "contradicts"
        return {"claim":claim,"attestation":a,"proof":prove(a,claim,side,value,r)}
    # The synthetic fixture's source value establishes labels independently of the verifier.
    for v,t in [(7,5),(5,5),(6,5),(4,5),(0,5),(3,4),(1,1),(6,7)]:
        e=base(v,t,f"A{v}-{t}")
        add("threshold",f"At least {t} checks completed", e,"VERIFIED" if v>=t else "CONTRADICTED","Fixture's independently defined integer is within or outside the asserted range.")
    e=base(6,5,"B-101")
    add("missing","Claim without evidence",{"claim":e["claim"],"attestation":None,"proof":None},"INSUFFICIENT_EVIDENCE","No signed source or proof.")
    a=copy.deepcopy(e); a["proof"]=None; add("missing","Signed record without proof",a,"INSUFFICIENT_EVIDENCE","No predicate proof.")
    a=copy.deepcopy(e); a["attestation"]["manifest"]["commitment"]=encode(22); add("tamper","Edited committed value",a,"INVALID_EVIDENCE","Signed bytes differ.")
    a=copy.deepcopy(e); a["attestation"]["signature"]="00"*64; add("tamper","Substituted signature",a,"INVALID_EVIDENCE","Signature is not source-generated.")
    a=copy.deepcopy(e); a["proof"]["z"][0]=encode((int(a["proof"]["z"][0],16)+1)%Q); add("tamper","Changed one proof response",a,"INVALID_EVIDENCE","Proof transcript differs.")
    a=copy.deepcopy(e); a["proof"]["e"][0]=encode(Q); add("malformed","Out-of-range scalar",a,"INVALID_EVIDENCE","Proof scalar is outside group order.")
    a=copy.deepcopy(e); a["proof"]["z"].append("1"); add("malformed","Extra proof branch",a,"INVALID_EVIDENCE","Branch count incorrect.")
    a=copy.deepcopy(e); a["claim"]["period"]="2025-Q4"; add("context","Reused proof for a different period",a,"CONTEXT_MISMATCH","Claim period does not match signed manifest.")
    a=copy.deepcopy(e); a["claim"]["batch"]="B-999"; add("context","Reused proof for a different batch",a,"CONTEXT_MISMATCH","Claim batch is not the signed one.")
    a=copy.deepcopy(e); a["claim"]["metric"]="patients enrolled (of 7)"; add("context","Proof cited for a different metric",a,"CONTEXT_MISMATCH","Claim metric does not match source metric.")
    a=copy.deepcopy(e); a["claim"]["threshold"]=6; add("context","Changed threshold although actual value satisfies it",a,"INVALID_EVIDENCE","Proof bound to original threshold.")
    a=copy.deepcopy(e); a["proof"]["side"]="contradicts"; add("context","Flipped proof's asserted direction",a,"INVALID_EVIDENCE","Proof bound to original side.")
    a=base(6,5,"C-101","Unregistered Research Bulletin",unknown); add("provenance","Valid proof from unregistered issuer",a,"UNTRUSTED_SOURCE","Issuer's key is not trusted.")
    a=base(6,5,"D-101",key=unknown); add("provenance","Impostor signs as trusted registry",a,"INVALID_EVIDENCE","Key differs from the pinned trusted key.")
    a=copy.deepcopy(e); a["claim"]["threshold"]=True; add("malformed","Boolean masquerades as an integer threshold",a,"INVALID_EVIDENCE","Boolean is not a valid threshold.")
    a=copy.deepcopy(e); a["extra"]="unexpected"; add("malformed","Unexpected envelope field",a,"INVALID_EVIDENCE","Schema forbids added fields.")
    return trust,cases

def check(trust,cases):
    results=[]
    for c in cases:
        start=time.perf_counter(); verdict,reason=verify(c["evidence"],trust)
        results.append({k:c[k] for k in ("id","category","title","expected","ground_truth_reason")} | {"observed":verdict,"reason":reason,"match":verdict==c["expected"],"verification_ms":round((time.perf_counter()-start)*1000,1)})
    return results

def write(out,trust,cases,results):
    out.mkdir(parents=True,exist_ok=True)
    (out/"trust.json").write_text(json.dumps(trust,indent=2)+"\n")
    (out/"cases.jsonl").write_text("".join(json.dumps({k:v for k,v in c.items() if k not in ("expected","ground_truth_reason")})+"\n" for c in cases))
    (out/"labels.jsonl").write_text("".join(json.dumps({k:c[k] for k in ("id","expected","ground_truth_reason")})+"\n" for c in cases))
    (out/"results.json").write_text(json.dumps(results,indent=2)+"\n")
    import report
    (out/"report.html").write_text(report.render(results))
def main():
    p=argparse.ArgumentParser(); p.add_argument("--out",type=pathlib.Path,default=pathlib.Path("sample"));p.add_argument("--verify",action="store_true",help="recheck persisted public evidence and labels")
    args=p.parse_args()
    if args.verify:
        trust=json.loads((args.out/"trust.json").read_text())
        cases=[json.loads(x) for x in (args.out/"cases.jsonl").read_text().splitlines()]
        labels={x["id"]:x for x in (json.loads(l) for l in (args.out/"labels.jsonl").read_text().splitlines())}
        cases=[c|labels[c["id"]] for c in cases]
    else: trust,cases=create()
    results=check(trust,cases)
    if not args.verify: write(args.out,trust,cases,results)
    print(json.dumps({"matched":sum(r["match"] for r in results),"total":len(results),"verdicts":dict(collections.Counter(r["observed"] for r in results)),"seconds":round(sum(r["verification_ms"] for r in results)/1000,2)},indent=2))
    if not all(r["match"] for r in results): raise SystemExit(1)
if __name__=="__main__": main()
