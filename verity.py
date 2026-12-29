"""Educational prototype. Not audited; not production cryptography."""
import hashlib, json, secrets, re
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

# RFC 7919 Appendix A.2, ffdhe3072. Prime-order quadratic residues.
P = int("""
FFFFFFFF FFFFFFFF ADF85458 A2BB4A9A AFDC5620 273D3CF1
D8B9C583 CE2D3695 A9E13641 146433FB CC939DCE 249B3EF9
7D2FE363 630C75D8 F681B202 AEC4617A D3DF1ED5 D5FD6561
2433F51F 5F066ED0 85636555 3DED1AF3 B557135E 7F57C935
984F0C70 E0E68B77 E2A689DA F3EFE872 1DF158A1 36ADE735
30ACCA4F 483A797A BC0AB182 B324FB61 D108A94B B2C8E3FB
B96ADAB7 60D7F468 1D4F42A3 DE394DF4 AE56EDE7 6372BB19
0B07A7C8 EE0A6D70 9E02FCE1 CDF7E2EC C03404CD 28342F61
9172FE9C E98583FF 8E4F1232 EEF28183 C3FE3B1B 4C6FAD73
3BB5FCBC 2EC22005 C58EF183 7D1683B2 C6F34A26 C1B2EFFA
886B4238 611FCFDC DE355B3B 6519035B BC34F4DE F99C0238
61B46FC9 D6E6C907 7AD91D26 91F7F7EE 598CB0FA C186D91C
AEFE1309 85139270 B4130C93 BC437944 F4FD4452 E2D74DD3
64F2E21E 71F54BFF 5CAE82AB 9C9DF69E E86D2BC5 22363A0D
ABC52197 9B0DEADA 1DBF9A42 D5C4484E 0ABCD06B FA53DDEF
3C1B20EE 3FD59D7C 25E41D2B 66C62E37 FFFFFFFF FFFFFFFF
""".replace(" ","").replace("\n",""),16)
Q=(P-1)//2
G=2
# Transparent second generator via hash-to-quadratic-residue, not G**known_scalar.
H=pow(int.from_bytes(hashlib.shake_256(b"VerityProof/demo/H/v1").digest(416),"big")%P,2,P)
assert P.bit_length()==3072 and pow(G,Q,P)==pow(H,Q,P)==1 and H not in (0,1,G)
DOMAIN=tuple(range(8))
VERSION="verity-demo-v1"
SIGN_DOMAIN=b"verity/source-attestation/v1\0"
HEX=re.compile(r"^[0-9a-f]+$")
def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()
def encode(n): return format(n,"x")
def decode(s, bound):
    if not isinstance(s,str) or not 1<=len(s)<=768 or not HEX.fullmatch(s) or (len(s)>1 and s[0]=="0"): raise ValueError("noncanonical integer")
    n=int(s,16)
    if n>=bound: raise ValueError("out of range")
    return n
def scalar(): return secrets.randbelow(Q)
def member(n): return 0<n<P and pow(n,Q,P)==1
def commitment(value,r):
    if type(value) is not int or value not in DOMAIN or not 0<=r<Q: raise ValueError("invalid opening")
    return pow(G,value,P)*pow(H,r,P)%P
def alternatives(threshold,side):
    if type(threshold) is not int or not 1<=threshold<=7 or side not in ("supports","contradicts"): raise ValueError("invalid predicate")
    return [v for v in DOMAIN if (v>=threshold)==(side=="supports")]
def challenge(attestation,claim,side,ts):
    obj={"version":VERSION,"attestation":attestation,"claim":claim,"side":side,"T":[encode(t) for t in ts]}
    return int.from_bytes(hashlib.shake_256(b"verity/schnorr-or/v1\0"+canonical(obj)).digest(416),"big")%Q
def statement(c,v): return c*pow(pow(G,v,P),-1,P)%P
def prove(attestation,claim,side,value,r):
    """Schnorr OR proof of knowledge of an opening for one permitted value."""
    vs=alternatives(claim["threshold"],side)
    c=decode(attestation["manifest"]["commitment"],P)
    if value not in vs or commitment(value,r)!=c: raise ValueError("witness does not satisfy predicate")
    real=vs.index(value)
    es=[0]*len(vs); zs=[0]*len(vs); ts=[0]*len(vs)
    k=scalar()
    for i,v in enumerate(vs):
        y=statement(c,v)
        if i==real: ts[i]=pow(H,k,P)
        else:
            es[i]=scalar(); zs[i]=scalar()
            ts[i]=pow(H,zs[i],P)*pow(pow(y,es[i],P),-1,P)%P
    es[real]=(challenge(attestation,claim,side,ts)-sum(es))%Q
    zs[real]=(k+es[real]*r)%Q
    return {"side":side,"e":[encode(e) for e in es],"z":[encode(z) for z in zs]}
def verify_proof(attestation,claim,proof):
    if type(proof) is not dict or set(proof)!={"side","e","z"}: return False
    side=proof["side"]
    vs=alternatives(claim["threshold"],side)
    if type(proof["e"]) is not list or type(proof["z"]) is not list or len(proof["e"])!=len(vs) or len(proof["z"])!=len(vs): return False
    c=decode(attestation["manifest"]["commitment"],P)
    if not member(c) or c==1: return False
    es=[decode(s,Q) for s in proof["e"]]; zs=[decode(s,Q) for s in proof["z"]]
    ts=[pow(H,z,P)*pow(pow(statement(c,v),e,P),-1,P)%P for v,e,z in zip(vs,es,zs)]
    return (sum(es)-challenge(attestation,claim,side,ts))%Q==0
def issue(key,source,metric,period,batch,value):
    # Source is fictional; counts are supplied by the simulated source.
    r=scalar()
    c=commitment(value,r)
    while c==1:
        r=scalar(); c=commitment(value,r)
    manifest={"version":VERSION,"source":source,"metric":metric,"period":period,"batch":batch,"domain":[0,7],"commitment":encode(c)}
    return {"manifest":manifest,"signature":key.sign(SIGN_DOMAIN+canonical(manifest)).hex()},r

def verify(evidence,trust):
    """Trust is an external pinned source-key registry, never from the evidence."""
    try:
        if type(evidence) is not dict or set(evidence)!={"claim","attestation","proof"}: return "INVALID_EVIDENCE","Unexpected evidence envelope."
        claim=evidence["claim"]; att=evidence["attestation"]; proof=evidence["proof"]
        if type(claim) is not dict or set(claim)!={"source","metric","period","batch","threshold"}: return "INVALID_EVIDENCE","Invalid claim schema."
        alternatives(claim["threshold"],"supports")
        if any(type(claim[k]) is not str or not 0<len(claim[k])<=100 for k in ("source","metric","period","batch")): return "INVALID_EVIDENCE","Invalid claim scope."
        if att is None: return "INSUFFICIENT_EVIDENCE","No signed evidence supplied."
        if type(att) is not dict or set(att)!={"manifest","signature"}: return "INVALID_EVIDENCE","Invalid attestation envelope."
        m=att["manifest"]
        if type(m) is not dict or set(m)!={"version","source","metric","period","batch","domain","commitment"} or m["version"]!=VERSION or m["domain"]!=[0,7]: return "INVALID_EVIDENCE","Unsupported signed statement."
        if type(m["source"]) is not str or m["source"] not in trust: return "UNTRUSTED_SOURCE","Issuer not in pinned trust registry."
        if type(att["signature"]) is not str or not re.fullmatch(r"[0-9a-f]{128}",att["signature"]): return "INVALID_EVIDENCE","Malformed signature."
        try: Ed25519PublicKey.from_public_bytes(bytes.fromhex(trust[m["source"]])).verify(bytes.fromhex(att["signature"]),SIGN_DOMAIN+canonical(m))
        except InvalidSignature: return "INVALID_EVIDENCE","Source signature failed."
        if any(m[k]!=claim[k] for k in ("source","metric","period","batch")): return "CONTEXT_MISMATCH","Signed evidence is for a different claim scope."
        if proof is None: return "INSUFFICIENT_EVIDENCE","Authenticated source, missing mathematical proof."
        if not verify_proof(att,claim,proof): return "INVALID_EVIDENCE","Mathematical proof failed."
        if proof["side"]=="supports": return "VERIFIED","Trusted source and valid proof support the bounded threshold."
        return "CONTRADICTED","Trusted source and valid proof establish the opposite threshold."
    except (ValueError,TypeError,KeyError,OverflowError,AttributeError): return "INVALID_EVIDENCE","Malformed or unsupported evidence."

def public_key(key):
    return key.public_key().public_bytes_raw().hex()
