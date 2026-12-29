import unittest, copy, json
from pathlib import Path
from verity import *
class VerityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root=Path(__file__).parent/"sample"
        cls.trust=json.loads((root/"trust.json").read_text())
        cls.cases=[json.loads(x) for x in (root/"cases.jsonl").read_text().splitlines()]
    def test_valid_fixture(self):
        self.assertEqual(verify(self.cases[0]["evidence"],self.trust)[0],"VERIFIED")
    def test_no_witness_disclosed(self):
        for c in self.cases:
            e=c["evidence"]
            if e["proof"]:
                self.assertEqual(set(e["proof"]),{"e","z","side"})
                self.assertNotIn("value",e["attestation"]["manifest"])
                self.assertNotIn("r",e["attestation"]["manifest"])
    def test_invalid_witness_cannot_prove_claim(self):
        key=Ed25519PrivateKey.generate()
        a,r=issue(key,"source","metric","period","batch",2)
        claim={"source":"source","metric":"metric","period":"period","batch":"batch","threshold":5}
        with self.assertRaises(ValueError): prove(a,claim,"supports",2,r)
    def test_different_randomness_same_value(self):
        self.assertNotEqual(commitment(5,scalar()),commitment(5,scalar()))
    def test_crypto_boundary(self):
        self.assertEqual(P.bit_length(),3072)
        self.assertTrue(member(G) and member(H))
        self.assertNotIn(H,(1,G))
    def test_untrusted_no_public_key_from_packet(self):
        self.assertEqual(verify(self.cases[0]["evidence"],{})[0],"UNTRUSTED_SOURCE")
    def test_signature_is_not_real_world_truth(self):
        # A malicious but trusted issuer could certify an incorrect observation.
        key=Ed25519PrivateKey.generate()
        actual_count=2
        a,r=issue(key,"source","metric","period","batch",6)
        claim={"source":"source","metric":"metric","period":"period","batch":"batch","threshold":5}
        p=prove(a,claim,"supports",6,r)
        self.assertEqual(verify({"claim":claim,"attestation":a,"proof":p},{"source":public_key(key)})[0],"VERIFIED")
        self.assertLess(actual_count,5) # evidence validity != actual world truth
    def test_no_unbounded_scalars(self):
        e=copy.deepcopy(self.cases[0]["evidence"]);e["proof"]["e"][0]="f"*10000
        self.assertEqual(verify(e,self.trust)[0],"INVALID_EVIDENCE")
if __name__=="__main__": unittest.main()
