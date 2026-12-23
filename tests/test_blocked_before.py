"""No line that PQ-Proof 0.15.0 blocked may pass now, except the complete post-quantum names in RELEASED.

tests/fixtures/blocked-0.15.0.json holds one line per file and where 0.15.0 blocked it: "all" and "kex" are a CBOM row with that SCOPE,
"classic" is a c-classic line. To record it again, copy this file into a checkout of the tag v0.15.0 and run it there with --record."""
import json
import os
import pathlib
import re
import shutil
import sys
import tempfile
import unittest

PROOF = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROOF))
import prove  # noqa: E402
from pqlite import rules, scan  # noqa: E402
from pqlite import version as ver  # noqa: E402

FIXTURE = PROOF / "tests" / "fixtures" / "blocked-0.15.0.json"
# Written out here and not read from pqlite/names.py, so that a wider list there fails this test
RELEASED = re.compile(r'"?(?:ml_dsa_65|ml_dsa_87|slh_dsa_sha2_192s|slh_dsa_pure_sha2_192s|slh_dsa_sha3_256_prehash_sha2_192s|SLHDSA-SHA2-192s|'
                      r'SLHDSAParameters\.sha2_192s)"?')
CLASSICAL = ("DSA dsa ssh-dss KCDSA KC-DSA KC_DSA EC-KCDSA EC_KCDSA ECKCDSA ECDSA ecdsa EC-DSA RSA rsa RSA-2048 RSA_2048 RSA2048 Ed25519 ed25519 "
             "Ed448 EdDSA ES256 RS256 PS256 ElGamal ECIES X25519 x25519 X448 x448 XDH ECDH ecdh ECDHE DH DHE secp256r1 P-256 prime256v1 "
             "diffie-hellman-group14-sha256 DiffieHellman").split()
PARTNERS = [[], ["ML-KEM-768"], ["ML-KEM-768", "X25519"], ["X25519MLKEM768"], ["ML-DSA-65"], ["md5"], ["RSA"]]
FORMS = [('c = "%s"', ",", "py"), ('c = ["%s"]', '", "', "py"), ("algs: %s", ",", "yml"), ('String c = "%s";', "+", "java")]
PQ = ("ml_dsa_65 ml_dsa_87 ML-DSA-65 MLKEM768 slh_dsa_sha2_192s slh_dsa_pure_sha2_192s slh_dsa_sha3_256_prehash_sha2_192s SLHDSA-SHA2-192s "
      "SLHDSAParameters.sha2_192s FN-DSA-1024 SecP256r1MLKEM768 ML-KEM-512 ML-DSA-44 SLH-DSA-SHA2-128s slh_dsa_128f").split()
# Classical calls without a classical name in a string, on the same line as a call with one of the released names
CALLS = ("crypto.publicEncrypt(k, b)", "crypto.privateDecrypt(k, b)", "crypto.createSign('SHA256')", "nacl.box(m, n, p, s)", "nacl.sign(m, s)",
         "sodium.crypto_box_keypair()", "sodium.crypto_sign_keypair()", "sodium.crypto_kx_keypair()", "ethers.Wallet.createRandom()",
         "web3.eth.accounts.create()", "ECPair.makeRandom()", "tls.connect({ maxVersion: 'TLSv1.2' })",
         "tls.connect({ secureProtocol: 'TLSv1_2_method' })", "crypto.createECDH('secp256k1')", "crypto.createDiffieHellman(2048)",
         "crypto.generateKeyPairSync('rsa')")
KEYGEN = "const k = crypto.generateKeyPairSync('%s')"
GROUPS = ("ssl_groups SLHDSA-SHA2-192s;", "ssl_ecdh_curve SLHDSA-SHA2-192s;")
PQ_FORMS = [('x = Signature("%s")', "py"), ('Signature s = Signature.getInstance("%s");', "java"), ("algs: %s", "yml")]


def samples():
    n = 0
    for name in CLASSICAL:
        for partner in PARTNERS:
            if name in partner:
                continue
            frame, sep, ext = FORMS[n % len(FORMS)]
            n += 1
            yield frame % sep.join([name, *partner] if n % 3 == 0 else [*partner, name]), ext
    for name in PQ:
        for frame, ext in PQ_FORMS:
            yield frame % name, ext
    for call in CALLS:
        yield f"{KEYGEN % 'ml_dsa_65'}; const x = {call};", "js"
        yield f"const x = {call}; {KEYGEN % 'ml_dsa_87'};", "tsx"
    for tail in ("prime256v1", "brainpoolP256r1", "nistp256", "secp256r1", "ECDH", "ElGamal", "RSA", "SM2", "GOST3410", "MQV", "Ed448", "DH"):
        yield f"algs: SLHDSA-SHA2-192s,{tail}", "yml"
    for text in GROUPS:
        yield text, "conf"


def blocked(cases):
    """{index: sorted places that block it} for one-line files."""
    names = [f"f{i:05d}.{ext}" for i, (_, ext) in enumerate(cases)]
    where = {n: set() for n in names}
    with tempfile.TemporaryDirectory(prefix="pqproof-before-") as d:
        tree = os.path.join(d, "tree")
        os.mkdir(tree)
        for n, (text, _) in zip(names, cases):
            pathlib.Path(tree, n).write_text(text + "\n", encoding="utf-8")
        ok, _, rows = prove.run_cbom_scan(prove.CBOM_SCAN, tree, os.path.join(d, "cbom"), prove.default_openssl())
        if not ok:
            raise RuntimeError("cbom-scan.sh did not finish")
        text = prove.run_residue(str(PROOF / "scan" / "residue.sh"), tree)[1]
        lines, found = rules.Lines(tree), scan.scan(tree)
        for scope in ("all", "kex"):
            for it in rules.merge_cbom(rows, found, lines, False, scope)[0]:
                if it["status"] == "block":
                    where[rules.split_loc(it["loc"])[0]].add(scope)
        for rid, rule in rules.parse_residue(text)["rules"].items():
            for ln in rule["lines"]:
                if rid == "G-WEAK-PQC" and ln["type"] == "LEFT" or rid in rules.FAMILIES and rules.reclass_residue(
                        {"rules": {rid: dict(rule, lines=[ln])}}, lines, None)["left"]:
                    where[ln["path"]].add("classic")
    return [sorted(where[n]) for n in names]


@unittest.skipUnless(shutil.which("bash") and prove.default_openssl(), "bash 또는 openssl 없음")
class BlockedBefore(unittest.TestCase):
    def test_no_line_is_released_except_the_listed_names(self):
        old = json.loads(FIXTURE.read_text(encoding="utf-8"))["lines"]
        now = blocked([(text, ext) for text, ext, _ in old])
        freed = [(text, sorted(set(was) - set(is_))) for (text, _, was), is_ in zip(old, now) if set(was) - set(is_)]
        listed = [t for t, _ in freed if RELEASED.search(t) and not re.search(r"[,+]|; \w|^ssl_", t)]
        self.assertGreater(len(old), 200)
        self.assertGreaterEqual(sum(text.count(call) for text, _, _ in old for call in CALLS), 2 * len(CALLS) - 2, "record the fixture again")
        self.assertEqual([x for x in freed if x[0] not in listed], [], f"{len(freed)} of {len(old)} lines are free now")
        self.assertEqual({RELEASED.search(t)[0].strip('"') for t in listed},
                         {"ml_dsa_65", "ml_dsa_87", "slh_dsa_sha2_192s", "slh_dsa_pure_sha2_192s", "slh_dsa_sha3_256_prehash_sha2_192s",
                          "SLHDSA-SHA2-192s", "SLHDSAParameters.sha2_192s"})

    def test_a_released_name_on_the_same_line_releases_nothing_else(self):
        old = [(text, ext, set(was)) for text, ext, was in json.loads(FIXTURE.read_text(encoding="utf-8"))["lines"]
               if ext not in ("yml", "conf") and not RELEASED.search(text)]
        cases = []
        for i, (text, ext, was) in enumerate(old):
            name = ("ml_dsa_65", "ml-dsa-65", "slh_dsa_sha2_192s", "slh-dsa-sha2-192s")[i % 4]
            more = f'q = "{name}"' if ext == "py" else f'String q = "{name}";'
            cases += [(f"{more}; {text}" if ext == "py" else f"{more} {text}", ext, was), (f"{text}; {more}" if ext == "py" else f"{text} {more}", ext, was)]
        self.assertGreater(len(cases), 300)
        free = [text for (text, _, was), now in zip(cases, blocked([c[:2] for c in cases])) if was - set(now)]
        self.assertEqual(free, [], f"{len(free)} of {len(cases)} lines")

    def test_a_classical_call_before_a_post_quantum_call_of_the_same_kind_blocks(self):
        cases = [("generateKeyPairSync('ec', o); generateKeyPairSync('ml-dsa-65');", "js"), ("generateKeyPairSync('ec', o); generateKeyPairSync('ml_dsa_65');", "js"),
                 ("generateKeyPairSync('ml-dsa-65'); x = DSA.generate(1024);", "js"), ("x = DSA.generate(1024); generateKeyPairSync('ml-dsa-65');", "js"),
                 ("generateKeyPairSync('ml-dsa-65'); generateKeyPairSync('ml-kem-768');", "js"), ('Signature.getInstance("ML-DSA-65"); // replaces ECDSA', "java")]
        self.assertEqual([bool(w) for w in blocked(cases)], [True] * 4 + [False] * 2)


if __name__ == "__main__":
    if sys.argv[1:] == ["--record"]:
        cases = list(samples())
        lines = [[t, x, w] for (t, x), w in zip(cases, blocked(cases)) if w]
        head = json.dumps({"tool": ver.tool_version(), "ruleset_sha256": ver.current_ruleset_sha256()})[:-1]
        FIXTURE.write_text(head + ', "lines": [\n' + ",\n".join(json.dumps(x) for x in lines) + "\n]}\n", encoding="utf-8")
        print(len(cases), "lines,", len(lines), "blocked")
    else:
        unittest.main()
