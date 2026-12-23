"""pqlite/names.py: the name table, how a line is read, the rows it adds, the one function that lifts a block, and what judge() does with it."""
import csv
import json
import os
import pathlib
import re
import shutil
import sys
import tempfile
import time
import unittest

PROOF = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROOF))
import prove  # noqa: E402
from pqlite import allowlist as al  # noqa: E402
from pqlite import names, rules  # noqa: E402
from pqlite import receipt as rc  # noqa: E402

try:
    import jsonschema
except ImportError:
    jsonschema = None

UNREAD = {"unread"}


def write(root, files):
    for path, text in files.items():
        p = pathlib.Path(root, path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return str(root)


def blocks(files, scope="all", entries=None):
    """{location: names} that the name table alone blocks (no rows from the two scanners)."""
    with tempfile.TemporaryDirectory() as d:
        write(d, files)
        allow = None
        if entries is not None:
            src = pathlib.Path(d, ".allow.json")
            src.write_text(json.dumps(entries), encoding="utf-8")
            allow = al.AllowList.load(str(src), sorted(files), lambda p: rules.text_lines(d, p))
        return {it["loc"]: it["alg"] for it in rules.merge_cbom([], [], rules.Lines(d), False, scope, allow)[0] if it["status"] == "block"}


def line(text, path="a.py", scope="all"):
    return blocks({path: text + "\n"}, scope).get(f"{path}:1")


class Table(unittest.TestCase):
    def test_the_kind_of_a_name(self):
        rows = {"sig": "DSA dsa KC-DSA KC_DSA EC-KCDSA ECKCDSA ssh-dss RSA2048 SHA256withRSA SHA1withDSA rsa_pss_rsae_sha256 Ed25519ph SM2 ES256K "
                       "RSASSA-PKCS1-v1_5 IES RS1 SSL_RSA_WITH_RC4_128_MD5 sk-ssh-ed25519 SM9-KEX ECGOST3410-2012-512 id-ecPublicKeyRSA",
                "dh": "DH dh DHE FFDH FFDHE ffdhe1024 FFMQV X3DH Diffie-Hellman diffie-hellman-group14-sha256 gss-group14-sha256 DHKEM "
                      "TLS_DH_anon_WITH_AES_128_CBC_SHA TLS_DHE_PSK_WITH_AES_128_GCM_SHA256 TLS_DHE_DSS_WITH_SEED_CBC_SHA DHE-PSK-NULL-SHA "
                      "TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384 TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA TLS_ECDH_anon_WITH_NULL_SHA "
                      "ML-DSA-65-DH MLKEM768-DH EDH-RSA-DES-CBC3-SHA",
                "half": "X25519 x448 XDH ECDH ecdhe ECMQV curve25519-sha256 ffdhe2048 FFDHE3072 ffdhe4096 ffdhe6144 ffdhe8192",
                "pqweak": "ML-KEM-512 mldsa44 slh_dsa_pure_sha2_128f slh_dsa_sha3_256_prehash_shake_128s SLHDSAParameters.sha2_128f falcon512 "
                          "slh_dsa_shake_128_prehash_sha2_192s HashML-DSA-44 HashSLH-DSA-SHA2-128s X25519MLKEM512 SecP256r1MLKEM512 MLDSA44-ECDSA-P256",
                "pq": "ML-KEM-768 ml_dsa_65 SLH-DSA-SHA2-192s slh_dsa_pure_shake_256f slh_dsa_sha2_512_256_prehash_sha2_192s FN-DSA-1024",
                "pqfam": "ML-KEM SLH-DSA kyber",
                "composite": "X25519MLKEM768 SecP256r1MLKEM768-ECDH MLDSA65-ECDSA-P256 mldsa65-rsa3072"}
        for kind, line_ in rows.items():
            for name in line_.split():
                with self.subTest(name=name):
                    self.assertIn(kind, names.kinds(name))

    def test_a_name_with_an_unknown_part_is_not_read(self):
        for name in ("MyRSAHelper", "acme-dh-v2", "dhcp", "adh", "universal", "rsaKeyCache", "Dh", "Rsa", "dSa", "policies", "ies", "rs1", "dhl",
                     "x" * 90, "slh_dsa_sha2_192x", "sha256", "TLS_AES_128_GCM_SHA256", "AES-256-GCM", "TLS_PSK_WITH_ARIA_128_GCM_SHA256", "SEED",
                     "camellia", "null", "anon", "DES-CBC3-SHA", "RC4-MD5", "seeds", "export", "DSS", "dss", "sm2", "d.h", "D-H", "rs1-0", "oldies"):
            with self.subTest(name=name):
                self.assertFalse(names.kinds(name) & {"sig", "dh", "half", "pqweak", "composite"}, names.kinds(name))

    def test_a_long_name_does_not_take_long(self):
        self.assertEqual(names.kinds("rsa" * 26 + "zz"), UNREAD)
        self.assertEqual(names.kinds("1" * 79 + "z"), UNREAD)
        start = time.perf_counter()
        for text in ("%" + "0" * 40000 + "!", "a0" * 20000, "a" * 40000, "import" + " " * 40000 + "x"):
            names.read(text)
            names.texts("a.js", text)
        self.assertLess(time.perf_counter() - start, 5, "quadratic patterns take minutes here")

    def test_the_guide_lists_what_the_table_does(self):
        text = (PROOF / "guide" / "names.md").read_text(encoding="utf-8")
        want = {"Blocks: classical signature": {"sig"}, "Blocks: finite-field": {"dh"}, "Blocks unless a hybrid": {"half"},
                "Blocks: post-quantum below": {"pqweak"}, "Never blocks by itself": {"pq"}}
        for start, kind in want.items():
            row = next(x for x in text.splitlines() if x.startswith("| " + start))
            for name in re.findall(r"`([^`]+)`", row):
                with self.subTest(name=name):
                    self.assertEqual(names.kinds(name), kind)
        for name in ("BLS", "BLS12-381", "SRP", "SPAKE2", "J-PAKE", "OPAQUE"):
            self.assertEqual(names.kinds(name), UNREAD, f"{name} is read now: take it out of 'What it misses' in guide/names.md")

    def test_file_kinds_are_those_of_the_scanner(self):
        text = (PROOF / "scan" / "cbom-scan.sh").read_text(encoding="utf-8")

        def globs(var, opt):
            value = re.search(rf"^{var}='([^']*)'", text, re.M)[1]
            return re.findall(rf"--{opt}=(\S+)", value)
        for var, kind in (("CODE", "code"), ("CFG", "config")):
            for g in globs(var, "include"):
                self.assertEqual(names.file_kind("d/" + g.replace("*", "x" if g.startswith("*") else "")), kind, g)
        for g in globs("NOLOCK", "exclude"):
            self.assertIsNone(names.file_kind(g.replace("*", "x")), g)
        self.assertEqual({f"*.{x}" for x in names.CODE - {"kts"}}, {g for g in globs("CODE", "include")})
        self.assertEqual({f"*.{x}" for x in names.CFG}, {g for g in globs("CFG", "include") if g.startswith("*.")})
        for path in ("a.md", "a.txt", "Dockerfile.md.bak~x/readme", "notes"):
            self.assertIsNone(names.file_kind(path), path)


class Reader(unittest.TestCase):
    def test_names_that_block(self):
        rows = [('c = "KC-DSA"', "a.py"), ('c = ["ML-KEM-768", "X25519", "KC-DSA"]', "a.py"), ('c = "ML-DSA-65:DH"', "a.py"), ('c = "FFMQV"', "a.py"),
                ("algs: ML-KEM-768,DSA", "a.yml"), ("ssl_ecdh_curve X25519:DHE;", "a.conf"), ("KexAlgorithms=diffie-hellman-group14-sha256", "a.cfg"),
                ('let a = "KCDSA";', "a.rs"), ('const char *a = "KCDSA"; // name', "a.c"), ('val c = listOf("X25519MLKEM768", "KCDSA")', "a.kts"),
                ('c = "slh_dsa_pure_sha2_128f"', "a.py"), ('{"note": "item #1", "alg": "FFDH"}', "a.json"),
                ('/* md5 */ const a = "FFDH";', "a.js"), ("const p = 'src/*.ts'; const a = 'FFDH';", "a.tsx"),
                ('<Connector port="8443" SSLEnabled="true" sslProtocol="TLS" ciphers="TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"/>', "a.xml"),
                ('{"name": "partner", "description": "their clients", "kex": "FFDH"}', "a.json"), ("openssl dhparam -out x 2048; ALG=DH", "a.sh"),
                ('tls = { enabled = true, groups = ["ffdhe2048"], fallback = "DHE" }', "a.toml"), ("K = 'FFDH'", "a.cc")]
        for text, path in rows:
            with self.subTest(text=text):
                self.assertIsNotNone(line(text, path))

    def test_text_that_is_not_a_name(self):
        rows = [('printf("%dh %dm", h, m);', "a.c"), ('x = "%02dh"', "a.py"), ('x = "%s-DH"', "a.py"), ('g = "BH,CF,DG,DH,BZ"', "a.py"),
                ('regs = ["AH", "BH", "CH", "DH"]', "a.py"), ("ciphers: HIGH:!DH:!aNULL", "a.yml"), ("ciphers: DEFAULT:-DH", "a.yml"),
                ("jdk.tls.disabledAlgorithms=SSLv3, DH keySize < 2048", "a.properties"), ('m = "replace every RSA key before the deadline"', "a.py"),
                ("import { x25519 } from '@noble/curves/ed25519';", "a.ts"), ("const e = require('ed25519');", "a.js"), ("; algs = KCDSA", "a.ini"),
                ("dh = 3", "a.py"), ('c = "secp256r1"', "a.py"), ('c = "EC"', "a.py"),
                ('c = "X25519MLKEM768"', "a.py"), ("algs: ML-KEM-768", "a.yml"), ('c = "MLDSA65-ECDSA-P256"', "a.py"),
                ('int x = 1; /* "KCDSA" */', "a.c"), ('# c = "KCDSA"', "a.py"), ("# algs: KCDSA", "a.yml"), ('c = "KCDSA"', "a.md"),
                ("standard: PCI DSS 4.0", "a.yml"), ('#include "d.h"', "a.c"), ("int a = 1'000; int dh = 2'000;", "a.cc"), ("dh: false", "a.yml"),
                ('{"dh": false, "rsa": "off"}', "a.json"), ("local dh=0", "a.sh"), ('echo "$dh ${dh}"', "a.sh"), ("DH=$(date +%H); dh=1", "a.sh"),
                ('u = "mongodb://rs1-0:27017"', "a.py"), ('u = "/api/v1/dh"', "a.py"), ('m = f"h={dh}"', "a.py"), ("m = f'{alg}-DH'", "a.py"),
                ("KexAlgorithms -diffie-hellman-group14-sha256", "sshd_config.d/a.conf"), ("const s = `w=${dw} h=${dh}`;", "a.js"),
                ("cert: " + "QUJDRGVmZ2hpams0" * 5 + "+DH/", "a.yml")]
        for text, path in rows:
            with self.subTest(text=text):
                self.assertIsNone(line(text, path))

    def test_comments_over_several_lines(self):
        self.assertEqual(blocks({"a.xml": "<!--\n<c>FFDH</c>\n-->\n<c>FFDH</c>\n", "a.c": '/*\nchar *a = "FFDH";\n*/\nchar *b = "FFDH";\n'}),
                         {"a.xml:4": "FFDH", "a.c:4": "FFDH"})

    def test_known_misses(self):
        # guide/names.md "What it misses". A change here is an improvement: move the row and the sentence.
        for text in ('c = "BLS12-381"', 'c = "acme-dh-v2"', "c = kcdsa.new()", 'c = "the old KCDSA key stays here"'):
            with self.subTest(text=text):
                self.assertIsNone(line(text))

    def test_a_line_of_the_allowed_file_kinds_only(self):
        self.assertEqual(blocks({"tests/a.py": 'c = "KCDSA"\n', "src/test/java/A.java": 'String c = "KCDSA";\n', "package-lock.json": '{"a": "KCDSA"}\n'}), {})


class Rows(unittest.TestCase):
    def test_a_hybrid_does_not_cover_signature_and_dh_names(self):
        kem = 'k = "ML-KEM-768"\n'
        for name, stays in (("KCDSA", True), ("DH", True), ("FFDH", True), ("ML-KEM-512", True), ("X25519", False), ("ECDH", False),
                            ("ffdhe2048", False), ("ffdhe8192", False), ("ffdhe1024", True)):
            with self.subTest(name=name):
                got = blocks({"a.py": kem + f'c = "{name}"\n'})
                self.assertEqual("a.py:2" in got, stays, got)
        self.assertEqual(blocks({"a.py": kem + 'c = ["X25519", "DH"]\n'}), {"a.py:2": "DH,X25519"})
        self.assertEqual(line('c = ["MLDSA65-ECDSA-P256", "KCDSA"]'), "KCDSA", "the review of a composite signature must not cover another name")
        self.assertEqual(blocks({"a.py": 'c = "ECMQV"\n'}), {"a.py:1": "ECMQV"})
        for other in ("ML-DSA-65", "mayo", "MLDSA65-ECDSA-P256"):
            self.assertIn("ffdhe2048", line(f'c = ["{other}", "ffdhe2048"]') or "", "only a KEM makes a hybrid")
        self.assertIsNotNone(line('MLDSA65_ECDSA_P256 = "ffdhe2048"'), "the review of a composite signature must not cover a group")
        self.assertIsNotNone(line('legacy_group = "ffdhe1024"'), "112-bit floor")

    def test_named_ffdhe_groups_are_fallbacks_like_x25519(self):
        default = "X25519MLKEM768:X25519:secp256r1:X448:secp384r1:secp521r1:ffdhe2048:ffdhe3072"  # OpenSSL 3.5
        listed = 'g = [\n "X25519MLKEM768",\n "X25519",\n "%s",\n]\n'
        for scope in ("all", "kex"):
            for text, path in ((f'g = "{default}"', "a.py"), (f"Groups = {default}", "a.conf"), ('g = ["X25519MLKEM768", "ffdhe4096"]', "a.py")):
                with self.subTest(text=text, scope=scope):
                    self.assertIsNone(line(text, path, scope))
            for name, stays in (("ffdhe2048", False), ("ffdhe3072", False), ("DH", True), ("DHE", True), ("ffdhe1024", True), ("dh-1024", True),
                                ("diffie-hellman-group14-sha256", True)):
                with self.subTest(name=name, scope=scope):
                    self.assertEqual("a.py:4" in blocks({"a.py": listed % name}, scope), stays)
                    self.assertEqual(line(f'g = ["X25519MLKEM768", "{name}"]', scope=scope) is not None, stays)
                    self.assertIsNotNone(line(f'g = "{name}"', scope=scope), "no hybrid near it")
            self.assertIsNotNone(line('g = ["ffdhe2048", "ffdhe3072"]', scope=scope))

    def test_scope_kex_takes_key_exchange_names_only(self):
        rows = {"DH": True, "X3DH": True, "X448": True, "ML-KEM-512": True, "SecP256r1MLKEM512": True, "id_ml_kem_512": True, "KCDSA": False, "RSA": False, "ML-DSA-44": False}
        for name, want in rows.items():
            with self.subTest(name=name):
                self.assertEqual(line(f'c = "{name}"', scope="kex") is not None, want)
        self.assertEqual(line('c = ["KCDSA", "DH"]', scope="kex"), "DH")

    def test_the_other_rows_of_a_location_are_kept(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, {"a.py": 'c = "KCDSA"\n'})
            row = {"위치": "a.py:1", "용도": "서명", "알고리즘·키 길이": "DSA", "양자 위협": "쇼어로 깨짐", "근거·비고": ""}
            items = rules.merge_cbom([row], [], rules.Lines(d), False)[0]
        self.assertEqual([(it["tool"], it["source"]) for it in items], [("cbom-scan", "cbom-scan")], "a name row that adds nothing is dropped")

    def test_the_names_a_block_is_lifted_for(self):
        yes = [("ml_dsa_65", 'a = "ml_dsa_65"'), ("ml_dsa_87-2048", "ml_dsa_87"), ("slh_dsa_sha2_192s", "slh_dsa_sha2_192s"),
               ("SLHDSA-SHA2-192s", 'a("SLHDSA-SHA2-192s")'), ("SLHDSAParameters.sha2_192s", "SLHDSAParameters.sha2_192s"),
               ("slh_dsa_sha3_256_prehash_sha2_192s", "slh_dsa_sha3_256_prehash_sha2_192s"), ("ML-KEM-768,ml_dsa_65", "ML-KEM-768 ml_dsa_65")]
        no = [("DSA", "DSA"), ("ML-DSA-65", "ML-DSA-65"), ("ml_dsa_44", "ml_dsa_44"), ("ml_dsa", "ml_dsa"), ("slh_dsa_sha2_128s", "slh_dsa_sha2_128s"),
              ("slh_dsa_shake_128_prehash_sha2_192s", "slh_dsa_shake_128_prehash_sha2_192s"), ("slh_dsa_sha2_192", "slh_dsa_sha2_192"),
              ("ml_dsa_65,DSA", "ml_dsa_65 DSA"), ("ml_dsa_65", "ml_dsa_65 DSA"), ("ml_dsa_65", 'ml_dsa_65_with_p256("P-256")'),
              ("ml_dsa_65", "kcdsa_or_ml_dsa_65"), ("SLHDSA-SHA2-192s", "SLHDSA-SHA2-192s,DSA"), ("", "")]
        # 0.15.0 blocked these lines whatever stood beside the name: a name no table knows, a second call, a string that does not end
        no += [("ml_dsa_65", x) for x in ('k("ml_dsa_65", "schnorr")', 'k("ml_dsa_65", "PSS")', 'k("ml_dsa_65,1.2.840.113549.1.1.1")', 'k("ml_dsa_65"); Keypair.generate()',
               'k("ml_dsa_65", pair())', 'k("ml_dsa_65", "schnorr', 'myRsaKey = k("ml_dsa_65")')]
        for code, want in (("algs: ml_dsa_65", True), ('  "alg": "ml_dsa_65",', True), ("alg = ml_dsa_65, ML-DSA-87", True), ("algs: ml_dsa_65,schnorr", False), ("algs: ml_dsa_65,mceliece348864", False),
                           ("algs: ml_dsa_65,1.2.840.10040.4.1", False), ("use schnorr ml_dsa_65", False), ("rsa_alg: ml_dsa_65", False), ("a: schnorr, b: ml_dsa_65", False)):
            with self.subTest(config=code):
                self.assertEqual(names.released("ml_dsa_65", code, True), want)
        no += [("ml_dsa_65", f'k("ml_dsa_65", "{x}")') for x in ("RSA", "X25519", "X448", "ECDH", "ECIES", "ElGamal", "secp256r1", "prime256v1", "nistp256",
               "brainpoolP256r1", "MQV", "GOST3410", "SM2", "DH", "Diffie-Hellman", "EC", "P-256", "Ed25519", "myRsaKey", "useEcdh")]
        for alg, code in yes:
            with self.subTest(alg=alg):
                self.assertTrue(names.released(alg, code))
        for alg, code in no:
            with self.subTest(alg=alg, code=code):
                self.assertFalse(names.released(alg, code))

    def test_a_group_list_and_a_comment_marker_in_a_string_do_not_lift(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, {"a.conf": "ssl_groups SLHDSA-SHA2-192s;\n", "a.jsx": 'k("ml_dsa_65", "x #"); y("DH");\n'})
            for loc, use, alg in (("a.conf:1", "키교환", "SLHDSA-SHA2-192s"), ("a.jsx:1", "서명", "ml_dsa_65")):
                row = {"위치": loc, "용도": use, "알고리즘·키 길이": alg, "양자 위협": "쇼어로 깨짐", "근거·비고": ""}
                got = [it for it in rules.merge_cbom([row], [], rules.Lines(d), False)[0] if it["loc"] == loc]
                self.assertEqual({it["status"] for it in got if it["tool"] == "cbom-scan"}, {"block"}, loc)

    def test_only_a_classical_block_is_lifted(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, {"A.java": 'x("ml_dsa_65");\n'})
            for threat, want in (("쇼어로 깨짐", "info"), (rules.CBOM_WEAK_PQC, "block")):
                row = {"위치": "A.java:1", "용도": "서명", "알고리즘·키 길이": "ml_dsa_65", "양자 위협": threat, "근거·비고": ""}
                self.assertEqual(rules.merge_cbom([row], [], rules.Lines(d), False)[0][0]["status"], want)


BEFORE = {"a.py": 'k = "FFMQV"\n'}
AFTER = {"a.py": 'k = "ML-KEM-768"\n'}


@unittest.skipUnless(shutil.which("bash") and prove.default_openssl(), "bash 또는 openssl 없음")
class Judge(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name

    def judged(self, before, after, entries=None, **env):
        allow = "none"
        if entries is not None:
            allow = write(self.tmp, {"allow.json": json.dumps(entries)}) + "/allow.json"
        roots = [write(os.path.join(self.tmp, side), files) for side, files in (("orig", before), ("fixed", after))]
        out = os.path.join(self.tmp, "out")
        r, code, lines = prove.run(*roots, prove.Params(dict({"EXPECT": "none", "RECON": "none", "ALLOW": allow}, **env)), out, quiet=True)
        return r, {c["id"]: c for c in r["checks"]}, lines, out

    def test_names_alone_are_no_basis_for_a_verdict(self):
        r, checks, _, _ = self.judged(BEFORE, AFTER)
        self.assertEqual((r["verdict"], checks["a-input"]["status"]), ("undecided", "undecided"))
        self.assertIn("이름표로만 찾은 1곳은 근거로 안 셈", checks["a-input"]["actual"])

    def test_a_used_allow_entry_releases_only_the_line_it_covers(self):
        before = {"a.py": 'k = "RSA"\n', "b.py": 'k = "FFMQV"\nm = "FFDH"\nn = "KCDSA"\n'}
        entry = [{"where": "b.py:1", "what": "old key agreement", "why": "read old files", "kind": "fallback"}]
        r, checks, _, _ = self.judged(before, before, entry)
        left = {f"{p}:{n}" for p, n in (("a.py", 1), ("b.py", 2), ("b.py", 3))}
        table = pathlib.Path(self.tmp, "out", "tables", "cbom-fixed.csv").read_text(encoding="utf-8-sig")
        got = {x["위치"] for x in csv.DictReader(table.splitlines()) if x["판정"] == "막음"}
        self.assertEqual((r["verdict"], checks["a-cbom"]["status"], got), ("fail", "fail", left))
        self.assertEqual(r["allowlist"]["entries"][0]["allowed"], ["b.py:1"])

    def test_an_entry_nobody_reviewed_stays_a_review(self):
        entry = [{"where": "b.py:1", "what": "old key agreement", "why": "read old files", "kind": "fallback"}]
        before = {"a.py": 'k = "RSA"\n', "b.py": 'k = "FFMQV"\n'}
        for require, want in (("", "review"), ("1", "fail")):
            r, checks, _, _ = self.judged(before, dict(before, **{"a.py": 'k = "ML-KEM-768"\n'}), entry, **({"REQUIRE_REVIEW": require} if require else {}))
            self.assertEqual(checks["r-allow"]["status"], want)
            shutil.rmtree(os.path.join(self.tmp, "out"))

    def test_an_entry_that_only_the_names_use_is_named_on_the_screen(self):
        before = {"a.py": 'k = "RSA"\nm = "FFDH"\n', "b.py": 'k = "RSA"\n'}
        after = {"a.py": 'k = "ML-KEM-768"\nm = "FFDH"\n', "b.py": 'k = "RSA"\n'}
        stamp = {"what": "old", "why": "read old files", "kind": "fallback", "reviewed_by": "a", "reviewed_at": "2026-12-20"}
        for lang, text in (("", "#1 a.py:1-2: 새로 쓰임. 이름표만 찾은 줄을 덮는다(a.py:2)"), ("en", "#1 a.py:1-2: newly used. It covers only lines the name table found (a.py:2)")):
            env = {"REQUIRE_REVIEW": "1", **({"PQPROOF_LANG": lang} if lang else {})}
            r, checks, lines, out = self.judged(before, after, [dict(stamp, where="a.py:1-2"), dict(stamp, where="b.py:1")], **env)
            self.assertEqual((r["verdict"], checks["r-allow"]["status"]), ("pass", "pass"))
            self.assertEqual([text in x for x in lines if "새로 쓰임" in x or "newly used" in x], [True], lines)
            shutil.rmtree(out)

    def test_a_pass_says_that_only_known_names_were_checked(self):
        r, _, lines, out = self.judged({"a.py": 'k = "RSA"\n'}, AFTER)
        self.assertEqual(r["verdict"], "pass")
        self.assertEqual(len([x for x in lines if "guide/names.md" in x]), 1, lines)
        self.assertIn("guide/names.md", pathlib.Path(out, "tables", "report.md").read_text(encoding="utf-8"))
        shutil.rmtree(out)
        r, _, lines, _ = self.judged({"a.py": 'k = "RSA"\n'}, AFTER, PQPROOF_LANG="en")
        self.assertTrue(any("Only the algorithms in the name table were checked" in x for x in lines), lines)

    def test_older_receipts_are_drawn_without_the_line(self):
        for version, verdict, want in (("0.16.0", "pass", True), ("0.15.0", "pass", False), ("0.16.0", "fail", False)):
            self.assertEqual("guide/names.md" in rc._names_only({"tool_version": version, "verdict": verdict}), want, (version, verdict))

    def test_a_fail_does_not_say_it(self):
        r, _, lines, _ = self.judged({"a.py": 'k = "RSA"\n'}, {"a.py": 'k = "FFMQV"\n'})
        self.assertEqual(r["verdict"], "fail")
        self.assertFalse([x for x in lines if "guide/names.md" in x])

    def test_the_evidence_format_stays_5_and_takes_no_new_field(self):
        r, _, _, out = self.judged({"a.py": 'k = "RSA"\nm = "FFMQV"\n'}, {"a.py": 'k = "ML-KEM-768"\nm = "FFMQV"\n'})
        schema = json.loads((PROOF / "schemas" / "receipt-v5.schema.json").read_text(encoding="utf-8"))
        if jsonschema:  # CI installs it
            errors = jsonschema.Draft202012Validator(schema).iter_errors
            self.assertEqual([e.message for e in errors(r)], [])
            self.assertTrue(list(errors(dict(r, names_checked=1))), "the schema takes unknown fields")
        table = pathlib.Path(out, "tables", "cbom-fixed.csv").read_text(encoding="utf-8-sig")
        self.assertIn("이름표", table)
        self.assertIn("pqlite/names.py", [t["name"] for t in r["tools"]])


if __name__ == "__main__":
    unittest.main()
