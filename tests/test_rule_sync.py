"""같은 규칙 값이 여러 파일에 있을 때 서로 맞는지(동기 시험). 판정은 바꾸지 않고 어긋남만 잡는다.

residue.sh 의 규칙 표와 쓰기 연산·legacy·Legacy*.java 규칙을 prove.py(공개키 9계열, 허용 규칙)와 sarif.py(결과로 내는 규칙)에
맞춰 보고, prove.py 와 deps.py 가 OpenSSL 을 같은 순서로 고르는지 가짜 openssl 로 돌려 본다. 한 곳만 고치면 residue 는 LEFT 로
세는데 prove.py 는 허용으로 빼거나 SARIF 수가 증적과 어긋난다. 0.2.0 에서 파이썬 쪽 값을 한 모듈에서 읽게 되면 그 부분은
import 로 바뀐다. 건너뛰는 폴더는 scan/skip-dirs 한 곳이고, 그 규칙을 쓰는 세 곳(pqlite/skipdirs.py, residue.sh·cbom-scan.sh 의
skip_dirs 셸 함수)이 같은 트리에서 같은 파일을 보는지 돌려서 맞춘다(교차 리뷰 X09).
"""
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

PROOF = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROOF))
try:
    import pqproof  # noqa: F401
except ImportError:
    sys.path.insert(0, str(PROOF / "src"))
import prove  # noqa: E402
from pqlite import cdx, rules  # noqa: E402
import rulesrc  # noqa: E402
from pqlite import receipt as rc  # noqa: E402
from pqlite import scan as scanmod  # noqa: E402
from pqlite import skipdirs  # noqa: E402
from pqproof import deps, sarif  # noqa: E402

KNOWN_GAPS = {}


def ids(kind):
    return [r["id"] for r in rulesrc.residue_rules() if r["kind"] == kind]


def sync(what, where):
    return f"{what} must match in {where}; change them in the same commit and follow CONTRIBUTING.md, Changing a rule"


class ResidueAndProve(unittest.TestCase):
    def test_families_are_the_first_nine_gen_rules(self):
        self.assertEqual(ids("GEN")[:9], rules.FAMILIES, sync("the nine public-key families", "the first nine GEN rules of scan/residue.sh and pqlite/rules.py FAMILIES"))

    def test_expect_rule_ids(self):
        self.assertEqual(ids("EXPECT"), list(rules.EXPECT_IDS), sync("EXPECT rule names", "scan/residue.sh and pqlite/rules.py EXPECT_IDS (and scan/profiles.json)"))
        group = {r["id"]: r for r in rulesrc.residue_rules() if r["kind"] == "EXPECT"}
        for name, prof in rules.PROFILES.items():
            for kind in ("kem", "sig"):
                for rid in prof[kind]:
                    with self.subTest(profile=name, rule=rid):
                        self.assertIn(rid, group)
        self.assertEqual(rules.DEFAULT_PROFILE, "nist-cat3")
        self.assertEqual(rules.PROFILES["nist-cat3"]["tls_group"], "X25519MLKEM768")
        self.assertEqual((rules.PROFILES["cnsa2"]["kem"], rules.PROFILES["cnsa2"]["sig"], rules.PROFILES["cnsa2"]["tls_group"]),
                         (["E-MLKEM1024"], ["E-MLDSA87"], "SecP384r1MLKEM1024"))
        self.assertEqual(rules.PROFILES["nist-cat3"]["kem"], ["E-MLKEM768", "E-MLKEM1024"])
        self.assertTrue(set(rules.PROFILES["kpqc"]["kem"]) >= {"E-MLKEM768", "E-KPQC-KEM"})
        self.assertEqual(rules.PROFILES["chain"]["sig"], ["E-MLDSA65", "E-MLDSA87", "E-SLHDSA", "E-FNDSA1024", "E-HBS"])
        for name in ("nist-cat3", "cnsa2", "kpqc"):
            self.assertFalse({"E-FNDSA1024", "E-HBS"} & set(rules.PROFILES[name]["sig"]), name)
        res = {r["id"]: r["re"] for r in rulesrc.residue_rules() if r["kind"] == "EXPECT"}
        samples = ["ML-KEM-768", "mlkem768", "ML_KEM_1024", "ml-dsa-65", "MLDSA87", "SMAUG-T3", "NTRU+576", "ntruplus", "HAETAE3",
                   "AIMer128f", "disclaimer", "ML-KEM-512", "MLDSA44", "SLH-DSA-SHA2-192s", "slh_dsa_shake_256f",
                   "SLHDSA-SHA2-256s", "SLH-DSA-SHA2-128s", "SPHINCS+-SHA2-192s-simple", "SLH-DSA",
                   "SLHDSA_SHA2_192s", "slh_dsa_pure_sha2_192s", "slh_dsa_sha2_256_prehash_sha2_128f", "slh_dsa_shake_128_prehash_sha2_192s",
                   "slh_dsa_verify_prehash_sha2_256", "slh_dsa_sha2_128_prefix", "SLH-DSA-SHA2-128s-prehash-SHA2-256",
                   "slh_dsa_sha2_192s_prehash_shake_128", "slh_dsa_sha2_256_PRIVATE", "slh_dsa_shake_128_prehash_x",
                   "SLHDSAParameters.sha2_192f", "SLH-DSA-SHA2-192", "slhdsa.SHA2_192s", "slhdsa.SHAKE_256f", "slhdsa.SHA2_128s",
                   "mlkem.GenerateKey768", "*mlkem.EncapsulationKey768", "mlkem.NewDecapsulationKey1024", "generatekey768", "GenerateKey512",
                   "GenerateKey1024()", "rsaGenerateKey1024", "mlkem.EncapsulationKey768Old", "km.GenerateKey768()",
                   "stdmlkem.GenerateKey768()", "x.mlkem.GenerateKey768()", "mlkem.NewGenerateKey768()", "(*mlkem.DecapsulationKey768)", "mlkem . GenerateKey768()",
                   "XMSS-SHA2_10_256", "XMSSMT-SHAKE256_20/2_192", "LMS_SHA256_M32_H10", "lms_sha256_n24_h5", "LMS_SHA256_H5_W1", '"LMS"',
                   "'HSS'", "XMSS-SHA2_10_512", "XMSS-SHAKE_10_256", "leanXMSS_SHA2_10_256", "lms_shared", "LMS_SHA256_M16_H5",
                   "Falcon-1024", "falcon_padded_1024", "FN-DSA-1024", "fndsa1024", "falcon_1024x768", "falcon_1024.sign(m)", "falcon10240", "oqs_falcon_1024",
                   "Falcon-512", "XMSS-SHA2_99_256", "XMSSMT-SHA2_20_256", "XMSS-SHA2_10/2_256", "LMS_SHA256_M32_H5foo",
                   "XMSS-SHA2_10_256x128", "LMS_SHAKE256_M32_H10", "lms_shake256_n32_h5", "XMSSMT-SHAKE256_60/12_256",
                   "LMS_SHA256_H5", "LMS_SHAKE_H5", "LMS_SHA256_H5_M16", "LMS_SHA256_H10_W4_H5_W8"]
        self.assertEqual(set(res), set(rules.EXPECT_RE), sync("EXPECT rules", "scan/residue.sh and pqlite/rules.py EXPECT_RE"))
        for rid in res:
            for s in samples:
                with self.subTest(rule=rid, name=s):
                    self.assertEqual(bool(re.search(res[rid], s)), bool(re.search(rules.EXPECT_RE[rid], s)),
                                     sync(f"what {rid} matches", "scan/residue.sh and pqlite/rules.py EXPECT_RE"))

    def test_composite_names(self):
        ere = rulesrc.residue_export("RES_COMPOSITE")
        text = (PROOF / "scan" / "cbom-scan.sh").read_text(encoding="utf-8")
        cbom = re.search(r"^COMPRE='([^']+)'$", text, re.M)[1]
        rows = ["MLDSA65-ECDSA-P256-SHA512", "id-MLDSA87-RSA4096-PSS-SHA512", "ML-DSA-65-Ed25519-SHA512", "mldsa65_ed448",
                "MLDSA65", "ML-DSA-65", "MLDSA65withECDSA", "RSA-MLDSA65"]
        for row in rows:
            with self.subTest(name=row):
                want = bool(scanmod.COMPOSITE_NAME.search(row))
                where = "scan/residue.sh RES_COMPOSITE, scan/cbom-scan.sh COMPRE and pqlite/scan.py COMPOSITE_NAME"
                self.assertEqual(bool(re.search(ere, row)), want, sync("composite signature names", where))
                self.assertEqual(bool(re.search(cbom, row.lower())), want, sync("composite signature names", where))
        self.assertTrue(scanmod.COMPOSITE_NAME.search("MLDSA44-RSA2048-PSS-SHA256"))  # scan.py still matches 44 so it can block it as below security level 3
        self.assertFalse(re.search(ere, "MLDSA44-RSA2048-PSS-SHA256"))

    def test_weak_pqc_rule_is_the_one_prove_counts(self):
        self.assertIn("G-WEAK-PQC", ids("GEN"))
        self.assertIn('rules.get("G-WEAK-PQC"', (PROOF / "pqlite" / "rules.py").read_text(encoding="utf-8"))

    def test_name_rule_write_operations(self):
        ere = rulesrc.residue_export("RES_ALLOW_WRITEOPS")
        self.assertTrue(ere and ere.startswith(rulesrc.residue_export("RES_WRITEOPS") + "|"))
        as_py = re.compile(ere.replace("[[:space:]]", r"\s"))
        import test_rules
        rows = test_rules.AllowRules.WRITES + test_rules.AllowRules.NOT_WRITES + [
            "xSign(k)", "doEncryptOAEP(x)", "mygenerate_private_key", "myjwt.encode(x)", "x509CreateCertificate(a)"]
        for line in rows:
            with self.subTest(line=line):
                self.assertEqual(bool(as_py.search(line)), bool(rules.ALLOW_WRITEOPS.search(line)),
                                 sync("write operations of the name rule", "scan/residue.sh RES_ALLOW_WRITEOPS and pqlite/rules.py ALLOW_WRITEOPS"))

    def test_write_operations(self):
        res = rulesrc.residue_export("RES_WRITEOPS")
        self.assertEqual(res, rules.WRITEOPS.pattern, sync("write operations", "scan/residue.sh RES_WRITEOPS and pqlite/rules.py WRITEOPS"))
        self.assertTrue(rules.ALLOW_WRITEOPS.pattern.startswith(res + "|"), "ALLOW_WRITEOPS must extend WRITEOPS")
        lwrite = [r["re"] for r in rulesrc.residue_rules() if r["kind"] == "LWRITE"]
        self.assertEqual(len(lwrite), 1)
        self.assertTrue(lwrite[0].startswith(res + "|"), "the LWRITE rule must start with RES_WRITEOPS")

    def test_legacy_word(self):
        res = rulesrc.residue_export("RES_ALLOWLINE")
        pairs = re.findall(r"\[(\w)(\w)\]", res)
        self.assertEqual("".join(f"[{a}{b}]" for a, b in pairs), res, "RES_ALLOWLINE is no longer one [Xx] class per letter")
        self.assertTrue(all(a.upper() == a and b == a.lower() for a, b in pairs))
        self.assertEqual("".join(b for _, b in pairs), rules.ALLOWLINE.pattern, sync("the legacy word", "scan/residue.sh RES_ALLOWLINE and pqlite/rules.py ALLOWLINE"))
        self.assertTrue(rules.ALLOWLINE.flags & re.I)

    def test_legacy_file_name(self):
        awk = rulesrc.residue_legacy_file()
        self.assertTrue(awk and awk.startswith("^"))
        self.assertEqual(rules.LEGACY_FILE.pattern, "(?:^|/)" + awk[1:], sync("the Legacy*.java file rule", "scan/residue.sh and pqlite/rules.py LEGACY_FILE"))

    def test_same_line_ml_kem_forms_agree(self):
        allow = {r["id"]: r["allow"] for r in rulesrc.residue_rules()}
        self.assertEqual(allow["G-X25519"], allow["G-CURVE"])
        self.assertEqual((rules.HYBRID_LINE.pattern, bool(rules.HYBRID_LINE.flags & re.I)), ("ML[-_]?KEM", True))
        for row in ("X25519MLKEM768", "x25519mlkem768", "X25519_ml_kem_768", "ML-KEM-768", "SecP256r1MLKEM768", "MLKEM", "ML KEM",
                    "MLK EM"):
            with self.subTest(row=row):
                self.assertEqual(bool(re.search(allow["G-X25519"], row)), bool(rules.HYBRID_LINE.search(row)))


class CbomScanTexts(unittest.TestCase):
    """pqlite/rules.py recognises cbom-scan.sh rows by the exact texts the shell writes into the CSV."""

    @classmethod
    def setUpClass(cls):
        cls.text = (PROOF / "scan" / "cbom-scan.sh").read_text(encoding="utf-8")

    def body(self, name):
        start = self.text.index(f"\n{name}() {{")
        return self.text[start:self.text.index("\n}\n", start)]

    def test_composite_threat(self):
        m = re.search(r'^COMPTH="([^"]*)"', self.text, re.M)
        self.assertTrue(m and "TH=$COMPTH;" in self.body("verdict"),
                        "scan/cbom-scan.sh verdict() no longer writes COMPTH as the composite threat: update this test to read the new text")
        self.assertEqual(m[1], rules.CBOM_COMPOSITE, sync("the composite signature threat", "pqlite/rules.py CBOM_COMPOSITE and scan/cbom-scan.sh COMPTH"))

    def test_note_marks(self):
        body = self.body("flag_of")
        marks = set(re.findall(r'\bFL="([^"$]+)"', body)) | set(re.findall(r'\bnote "\$FL" "([^"]+)"', body))
        self.assertEqual(marks, set(rules.CBOM_FLAGS), sync("the note marks", "pqlite/rules.py CBOM_FLAGS and the marks scan/cbom-scan.sh flag_of writes"))

    def test_weak_pqc_threat(self):
        m = re.search(r'\[\[ \$a =~ \$WEAKPQ \]\]; then TH="([^"]*)"', self.body("verdict"))
        self.assertIsNotNone(m, "scan/cbom-scan.sh verdict() no longer sets TH=\"...\" for $WEAKPQ: update this test to read the new text")
        self.assertEqual(m[1], rules.CBOM_WEAK_PQC, sync("the below-level-3 PQC threat", "pqlite/rules.py CBOM_WEAK_PQC and scan/cbom-scan.sh verdict()"))


class RulesInOnePlace(unittest.TestCase):
    """판정 규칙은 pqlite/rules.py 한 곳에 두고 그 파일이 규칙 묶음 해시에 든다(교차 리뷰 X10)."""

    PROVE_PATTERNS = {"TARGET", "ZIP_CONTROL"}

    def test_rules_file_is_in_the_ruleset(self):
        from pqlite import version as V
        paths = [p for p, _ in V.RULESET_FILES]
        self.assertIn("pqlite/rules.py", paths)
        self.assertIn("pqlite/tlsprobe.py", paths)

    def test_prove_has_no_rule_patterns(self):
        got = {k for k, v in vars(prove).items() if isinstance(v, re.Pattern) and getattr(rules, k, None) is not v}
        self.assertEqual(got, self.PROVE_PATTERNS, "prove.py 에 판정용 정규식 상수가 생겼다: pqlite/rules.py 로 옮기고 규칙 묶음을 올린다")
        src = (PROOF / "prove.py").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"(?m)^([A-Z][A-Z0-9_]*) = re\.compile", src), sorted(self.PROVE_PATTERNS, key=src.index))

    def test_prove_uses_the_rules_module(self):
        for name in ("FAMILIES", "merge_cbom", "parse_residue", "reclass_residue", "hybrid_ok", "Lines", "read_text"):
            self.assertIs(getattr(prove, name), getattr(rules, name), name)


class SarifRules(unittest.TestCase):
    def test_counted_gen_rules(self):
        # G-AES128 is listed in the table but not counted by c-classic
        where = "src/pqproof/sarif.py COUNTED_GEN, pqlite/rules.py FAMILIES and the GEN rules of scan/residue.sh"
        self.assertEqual(sarif.COUNTED_GEN, set(rules.FAMILIES) | {"G-WEAK-PQC"}, sync("the rules SARIF counts", where))
        self.assertEqual(sarif.COUNTED_GEN, set(ids("GEN")) - {"G-AES128"}, sync("the rules SARIF counts", where))

    def test_every_counted_rule_has_an_english_name(self):
        self.assertEqual(set(sarif.FAMILY_EN), sarif.COUNTED_GEN | set(ids("LWRITE")), sync("English rule names", "src/pqproof/sarif.py FAMILY_EN and COUNTED_GEN"))


class OpenSSLChoice(unittest.TestCase):
    """prove.default_openssl 과 deps.find_openssl 이 같은 openssl 을 고르는지: 가짜 openssl 스크립트로 돌린다."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="pqproof-sync-")
        cls.fake = {}
        for name, line in (("o30", "OpenSSL 3.0.13 30 Jan 2024"), ("o35", "OpenSSL 3.5.1 1 Jul 2025"),
                           ("libre", "LibreSSL 3.3.6")):
            p = os.path.join(cls.tmp, name)
            with open(p, "w", encoding="utf-8") as f:
                f.write(f"#!/bin/sh\necho '{line}'\n")
            os.chmod(p, 0o755)
            cls.fake[name] = p
        cls.path_dir = os.path.join(cls.tmp, "path")
        os.mkdir(cls.path_dir)
        shutil.copy(cls.fake["o35"], os.path.join(cls.path_dir, "openssl"))
        cls.empty = os.path.join(cls.tmp, "empty")
        os.mkdir(cls.empty)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_same_candidates(self):
        self.assertEqual(prove.OPENSSL_CANDIDATES, deps.OPENSSL_CANDIDATES,
                         "prove.py OPENSSL_CANDIDATES and src/pqproof/deps.py OPENSSL_CANDIDATES are the same list in the same order: change both")

    def choose(self, candidates, given=None, path=None):
        env = {k: v for k, v in os.environ.items() if k != "OPENSSL"}
        env["PATH"] = path or self.empty
        if given:
            env["OPENSSL"] = given
        with mock.patch.object(prove, "OPENSSL_CANDIDATES", candidates), \
                mock.patch.object(deps, "OPENSSL_CANDIDATES", candidates), mock.patch.dict(os.environ, env, clear=True):
            return prove.default_openssl(), deps.find_openssl(env)[0]

    def test_same_choice(self):
        f = self.fake
        cases = [
            ((f["o30"], f["o35"]), None, None, f["o35"]),
            ((f["libre"], f["o30"]), None, None, f["libre"]),
            ((f["o35"],), f["o30"], None, f["o30"]),
            ((f["o30"],), None, self.path_dir, os.path.join(self.path_dir, "openssl")),
            ((), None, None, None),
        ]
        for cands, given, path, want in cases:
            with self.subTest(candidates=[os.path.basename(c) for c in cands], given=given and os.path.basename(given)):
                self.assertEqual(self.choose(cands, given, path), (want, want))


class SkipDirs(unittest.TestCase):
    """건너뛰는 폴더(scan/skip-dirs): 트리 목록(pqlite/skipdirs.py)과 두 셸 스캐너가 같은 트리에서 같은 파일을 본다(교차 리뷰 X02·X03·X09)."""

    DIRS = ["", "src/main/java/com/bank/vendor", "src/main/java/demo/build", "src/main/java/demo/target", "vendor/x", "build/gen",
            "dist", "svc-a/target/gen", "svc-a/src/main/java/a", "svc-b/target", "web/dist", "web/node_modules/y", "lib/vendor",
            "node_modules/z", ".venv/lib", "pkg/.terraform", "src/main/java/demo/vendor/build", "tools/out", ".svn/pristine",
            "src/main/webapp/dist", "src/main/java/com/bank/venv", "src/main/java/com/bank/node_modules", "src/main/java/com/bank/.idea",
            "src/main/webapp/node_modules/q", "app/.tox/env", "svc-a/.venv/lib"]
    WANT = ["K.java", "lib/vendor/K.java", "src/main/java/com/bank/.idea/K.java", "src/main/java/com/bank/node_modules/K.java",
            "src/main/java/com/bank/vendor/K.java", "src/main/java/com/bank/venv/K.java", "src/main/java/demo/build/K.java",
            "src/main/java/demo/target/K.java", "src/main/java/demo/vendor/build/K.java", "src/main/webapp/dist/K.java",
            "svc-a/src/main/java/a/K.java",
            "svc-b/target/K.java", "tools/out/K.java"]

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="pqproof-skip-")
        cls.root = os.path.join(cls.tmp, "t")
        for d in cls.DIRS:
            p = os.path.join(cls.root, *d.split("/")) if d else cls.root
            os.makedirs(p, exist_ok=True)
            pathlib.Path(p, "K.java").write_text('KeyFactory kf = KeyFactory.getInstance("RSA");\n', encoding="utf-8")
        for f in ("go.mod", "svc-a/pom.xml", "web/package.json", "src/main/webapp/package.json"):
            pathlib.Path(cls.root, *f.split("/")).write_text("x\n", encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_tree_list(self):
        got = sorted(r for r, _, _ in rc.tree_files(self.root) if r.endswith("K.java"))
        self.assertEqual(got, self.WANT, "the skipped-folder rule is written three times: pqlite/skipdirs.py and the skip_dirs functions of scan/residue.sh and scan/cbom-scan.sh; change all three together")
        skipped = skipdirs.walk(self.root, skipdirs.load())[1]
        self.assertEqual(skipped, [(".svn", "any"), (".venv", "any"), ("app/.tox", "output"), ("build", "output"), ("dist", "output"),
                                   ("node_modules", "any"), ("pkg/.terraform", "output"), ("src/main/webapp/node_modules", "output"),
                                   ("svc-a/.venv", "any"), ("svc-a/target", "output"), ("vendor", "output"), ("web/dist", "output"),
                                   ("web/node_modules", "any")])

    def test_misplaced_dependency_folders_are_counted(self):
        out = tempfile.mkdtemp(prefix="prep-", dir=self.tmp)
        info, _, _, extra = prove.prepare_input(self.root, out, "fixed")
        got = {x["path"]: x["code"] for x in extra["skipped_output"]}
        self.assertEqual(got["app/.tox"], 1)
        self.assertEqual(got["src/main/webapp/node_modules"], 1)
        self.assertEqual(got["pkg/.terraform"], 1)
        self.assertNotIn("node_modules", got)
        self.assertNotIn("svc-a/.venv", got)
        self.assertIn("app/.tox/ 파일 1 · 코드 1", info["skipped"])

    def test_residue_sees_the_same_files(self):
        parsed = rules.parse_residue(prove.run_residue(prove.GENERIC_RESIDUE, self.root)[1])
        got = sorted(x["path"] for x in parsed["rules"]["G-RSA"]["lines"])
        self.assertEqual(got, self.WANT, "the skipped-folder rule is written three times: pqlite/skipdirs.py and the skip_dirs functions of scan/residue.sh and scan/cbom-scan.sh; change all three together")

    def test_cbom_scan_sees_the_same_files(self):
        out = os.path.join(self.tmp, "cbom")
        ok, _, rows = prove.run_cbom_scan(prove.CBOM_SCAN, self.root, out, prove.default_openssl())
        self.assertTrue(ok, prove.slurp(os.path.join(out, "run.log"))[-1500:])
        got = sorted({r["위치"].rsplit(":", 1)[0] for r in rows if r["위치"].endswith("K.java:1")})
        self.assertEqual(got, self.WANT, "the skipped-folder rule is written three times: pqlite/skipdirs.py and the skip_dirs functions of scan/residue.sh and scan/cbom-scan.sh; change all three together")

    def test_scan_py_walks_the_same_files(self):
        got = sorted(r for r, _ in scanmod._files(self.root) if r.endswith("K.java"))
        self.assertEqual(got, self.WANT, "the skipped-folder rule is written three times: pqlite/skipdirs.py and the skip_dirs functions of scan/residue.sh and scan/cbom-scan.sh; change all three together")

    def test_one_list_left(self):
        for name in ("residue.sh", "cbom-scan.sh"):
            text = (PROOF / "scan" / name).read_text(encoding="utf-8")
            self.assertIn("skip-dirs", text)
            self.assertNotIn("-name vendor", text)
            self.assertNotIn("--exclude-dir=vendor", text)
        self.assertFalse(hasattr(scanmod, "SKIP_DIRS"))
        self.assertFalse(hasattr(rc, "TREE_SKIP_DIRS"))
        self.assertEqual(rc.LEGACY_TREE_SKIP_DIRS, {".git", "node_modules", "target", "build", "__pycache__", ".gradle", ".idea",
                                                    "__MACOSX", ".venv", "venv"})
        mask = re.compile(r"(?s)# --- mask start.*?# --- mask end")
        blocks = [mask.search((PROOF / "scan" / n).read_text(encoding="utf-8")) for n in ("residue.sh", "cbom-scan.sh")]
        self.assertTrue(all(blocks))
        self.assertEqual(blocks[0][0], blocks[1][0], "the MASKFN block of scan/residue.sh and scan/cbom-scan.sh differs: change both")
        part = re.compile(r"(?s)# --- skip-dirs \(scan/skip-dirs\) start.*?# --- skip-dirs end")
        texts = [part.search((PROOF / "scan" / n).read_text(encoding="utf-8")) for n in ("residue.sh", "cbom-scan.sh")]
        self.assertTrue(all(texts))
        self.assertEqual(texts[0][0], texts[1][0])
        tools = re.compile(r"(?s)# --- tools start.*?# --- tools end")
        guards = [tools.search((PROOF / "scan" / n).read_text(encoding="utf-8")) for n in ("residue.sh", "cbom-scan.sh")]
        self.assertTrue(all(guards))
        self.assertEqual(guards[0][0], guards[1][0], "the tool guard of scan/residue.sh and scan/cbom-scan.sh differs: change both")

    def test_bad_list_is_a_usage_error(self):
        bad = os.path.join(self.tmp, "bad-skip")
        pathlib.Path(bad).write_text("skip build\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            skipdirs.load(bad)
        for script in ("residue.sh", "cbom-scan.sh"):
            r = subprocess.run(["bash", str(PROOF / "scan" / script), self.root], capture_output=True, text=True,
                               env=dict(os.environ, SKIP_DIRS=bad, OUT=os.path.join(self.tmp, "o-" + script)))
            self.assertEqual(r.returncode, 2, (script, r.stdout[-500:], r.stderr[-500:]))


class SlhDsaLibraryNames(unittest.TestCase):
    """liboqs puts "pure" or the pre-hash name before the parameter set, Bouncy Castle's lightweight API a class name.

    A pre-hash name carries two levels (slh_dsa_sha2_256_prehash_sha2_128f): the last one is the parameter set.
    """
    PREHASH = ("sha2_224", "sha2_256", "sha2_384", "sha2_512", "sha2_512_224", "sha2_512_256", "sha3_224", "sha3_256",
               "sha3_384", "sha3_512", "shake_128", "shake_256")

    def names(self):
        quals = ["slh_dsa_pure_"] + [f"slh_dsa_{h}_prehash_" for h in self.PREHASH]
        for fam in ("sha2", "shake"):
            for level in ("128", "192", "256"):
                for speed in "sf":
                    tail = f"{fam}_{level}{speed}"
                    for q in quals:
                        yield "OQS_SIG_alg_" + q + tail, level
                        yield (q + tail).upper(), level
                        yield "Algorithm::" + "".join(p.capitalize() for p in (q + tail).split("_")), level
                    yield "SLHDSAParameters." + tail, level

    def test_every_reader_takes_the_parameter_set(self):
        names = list(self.names())
        text = [n for n, _ in names]
        residue = {r["id"]: r["re"] for r in rulesrc.residue_rules()}
        weakpq = re.search(r"^WEAKPQ='(.*)'$", (PROOF / "scan" / "cbom-scan.sh").read_text(encoding="utf-8"), re.M)[1]

        def grep(pattern, lines):
            out = subprocess.run(["grep", "-nE", pattern], input="\n".join(lines) + "\n", capture_output=True, text=True).stdout
            return {int(x.split(":", 1)[0]) - 1 for x in out.splitlines()}
        strong, weak = grep(residue["E-SLHDSA"], text), grep(residue["G-WEAK-PQC"], text)
        cbom = grep(weakpq, [n.lower() for n in text])
        for i, (name, level) in enumerate(names):
            # SHAKE-128 as the pre-hash keeps blocking, whatever the parameter set
            low = level == "128" or "shake128prehash" in name.lower().replace("_", "")
            weak_hash = {"192": "sha2_224 sha2_256 sha2_512_224 sha2_512_256 sha3_224 sha3_256", "256": "sha2_224 sha2_256 sha2_384 sha2_512_224 sha2_512_256 sha3_224 sha3_256 sha3_384"}
            strong_set = not low and not any(f"slhdsa{h.replace('_', '')}prehash" in name.lower().replace("_", "") for h in weak_hash[level].split())
            with self.subTest(name=name):
                self.assertEqual((i in strong, i in weak, i in cbom), (strong_set, low, low), "residue.sh E-SLHDSA, G-WEAK-PQC, cbom-scan.sh WEAKPQ")
                self.assertEqual((bool(re.search(rules.EXPECT_RE["E-SLHDSA"], name)), bool(rules.WEAK_TOKEN.search(name))), (strong_set, low))
                got = scanmod._classify(name)
                self.assertEqual((got[1], f"SLH-DSA-{'128' if low else level}" in got[3]), ("weak-pqc" if low else "pqc", True), got)

    def test_a_hash_alone_is_not_a_parameter_set(self):
        weak, strong = rules.WEAK_TOKEN, re.compile(rules.EXPECT_RE["E-SLHDSA"])
        rows = (("slh_dsa_verify_prehash_sha2_256", (False, False)), ("slh_dsa_verify_prehash_shake_128", (False, False)),
                ("slh_dsa_sha2_256_prehash", (False, False)), ("slh_dsa_shake_128_prehash", (True, False)), ("slh_dsa_shake_128_prehash_sign", (True, False)),
                ("slh_dsa_shake_128_prehash_sha2_256", (True, False)), ("SlhDsaSha2256PrehashSha2128f", (True, False)),
                ("slh_dsa_sha2_128_prefix", (True, False)), ("slh_dsa_sha2_128_prehash_sha2_256", (True, False)),
                ("SLH-DSA-SHA2-128s-prehash-SHA2-256", (True, False)), ("slh_dsa_sha2_192s_prehash_shake_128", (False, True)),
                ("slh_dsa_sha2_256_PRIVATE", (False, True)), ("slh_dsa_sha2_256_prehash_sha2_192", (False, False)),
                ("SLH-DSA-SHA2-512/256-prehash-SHA2-128f", (True, False)), ("SLH-DSA-SHA2-512/256-prehash-SHA2-192s", (False, False)), ("slh_dsa_sha2_256_prehash.sha2_192s", (False, False)),
                ("slh_dsa_sha3_384_prehash.sha2_192s", (False, True)), ("SLH-DSA-SHA2-512-prehash-SHA2-256s", (False, True)), ("slh_dsa_pure_sha2_192", (False, False)), ("SLH-DSA-SHA2-192", (False, True)), ("slh_dsa_sha2_256_prehash.sha2_128f", (True, False)))
        residue = {r["id"]: r["re"] for r in rulesrc.residue_rules()}
        shell = [subprocess.run(["grep", "-nE", residue[k]], input="\n".join(n for n, _ in rows) + "\n", capture_output=True, text=True).stdout.splitlines()
                 for k in ("G-WEAK-PQC", "E-SLHDSA")]
        weak_sh, strong_sh = ({int(x.split(":", 1)[0]) for x in out} for out in shell)
        for i, (name, want) in enumerate(rows, 1):
            with self.subTest(name=name):
                self.assertEqual((bool(weak.search(name)), bool(strong.search(name))), want)
                self.assertEqual((i in weak_sh, i in strong_sh), want, "residue.sh")
        self.assertEqual(scanmod._classify("slh_dsa_sha2_256_prehash")[3], "양자내성")

    def test_cyclonedx_names_the_parameter_set(self):
        for name, want in (("SLH_DSA_SHA2_256_PREHASH_SHA2_128F", "SLH-DSA-SHA2-128f"), ("SLH_DSA_PURE_SHAKE_192S", "SLH-DSA-SHAKE-192s"), ("SLH_DSA_SHA3_256_PREHASH_SHA2_192S", "SLH-DSA-SHA2-192s"),
                           ("SLHDSAParameters.sha2_256s", "SLH-DSA-SHA2-256s"), ("SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128s")):
            self.assertEqual(cdx.classify(name, "")[0], want)


if __name__ == "__main__":
    unittest.main()
