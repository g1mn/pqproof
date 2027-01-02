"""The questions of pqlite/questions.py: which names are asked about, how a person answers, and what an answer can never do."""
import os
import re
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from pqlite import allowlist as al  # noqa: E402
from pqlite import questions as Q  # noqa: E402
from pqlite import receipt as rc  # noqa: E402
from pqlite import rules  # noqa: E402

# (a text with a classical name, a text that only looks like it)
PAIRS = [("rsa_key", "parsable"), ("newRSAKey", "UNIVERSAL"), ("NewRsaSigner", "TreeTraversal"), ("rsaKey", "versaKey"), ("Curve_CURVE25519", "curve_2551"),
         ("CertKeyTypeRSA2048", "CertKeyTypeMLDSA65"), ("myEcdsaKey", "decadesahead"), ("wgtypes.ParseKey", "awgtypes2"), ("crypto_box_keypair(pk, sk)", "crypto_boxes"), ("crypto_scalarmult(q, n, p)", "crypto_sign_keypair(pk, sk)"),
         ("from cryptography.hazmat.primitives.asymmetric import ec, dh", "from cryptography.hazmat.primitives.asymmetric import utils"),
         ("p = dh.generate_parameters(2, 2048)", "self.dh.generate()"), ("P256-MLKEM768", "p2567"),
         ("ecdhe_params", "decdher"), ("EVP_PKEY_DH", "WIDTHDH"), ("diffie-hellman", "hellman"), ("sha256WithRSAEncryption", "sha256WithSaltEncryption"),
         ("Ed25519Signer", "Red25519x"), ("secp256k1", "secp256"), ("alg: RS256", "colors256"), ("newDsaKey", "mlDsaKey"), ("x25519", "ax25519z"),
         ("OpenSSL::PKey::DH.new(2048)", "WIDTH.DHx"), ("KeyType.DH", "maxDHeight"), ("new DH(2048)", "new DHeight()"), ("generateDHKeyPair()", "localDHour"), ("useDHParams", "KademliaDHT"), ("newDHKey", "callDHCPLeases"), ("genRSAkey()", "reversakey"),
         ("signRSASHA256", "signMLDSASHA512"), ("verifyECDSASHA256", "verifyMLDSA65"), ("ecdsaverify", "decdsverify"), ("algorithm ecdsap256sha256", "algorithm mldsa65"), ("SHA3-256WITHRSA", "WITHOUT"),
         ("generateECKeyPair()", "SPECKey"), ("kSecAttrKeyTypeECSECPrimeRandom", "kSecAttrKeyTypeAES"), ("parseRSAPEM", "traversal"), ("signECDSASHA256", "p256x256"), ("parseED25519PEM", "p-256.png"), ("p256Key", "p2561"), ("P_384Key", "p192.png"),
         ("dh_key", "dhcp_key"), ("dhKey", "widthKey"), ("DH2048", "DHCP"), ("parseDhParams", "DHCPv6"), ("ec_key", "spec_key"), ("signRS256", "RS2560"), ("AlgES256", "NES2560"), ("kex: DH", "DH_HOST"), ("DH.create()", "GRANDDH"), ("-led25519", "failed2551"), ("ecp256", "specp256"), ("cv25519", "cv2551"), ("k256::ecdsa", "k2560"), ("newRs256(", "Users256"), ("new ECDHCurve()", "ecdhCurve"), ("#include <openssl/ec.h>", "#include <spec.h>"), ("#include <openssl/dh.h>", "#include <width.h>"), ("kexDH", "kexDHCP"), ("kEDH", "kEDHX"), ("tune.ssl.default-dh-param 2048", "default-dhcp-param"), ("smtpd_tls_dh1024_param_file", "width1024_param"), ('require "resty.openssl.dh"', "resty.openssl.dhx"), ("Dh::params_from_pem", "Dhx::new"), ("EcGroup::from_curve_name", "EcoGroup"),
         ("generate_key(:dh, p)", ":dhcp"), ("java.security.spec.EllipticCurve", "Elliptical"), ("asymmetric import (dh, padding)", "asymmetric import (padding"), ("ec.EllipticCurvePrivateKey", "asymmetric import ec"), ("OID 1.2.840.10040.4.1", "locale es_EC"), ("ECPairFactory", "SECPair"), ("new ECParameters()", "SpecParameters"), ("dh_file = /etc/dh.pem", "width_file"), ("ObjectIdentifier{1, 2, 840, 10040, 4, 1}", "{1, 2, 840, 113549, 1, 1, 11}"), ("dh-group14", "width-group"), ("ffdhe-3072", "ffd-3072"), ("OID 1.2.840.113549.1.1.1", "1.2.840.113549.1.1.11"), ("ED-25519", "newDHTable"), ("newDHParams", "DHTable"), ("ecPubKey", "ecPublishURL"), ("DSS_sign", "DSSEv1"), ("import dh", "import dhcp"), ("    dh,", "dh"),
         ("\"crypto/elliptic\"", "elliptic integral"), ("elliptic.P256()", "elliptical"), ("require('jsrsasign')", "jsrsasign2"), ("ecrecover(h, v, r, s)", "recover(h)"), ("openssl ec -in a", "openssl ecosystem"), ("newDsa, X25519MLKEM768", "useX25519MLKEM768"), ("P256-MLKEM768", "MLKEM768-P256"), ("ec_point_add", "ec_point_formats"), ("ecKey", "specKey"), ("ECKey", "DECKey"), ("getEcPrivateKey", "getExecPrivateKey"),
         ("newx25519", "0x25519aa"), ("newSm2Key", "newSm23"), ("newXdhKey", "xdhost"), ("MYRSA2048", "MYRSA20481"), ("SSHED25519", "hero-1920x448.png"), ("SSL_CTX_set_tmp_dh(c, d)", "set_width"),
         ("static DH *get_dh2048", "DHT *t"), ("DH_generate_key", "DH_USERNAME"), ("modp2048", "modp"), ("useEcdhCurve", "ecdhCurve"), ("xml_dsa_sign", "ml_dsa_sign"),
         ("fn dsa_sign(", "FN-DSA-512"), ("htmlDsa", "fn_dsa_sign"), ("XmlDSA", "KeyMLDSA65")]


class Names(unittest.TestCase):
    def test_pairs(self):
        for yes, no in PAIRS:
            self.assertTrue(Q.names(yes), yes)
            self.assertFalse(Q.names(no), no)

    def test_a_hybrid_group_or_a_pqc_signature_is_a_whole_answer(self):
        for text in ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "x25519_kyber768", "ML-DSA-65", "id-MLDSA65-Ed25519", "ssl_ecdh_curve"):
            self.assertFalse(Q.names(text), text)

    def test_a_name_beside_a_hybrid_group_stays(self):
        self.assertEqual(Q.names("groups = X25519MLKEM768:X25519"), ("X25519",))


class Settle(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)

    def put(self, path, data):
        p = os.path.join(self.root, *path.split("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode())

    def run_it(self, items=(), scope="all", entries=(), stopped=(), ask=None):
        allow = al.AllowList()
        files = [os.path.relpath(os.path.join(d, f), self.root).replace(os.sep, "/") for d, _, fs in os.walk(self.root) for f in fs]
        for n, raw in enumerate(entries, 1):
            e = allow._resolve(n, raw, files, lambda rel: 99, (), frozenset())
            allow.entries.append(e)
            for t in e["targets"] if e["status"] == "pending" else ():
                allow.index.setdefault(t["path"], []).append((e, t["ranges"]))
        self.items = [dict({"tool": "cbom-scan", "use": "서명·암호화", "alg": "rsa", "threat": "쇼어로 깨짐", "reason": "", "note": ""}, **x) for x in items]
        self.counts, _ = Q.settle(self.items, rules.Lines(self.root), scope, scope == "all" if ask is None else ask, allow, set(stopped))
        self.allow = allow
        return {x["loc"]: x["status"] for x in sorted(self.items, key=lambda x: rules.RANK[x["status"]])}

    def digest(self, loc):
        return next(x["names_digest"] for x in self.items if x["loc"] == loc and "names_digest" in x)

    def test_a_name_without_a_state_is_asked_about(self):
        self.put("a.go", "package a\n\n// rsa in a comment\nvar c = Curve_CURVE25519\n")
        self.put("README.md", "RSA\n")
        self.assertEqual(self.run_it(), {"a.go:3": "comment", "a.go:4": "explain", "README.md:1": "info"})

    def test_an_answer_holds_until_a_name_or_its_line_changes(self):
        self.put("a.go", "package a\n\nvar c = Curve_CURVE25519\n")
        self.run_it()
        e = {"where": "a.go", "why": "an id", "names_digest": self.digest("a.go:3")}
        self.assertEqual(self.run_it(entries=[e]), {"a.go:3": "allow"})
        self.put("a.go", "package a\n\nvar unrelated = 1\n\nvar c = Curve_CURVE25519\n")
        self.assertEqual(self.run_it(entries=[e]), {"a.go:5": "allow"})
        for changed in ("package a\n\nvar c = Curve_CURVE25519 + 1\n", "package a\n\nvar c = Curve_CURVE25519\nvar d = rsaKey\n"):
            self.put("a.go", changed)
            self.assertEqual(self.run_it(entries=[e])["a.go:3"], "explain")
            self.assertTrue(any("names_digest" in w for w in self.allow.warnings))

    def test_an_answer_covers_one_file_only(self):
        self.put("a.go", "var c = Curve_CURVE25519\n")
        self.put("b.go", "var c = Curve_CURVE25519\n")
        self.run_it()
        self.assertNotEqual(self.digest("a.go:1"), self.digest("b.go:1"))
        for where in ("*.go", "a.go, b.go", "a.go:1"):
            self.run_it(entries=[{"where": where, "why": "x", "names_digest": self.digest("a.go:1")}])
            self.assertEqual(self.allow.entries[0]["status"], "invalid", where)

    def test_an_answer_about_names_never_allows_a_line_of_a_rule(self):
        self.put("a.go", "x := rsaKey\ny := rsaKey\n")
        self.run_it()
        e = {"where": "a.go", "why": "x", "names_digest": self.digest("a.go:1")}
        got = self.run_it([{"loc": "a.go:1", "status": "allow", "reason": rules.HYBRID_REASON}], entries=[e])
        self.assertEqual(got["a.go:1"], "explain")

    def test_an_entry_for_lines_does_not_answer_for_names(self):
        self.put("a.go", "x := rsaKey\n")
        self.assertEqual(self.run_it(entries=[{"where": "a.go", "why": "x"}]), {"a.go:1": "explain"})

    def test_a_stopped_file_shows_its_names_without_a_question(self):
        self.put("a.go", "x := rsaKey\ny := ecdsaKey\n")
        got = self.run_it([{"loc": "a.go:1", "status": "block"}])
        self.assertEqual(got, {"a.go:1": "block", "a.go:2": "attached"})
        self.assertEqual(self.run_it(stopped=["a.go"]), {"a.go:1": "attached", "a.go:2": "attached"})
        self.assertEqual(self.run_it(), {"a.go:1": "explain", "a.go:2": "explain"})

    def test_a_place_a_rule_showed_does_not_go_quiet(self):
        """Ruleset 16 showed these four states to a person. Only a line that is all comment, or a test path, may leave the screen."""
        body = "# rsa_key\nx = rsa_key\ny = other()\n"
        for path in ("src/a.py", "tests/a.py"):
            self.put(path, body)
        shown = {"block", "review", "explain", "attached", "allow", "unasked", "check"}
        for scope in ("all", "kex"):
            for status, reason in (("block", ""), ("review", "x"), ("check", ""), ("allow", rules.HYBRID_REASON), ("allow", rules.LEGACY_REASONS[0])):
                for path in ("src/a.py", "tests/a.py"):
                    for line in (1, 2, 3):
                        loc = f"{path}:{line}"
                        with self.subTest(scope=scope, status=status, loc=loc):
                            got = self.run_it([{"loc": loc, "status": status, "reason": reason}], scope=scope)[loc]
                            if status in ("block", "review"):
                                self.assertEqual(got, status)
                            elif path == "src/a.py" and line > 1:
                                self.assertIn(got, shown)
                                self.assertTrue(scope == "kex" or got == "explain")

    def test_what_a_rule_only_guessed_is_asked_about(self):
        self.put("a.py", "x = rsa_key\n")
        for reason in Q.GUESSES:
            self.assertEqual(self.run_it([{"loc": "a.py:1", "status": "allow", "reason": reason}]), {"a.py:1": "explain"}, reason)
            self.assertEqual(self.run_it([{"loc": "a.py:1", "status": "allow", "reason": reason}], entries=[{"where": "a.py:1", "why": "x"}]), {"a.py:1": "allow"}, reason)
        self.assertEqual(self.run_it([{"loc": "a.py:1", "status": "check"}]), {"a.py:1": "explain"})

    def test_a_caller_of_a_key_class_is_not_asked_about_again(self):
        self.put("src/Use.php", "<?php\n$k = KeyPair::random();\n")
        row = {"loc": "src/Use.php:2", "alg": "Ed25519(PHP 클래스 KeyPair)", "threat": "미확인", "status": "check", "caller": True}
        self.assertEqual(self.run_it([row])["src/Use.php:2"], "check")

    def test_code_cannot_write_itself_out_of_a_question(self):
        self.put("src/keys.js", "const k = generateKeyPairSync('site-kind (PHP 클래스 A)', {});\n")
        row = {"위치": "src/keys.js:1", "용도": "서명·키교환", "알고리즘·키 길이": "site-kind (PHP 클래스 A)", "양자 위협": "미확인", "우선순위": "확인", "근거·비고": rules.CALLER_ADVICE}
        for advice, caller in ("키 종류 확인", False), (rules.CALLER_ADVICE, True):
            items = rules.merge_cbom([dict(row, **{"권장 대체": advice})], [], rules.Lines(self.root), False)[0]
            self.assertEqual([x["caller"] for x in items if x["loc"] == "src/keys.js:1"], [caller])
        with open(os.path.join(os.path.dirname(HERE), "scan", "cbom-scan.sh"), encoding="utf-8") as f:
            self.assertEqual(f.read().count(rules.CALLER_ADVICE), 1)

    def test_a_caller_of_a_key_class_hides_no_name_on_its_line(self):
        self.put("src/Use.php", "<?php\n$k = SignKey::make($my_x25519_pub);\n")
        row = {"loc": "src/Use.php:2", "use": "서명", "alg": "Ed25519(PHP 클래스 SignKey)", "threat": "미확인", "status": "scope", "caller": True}
        for more in [], [{"loc": "src/Use.php:2", "status": "info", "tool": "scan.py"}]:
            self.run_it([row, *more], scope="kex")
            self.assertIn(("src/Use.php:2", "unasked"), [(x["loc"], x["status"]) for x in self.items])

    def test_an_answer_for_a_new_key_stays_with_a_person(self):
        self.put("a.py", "x = rsa.generate_private_key(65537, 2048)\n")
        got = self.run_it([{"loc": "a.py:1", "status": "allow", "reason": rules.HYBRID_REASON}], entries=[{"where": "a.py:1", "why": "x"}])
        self.assertEqual(got, {"a.py:1": "review"})

    def test_test_code_is_one_question(self):
        self.put("tests/test_a.py", "k = rsa.generate_private_key(65537, 2048)\nname = 'rsa'\n")
        self.put("tests/test_b.py", "s = ecdsa.sign(m)\n")
        got = self.run_it()
        self.assertEqual(got, {"tests/test_a.py:1": "explain", "tests/test_a.py:2": "comment", "tests/test_b.py:1": "explain"})
        self.assertEqual(self.digest("tests/test_a.py:1"), self.digest("tests/test_b.py:1"))
        self.assertIn("파일 2개 2줄", self.items[0]["reason"])
        e = {"where": "tests", "why": "x", "tests_digest": self.digest("tests/test_b.py:1")}
        self.assertEqual(self.counts["explain"], 2)
        self.run_it(entries=[e])
        self.assertEqual(self.counts["explain"], 0)
        self.put("tests/test_b.py", "s = ecdsa.sign(m2)\n")
        self.run_it(entries=[e])
        self.assertEqual(self.counts["explain"], 2)

    def test_the_answer_for_test_code_never_reaches_product_code(self):
        self.put("tests/test_b.py", "s = ecdsa.sign(m)\n")
        self.put("a.py", "s = ecdsa.sign(m)\n")
        self.run_it()
        got = self.run_it(entries=[{"where": "tests", "why": "x", "tests_digest": self.digest("tests/test_b.py:1")}])
        self.assertEqual(got, {"tests/test_b.py:1": "allow", "a.py:1": "explain"})

    def test_a_file_that_is_not_read_is_asked_about(self):
        self.put("a.js", b"var a = 1;\0\n")
        self.put("b.js", "// 한글\n".encode("cp949"))
        self.put("c.png", b"\0\1")
        self.assertEqual(self.run_it(), {"a.js": "explain", "b.js": "explain"})
        e = {"where": "a.js", "why": "x", "names_digest": self.digest("a.js")}
        self.assertEqual(self.run_it(entries=[e])["a.js"], "allow")
        self.put("a.js", b"var a = 2;\0\n")
        self.assertEqual(self.run_it(entries=[e])["a.js"], "explain")

    def test_code_read_as_the_inside_of_a_comment(self):
        self.put("a.js", "if (ok) /[/*]/ // text\nconst k = rsaKeyPair();\nf();\n")
        self.put("b.js", "/*\n  The rsa key of the old service.\n * rsaKeyPair();\n*/\nf();\n")
        self.put("c.js", "/*\n  const k = rsaKeyPair();\n*/\nf();\n")
        self.put("d.c", "/*\n  *p = rsaKeyPair();\n  *The rsa key of the old service\n  ** rsaKeyPair();\n*/\nint f;\n")
        got = self.run_it()
        self.assertEqual(got["a.js:2"], "explain")
        self.assertEqual((got["b.js:2"], got["b.js:3"], got["c.js:2"]), ("comment", "comment", "explain"))
        self.assertEqual([got[f"d.c:{n}"] for n in (2, 3, 4)], ["explain", "comment", "comment"])

    def test_letters_that_spell_no_name(self):
        blob = "AGFzbQEAAAABkwESYANf38Bf2ABfwFYAJfwBgAn9AX9gAX8AYARf39AX9gA39fwBgBH9f38AYAJfgBgAn5AX5gAn5AX5gBX9DSA/fwXa1B2c3D4e5F6g7H8i9J0kLmN"
        for no in ("golang.org/x/sys v0.1.0 h1:aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX+dsa+/p1=", "MIIDdzCCAl+gAwIBAgIEAgAAuTANBgkqhkiG9w0BAQUFADBaDsaw9XDHx8DSSq4",
                   '"integrity": "sha512-I4q9QU9MQv4oEOz4tAHJtNz1cwuLxn2F3xcc2iV5WdqLPpUnj30aUuxt1mAxYTG+oe8CZMV/+6rU4S4gRDzqtQ=="', "0x448224C1, 0x4486B549", "PCI-DSS", "pci_dss",
                   'href="data:img/png;base64,iVBORw0KGgoAAA/Rsa+Dhe/DSA"', blob):
            self.assertFalse(Q.names(no), no)
        for yes in ("sha256-rsa2048-verify", "0x04, rsa", "PCI DSS and DSS keys", "P256-MLKEM768", "Secp256k1 MlKem768", "Secp256k1MlKem768PublicKey", "sha256-verify/myRsaKey/" + "a1B2c3D4e5F6g7H8" * 3, "myRsaKeyBytes+" + "a1B2c3D4e5F6g7H8" * 5 + "+x", '"0x01_ed25519"', "https://example.com/" + "a1B2c3D4e5F6g7H8" * 3 + "/rsa/key",
                    "/".join(["Packages", "Security9", "AbcDefg"] * 5) + "/RSA/KeyPair"):
            self.assertTrue(Q.names(yes), yes)

    def test_a_line_that_only_looks_like_a_comment(self):
        for ext in ("ts", "mts", "cts", "vue", "svelte"):
            self.put(f"a.{ext}", "#key = rsaKey\n* rsaGen() {}\n// rsa\n")
            got = self.run_it()
            self.assertEqual([got.pop(f"a.{ext}:{n}") for n in (1, 2, 3)], ["explain", "explain", "comment"], ext)

    def test_a_file_whose_name_says_it(self):
        for path in ("src/curve25519.rs", "lib/rsa.dart", "src/ed25519.m"):
            self.put(path, "clamp(k)\n")
        self.assertEqual(self.run_it(), {"src/curve25519.rs": "explain", "lib/rsa.dart": "explain", "src/ed25519.m": "explain"})

    def test_review_does_not_hold_a_question_back(self):
        self.put("a.go", "x := rsaKey\ny := ecdsaKey\n")
        self.assertEqual(self.run_it([{"loc": "a.go:1", "status": "review"}]), {"a.go:1": "review", "a.go:2": "explain"})

    def test_a_composite_name_does_not_speak_for_another_name_on_its_line(self):
        self.put("a.go", 'reg("MLDSA65-ECDSA-P256-SHA512")\nreg("MLDSA65-ECDSA-P256-SHA512"); newRSAKey()\n')
        items = [{"loc": f"a.go:{n}", "status": "review", "reason": rules.COMPOSITE_REASON} for n in (1, 2)]
        self.assertEqual(self.run_it(items), {"a.go:1": "review", "a.go:2": "explain"})

    def test_a_dash_or_a_star_that_is_no_comment(self):
        self.put("run.sh", "openvpn \\\n  --dhparam /etc/dh.pem\n-- rsa_key\n")
        self.put("crontab", "* * * * * openssl dhparam 2048\n*/5 * * * * ssh-keygen -t rsa\n * the rsa key\n")
        got = self.run_it()
        self.assertEqual((got["run.sh:2"], got["run.sh:3"]), ("explain", "explain"))
        self.assertEqual([got[f"crontab:{n}"] for n in (1, 2, 3)], ["explain", "explain", "explain"])

    def test_a_string_that_is_a_value_is_no_docstring(self):
        self.put("a.py", 'def f():\n    """rsa_key"""\n\nrun(  # now\n    """openssl genrsa"""\n)\nx = [1,\n  b"""ssh-rsa"""]\ny = 1\n"""rsa"""\n')
        self.assertEqual(self.run_it(), {"a.py:2": "comment", "a.py:5": "explain", "a.py:8": "explain", "a.py:10": "comment"})

    def test_text_files_a_program_runs_with(self):
        for path in ("requirements/prod.txt", "constraints.txt", "ciphers.txt", "docs/a.txt", "LICENSE.txt"):
            self.put(path, "rsa==4.9\n")
        self.assertEqual(self.run_it(), {"requirements/prod.txt:1": "explain", "constraints.txt:1": "explain", "ciphers.txt:1": "explain", "docs/a.txt:1": "info", "LICENSE.txt:1": "info"})

    def test_the_signed_struct_of_rustls_is_no_dsa(self):
        verifier = "fn verify(\n    dss: &rustls::DigitallySignedStruct,\n) { check(message, cert, dss, &algs); other(dss.scheme) }\n"
        self.put("ok.rs", verifier)
        self.put("bad.rs", verifier + 'run("ssh-keygen -t dss");\n')
        self.put("plain.rs", "fn f(dss: &Key) {}\n")
        self.assertEqual(self.run_it(), {"bad.rs:4": "explain", "plain.rs:1": "explain"})

    def test_lists_and_scripts_are_no_documents(self):
        for path in ("bin/license-server", "requirements-release.txt", "docs/requirements.txt", "docs/CMakeLists.txt", "ciphers-release.txt", "install-requirements.txt"):
            self.put(path, "rsa==4.9\n")
        self.assertEqual(set(self.run_it().values()), {"explain"})
        for path in ("LICENSE-MIT.txt", "THIRD_PARTY_LICENSES.txt", "docs/notes.txt", "debian/changelog", "NEWS"):
            self.put(path, "rsa==4.9\n")
        got = self.run_it()
        self.assertEqual([got[f"{p}:1"] for p in ("LICENSE-MIT.txt", "THIRD_PARTY_LICENSES.txt", "docs/notes.txt", "debian/changelog", "NEWS")], ["info"] * 5)

    def test_a_name_beside_a_composite_signature(self):
        self.put("a.java", 'String[] a = {"MLDSA65-ECDSA-P256-SHA512", "SHA256withRSA"};\nString b = "MLDSA65-ECDSA-P256-SHA512";\n')
        got = self.run_it([{"loc": f"a.java:{n}", "status": "review", "reason": rules.COMPOSITE_REASON} for n in (1, 2)])
        self.assertEqual(got, {"a.java:1": "explain", "a.java:2": "review"})

    def test_a_python_string_inside_brackets_is_no_docstring(self):
        text = '"""old RSA"""\nd = {\n  "a":\n    """openssl dhparam 2048""",\n}\nrun("x"\n    """openssl genrsa""")\ndef f(\n    a,\n):\n    """old DSA"""\n'
        self.put("a.py", text)
        self.assertEqual({k for k, v in self.run_it().items() if v == "explain"}, {"a.py:4", "a.py:7"})

    def test_a_python_string_after_an_f_string_with_its_own_quotes_inside(self):
        for n, first in enumerate(('run(f"{x.rstrip(")")}",', 'run(f"{d["#"]}" + (', 'run(f"""{f"""{x})"""}""",')):
            self.put(f"{n}.py", first + '\n    """openssl genrsa 2048""")\n')
        self.put("3.py", 'run(t"{d["#"]}" + (\n    """openssl genrsa 2048""")\n')
        self.put("4.py", 'run(f"}} {d["#"]}" + (\n    """openssl genrsa 2048""")\n')
        self.put("5.py", 'run(f"{n.rstrip(\'}\').rstrip(")")}" and\n    """openssl genrsa 2048""")\n')
        self.put("6.py", 'x = f"""{\'\'+#}"""\n\'a\'}\n"""\nrsa.generate_private_key(65537, 2048)\ny = """done"""\n')
        self.put("7.py", 'run(f"{d[\'\\\'}\'] + d[")"]}",\n    """openssl genrsa 2048""")\n')
        self.put("8.py", 'x = f"{ {\'a\': 1}}"  # rsa_key\n')
        self.assertIn("rsa_key", rules.python_code('x = f"{ {\'a\': 1}}"  # rsa_key\n'), "0.17.0 read it as code")
        self.put("9.py", 'x = f"{n:#06x} {n:>#{w}x} {d[\'}\']}"\ndef f():\n    """The old RSA key"""\n')
        self.put("10.py", 'x = f\'{"""5" key:  # }\n"""}\'\n"""\n"""; rsa.generate_private_key(65537, 2048)\n')
        self.put("11.py", 'x = f\'{"""5\\""" }\n"""}\'\nrsa.generate_private_key(65537, 2048)\ny = """done"""\n')
        self.assertTrue(rules._open_field("'{" + '"""' + "\\n" * 5000 + " }", True), "a backslash is read in one way only, or this takes forever")
        for spec in ("{dt:%#d %B}", "{dt:%Y#%m}", "{n:{fill}>#10x}", "{x:\'>10}", "{d[1:2]!r:#>10}", "issue #{n}", "{(lambda a: a)(n)}", "{x!r}", "{'''a' b: # }'''}", "{''}", "{'' 'a'}"):
            self.assertFalse(rules._open_field('"' + spec + '"', True), spec)
        for spec in ("{ {1: 2 # }", "{x # }", "{f(a # )}", "{d[1:#]}", "{d['}'", "{'''a' b: # }"):
            self.assertTrue(rules._open_field('"' + spec + '"', True), spec)
        self.put("ok.py", 'w = f"{x:>{w}}{{{x}}}"\nx = f"{d[\'a\']}{{"\ndef f():\n    """The old RSA key"""\n')
        self.assertEqual(self.run_it(), {"0.py:2": "explain", "1.py:2": "explain", "2.py:2": "explain", "3.py:2": "explain", "4.py:2": "explain", "5.py:2": "explain", "6.py:4": "explain", "7.py:2": "explain", "8.py:1": "explain", "9.py:3": "comment", "10.py:4": "explain", "11.py:3": "explain", "ok.py:4": "comment"})

    def test_code_after_a_mark_that_only_looks_like_a_comment(self):
        for path, line in {"a.sh": "*) G=ffdhe2048 ;;", "a.xml": '--><bean class="NewRsaSigner"/>', "a.html": "#hostRSA = 1;", "a.S": "#include <openssl/dsa.h>", "b.sh": "* ) loadRsaKey ;;", "b.lua": "--[[ x ]] local k = dsa_key()", "b.glsl": "#ifdef USE_RSAKEY", "a.h.in": "# include <openssl/dsa.h>",
                           "a.inl": "#include <openssl/dsa.h>", "a.sql": "*/ select rsa_sign(a);", "a.less": "*/ .rsa_key{}"}.items():
            self.put(path, line + "\n")
        self.assertEqual(set(self.run_it().values()), {"explain"})

    def test_a_mark_is_a_comment_only_where_the_language_has_it(self):
        code = {"bin/setup": "#!/bin/sh\n*.pem) openssl dhparam 2048 ;;", "b.zsh": "*.key) openssl genrsa 2048 ;;", "bin/entry": "#!/bin/sh\n-- openssl genrsa 2048", "bin/path": "#!/bin/sh\n/*) openssl genrsa 2048 ;;", "c.zsh": "/etc/*|/*.pem) DH_BITS=4096 ;;", "crontab": "*  *  *  *  *  ssh-keygen -t rsa", "e.h.in": "# if defined(HAVE_DSA)", "bin/entry2": "#!/bin/sh\n; openssl genrsa 2048",
                "c.h.in": "*/ #include <openssl/dh.h>", "d.inc": "# define KEX DH_generate_key", "e.lua": "--]] k = newRsaKey()", "f.jsp": ";(function(){ newRsaKey(2048) })()", "g.ps1": "#> $k = newRsaKey", "h.fs": '#load "newRsaKey.fsx"',
                "bin/license": "#!/bin/sh\nopenssl genrsa 2048", "i.pyx": "-- newRsaKey()", "j.sh": "//usr/bin/openssl genrsa 2048", "k.sh": "/*/bin/openssl genrsa 2048", "l.sh": "/* | ./*) dh_file=$1 ;;", "m.sh": "* | *.pem) dh_file=$1 ;;",
                "n.rb": "**dh_params", "o.nix": "// { dh_file = 1; }", "p.lua": "#dh_params > 0", "q.tf": "/*.pem) openssl genrsa 2048 ;;", "r.nix": "/etc/*|/*.pem) openssl genrsa 2048 ;;", "s.conf": "/*.pem) dh_file=1 ;;",
                "t.Dockerfile": "  /*) openssl genrsa 2048 ;; \\", "u.Dockerfile": "  //usr/bin/openssl genrsa 2048", "v.xml": "  //crypto[@handler='getRsaKey']", "v2.xml": "<!-- key --> //crypto[@handler='getRsaKey']", "w.ejs": "  #ecKey = 1;", "x.erb": "  #dhKey = 1;",
                "y.fs": "  #GetRsaKey) = k", "z.lua": "/* getRsaKey */", "urls.txt": "//api.example.com/getRsaKey", "routes.csv": "//cdn.example.com/getRsaKey,1", "app.properties": "//getRsaKey=1"}
        for path, line in code.items():
            self.put(path, line + "\n")
        got = self.run_it()
        self.assertEqual({p for p in code if "explain" in {v for k, v in got.items() if k.startswith(p + ":")}}, set(code))

    def test_code_of_the_release_before_stays_code(self):
        """What 0.17.0 read as code at the start of a line is code in every file type."""
        old = re.compile(r"^[ \t]*(?:(?:/\*(?:(?!\*/).)*\*/|<!--(?:(?!-->).)*-->)[ \t]*)+((?![ \t]|//|/\*|<!--|#).*)$|^[ \t]*(?://|/\*|<!--|#|--|;|\*).*$")
        marks = ("", "//", "// x ", "/* x */", "/* x */ /* y */ ", "/* ", "*/", "*/ ", "* ", "** ", "*", "<!-- x -->", "<!-- x --> <!-- y -->", "<!-- ", "--> ", "<!-- x --> -- ", "/* x */ ; ", "/* x */ * ", "#", "# ", "#> ", "<# x #> ", "#define ", "--", "-- ", "--[[ x ]] ", "]] ", "]] # ", "]] ; ", "]] -- ", "]]> <!-- x --> ", ";", "; ", "{# x #} ", "% ", "' ", "REM ", ":: ", "<!-- x --> # ", "/*.pem) ", "* | ")
        for path in "a.sh b.rb c.yaml d.toml e.env Dockerfile Makefile run a.tpl b.template .npmrc a.tf a.hcl a.nix a.conf a.cnf a.cfg a.ini a.properties a.graphql a.txt a.csv a.sql a.lua a.hs a.xml a.html a.S a.el a.ps1 a.pl a.ex a.cmake a.proto a.bat a.unknown".split():
            for mark in marks:
                line = mark + "openssl genrsa 2048"
                m = old.match(line)
                if m is None or m[1]:
                    self.assertIn("genrsa", rules.head_code(line, path), (path, line))

    def test_the_marks_a_language_has(self):
        text = {"a.sql": "-- the rsa key", "h.sql": "--RS256 was the old one", "i.nix": "/* the rsa key", "b.ini": "; the rsa key", "c.S": "; the rsa key", ".npmrc": "; the rsa key", "d.tf": "# define the rsa key", "e.sql": " * the rsa key", "f.conf.example": "# import the rsa key", "g.zsh": "# include the rsa key", "app.Dockerfile": "# import the rsa key", ".env.local": "# if rsa is on", "dev.tfvars": "# define rsa here", "list.txt": "// the rsa key"}
        for path, line in text.items():
            self.put(path, line + "\n")
        self.assertEqual({k.rpartition(":")[0]: v for k, v in self.run_it().items()}, dict.fromkeys(text, "comment"))

    def test_an_elliptic_curve_call_beside_a_composite_signature(self):
        self.put("k.py", 'pair = Composite("MLDSA65-ECDSA-P256", ec.generate_private_key(CURVE))\n')
        self.put("k.js", 'const p = { alg: "MLDSA65-ECDSA-P256-SHA512", key: generateKeyPairSync("ec", { namedCurve: c }) };\n')
        self.put("ok.js", 'const p = "MLDSA65-ECDSA-P256-SHA512";\n')
        self.put("k2.js", "const p = { alg: 'MLDSA65-ECDSA-P256-SHA512', key: generateKeyPairSync(`ec`, { namedCurve: c }) };\n")
        self.put("k2.py", 'from cryptography.hazmat.primitives.asymmetric import padding as p, ec; t = "MLDSA65-ECDSA-P256-SHA512"\n')
        items = [{"loc": f"{p}:1", "status": "review", "reason": rules.COMPOSITE_REASON} for p in ("k.py", "k.js", "k2.js", "k2.py", "ok.js")]
        self.assertEqual(self.run_it(items), {"k.py:1": "explain", "k.js:1": "explain", "k2.js:1": "explain", "k2.py:1": "explain", "ok.js:1": "review"})

    def test_a_row_of_a_scanner_beside_a_composite_signature(self):
        """The composite name has a row of its own, for review. An allowed row is about another call on its line, one without a known name among them."""
        self.put("a.py", 'x = Composite("MLDSA65-Ed25519-SHA512", nacl.signing.SigningKey.generate())\nx = "MLDSA65-Ed25519-SHA512"\n')
        got = self.run_it([{"loc": "a.py:1", "status": "allow", "reason": rules.COMPOSITE_REASON, "alg": "Ed25519"}, {"loc": "a.py:2", "status": "review", "reason": rules.COMPOSITE_REASON}])
        self.assertEqual(got, {"a.py:1": "explain", "a.py:2": "review"})

    def test_a_name_beside_something_that_could_not_be_read(self):
        self.put("A.java", "f = KeyFactory.getInstance(Conf.DH_ALG);\nf = KeyFactory.getInstance(alg);\n")
        self.assertEqual(self.run_it([{"loc": f"A.java:{n}", "status": "review", "reason": rules.UNRESOLVED_API} for n in (1, 2)]), {"A.java:1": "explain", "A.java:2": "review"})

    def test_a_size_and_a_notice_number_are_no_names(self):
        self.put("a.js", "ctx.drawImage(img,\n    dw,\n    dh,\n);\n")
        self.put("a.py", "from cryptography.hazmat.primitives.asymmetric import (\n    dh,\n)\n")
        got = self.run_it()
        self.assertNotIn("a.js:3", got)
        self.assertEqual(got["a.py:2"], "explain")
        self.assertFalse(Q.names("see DSA-2024-001"))
        self.put("keygen", "#!/usr/bin/env python3\nfrom cryptography.hazmat.primitives.asymmetric import (\n    dh,\n)\n")
        for path in ("tool.PY", "gen.py.j2"):
            self.put(path, "from cryptography.hazmat.primitives.asymmetric import (\n    dh,\n)\n")
        got = self.run_it()
        self.assertEqual([got.get(k) for k in ("keygen:3", "tool.PY:2", "gen.py.j2:2")], ["explain"] * 3)

    def test_english_after_a_hash_stays_a_comment(self):
        for path, line in {"a.sh": "# import rsa keys", "a.yaml": "# include the rsa key", "a.toml": "# define rsaKey", "a.conf": "#include /etc/rsa_key"}.items():
            self.put(path, line + "\n")
        self.assertEqual(set(self.run_it().values()), {"comment"})

    def test_a_name_in_a_long_path(self):
        for name in ("getRSAKeyById", "NewDsaSignerV2", "getMyRsaKeyPairById", "getDSAKeyByIdOrNullIfNotSetXy"):
            self.assertTrue(Q.names("https/example/com/security/internal/services/keys/v1/" + name + "/of/this/very/long/path"), name)

    def test_a_name_in_a_long_path_or_sum_of_short_names(self):
        self.assertTrue(Q.names("/api/v1/organizations/12345/projects/67890/locations/global/keyRings/prodRing/cryptoKeys/signingKey/cryptoKeyVersions/1/publicKey/getRsaKeyByIdOrV2/export/pem/format/default/verify/chain/leaf/info/status"))
        self.assertTrue(Q.names("//h.example/services/configuration/organizations/subscriptions/departments/environments/production/authentication/authorization/certificates/repositories/notifications/integrations/connections/getRsaKeyByIdOrV2/information"))
        self.assertTrue(Q.names("+".join(["aa"] * 60 + ["getDsaKeyByIdOrV2"] + ["bb"] * 20)))
        self.assertTrue(Q.names("  /api/v1/io/pk/to/my/id/v2/db/go/op/tx/rx/ec/ca/ui/getRsaKey/v3/a"))

    def test_a_long_name_that_ends_in_a_letter(self):
        self.assertTrue(Q.names("createDefaultAuthenticationTokenSigningRsaKeyPairForServiceA()"))

    def test_an_answer_for_a_file_name_is_tied_to_a_file_too_large_to_read(self):
        big = b"var a = 1;\n" * (rules.MAX_TEXT // 11 + 2)
        self.put("rsa.min.js", big)
        self.assertEqual(self.run_it(), {"rsa.min.js": "explain"})
        e = {"where": "rsa.min.js", "why": "x", "names_digest": self.digest("rsa.min.js")}
        self.assertEqual(self.run_it(entries=[e]), {"rsa.min.js": "allow"})
        self.put("rsa.min.js", big + b"b()\n")
        self.assertEqual(self.run_it(entries=[e]), {"rsa.min.js": "explain"})

    def test_the_locale_of_ecuador(self):
        self.assertEqual((Q.names('"es_EC"'), Q.names("qu_EC.UTF-8")), ((), ()))
        self.assertFalse(Q.names("messages_es_EC.properties"))
        self.assertTrue(Q.names("pk_EC::Key::create()") and Q.names("es_EC::Key::create()"))

    def test_documents_without_an_ending(self):
        for path in ("README", "pkg/CHANGELOG", "LICENSE-MIT", "man/man5/sshd_config.5", "sshd_config"):
            self.put(path, "HostKeyAlgorithms ssh-rsa\n")
        got = self.run_it()
        self.assertEqual(got.pop("sshd_config:1"), "explain")
        self.assertEqual(set(got.values()), {"info"})

    def test_a_script_without_an_ending_that_is_not_read(self):
        self.put("bin/sign", b"#!/usr/bin/env python3\nrsa.generate_private_key()\0\n")
        self.put("bin/license", b"#!/usr/bin/env python3\nrsa.generate_private_key()\0\n")
        self.put("license", b"The rsa key\0\n")
        self.put("bin/tool", b"\x7fELF rsa.generate_private_key()\0\n")
        self.put("a.min.js", b"var a = 1;\0\n")
        self.assertEqual(self.run_it(), {"bin/sign": "explain", "bin/license": "explain"})

    def test_an_answer_is_tied_to_the_indentation(self):
        self.put("a.py", "if False:\n    k = rsaKey\n")
        self.run_it()
        e = {"where": "a.py", "why": "x", "names_digest": self.digest("a.py:2")}
        self.put("a.py", "if False:\n    pass\nk = rsaKey\n")
        self.assertEqual(self.run_it(entries=[e])["a.py:3"], "explain")

    def test_a_question_does_not_hide_what_the_strict_settings_look_at(self):
        self.put("a.kt", "val k = KeyFactory.getInstance(alg)\nval legacyKey = rsaKey\n")
        self.run_it([{"loc": "a.kt:1", "status": "check"}, {"loc": "a.kt:1", "status": "review", "reason": rules.UNRESOLVED_API},
                     {"loc": "a.kt:2", "status": "allow", "reason": rules.LEGACY_REASONS[1]}])
        self.assertEqual((self.counts["explain"], self.counts["unresolved"]), (2, 1))
        self.assertTrue(next(x for x in self.items if x["loc"] == "a.kt:2")["name_rule"])

    def test_a_large_settings_file_is_asked_about_when_a_name_stands_in_it(self):
        fill = '"x": 1,\n' * (rules.MAX_TEXT // 8 + 1)
        self.put("a.json", fill + '"groups": "ffdhe2048"\n')
        self.put("b.json", fill)
        self.assertEqual(self.run_it(), {"a.json": "explain"})

    def test_scope_kex_asks_nothing_and_says_so(self):
        self.put("a.go", "x := x25519Key\ny := rsaKey\n")
        self.assertEqual(self.run_it(scope="kex"), {"a.go:1": "unasked"})  # a signature name is out of scope
        self.assertIn("확인하지 않은 이름 1곳(SCOPE=all 과 ASK=1 이면 물음): a.go:1", rules.asked_text(self.counts, self.items, False))

    def test_without_ask_the_rows_of_the_rules_stay_and_the_other_names_are_listed(self):
        self.put("a.go", "x := x25519Key\ny := rsaKey\nz := load(k)\n// rsaKey\n")
        self.put("tests/a.py", "k = rsa.generate_private_key(65537, 2048)\n")
        rows = [{"loc": "a.go:1", "status": "allow", "reason": rules.HYBRID_REASON}, {"loc": "a.go:3", "status": "check"}]
        self.assertEqual(self.run_it(rows, ask=False), {"a.go:1": "allow", "a.go:3": "check", "a.go:2": "unasked"})
        self.assertEqual((self.counts["explain"], self.counts["attached"], self.counts["unasked"]), (0, 0, 1))
        self.assertNotIn("설명 안 된 것 0", rules.asked_text({**self.counts, "blocking": 0, "cbom_scan_ok": True}, self.items, False))
        self.assertEqual(self.run_it([{"loc": "a.go:1", "status": "block"}], ask=False)["a.go:2"], "unasked")
        got = self.run_it(stopped=["a.go:2"], ask=False)
        self.assertEqual(got, {"a.go:1": "unasked"})  # c-classic stops line 2, nothing judged line 1
        self.assertEqual(self.run_it(stopped=["a.go:1"], scope="kex", ask=False)["a.go:1"], "unasked")  # with kex c-classic gives no verdict

    def test_a_name_that_shares_its_line_with_another_state_is_counted_and_hides_nothing(self):
        self.put("B.java", 'x("MLDSA65-ECDSA-P256-SHA512"); Object rsaKey;\nssl(p256Point);\n')
        rows = [{"loc": "B.java:1", "status": "review", "reason": rules.COMPOSITE_REASON}, {"loc": "B.java:2", "status": "check"}]
        self.run_it(rows, ask=False)
        self.assertEqual({k: self.counts[k] for k in ("review", "check", "unasked", "attached")}, {"review": 1, "check": 1, "unasked": 2, "attached": 0})
        self.assertIn("확인하지 않은 이름 2곳(SCOPE=all 과 ASK=1 이면 물음): B.java:1, B.java:2", rules.asked_text(self.counts, self.items, False))

    def test_without_ask_the_rules_read_comments_as_0_17_0_did(self):
        self.put("arg.py", 'run(\n    """\n    rsa.generate_private_key(65537, 2048)\n    """)\n')
        self.put("c.yml", "// openssl genrsa -out k 2048\n")
        for path, line in (("arg.py", 3), ("c.yml", 1)):
            self.assertEqual([rules.Lines(self.root, wide=w).has_code(path, line) for w in (False, True)], [False, True], path)
        self.assertEqual(self.run_it([{"loc": "arg.py:3", "status": "comment"}], ask=False)["arg.py:3"], "unasked")  # shown, and the verdict stays
        self.assertEqual((self.counts["comment"], self.counts["unasked"]), (1, 2))
        self.put("b.JS", "r = /[/*]/; // x\nrsa()\n")
        self.assertEqual([rules.not_comments(self.root, ["arg.py", "b.JS"], w).count(b"rsa") for w in (False, True)], [0, 2])
        self.assertEqual(rules.python_code('f"""{d[" # "]}""" # x\n', False), 'f"""{d[" # "]}"""    \n')
        self.assertEqual(rules.python_code('f"{d[" # "]}"\n', False), 'f"{d[" # "]}"\n')

    def test_a_pass_with_a_question_left_does_not_agree_with_itself(self):
        side = {"blocking": 0, "cbom_scan_ok": True, "explain": 1}
        r = {"params": {"scope": "all"}, "verdict": "pass", "checks": [{"id": "a-cbom", "status": "pass"}], "cbom": {"fixed": side, "orig": side}, "weakening": {"review": [], "deny": []},
             "tls": {"applicable": False, "targets": []}, "java": {"fixed": None, "script": None}, "ruleset_version": "17", "allowlist": {"unreviewed": 0, "entries": []}, "tools": []}
        self.assertTrue(any("cbom.fixed.explain is 1" in x for x in rc.consistency(r)))


if __name__ == "__main__":
    unittest.main()
