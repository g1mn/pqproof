"""KCMVP table comparison (pqlite/kcmvp.py): display only, and only with PROFILE=kpqc in inventory."""
import csv
import json
import os
import pathlib
import sys
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import prove  # noqa: E402
from pqlite.kcmvp import ABSENT, CANDIDATE, CHECK, LISTED, judge, table, tally  # noqa: E402

NAMES = {
    LISTED: ("RSA-2048", "SSH rsa-3072", "RSA(PHP openssl)-2048", "EC secp256r1", "prime256v1", "P-256(p256)", "ES256", "EC sect283r1", "K-233",
             "AES/GCM/NoPadding", "SEED", "LEA-256", "ARIA", "HIGHT", "LSH-512/256", "JWT HS256", "SHA3-256", "TLS_AES_128_GCM_SHA256",
             "RSA2048", "RSA_3072", "PBKDF2WithHmacSHA256", "KBKDF", "CTR_DRBG", "HMAC-DRBG", "RSAES-OAEP-2048", "RSA/ECB/PKCS1Padding-2048", "Curve.P_256"),
    CANDIDATE: ("ML-KEM-768", "ML-DSA-65", "SLH-DSA-SHA2-128s", "mldsa87", "HAETAE", "AIMer", "SMAUG-T", "NTRU+", "MLDSA65-ECDSA-P256-SHA512",
                "ML_DSA_65", "SLH_DSA_SHAKE_256f"),
    CHECK: ("RSA", "RS256", "rsa-sha2-256", "ECDSA", "EC", "EC-KCDSA", "KCDSA", "DH", "ECDHE-ECDSA-AES256-GCM-SHA384", "JWT(알고리즘 미지정)",
            "HIGH:!aNULL:!MD5:!RC4", "openssl", "RSA / ML-KEM-1024", "RSAES", "Universal", "DH-2048", "DiffieHellman-2048", "DH 파라미터(/etc/ssl/dh-2026.pem)",
            "TLS_RSA_WITH_AES_128_CBC_SHA256"),
    ABSENT: ("RSA-1024", "RSA-4096", "PS384", "SHA1withRSA", "ssh-rsa", "EC P-384", "ES384", "ES256K", "secp256k1(k256)", "EC brainpoolP256r1",
             "EC sect571k1 P256", "EC secp224k1", "EC secp112r1", "EC SM2", "EC c2pnb163v1 secp224r1", "X25519", "Ed25519-256", "EdDSA", "DSA", "DSA-1024", "X25519MLKEM768", "mlkem768x25519-sha256", "FN-DSA-512",
             "Falcon-512", "LMS_SHA256_M32_H10", "DES", "DESede/CBC/PKCS5Padding", "aes128-ctr,3des-cbc", "RC4", "MD5", "sha1", "AES128-SHA",
             "RSA4096", "RSA-2048, RSA-4096", "SHA-512/256", "SHA512withECDSA prime256v1", "HIGHT-GMAC", "PBKDF2WithHmacSHA1", "HKDF-SHA256",
             "TLS_RSA_WITH_AES_128_CBC_SHA", "AES_128_CBC_SHA", "rsa-sha2-512", "Curve.P_384", "DH-1024", "ffdhe4096", "DiffieHellman-1024", "OID id_dsa", "OID id_dsa_with_sha3_256", "RSA/ECB/PKCS1Padding-1024",
             "RSA PKCS#1 v1.5-4096", "JWT RSA512", "RSA/ECDSA 서명 RSA-SHA512", "ECDSA-384", "hmac-sha2-256,umac-128-etm@openssh.com", "SHA", "Diffie-Hellman-4096",
             "DES3", "TDES", "Camellia/CBC/PKCS5Padding", "MD4", "SM3", "SHA384withECDSA", "EC P-256, ecdsa-with-SHA384", "rsa_pss_rsae_sha512"),
}


class Judge(unittest.TestCase):
    def test_names(self):
        for want, names in NAMES.items():
            for n in names:
                with self.subTest(n):
                    self.assertEqual(judge(n)[0], want, judge(n))

    def test_pqc_names_are_not_read_as_dsa(self):
        for n in ("ML-DSA-65", "ML_DSA_65", "SLH-DSA-SHA2-128s", "FN-DSA-512"):
            self.assertNotIn("ElGamal", judge(n)[1])

    def test_rsaes_is_not_read_as_aes(self):
        self.assertNotIn("블록암호", judge("RSAES-OAEP-2048")[1])

    def test_reasons_do_not_contradict(self):
        self.assertNotIn("RSA 512", judge("JWT RSA512")[1])
        self.assertNotIn("25519비트", judge("RSA X25519")[1])
        self.assertIn("ElGamal", judge("OID id_dsa_with_sha1")[1])
        self.assertNotIn("표 1의 해시", judge("SHA-512/256")[1])
        self.assertIn("표 3", judge("AESCMAC")[1])

    def test_long_cells_are_quick(self):
        for cell in ("rsa" * 20000, "rsa " * 20000, "hight " * 10000, "gmac" * 10000 + "1", "!" * 40000, "a-" * 20000, "sect" * 10000):
            start = time.monotonic()
            judge(cell)
            self.assertLess(time.monotonic() - start, 5, cell[:12])

    def test_rows_left_out(self):
        row = {"loc": "a.py:1", "use": "서명", "alg": "RSA-2048", "status": "block"}
        items = [row, dict(row), dict(row, status="comment", loc="a.py:2"), dict(row, use="라이브러리", alg="k256 0.13"),
                 dict(row, use="해시", alg="sha1", status="info", note="주석", loc="a.py:3"), dict(row, alg="RC4", status="info", note="테스트·예제", loc="a.py:4"),
                 dict(row, use="프로토콜", alg="TLSv1.2"), dict(row, use="키교환", alg="go 1.24 (go.mod)"), dict(row, alg="")]
        self.assertEqual([r[0] for r in table(items)], ["a.py:1"])
        self.assertEqual(sum(tally(table(items)).values()), 1)


class Inventory(unittest.TestCase):
    def run_one(self, env):
        out = os.path.join(tempfile.mkdtemp(prefix="pqproof-kcmvp-"), "out")
        s, code = prove.inventory(str(ROOT / "examples" / "classic"), prove.Params(env), out, quiet=True)
        self.assertEqual(code, 0)
        return s, pathlib.Path(out)

    def test_only_with_the_korean_profile(self):
        plain, out = self.run_one({})
        self.assertNotIn("kcmvp", plain)
        self.assertFalse((out / "tables" / "kcmvp.csv").exists())
        s, out2 = self.run_one({"PROFILE": "kpqc"})
        with open(out2 / "tables" / "kcmvp.csv", encoding="utf-8-sig", newline="") as f:
            rows = list(csv.reader(f))[1:]
        self.assertTrue(rows)
        self.assertEqual(s["kcmvp"], {k: sum(r[3] == k for r in rows) for k in s["kcmvp"]})
        self.assertEqual(json.loads((out2 / "inventory.json").read_text(encoding="utf-8"))["kcmvp"], s["kcmvp"])
        self.assertEqual((out / "tables" / "cbom.csv").read_bytes(), (out2 / "tables" / "cbom.csv").read_bytes())
        self.assertEqual(plain["cbom"], s["cbom"])


if __name__ == "__main__":
    unittest.main()
