"""What must never end as a pass: a file whose lines the tool reads differently from its language, a scan stopped by its time limit."""
import contextlib
import io
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

PROOF = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROOF))
import prove  # noqa: E402
from pqlite import console, receipt, rules  # noqa: E402

RSA_JAVA = 'KeyPairGenerator.getInstance("RSA");'
HIDDEN = {
    "cr.java": f"class A {{ // x\r Object k = {RSA_JAVA} }}\n",
    "escaped_lf.java": f"class A {{ // x \\u000a Object k = {RSA_JAVA} }}\n",
    "escaped_cr.java": f"class A {{ // x \\uuu000D Object k = {RSA_JAVA} }}\n",
    "escaped_mark.java": f"class A {{ /* x \\u002a\\u002f Object k = {RSA_JAVA} /* */ }}\n",
    "escaped_quote.java": f'class A {{ String s = "\\u0022; Object k = {RSA_JAVA} // "; }}\n',
    "cr.kt": f"// x\rval k = {RSA_JAVA}\n",
    "cr.js": "// x\rconst k = crypto.generateKeyPairSync('rsa');\n",
    "ls.js": "// x\u2028const k = crypto.generateKeyPairSync('rsa');\n",
    "ps.ts": "// x\u2029const k = crypto.generateKeyPairSync('rsa');\n",
    "cr.py": "# x\rk = rsa.generate_private_key(65537, 2048)\n",
    "cr.cs": "// x\rvar k = RSA.Create();\n",
    "nel.cs": "// x\u0085var k = RSA.Create();\n",
    "ls.cs": "// x\u2028var k = RSA.Create();\n",
    "cr.php": "<?php // x\r$k = openssl_pkey_new();\n",
    "cr.swift": "// x\rlet k = P256.Signing.PrivateKey()\n",
    "cr.yaml": "# x\rjdk.tls.namedGroups: x25519\n",
    "ls.yml": "a: 1\n# x\u2028alg: RS256\n",
    "nel.yaml": "a: 1\n# x\u0085alg: RS256\n",
    "java.security": "# x\rjdk.tls.namedGroups=secp256r1\n",
    ".env.local": "# x\rJWT_ALG=RS256\n",
    "Jenkinsfile": "// x\rsh 'ssh-keygen -t rsa -f k'\n",
    "ff.sol": "// x\x0caddress a = ecrecover(h, v, r, s);\n",
    "utf7.py": "# coding: utf-7\n# x +AAo-ALG = 'RS256'\n",
    "escapes.py": "#!/usr/bin/python3\n# -*- coding: raw_unicode_escape -*-\n# x \\u000aALG = 'RS256'\n",
    "ebcdic.py": "# vim: set fileencoding=cp037 :\n",
    "splice.c": '/* x *\\\n/ k = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", 2048); /* */\n',
    "splice_space.c": '/* x *\\ \t\n/ k = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", 2048); /* */\n',
    "trigraph.c": '/* x *??/\n/ k = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", 2048); /* */\n',
    "sjis.py": "# coding: shift_jis\nx = 1\n", "cp932.py": "# coding: cp932\nx = 1\n", "gbk.py": "# coding: gbk\nx = 1\n", "big5.py": "# coding: big5\nx = 1\n",
    "mark.c": 'char *s = "a??/" /* b";\n',
    "late.js": "// 0123456789\n" * 90_000 + "// x\rconst k = crypto.generateKeyPairSync('rsa');\n",
}
READ = {
    "crlf.java": b"class A {\r\n  // x\r\n}\r\n",
    "escaped_twice.java": b'class A { String s = "\\\\u000a \\\\u0022"; }\n',
    "letter.java": b'class A { String s = "\\u00e9"; }\n',
    "escape.kt": b'val s = "\\u000a"\n',
    "escape.js": b'const s = "\\u2028";\n',
    "korean.py": "# \ud0a4\nx = 1\n".encode(),
    "utf8.py": b"# -*- coding: utf-8 -*-\nx = 1\n",
    "utf8unix.py": b"#!/usr/bin/python3\n# coding: utf-8-unix\n",
    "euckr.py": b"# coding: euc-kr\n",
    "third_line.py": b"x = 1\ny = 2\n# coding: utf-7\n",
    "comment.c": b"/* x *\n / y */ int a; /** z **/\n",
    "macro.c": b"#define A(x) \\\n  (x)\n",
    "template.php": b'<?php // x ?>\n<a href="http://a.example"><?php echo $a ?></a>\n',
    "ff.py": b"x = 1\n\x0cy = 2\n",
    "cr.go": b"package a // x\r still a comment\n",
    "cr.sh": b"printf x # y\rstill a comment\n",
    "cr.md": b"a\rb\n",
    "empty.py": b"",
    "logo.png": b"\x89PNG\r\n\0\0",
}
# Types whose comments residue.sh leaves out, in a language that ends a line only at a line feed.
LF_ONLY = set("go rs css scss sh bash zsh toml conf r rb tf tfvars hcl example".split())
SLOW = "#!/bin/bash\necho $$ >> {pids}\nsleep 60 > /dev/null 2>&1 & echo $! >> {pids}\nwait\n"


@unittest.skipUnless(shutil.which("bash") and prove.default_openssl(), "bash 또는 openssl 없음")
class Runs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pqproof-lines-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def tree(self, files, name="t"):
        for rel, data in files.items():
            p = pathlib.Path(self.tmp, name, rel)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data if isinstance(data, bytes) else data.encode())
        return os.path.join(self.tmp, name)

    def command(self, pid):
        return subprocess.run(["ps", "-o", "command=", "-p", pid], capture_output=True, text=True).stdout

    def check(self, tree, orig=None, **env):
        """(verdict, checks by id, text of the check lines, last lines)"""
        out = tempfile.mkdtemp(dir=self.tmp) + "/out"
        params = prove.Params({"EXPECT": "none", "ALLOW": "none", "RECON": "none", **env}, mode="pair" if orig else "check")
        r, code, lines = prove.run(orig or tree, tree, params, out, quiet=True)
        self.assertEqual([w for ok, w in receipt.verify(out) if not ok], [])
        self.assertEqual(code == 0, r["verdict"] == "pass")
        return r["verdict"], {c["id"]: c for c in r["checks"]}, "\n".join(lines)

    def test_a_file_read_in_other_lines_than_its_language_is_undecided(self):
        got = self.check(self.tree({f"src/{n}/{n}": d for n, d in HIDDEN.items()}), SCOPE="kex")
        self.assertEqual(got[1]["a-input"]["status"], "undecided")
        self.assertIn(f"파일 {len(HIDDEN)}개라 판정할 수 없다", got[1]["a-input"]["actual"])
        for name in ("cr.js", "ls.js", "ps.ts", "cr.py", "cr.cs", "nel.cs", "ls.cs", "cr.php", "cr.swift", "cr.kt"):
            with self.subTest(name):
                self.assertEqual(rules.odd_line_end(self.tree({name: HIDDEN[name]}, name), name) != "", True)
        self.assertEqual(self.check(self.tree({"cr.js": HIDDEN["cr.js"]}, "one"))[0], "undecided")
        self.assertEqual(self.check(self.tree({"a.js": "const a = 1;\n", "cr.js": HIDDEN["cr.js"]}, "new"), self.tree({"a.js": "const a = 1;\n"}, "old"))[0], "undecided")

    def test_every_sample_is_named_and_what_is_read_right_is_not(self):
        for name, data in {**HIDDEN, **READ}.items():
            with self.subTest(name):
                self.assertEqual(rules.odd_line_end(self.tree({name: data}, "s-" + name), name) != "", name in HIDDEN)

    def test_every_file_type_with_comments_has_its_line_ends(self):
        text = (PROOF / "scan" / "residue.sh").read_text(encoding="utf-8")
        types = {k: set(v.replace("ya?ml", "yaml|yml").split("|")) for v, k in
                 re.findall(r'if \(b ~ /\\\.\(([a-z?|]+)\)\$/.*return "(c|py|hashtail|hash|sql)"', text)}
        types.update(py={"py"}, sql={"sql"})
        self.assertTrue(types["c"] >= {"java", "ts", "sol"} and types["hashtail"] >= {"yml"} and types["hash"] >= {"ini"}, types)
        for ext in sorted(set().union(*types.values(), {"hxx", "vue", "svelte", "astro"}) - LF_ONLY):
            with self.subTest(ext):
                self.assertTrue(rules.odd_line_end(self.tree({"cr." + ext: b"x\ry\n"}, "e-" + ext), "cr." + ext))
        for ext in sorted(set().union(*types.values()) - {"css", "scss", "example"} | {"json", "xml", "html", "ps1"}):
            with self.subTest(ext, data="NUL"):
                self.assertTrue(rules.odd_line_end(self.tree({"nul." + ext: b"x\n\0"}, "n-" + ext), "nul." + ext))
        for data, exts in ((b"\\u000a", "java groovy gradle scala"), (b"\xe2\x80\xa8", "js mjs cjs ts mts cts jsx tsx vue svelte astro cs sol yml yaml"),
                           (b"\xc2\x85", "cs yml yaml"), (b"*\\\r\n/", "c h cc cpp cxx hpp hh hxx m mm")):
            for ext in exts.split():
                with self.subTest(ext, data=data):
                    self.assertTrue(rules.odd_line_end(self.tree({"odd." + ext: data}, f"o{data[0]}-{ext}"), "odd." + ext))

    def test_files_read_right_and_tests_do_not_stop_a_pass(self):
        t = self.tree({**READ, "src/test/java/a/ATest.java": HIDDEN["cr.java"]})
        self.assertEqual([self.check(t, SCOPE=s)[0] for s in ("all", "kex")], ["pass", "pass"])
        inl = self.tree({"a.inl": b"x\n\0", "ok.rb": b"puts 1\n"}, "inl")
        self.assertEqual([self.check(inl, ASK=a)[1]["a-input"]["status"] == "undecided" for a in ("0", "1")], [False, True])  # 0.17.0 did not look at .inl
        for name, data in ((".env.cu", b"a\rb\n"), ("Jenkinsfile.inl", b"a\rb\n"), ("ci/Jenkinsfile.ino", b"\\u000a"), ("Dockerfile.cu", b"x\n\0")):
            with self.subTest(name):  # it did look at these, for the start of the name
                part = self.tree({name: data, "ok.rb": b"puts 1\n"}, "p-" + name.replace("/", "-"))
                self.assertEqual([self.check(part, ASK=a)[1]["a-input"]["status"] for a in ("0", "1")], ["undecided"] * 2)
        self.assertEqual(rules.odd_line_end(self.tree({"Jenkinsfile.inl": b"/* *\\\n/"}, "splice"), "Jenkinsfile.inl", False), "")
        self.assertEqual({k for k, c in self.check(t, ASK="1")[1].items() if c["status"] in ("fail", "undecided")}, {"a-cbom"})  # the names in the test file are a question

    def test_every_line_end_reason_has_an_english_text(self):
        for _, _, why in rules.LINE_ENDS:
            with self.subTest(why):
                self.assertIsNotNone(console.en(rules.line_ends_text([("a.c", why)])))

    def test_an_excluded_file_is_not_read_at_all(self):
        data = {f"data/a.{ext}": "/* x */ a = 1;\n" for ext in ("sol", "css", "dart", "jsonc", "m")} | {"data/a.sql": "select 1".encode("utf-16"), "data/b.sol": b"a;\rb;\n"}
        t = self.tree({**data, "a.py": "x = 1\n"})
        for orig in (None, self.tree({**data, "a.py": "k = rsa.generate_private_key(65537, 2048)\n"}, "orig")):
            with self.subTest(two=bool(orig)):
                self.assertEqual(self.check(t, orig, EXCLUDE="data/**")[0], "pass")
        self.assertEqual(self.check(t)[0], "undecided")

    def test_a_scan_past_its_limit_is_undecided_and_leaves_no_process(self):
        t = self.tree({"A.java": "class A { }\n"})
        for setting, name, cid in (("CBOM_SCAN", "cbom-scan.sh", "a-cbom"), ("RESIDUE", "residue.sh", "c-classic")):
            for orig in (None, self.tree({"A.java": "class A { }\n"}, "orig")):
                with self.subTest(name, two=bool(orig)):
                    pids = tempfile.mkdtemp(dir=self.tmp) + "/pids"
                    slow = pathlib.Path(tempfile.mkdtemp(dir=self.tmp), name)
                    slow.write_text(SLOW.format(pids=pids), encoding="utf-8")
                    verdict, checks, end = self.check(t, orig, SCAN_TIMEOUT="1", **{setting: str(slow)})
                    self.assertEqual((verdict, checks[cid]["status"]), ("undecided", "undecided"))
                    self.assertIn(f"시간 초과: {name} 가 1초를 넘겨 멈춤(SCAN_TIMEOUT 으로 제한 시간을 늘린다)", checks[cid]["actual"])
                    self.assertIn(f"time limit: {name} was stopped after 1 seconds (raise the limit with SCAN_TIMEOUT)", console.en(checks[cid]["actual"]))
                    self.assertIn("SCAN_TIMEOUT=3600", end)
                    time.sleep(.3)
                    for pid in pathlib.Path(pids).read_text().split():
                        self.assertNotIn("sleep", self.command(pid))

    @unittest.skipIf(os.name == "nt", "POSIX signals")
    def test_a_stopped_run_leaves_no_process(self):
        t = self.tree({"A.java": "class A { }\n"})
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            with self.subTest(sig.name):
                pids = pathlib.Path(tempfile.mkdtemp(dir=self.tmp), "pids")
                slow = pids.with_name("cbom-scan.sh")
                slow.write_text(SLOW.format(pids=pids), encoding="utf-8")
                env = {**os.environ, "CBOM_SCAN": str(slow), "OUT": str(pids.with_name("out")), "EXPECT": "none", "ALLOW": "none", "RECON": "none", "PYTHON": sys.executable}
                # nohup and "&" start this test with the signal ignored, and what it starts inherits that
                begin = f"import os, signal, sys; signal.signal({int(sig)}, signal.SIG_DFL); os.execvp('bash', ['bash', *sys.argv[1:]])"
                p = subprocess.Popen([sys.executable, "-c", begin, str(PROOF / "prove.sh"), "--check", t], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                     start_new_session=True)
                for _ in range(300):
                    if pids.exists() and len(pids.read_text().split()) == 2:
                        break
                    time.sleep(.1)
                os.killpg(p.pid, sig)
                self.assertNotEqual(p.wait(timeout=30), 0)
                time.sleep(.3)
                self.assertEqual([x for x in pids.read_text().split() if "sleep" in self.command(x) or "cbom-scan" in self.command(x)], [])

    @unittest.skipIf(os.name == "nt", "POSIX signals")
    def test_a_stopped_scanner_removes_its_temporary_folder(self):
        folder = pathlib.Path(self.tmp, "t")
        folder.mkdir()
        script = pathlib.Path(self.tmp, "residue.sh")
        script.write_text(f"#!/bin/bash\nT=$(mktemp -d '{folder}/x.XXXXXX')\ntrap 'rmdir \"$T\"' EXIT\nsleep 60 | cat\n", encoding="utf-8")
        with self.assertRaises(subprocess.TimeoutExpired):
            prove.run_scanner(str(script), self.tmp, dict(os.environ), 2)
        self.assertEqual(list(folder.iterdir()), [])

    def test_a_child_that_ignores_the_first_signal_ends_too(self):
        pid = pathlib.Path(self.tmp, "pid")
        script = pathlib.Path(self.tmp, "residue.sh")
        script.write_text(f"#!/bin/bash\n{sys.executable} -c 'import os, signal, sys, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); open(sys.argv[1], \"w\").write(str(os.getpid())); time.sleep(60)' '{pid}' &\nwait\n", encoding="utf-8")
        with self.assertRaises(subprocess.TimeoutExpired):
            prove.run_scanner(str(script), self.tmp, dict(os.environ), 4)
        for _ in range(50):
            try:
                os.kill(int(pid.read_text()), 0)
            except ProcessLookupError:
                return
            time.sleep(0.1)
        self.fail("the child is still there")

    def test_a_child_that_left_the_group_does_not_hold_the_run(self):
        script = pathlib.Path(self.tmp, "cbom-scan.sh")
        script.write_text(f"#!/bin/bash\n{sys.executable} -c 'import os, time; os.setsid(); time.sleep(40)' &\nwait\n", encoding="utf-8")
        t0 = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            prove.run_scanner(str(script), self.tmp, dict(os.environ), 2)
        self.assertLess(time.monotonic() - t0, 30)

    def test_the_inventory_names_what_it_could_not_read(self):
        t = self.tree({"cr.js": HIDDEN["cr.js"]})
        slow = pathlib.Path(self.tmp, "my residue.sh")
        slow.write_text("#!/bin/bash\nsleep 60\n", encoding="utf-8")
        for lang, words in (("ko", ("파일 1개라 판정할 수 없다", "cr.js(줄바꿈 없이 CR 만 있는 줄 끝)", "my residue.sh 가 5초를 넘겨")),
                            ("en", ("the lines of 1 file differently", "cr.js (a CR line end without LF)", "my residue.sh was stopped after 5 seconds"))):
            with self.subTest(lang), contextlib.redirect_stdout(io.StringIO()) as shown:
                out = tempfile.mkdtemp(dir=self.tmp) + "/out"
                prove.inventory(t, prove.Params({"RESIDUE": str(slow), "SCAN_TIMEOUT": "5"}, lang=lang), out)
                for w in words:
                    self.assertIn(w, shown.getvalue())

    def test_the_limit_is_a_whole_number_of_seconds(self):
        self.assertIsNone(prove.Params({}).scan_timeout)
        self.assertEqual(prove.Params({"SCAN_TIMEOUT": "86400"}).scan_timeout, 86400)
        for bad in ("0", "-1", "1.5", "86401", "ten"):
            with self.assertRaises(prove.UsageError):
                prove.Params({"SCAN_TIMEOUT": bad})


if __name__ == "__main__":
    unittest.main()
