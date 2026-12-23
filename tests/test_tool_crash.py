"""One text tool that dies in the middle of a scan must not leave a scan that reads as complete."""
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest

PROOF = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROOF))
import prove  # noqa: E402
from pqlite import rules  # noqa: E402

# (script, tool, arguments of the one call that dies): the names on a line, a whole-tree search, a filter, the list of files
CRASHES = [("cbom-scan.sh", "grep", '-o*"rsa|ecdsa"*'), ("cbom-scan.sh", "grep", '-rnIE*nacl*'), ("cbom-scan.sh", "find", '*sshd_config*'),
           ("cbom-scan.sh", "sed", '-n*'), ("cbom-scan.sh", "awk", '*getline*'), ("cbom-scan.sh", "sort", '-u*'),
           ("residue.sh", "grep", '-Iq*'), ("residue.sh", "find", '*-prune*'), ("residue.sh", "awk", '*getline*'), ("residue.sh", "awk", '*VERDICT*'),
           ("residue.sh", "sort", '*'), ("residue.sh", "sed", '*"1p"'),
           ("cbom-scan.sh", "tail", '-c1*'), ("cbom-scan.sh", "cut", '-f5*'), ("cbom-scan.sh", "tr", '*'), ("cbom-scan.sh", "head", '*'), ("cbom-scan.sh", "wc", '*')]


@unittest.skipUnless(shutil.which("bash") and prove.default_openssl(), "bash 또는 openssl 없음")
class CrashedTool(unittest.TestCase):
    def stub(self, d, tool, args, end):
        """A folder for PATH in which one call of tool ends as given, and the file that call leaves."""
        for name in ("bin", "tree"):
            os.makedirs(os.path.join(d, name), exist_ok=True)
        stub, hit = pathlib.Path(d, "bin", tool), pathlib.Path(d, "hit")
        stub.write_text(f"#!/bin/bash\ncase \"$*\" in {args}) : > '{hit}'; {end};; esac\nexec {shutil.which(tool)} \"$@\"\n", encoding="utf-8")
        stub.chmod(0o755)
        pathlib.Path(d, "tree", "a.py").write_text('x = "RSA"\ny = "X25519"\n', encoding="utf-8")
        return os.path.join(d, "bin") + os.pathsep + os.environ["PATH"], hit

    def run_scan(self, d, script, path):
        env = dict(os.environ, PATH=path, OUT=os.path.join(d, "out"), OPENSSL=prove.default_openssl())
        return subprocess.run(["bash", str(PROOF / "scan" / script), os.path.join(d, "tree")], env=env, capture_output=True, text=True,
                              errors="replace", stdin=subprocess.DEVNULL, timeout=120)

    def test_a_scan_with_one_crashed_call_is_not_complete(self):
        for script, tool, args in CRASHES:
            with self.subTest(script=script, tool=tool, args=args), tempfile.TemporaryDirectory() as d:
                path, hit = self.stub(d, tool, args, "exit 139")
                r = self.run_scan(d, script, path)
                self.assertTrue(hit.exists(), "the call this case kills is gone: pick another one")
                if script == "residue.sh":
                    self.assertIsNone(rules.parse_residue(r.stdout), r.stdout[-300:])
                else:
                    self.assertNotEqual(r.returncode, 0, r.stdout[-300:])

    def test_a_read_error_is_not_nothing_found(self):
        for script, tool, args, code in (("cbom-scan.sh", "grep", "-rnIE*nacl*", 2), ("cbom-scan.sh", "find", "*sshd_config*", 1), ("residue.sh", "find", "*-prune*", 1)):
            with self.subTest(script=script, tool=tool), tempfile.TemporaryDirectory() as d:
                path, hit = self.stub(d, tool, args, f"echo '{tool}: a.py: Input/output error' >&2; exit {code}")
                r = self.run_scan(d, script, path)
                self.assertTrue(hit.exists(), "the call this case fails is gone: pick another one")
                self.assertTrue(rules.parse_residue(r.stdout) is None if script == "residue.sh" else r.returncode, r.stdout[-300:])

    def test_a_colon_in_a_path_is_not_a_crash(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "tree", "logs"))
            text = "crypto.generateKeyPairSync('ml-kem-768');\n// Wallet.createRandom() was here\nimport * as n from 'tweetnacl'; n.sign(m, k);\n"
            pathlib.Path(d, "tree", "logs", "2026-12-23T10:00:00.js").write_text(text, encoding="utf-8")
            pathlib.Path(d, "tree", "logs", "2026-12-23T10:00:00.go").write_text('package p\nimport "github.com/ethereum/go-ethereum/crypto"\n', encoding="utf-8")
            r = self.run_scan(d, "cbom-scan.sh", os.environ["PATH"])
            self.assertEqual(r.returncode, 0, r.stderr[-300:])

    def test_a_colon_in_a_path_hides_no_wallet_code(self):
        """The rules that open the file again must open that file, not the part of its name before the ':'."""
        go = 'package p\nimport "github.com/ethereum/go-ethereum/crypto"\nfunc f() { _ = crypto.GenerateKey }\n'
        js = "import { Wallet } from 'ethers';\nconst w = Wallet.createRandom();\n"
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d, "job:123")
            for name, text in {"10:00:00.go": go, "a:1.go": go, "a": "// nothing\n", "v1:prod/w.js": js, "plain.js": js}.items():
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_text(text, encoding="utf-8")
            os.symlink(root, os.path.join(d, "tree"))
            r = self.run_scan(d, "cbom-scan.sh", os.environ["PATH"])
            self.assertEqual(r.returncode, 0, r.stderr[-300:])
            table = next(pathlib.Path(d, "out").glob("cbom-*.csv")).read_text(encoding="utf-8")
            for where in ("10:00:00.go:2", "a:1.go:2", "v1:prod/w.js:2", "plain.js:2"):
                self.assertRegex(table, f'"{where}".*쇼어로 깨짐')

    def test_one_file_that_grep_could_not_read_is_not_left_out(self):
        for end in ("exit 139", "echo 'grep: b.py: Input/output error' >&2; exit 2"):
            with self.subTest(end=end), tempfile.TemporaryDirectory() as d:
                path, hit = self.stub(d, "grep", "-Iq*/b.py", end)
                pathlib.Path(d, "tree", "a.py").write_text('x = "ML-KEM-768"\n', encoding="utf-8")
                pathlib.Path(d, "tree", "b.py").write_text('x = "RSA"\n', encoding="utf-8")
                r = self.run_scan(d, "residue.sh", path)
                self.assertTrue(hit.exists(), "the call this case kills is gone: pick another one")
                self.assertIsNone(rules.parse_residue(r.stdout), r.stdout[-300:])

    def test_a_post_quantum_key_command_is_not_a_crash(self):
        """The pattern of these two rules starts with '-'. The classical call before the post-quantum one still blocks."""
        with tempfile.TemporaryDirectory() as d:
            os.mkdir(os.path.join(d, "tree"))
            pathlib.Path(d, "tree", "a.sh").write_text("ssh-keygen -t ml-dsa-65\nkeytool -genkeypair -keyalg MLDSA\nssh-keygen -t ecdsa; ssh-keygen -t ml-dsa-65\n", encoding="utf-8")
            r = self.run_scan(d, "cbom-scan.sh", os.environ["PATH"])
            self.assertEqual(r.returncode, 0, r.stderr[-300:])
            table = next(pathlib.Path(d, "out").glob("cbom-*.csv")).read_text(encoding="utf-8")
            self.assertRegex(table, r'"a\.sh:3".*쇼어로 깨짐')

    @unittest.skipIf(os.geteuid() == 0, "root reads every file")
    def test_an_unreadable_file_is_not_a_crash(self):
        with tempfile.TemporaryDirectory() as d:
            os.mkdir(os.path.join(d, "tree"))
            for name in ("a.py", "b.py"):
                pathlib.Path(d, "tree", name).write_text('x = "X448"\n', encoding="utf-8")
            os.chmod(os.path.join(d, "tree", "b.py"), 0)
            for script in ("cbom-scan.sh", "residue.sh"):
                r = self.run_scan(d, script, os.environ["PATH"])
                self.assertIn(r.returncode, (0, 1), r.stderr[-300:])

    def test_a_socket_and_a_sign_of_sed_in_the_path_are_not_a_crash(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="c#[") as d, socket.socket(socket.AF_UNIX) as s:  # a socket path has about 100 bytes
            os.makedirs(os.path.join(d, "tree", "src"))
            s.bind(os.path.join(d, "tree", "src", "s"))
            pathlib.Path(d, "tree", "src", "A.java").write_text('class A { void f() { LegacyHelper(); } String a = "ML-KEM-768"; }\n', encoding="utf-8")
            for script in ("cbom-scan.sh", "residue.sh"):
                r = self.run_scan(d, script, os.environ["PATH"])
                self.assertIn(r.returncode, (0, 1), r.stdout[-300:] + r.stderr[-300:])
                if script == "residue.sh":
                    self.assertIsNotNone(rules.parse_residue(r.stdout), r.stdout[-300:])
                    self.assertIn("      src/A.java:1:", r.stdout)


if __name__ == "__main__":
    unittest.main()
