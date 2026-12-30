"""The name of a file in the scanned tree is input nobody trusts: it must not run, hide a line, or fill a cell of the table."""
import concurrent.futures
import csv
import glob
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

PROOF = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROOF))
import prove  # noqa: E402
from pqlite import rules  # noqa: E402

FS = "\x1c"  # the separator cbom-scan.sh puts between a path and a line number
WALLET = "import { Wallet } from 'ethers';\nconst w = Wallet.createRandom();\n"
RSA = "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
RUNS = f"x{FS}a[$(touch INJECTED)]:.py"
ODD = {
    "a command in the line number": {RUNS: RSA},
    "a separator that points at another file": {"x": "// nothing\n", f"x{FS}1:w.js": WALLET},
    "a line break that points at another file": {"x": "// nothing\n", "x\n.js": WALLET},
    "a tab that fills the next cells": {"a\t해시\tSHA-256\t안전\t참고\t유지\tx.js": WALLET},
    "a folder with a line break": {"src/w.js": WALLET, "a\n/b/k.js": "// ok\n"},
    "the head of another file's row": {"ok.js": "// ok\n", "ok.js:3: k.vue": "forge.RSA.make(2048)\n"},
    "a command in an output folder": {"pom.xml": "<project/>\n", f"build/x\n./{RUNS}": RSA},
}


def write(root, files):
    for name, text in files.items():
        p = os.path.join(root, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)


@unittest.skipUnless(shutil.which("bash") and prove.default_openssl(), "bash 또는 openssl 없음")
class OddNames(unittest.TestCase):
    def scan(self, d, script, tree, **more):
        env = dict(os.environ, OUT=os.path.join(d, "out"), OPENSSL=prove.default_openssl(), **more)
        r = subprocess.run(["bash", str(PROOF / "scan" / script), tree], env=env, cwd=d, capture_output=True, text=True, errors="replace",
                           stdin=subprocess.DEVNULL, timeout=120)
        self.assertFalse(os.path.exists(os.path.join(d, "INJECTED")), f"{script} ran a command that a file name holds")
        return r

    def test_a_scan_of_a_tree_with_such_a_name_is_not_complete(self):
        for what, files in ODD.items():
            for script in ("cbom-scan.sh", "residue.sh"):
                with self.subTest(what, script=script), tempfile.TemporaryDirectory() as d:
                    write(os.path.join(d, "tree"), files)
                    r = self.scan(d, script, os.path.join(d, "tree"))
                    self.assertEqual(r.returncode, 2, r.stdout[-300:])
                    self.assertIsNone(rules.parse_residue(r.stdout))
                    self.assertRegex(r.stderr, r"a name in the tree has .*: \S")  # it names the file
                    self.assertNotRegex(r.stderr, "[\t\x1c]")

    def test_the_tree_itself_with_such_a_name(self):
        for name in ("t\tree", "tree\n", f"t{FS}1:ree"):
            for script in ("cbom-scan.sh", "residue.sh"):
                with self.subTest(name, script=script), tempfile.TemporaryDirectory() as d:
                    write(os.path.join(d, name), {"w.js": WALLET})
                    write(os.path.join(d, "tree"), {"w.js": "// nothing\n"})  # $(pwd) drops the line break at the end
                    self.assertEqual(self.scan(d, script, os.path.join(d, name)).returncode, 2)
                    os.symlink(os.path.join(d, name), os.path.join(d, "link"))
                    r = self.scan(d, script, os.path.join(d, "link"))
                    self.assertEqual(r.returncode, 2, "a link to it")
                    self.assertIn("a name in the tree has", r.stderr)  # a tree without files is exit 2 as well

    def test_an_output_folder_does_not_carry_a_command_through_the_whole_tool(self):
        with tempfile.TemporaryDirectory() as d:
            write(os.path.join(d, "tree"), dict(ODD["a command in an output folder"], **{"a.py": "x = 1\n"}))
            env = dict(os.environ, OUT=os.path.join(d, "out"), RECON="none", ALLOW="none")
            r = subprocess.run(["bash", str(PROOF / "prove.sh"), "--check", os.path.join(d, "tree")], env=env, cwd=d, capture_output=True,
                               text=True, errors="replace", stdin=subprocess.DEVNULL, timeout=300)
            self.assertFalse(os.path.exists(os.path.join(d, "INJECTED")))
            self.assertEqual(r.returncode, 3, r.stdout[-600:] + r.stderr[-300:])

    def test_text_in_a_line_is_no_result_row(self):
        with tempfile.TemporaryDirectory() as d:
            row = "GEN  G-RSA GONE code=0 allow=0 comment=0 test=0"
            write(d, {"tree/a.vue": "x\n", "tree/k.vue": f"forge.RSA.make(2048) \r{row}\n"})
            env = dict(os.environ, OUT=os.path.join(d, "o"), RECON="none", ALLOW="none", EXPECT="none")
            r = subprocess.run(["bash", str(PROOF / "prove.sh"), "--check", os.path.join(d, "tree")], env=env, cwd=d, capture_output=True,
                               text=True, errors="replace", stdin=subprocess.DEVNULL, timeout=300)
            self.assertEqual(r.returncode, 1, r.stdout[-600:] + r.stderr[-300:])
            self.assertIn("artifacts/residue-fixed.txt", r.stdout, "the table blocks the line as well, so the exit code does not show a count that was fooled")
            v = subprocess.run(["bash", str(PROOF / "prove.sh"), "--verify", os.path.join(d, "o")], capture_output=True, text=True,
                               errors="replace", stdin=subprocess.DEVNULL, timeout=120)
            self.assertEqual(v.returncode, 0, v.stdout[-600:])

    def test_a_lost_row_ends_the_scan(self):
        with tempfile.TemporaryDirectory() as d:  # a grep that passes the first check and then prints a line of another shape
            write(d, {"tree/a.py": "x = 1\n", "bin/grep": f"""#!/bin/bash
{shutil.which("grep")} "$@"; rc=$?
case "$PWD $*" in */tree\\ *--null*) echo broken;; esac
exit $rc
"""})
            os.chmod(os.path.join(d, "bin", "grep"), 0o755)
            r = self.scan(d, "cbom-scan.sh", os.path.join(d, "tree"), PATH=os.path.join(d, "bin") + os.pathsep + os.environ["PATH"])
            self.assertEqual(r.returncode, 2, r.stdout[-300:])
            self.assertIn("a row write failed during the scan", r.stderr)

    def test_a_known_mawk_reads_the_tree(self):
        for version, used in (("mawk 1.3.3 Nov 1996", False), ("mawk 1.3.4 20200120", False), ("mawk 1.3.4 20240123", True), ("mawk 2.0", False), ("GNU Awk 5.2.1", False)):
            for script in ("cbom-scan.sh", "residue.sh"):
                with self.subTest(version, script=script), tempfile.TemporaryDirectory() as d:
                    write(d, {"tree/a.py": RSA, "bin/mawk": f"""#!/bin/bash
[ "$1 $2" = "-W version" ] && {{ echo "{version}"; exit 0; }}
echo x >> "{d}/used"
exec {shutil.which("awk")} "$@"
"""})
                    os.chmod(os.path.join(d, "bin", "mawk"), 0o755)
                    r = self.scan(d, script, os.path.join(d, "tree"), PATH=os.path.join(d, "bin") + os.pathsep + os.environ["PATH"])
                    self.assertEqual(r.returncode, 0 if script == "cbom-scan.sh" else 1, r.stderr[-300:])
                    self.assertEqual(os.path.exists(os.path.join(d, "used")), used)

    def test_nothing_is_left_in_the_temporary_folder(self):
        for what, files, tools in (("end", {"a.py": RSA}, None), ("name", {"a.py": RSA, "b\tc.py": RSA}, None),
                                   ("grep", {"a.py": RSA}, "--null")):
            for script in ("cbom-scan.sh", "residue.sh"):
                with self.subTest(what, script=script), tempfile.TemporaryDirectory() as d:
                    write(d, {f"tree/{n}": t for n, t in files.items()})
                    more = {"TMPDIR": os.path.join(d, "tmp")}
                    os.mkdir(more["TMPDIR"])
                    if tools:
                        write(d, {"bin/grep": f"#!/bin/bash\ncase \" $* \" in *\" {tools} \"*) exit 2;; esac\nexec {shutil.which('grep')} \"$@\"\n"})
                        os.chmod(os.path.join(d, "bin", "grep"), 0o755)
                        more["PATH"] = os.path.join(d, "bin") + os.pathsep + os.environ["PATH"]
                    r = self.scan(d, script, os.path.join(d, "tree"), **more)
                    if script == "cbom-scan.sh":
                        self.assertEqual(r.returncode, 0 if what == "end" else 2, r.stderr[-300:])
                    self.assertEqual(os.listdir(more["TMPDIR"]), [])

    def test_php_is_read_or_the_scan_is_not_complete(self):
        name = "L" * 300000  # the awk of macOS stops on a pattern this long
        php = f"<?php\n$t = <<<{name}\ntext\n{name};\n$k = openssl_pkey_new();\n"
        for what, awk, code in (("a long heredoc name", "", 0), ("an awk that stops", '[ -n "$K" ] && exit 139\n', 2)):
            with self.subTest(what), tempfile.TemporaryDirectory() as d:
                write(d, {"tree/a.php": php, "bin/mawk": "#!/bin/bash\nexit 1\n", "bin/awk": f'#!/bin/bash\n{awk}exec {shutil.which("awk")} "$@"\n'})
                for x in ("awk", "mawk"):
                    os.chmod(os.path.join(d, "bin", x), 0o755)
                r = self.scan(d, "cbom-scan.sh", os.path.join(d, "tree"), PATH=os.path.join(d, "bin") + os.pathsep + os.environ["PATH"])
                self.assertEqual(r.returncode, code, r.stderr[-300:])
                if code == 0:
                    self.assertIn("a.php:5", r.stdout + "".join(pathlib.Path(p).read_text(encoding="utf-8-sig") for p in glob.glob(os.path.join(d, "out", "*.csv"))))

    def test_a_time_in_a_name_is_read(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, {"tree/at 10:30 notes: x.py": RSA, "tree/a:b: c.py": RSA, "tree/v:1:/k.py": RSA})
            for script in ("cbom-scan.sh", "residue.sh"):
                r = self.scan(d, script, os.path.join(d, "tree"))
                self.assertNotIn("scan stopped", r.stderr)
                self.assertIn(r.returncode, (0, 1), r.stderr[-300:])

    def test_a_name_in_a_skipped_folder_stops_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, {"tree/a.py": RSA, "tree/node_modules/x\ty.js": "x\n"})
            self.assertEqual(self.scan(d, "cbom-scan.sh", os.path.join(d, "tree")).returncode, 0)

    def test_a_grep_without_the_options_is_not_a_clean_scan(self):
        for lost in ("--null", "--include=", "--exclude-dir="):
            for how in ("exit 2", ":"):  # BusyBox stops with an error; a grep that leaves the option out is as bad
                with self.subTest(lost, how=how), tempfile.TemporaryDirectory() as d:
                    write(d, {"tree/A.java": 'KeyPairGenerator.getInstance("RSA");\n', "bin/grep": f"""#!/bin/bash
a=(); for x in "$@"; do case "$x" in {lost}*) {how};; *) a+=("$x");; esac; done
exec {shutil.which("grep")} "${{a[@]}}"
"""})
                    os.chmod(os.path.join(d, "bin", "grep"), 0o755)
                    r = self.scan(d, "cbom-scan.sh", os.path.join(d, "tree"), PATH=os.path.join(d, "bin") + os.pathsep + os.environ["PATH"])
                    self.assertEqual(r.returncode, 2, r.stdout[-300:])
                    self.assertIn("this grep lacks an option", r.stderr)

    def rows(self, files, tree="tree"):
        with tempfile.TemporaryDirectory() as d:
            write(d, {n: t.replace("@", os.path.join(d, tree)) for n, t in files.items()})
            r = self.scan(d, "cbom-scan.sh", os.path.join(d, tree))
            self.assertEqual(r.returncode, 0, r.stderr[-300:])
            with open(glob.glob(os.path.join(d, "out", "*.csv"))[0], encoding="utf-8-sig", newline="") as f:
                return [[c.replace(d, "") for c in row] for row in csv.reader(f)][1:]

    def test_a_tab_in_a_value_moves_no_cell(self):
        files = {"tree/nginx.conf": "ssl_ciphers ECDHE-RSA-AES128-SHA:%sDES-CBC3-SHA;\nssl_protocols TLSv1%sTLSv1.1;\n",
                 "tree/sshd_config": "KexAlgorithms ecdh-sha2-nistp256,%sdiffie-hellman-group14-sha1\nHostKeyAlgorithms ssh-rsa,%sssh-dss\n",
                 "tree/s.js": "tls.createServer({ecdhCurve: 'P-256:%sP-384'});\n"}
        got = [self.rows({n: t.replace("%s", c) for n, t in files.items()}) for c in " \t"]
        self.assertGreaterEqual(len(got[0]), 5)
        self.assertEqual(got[1], got[0])

    def test_a_colon_in_a_folder_name_changes_no_row_of_the_fixtures(self):
        def rows(folder):
            with tempfile.TemporaryDirectory() as d:
                # gen: what a self-test in this checkout leaves. The place in its password hint is still cut at ':', a note only.
                shutil.copytree(PROOF / "scan" / "fixtures", os.path.join(d, "tree", folder), ignore=shutil.ignore_patterns("gen"))
                write(os.path.join(d, "tree", folder), {  # two places the fixtures do not reach
                    "decl.ts": "import { x } from 'viem/accounts';\nclass A {\n  generatePrivateKey() { return 1; }\n}\n",
                    "pem.py": 'k = "-----BEGIN DH PARAMETERS-----\\nMAA=\\n-----END DH PARAMETERS-----"\n'})
                r = self.scan(d, "cbom-scan.sh", os.path.join(d, "tree"))
                self.assertEqual(r.returncode, 0, r.stderr[-300:])
                with open(glob.glob(os.path.join(d, "out", "*.csv"))[0], encoding="utf-8-sig", newline="") as f:
                    return sorted([c.replace(folder, "f") for c in row[1:]] for row in csv.reader(f))
        with concurrent.futures.ThreadPoolExecutor() as ex:
            colon, plain = ex.map(rows, ("v:1:x", "v-1-x"))
        self.assertGreater(len(plain), 150)
        self.assertFalse([r for r in plain if r[0].startswith("f/decl.ts")], "a definition is not a call")
        self.assertIn("P1", [r[4] for r in plain if r[0] == "f/pem.py:1"])
        self.assertEqual(colon, plain)

    def test_a_host_key_or_certificate_path_with_dots_stays_in_the_tree(self):
        rows = self.rows({"out-of-tree.pub": "ssh-outside AAAA\n", "out-of-tree": "x\n",
                          "tree/sshd_config": "HostKey @/../out-of-tree\n", "tree/nginx.conf": "ssl_certificate @/../out-of-tree;\n"})
        self.assertNotIn("ssh-outside", str(rows))
        for where in ("sshd_config:1", "nginx.conf:1"):
            self.assertIn("확인", [r[5] for r in rows if r[1] == where], rows)

    @unittest.skipUnless(shutil.which("keytool"), "keytool 없음")
    def test_a_key_store_entry_with_an_empty_name_keeps_its_cells(self):
        ossl = prove.default_openssl()
        with tempfile.TemporaryDirectory() as d:
            os.mkdir(os.path.join(d, "tree"))
            run = lambda *a: subprocess.run([ossl, *a], cwd=d, check=True, capture_output=True, stdin=subprocess.DEVNULL)  # noqa: E731
            run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "k", "-out", "c", "-subj", "/CN=x")
            run("pkcs12", "-export", "-in", "c", "-inkey", "k", "-name", "", "-out", "tree/s.p12", "-passout", "pass:changeit")
            r = self.scan(d, "cbom-scan.sh", os.path.join(d, "tree"))
            self.assertEqual(r.returncode, 0, r.stderr[-300:])
            with open(glob.glob(os.path.join(d, "out", "*.csv"))[0], encoding="utf-8-sig", newline="") as f:
                row = [x for x in csv.reader(f) if x[1].startswith("s.p12#")][0]
        self.assertEqual(row[2], "인증서(키스토어 PrivateKeyEntry)")
        self.assertIn("RSA-2048", row[3])
        self.assertEqual(row[5], "P2")

    def test_other_names_are_read(self):
        names = ("a b.js", "a:1:w.js", "Icon\r", "a[$(touch INJECTED)].js", 'q","안전.js', "back\\034slash.js", "한글.js", "-n.js")
        with tempfile.TemporaryDirectory() as d:
            tree = os.path.join(d, "root\\034x")  # awk -v would turn this into the separator
            write(tree, {n: WALLET for n in names})
            r = self.scan(d, "cbom-scan.sh", tree)
            self.assertEqual(r.returncode, 0, r.stderr[-300:])
            table = "".join(p.read_text(encoding="utf-8-sig") for p in pathlib.Path(d, "out").glob("*.csv"))
            for n in names[:2] + names[3:]:
                self.assertIn(n.replace('"', '""') + ":2", table)

    def test_a_line_number_that_is_no_number_ends_the_scan(self):
        """The second lock: should a broken path reach the rules in spite of the check of names, it is not computed."""
        text = (PROOF / "scan" / "cbom-scan.sh").read_text(encoding="utf-8")
        body = "\n".join(line for line in text.splitlines() if line.startswith(("isln()", "win()")))
        with tempfile.TemporaryDirectory() as d:
            for n in ("a[$(touch INJECTED)]", "", "1p;w x", "-1"):
                with self.subTest(n):
                    r = subprocess.run(["bash", "-c", 'lost() { echo LOST; }\n' + body + '\nwin /dev/null "$1"', "x", n], cwd=d, capture_output=True, text=True)
                    self.assertIn("LOST", r.stdout, r.stderr)
                    self.assertEqual(os.listdir(d), [])

    def test_a_line_number_that_is_no_number_is_no_sed_program(self):
        text = (PROOF / "scan" / "cbom-scan.sh").read_text(encoding="utf-8")
        body = "FS=$(printf '\\034')\n" + re.search(r"(?m)^isln\(\).*\n", text)[0] + re.search(r"(?ms)^code_only\(\).*?return 0; \}\n", text)[0]
        with tempfile.TemporaryDirectory() as d:
            for ln, want in (("2", f"/dev/stdin{FS}2:x\n"), ("1w INJECTED-w", "LOST\n"), ("1e touch INJECTED-e #", "LOST\n")):
                with self.subTest(ln):
                    r = subprocess.run(["bash", "-c", "lost() { echo LOST; }\n" + body + 'awk() { printf "a\\nx\\n"; }\nprintf "%s\\n" "$1" | code_only c x', "x", f"/dev/stdin{FS}{ln}:x"],
                                       cwd=d, capture_output=True, text=True)
                    self.assertEqual((r.stdout, os.listdir(d)), (want, []), r.stderr)

    def test_a_line_that_a_path_broke_does_not_reach_the_rules(self):
        """The third lock: grep prints path, separator, number and ':', and a line of another shape is a piece of a path."""
        text = (PROOF / "scan" / "cbom-scan.sh").read_text(encoding="utf-8")
        body = next(line for line in text.splitlines() if line.startswith("G() "))
        for line, broken in ((f"./a{FS}2:x", False), ("./a", True), (f"./a{FS}b:2:x", True)):
            with self.subTest(line):
                r = subprocess.run(["bash", "-c", 'GL() { printf "%s\\n" "$LINE"; }; lost() { echo LOST; }\n' + body + "\nG"], env=dict(os.environ, LINE=line), capture_output=True, text=True)
                self.assertEqual(r.stdout, "LOST\n" if broken else line + "\n")


# What a path may hold where a program text once took it: bash arithmetic, and the e (GNU, runs a command) and w (writes a file) commands of sed
PROGRAMS = ("a[$(touch INJECTED-sh)]", "1e touch INJECTED-e #", "1w INJECTED-w")
EXTENSIONS = sorted(set(re.findall(r"--include=\*(\.[A-Za-z0-9]+)", (PROOF / "scan" / "cbom-scan.sh").read_text(encoding="utf-8"))))
# Text for every group of rules. The rules for TLS settings and key blocks take a line first, so code stands in files without them.
CODE = """import { Wallet } from 'ethers';
const w = Wallet.createRandom();
use x25519_dalek::EphemeralSecret;
import "github.com/ethereum/go-ethereum/crypto"
k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); signLegacyX(k);
wc_RsaPublicEncrypt(a, b, c); wc_ecc_make_key(r, 32, k);
openssl genpkey -algorithm X25519 -out k.pem
"""
SETTINGS = """const c = tls.connect({ ecdhCurve: 'P-256' });
ssl_ecdh_curve prime256v1;
ssl_certificate /etc/ssl/a.pem;
Groups = X25519
tls.protocols=TLSv1.2
x = "-----BEGIN PUBLIC KEY-----"
-----BEGIN PUBLIC KEY-----
AA==
-----END PUBLIC KEY-----
"""


@unittest.skipUnless(shutil.which("bash") and prove.default_openssl(), "bash 또는 openssl 없음")
class PathsAreNoPrograms(unittest.TestCase):
    """A path of a tree is data. None of it may reach bash arithmetic or the program text of another tool."""

    def run_tool(self, d, args, trees):
        r = subprocess.run(["bash", str(PROOF / "prove.sh"), *args, *trees], env=dict(os.environ, OUT=os.path.join(d, "out"), RECON="none", ALLOW="none", EXPECT="none"),
                           cwd=d, capture_output=True, text=True, errors="replace", stdin=subprocess.DEVNULL, timeout=600)
        self.assertEqual([str(p.relative_to(d)) for p in pathlib.Path(d).rglob("INJECTED*")], [], f"{args}: a path ran as a command or wrote a file")
        return r

    def modes(self, d, root, files, more):
        for args in ((), ("--check",), ("--inventory",)):
            files = {**files, **more} if args == ("--inventory",) else files
            with tempfile.TemporaryDirectory(dir=d) as e:
                trees = [os.path.join(e, t, root) for t in (("one", "two") if not args else ("two",))]
                for t in trees:
                    write(t, files)
                yield args, e, self.run_tool(e, args, trees)

    def names(self, p):
        """One kind of name per tree: a loop that one name breaks would hide what the next name does."""
        files = {"x": CODE, "sub/x": CODE}
        every = {}  # in one mode only: the three run the same scanner
        for n, ext in enumerate(EXTENSIONS + ["", ".md"]):
            every.update({f"c{n}:{p}:{ext}": CODE, f"s{n}:{p}:{ext}": SETTINGS})
        for n, name in enumerate(("Dockerfile", "Makefile", "pom.xml", "package.json", "go.mod", "Cargo.toml", "requirements.txt", "sshd_config", "id_rsa.pub", "k.pem", "k.jks", "k.py", "k.js")):
            files[f"d{n}:{p}:/{name}"] = CODE + SETTINGS
        for ext in (".py", ".js", ".rs"):
            files.update({f"x:{p}:{ext}": CODE, f"sub/x:{p}:{ext}": CODE, f"sub/d:{p}:/a/k{ext}": CODE, f"x:1:{p}{ext}": CODE})
        with tempfile.TemporaryDirectory() as d:
            for args, _e, r in self.modes(d, "tree", files, every):
                self.assertEqual(r.returncode, 0 if args == ("--inventory",) else 1, f"{p} {args} {r.stderr[-400:]}")

    def test_names_of_files_and_folders(self):
        self.assertLessEqual({".py", ".js", ".java", ".go", ".rs", ".c", ".yml", ".conf"}, set(EXTENSIONS), "the list of extensions is not read")
        with concurrent.futures.ThreadPoolExecutor(len(PROGRAMS)) as pool:
            runs = {p: pool.submit(self.names, p) for p in PROGRAMS}
        for p, run in runs.items():
            with self.subTest(p):
                run.result()

    def test_the_path_of_the_checkout(self):
        files = {"src/A.java": 'class A { void f() { signLegacyX(KeyPairGenerator.getInstance("RSA")); } }\n', "w.js": WALLET, "k.py": RSA}
        for root in (f"t:{PROGRAMS[0]}:", f"t:{PROGRAMS[1]}:", "t##;e touch INJECTED-e #", "t##;w INJECTED-w", "t\\034x"):
            with self.subTest(root), tempfile.TemporaryDirectory() as d:
                for args, e, r in self.modes(d, root, files, {}):
                    self.assertEqual(r.returncode, 0 if args == ("--inventory",) else 1, r.stderr[-400:])
                    table = (pathlib.Path(e, "out", "tables", "cbom.csv" if args == ("--inventory",) else "cbom-fixed.csv")).read_text(encoding="utf-8-sig")
                    for where in ("k.py:2,", "w.js:2,", "src/A.java:1,"):
                        self.assertIn(where, table)
                    calls = "".join(p.read_text(encoding="utf-8") for p in pathlib.Path(e, "out", "artifacts").glob("residue*.txt"))
                    self.assertIn("\n      src/A.java:1:", calls)

    def test_such_a_name_never_ends_in_a_pass(self):
        """Read as any other file when it can be read, undecided when it cannot."""
        clean = {"a.sh": "openssl genpkey -algorithm ML-KEM-768 -out k.pem\n", "pom.xml": "<project/>\n"}
        for name, want in ((f"x:{PROGRAMS[0]}:.py", 1), (f"d:{PROGRAMS[1]}:/k.py", 1), (f"x:1:{PROGRAMS[2]}.py", 1), (f"build/x\n./y:{PROGRAMS[0]}:.py", 3)):
            with self.subTest(name), tempfile.TemporaryDirectory() as d:
                write(os.path.join(d, "tree"), {**clean, name: RSA})
                r = self.run_tool(d, ("--check",), [os.path.join(d, "tree")])
                self.assertEqual(r.returncode, want, r.stdout[-600:] + r.stderr[-300:])
        with tempfile.TemporaryDirectory() as d:
            write(os.path.join(d, "tree"), {**clean, f"x:{PROGRAMS[0]}:.py": "x = 1\n"})
            self.assertEqual(self.run_tool(d, ("--check",), [os.path.join(d, "tree")]).returncode, 0, "a name is no finding")

    def test_a_colon_in_a_path_hides_no_wallet_code(self):
        """The rules that open the file again must open that file, not the part of its name before the ':'."""
        go = 'package p\nimport "github.com/ethereum/go-ethereum/crypto"\nfunc f() { _ = crypto.GenerateKey }\n'
        with tempfile.TemporaryDirectory() as d:
            tree = os.path.join(d, "job:123")
            write(tree, {"10:00:00.go": go, "a:1.go": go, "a": "// nothing\n", "v1:prod/w.js": WALLET, "plain.js": WALLET})
            self.run_tool(d, ("--inventory",), [tree])
            table = pathlib.Path(d, "out", "tables", "cbom.csv").read_text(encoding="utf-8-sig")
            for where in ("10:00:00.go:2", "a:1.go:2", "v1:prod/w.js:2", "plain.js:2"):
                self.assertRegex(table, f'(?m)^{where},.*막음')


if __name__ == "__main__":
    unittest.main()
