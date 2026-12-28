"""Where comments start and end (pqlite/ccomments.py), and that a mark which opens none hides no classical name from either scanner."""
import csv
import hashlib
import json
import os
import pathlib
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

PROOF = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROOF))
import prove  # noqa: E402
from pqlite import ccomments, rules, scan, verify  # noqa: E402

# [[...]] is the comment, the rest is not
READ = {
    "regex.js": "const a = /[/*]/;\nrsa();\nconst b = '*/';",
    "regex_url.js": "if (/^https?:\\/\\//.test(u)) rsa(); [[// x]]",
    "regex_quote.js": "s.split(/[`'\"]/); a = '/*'; [[/* x */]]",
    "regex_after_word.js": "return /[/*]/.test(rsa());",
    "regex_after_comment.js": "f([[/* x */]] /[/*]/, 1); [[// y]]",
    "regex_after_if.js": "if (x) /[/*]/.test(y); [[/* z */]]",
    "regex_arrow.js": "const f = () => /[`/*]/;\n[[/* z */]]",
    "divide.js": "a = b / 2; [[/* ' */]] c = (a) / b / c; [[// `]]\nd++ / 2 [[/* ` */]]; x[0] / y; [[/* z */]] /1",
    "template.js": "s = `\n/etc/*.conf // x\n`; [[// y]]",
    "template_nested.js": "s = `a ${f(`/* ${g({a: '`}'})} */`, 1 [[/* b */]])} /* c`; [[/* d */]]",
    "continued.js": "s = 'a\\\n /* b'; [[// c]]",
    "text.jsx": "return <code>src/*</code>;\nrsa(); [[/* x */]]",
    "text_word.jsx": "return <p>see /* here\n</p>;\nrsa();",
    "text_url.jsx": "return <a>https://a.example</a>;",
    "no_end.js": "a = 1; /* x",
    "number.jsx": "f(0x60[[/* ` */]], 5[[/* RSA */]]); a5[[/* x */]]; a/* <i> */; <b></b>",
    "no_jsx.js": "f(...args[[/*, callback*/]]); retries: 3 [[/* RSA\n */]], a = b [[/* c\n */]]",
    "regex_default.js": "export default /[/*]/;\nrsa(); [[/* x */]]",
    "continued_crlf.js": "s = 'a\\\r\n /* b'; [[// c]]",
    "continued_space.c": "char *s = \"a\\ \n /* b\"; [[/* c */]]",
    "continued_crlf.c": "char *s = \"a\\\r\n /* b\"; [[/* c */]]",
    "slashy_lines.groovy": "def s = /a\n/* b/\nrsa() [[/* c */]]",
    "raw_quote.kt": 'val s = """x"""" + "/*"\nrsa() [[// */]]',
    "raw_quote.scala": 'val s = """x"""" + "/*"\nrsa() [[// */]]',
    "script.php": "<script>\n[[// RSA]]\nx = 'https://a.example'</script><?php rsa(); [[// x]]\n",
    "colour.php": "<b style='color: #fff'><?= $a ?></b> /* <?= $b [[# c]]\n?>",
    "no_end_template.js": "/* x */ a = `",
    "no_end_code.js": "/* x */ a = `${f",
    "a.ts": "const x: Array<string> = []; [[/** x */]] y<z>(1);",
    "raw.go": "s := `\ninclude /etc/*.conf;\\`; [[/* x */]]\nr := '`' [[// y]]",
    "text_block.java": 'String s = """\n /* " \\""" x\n"""; [[/* y */]] char c = \'"\'; [[// z]]',
    "raw.kt": 'val s = """a\\"""; [[/* a /* b */ c */]] val t = "${f("/*")}"; [[// d]]',
    "raw.scala": 'val s = """\\"""; [[/* a */]] val t = s"${f("/*")}"',
    "slashy.groovy": "def a = ~/[/*]/; def b = '''\n/* \n'''; def c = $/ /* /$; [[/* d */]] def e = \"${f('/*')}\"",
    "Jenkinsfile": "sh '''\n rm /tmp/*.key\n'''\nrsa() [[// x]]",
    "raw.swift": 'let a = #"\\"/*"#; let b = "\\(f("/*"))"; let c = """\n /*\n"""; [[/* a /* b */ c */]]',
    "raw.dart": "var a = r'\\'; var b = '/*${f('/*')}'; var c = '''\n/*\n'''; [[/* d */]]",
    "verbatim.cs": 'var a = @"C:\\"; var b = @"x""/*"; var c = $"{f("/*")}{{"; var d = """\n /* "" \n"""; [[/* e */]] var g = $@"{h}""/*"; [[// i]]',
    "lines.rs": "fn f<'a>(s: &'a str) { let a = \"\n/* x\"; let b = '\"'; let c = r#\"/* \"\"#; [[/* a /* b */ c */]] let d = '\\''; }",
    "page.php": "<p>don't /* </p>\n<?php $a = '\n/*'; [[# don't ]]?> /* <?= $b [[// x ]]?> /*\n<?php $c = <<<EOT\n it's /*\n EOT; [[/* y */]] #[A]\n$d = \"{$e['/*']}\";",
    "raw.cpp": "auto a = R\"x(/* )\" )x\"; auto b = 1'000'000; [[/* c */]] char d = '\"'; auto e = u8R\"(//)\"; [[// f]]",
    "string.c": "char *a = \"x\\\n/* y\"; [[/* z */]]",
    "joined.c": "a; [[// b \\\n/* c]]\nrsa(); [[/* d */]] [[// e \\\r\n// f]]\n[[// g \\ \n/* h]]\nrsa();",
    "star.c": "[[/*/ x */]] [[/***/]] a = b/ *c;",
    "at.m": 'NSString *a = @"/*"; [[// b]]',
    "path.css": ".a { background: url(/img/*.png) }",
    "plain.sol": "string a = \"/*\"; [[/* b */]]",
}
# Each of these had a pass before 0.17.0: 0.16.0 gives 0 for the tree and 1 once the mark is taken out.
P384, DH = "var c = elliptic.P384()\n", "const v = crypto.diffieHellman({privateKey: a, publicKey: b});\n"
KEYS = "const k = crypto.generateKeyPairSync('rsa', {modulusLength: 2048});\n"
PASSED = {
    "regular expression": {"a.js": "const re = /[/*]/;\n" + KEYS},
    "regular expression, one name": {"a.js": "const re = /[/*]/;\nconst alg = 'RS256';\n"},
    "a string over lines, Go": {"a.go": "package main\nconst s = `\ninclude /etc/nginx/conf.d/*.conf;\n`\n" + P384},
    "a string over lines, JavaScript": {"a.js": "const s = `\ninclude /etc/nginx/conf.d/*.conf;\n`;\n" + DH},
    "a cipher suite after a string": {"a.js": "const s = `\ninclude /etc/nginx/conf.d/*.conf;\n`;\nconst v = 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256';\n"},
}
PASSED.update({
    "a comment line that goes on": {"a.c": "// old files are in C:\\keys\\\n/* moved in 2024\nint f(void) {\n  *out = EVP_PKEY_Q_keygen(NULL, NULL, \"X25519\");\n}\n/* end */\n"},
    "a slash after export default": {"a.mjs": "export default /[/*]/;\n" + KEYS + "/* end */\n"},
    "a string continued with CRLF": {"a.js": "const s = 'a\\\r\n /* b';\r\n" + KEYS + "/* end */\r\n"},
    "a raw string ending in four quotes": {"a.kt": 'val s = """x"""" + "/*"\nval k = java.security.KeyPairGenerator.getInstance("RSA")\n// end */\n'},
    "a Groovy slashy string over lines": {"a.groovy": "def s = /a\n/* b/\ndef k = java.security.KeyPairGenerator.getInstance('RSA')\n/* end */\n"},
    "code after the end of a PHP comment": {"a.php": "<?php // x ?><?php $k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA]);\n"},
    "two marks after a continued line": {"a.c": 'const char *s = "a\\\r\n // "; int f(void) { return RSA_generate_key_ex(r, 2048, e, 0); }\r\n'},
    "two marks after a space and a continued line": {"a.c": 'const char *s = "a\\ \n // "; int f(void) { return RSA_generate_key_ex(r, 2048, e, 0); }\n'},
    "a hash in a Python string": {"a.py": 'x = """\n# """; k = rsa.generate_private_key(65537, 2048)\n'},
    "a hash after a continued line": {"a.py": "x = 'a\\\n # ', rsa.generate_private_key(65537, 2048)\n"},
    "a hash after a line continued with CRLF": {"a.py": "x = 'a\\\r\n # ', rsa.generate_private_key(65537, 2048)\r\n"},
    "a Python string over lines before a name": {"a.py": 'q = """\nselect 1\n"""\ncurve = "nistp384"\nz = """x"""\n'},
    "a Python string over lines before a use": {"a.py": 'q = """\nselect 1\n"""\nk = rsa.generate_private_key(65537, 2048)\nz = """x"""\n'},
    "a Python string over lines before a token algorithm": {"a.py": 'q = """\nselect 1\n"""\nalg = "RS256"\n'},
})
# 0.16.0 took the end of the line for a comment and left the name; the words in it must not allow the name now that it is read as code. (line that stays, files)
STAYS_LEFT = {
    "legacy in an address, JavaScript": (2, {"a.js": "const cfg = `\nalg=RS256 issuer=https://legacy.example.com/\n`;\n"}),
    "legacy in an address, Go": (4, {"a.go": "package a\n\nconst Conf = `\nrsa_jwks = https://legacy.example.com/jwks\n`\n"}),
    "legacy in an address, Java": (3, {"A.java": 'class A {\n  static final String C = """\n    alg=RS256 issuer=https://legacy.example.com/\n    """;\n}\n'}),
    "legacy in an address, Kotlin": (2, {"a.kt": 'val s = """\n  rsa.jwks=https://legacy.example.com/jwks\n"""\n'}),
    "a composite name in an address": (2, {"a.js": "const cfg = `\nalg=RS256 doc=https://example.com/mldsa65-rsa\n`;\n"}),
    "legacy after a key": (1, {"a.ts": "export const map = { rs256: 'RS256', none:// legacy clients\n  null };\n"}),
    "a backtick in JSX text": (3, {"a.tsx": "export const Help = () => <p>Press ` to open</p>;\nexport const algs = [\n  'RS256',// legacy\n];\n"}),
    "an old name, then a new key after a mark": (2, {"a.js": "const s = `\nlegacyKey = 'RS256' // crypto.generateKeyPairSync('rsa')\n`;\n"}),
    "an old name the name rule allows, then a write after a mark": (2, {"a.js": "const s = `\nlegacyKey = 'RS256' // crypto.generateKeyPairSync(k)\n`;\n"}),
    "ML-KEM after a curve": (2, {"a.js": "const s0 = `\ncrypto.createECDH('prime256v1'); // ML-KEM-768 later\n`;\n"}),
}
# cbom-scan.sh flags the whole line as a comment, and only it knows these names
LEAD = {
    "a comment before C code": {"a.c": "void f(void **p) {\n  /* x */ p[0] = crypto_box_keypair(p, s);\n}\n"},
    "a pointer in C": {"a.c": "void f(int *p) {\n  *p = crypto_box_keypair(p, s);\n}\n"},
    "a pointer in C, signing": {"a.c": "void f(int *p) {\n  *p = crypto_sign_keypair(p, s);\n}\n"},
    "a comment before JavaScript": {"a.js": "/* x */ const c = crypto.publicEncrypt(key, buf);\n"},
    "a comment before Go": {"a.go": "package main\n/* x */ var v = dsa.GenerateKey(k, r)\n"},
    "a pointer in Go": {"a.go": "package main\nfunc f(p *K) {\n\t*p = dsa.GenerateKey(k, r)\n}\n"},
    "a comment that ends before code": {"a.js": "/* x\n * y */ const c = crypto.publicEncrypt(key, buf);\n"},
}
NUL = {
    "JavaScript": {"a.js": b"// \0\n" + KEYS.encode()}, "at the end": {"a.js": KEYS.encode() + b"// \0\n"}, "Go": {"a.go": b"// \0\npackage main\n" + P384.encode()},
    "Python": {"a.py": b"# \0\nk = rsa.generate_private_key(65537, 2048)\n"},
    "UTF-16 C#": {"K.cs": "class K { object k = RSA.Create(2048); }\n".encode("utf-16")},
    "UTF-16 Java": {"A.java": 'class A { Object k = KeyPairGenerator.getInstance("RSA"); }\n'.encode("utf-16")},
}


# a Python string over lines, then a use: {} is where the three quotes go
PY_USE = {"rsa": "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n", "x25519": "k = X25519PrivateKey.generate()\n",
          "pycryptodome": "k = RSA.generate(2048)\n", "rs256": 'alg = "RS256"\n'}
PY_STRING = {"alone": "s = {}\nselect 1\n{}\n", "in_a_call": "s = f({}\nselect 1\n{})\n", "with_a_method": "s = {}\nselect 1\n{}.strip()\n", "with_a_comma": "s = f(a, {}\nselect 1\n{},\n1)\n",
             "raw": "s = r{}\nselect 1\n{}\n", "f": "s = f{}\nselect 1\n{}\n", "bytes": "s = b{}\nselect 1\n{}\n", "two": "s = {}\nselect 1\n{}\nt = {}\nselect 2\n{}\n",
             "three": "s = {}\nselect 1\n{}\nt = {}\nselect 2\n{}\nu = {}\nselect 3\n{}\n", "end_of_line": "s = {}\nselect 1{}\n", "docstring": "{}Reads rows.\n{}\n", "nothing": ""}
# strings over lines of other languages: head, string with {} for its text, use, tail
OTHER = {"js": ("", "const s = `\n{}\n`;\n", KEYS, ""), "go": ("package a\n", "var s = `\n{}\n`\n", "func f() { k, _ := rsa.GenerateKey(rand.Reader, 2048); _ = k }\n", ""),
         "java": ("class A { void f() throws Exception {\n", 'String s = """\n{}\n""";\n', 'Object g = java.security.KeyPairGenerator.getInstance("RSA");\n', "} }\n"),
         "kt": ("", 'val s = """\n{}\n"""\n', 'val g = java.security.KeyPairGenerator.getInstance("RSA")\n', ""), "swift": ("", 'let s = """\n{}\n"""\n', "let k = try P256.KeyAgreement.PrivateKey()\n", ""),
         "cs": ("", 'var s = """\n{}\n""";\n', "var k = RSA.Create(2048);\n", ""), "groovy": ("", "def s = '''\n{}\n'''\n", 'def g = java.security.KeyPairGenerator.getInstance("RSA")\n', ""),
         "rb": ("", "s = <<~EOS\n{}\nEOS\n", "k = OpenSSL::PKey::RSA.new(2048)\n", ""), "php": ("<?php\n", "$s = <<<EOS\n{}\nEOS;\n", "$k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA]);\n", ""),
         "sh": ("#!/bin/bash\n", "cat <<'EOS'\n{}\nEOS\n", "openssl genrsa -out k.pem 2048\n", ""), "rs": ("", 'const S: &str = r#"\n{}\n"#;\n', "fn f() { let k = RsaPrivateKey::new(&mut rng, 2048); }\n", "")}


# more marks that open no comment, each before a name only residue.sh knows
END, ALG, GR = "/* end */\n", "const alg = 'RS256';\n", "def alg = 'RS256'\n"
DIVISION = "def half = (a + b) / 2\nsh '''\n  cp -r ./.config/* /tmp\n'''\n"
UNSURE = {
    "a regex after a bracket, then a space": {"a.js": "if (a) /[/*]/ .test(b);\n" + ALG + END},
    "a regex after a bracket, then a new line": {"a.js": "if (a) /[/*]/\n  .test(b);\n" + ALG + END},
    "a regex after a bracket, then an index": {"a.js": "if (a) /[/*]/['test'](b);\n" + ALG + END},
    "a regex after break": {"a.js": "for (;;) { break\n/[/*]/.test(b) }\n" + ALG + END},
    "a regex after a block": {"a.js": "function f() {}\n/[/*]/ .test(b);\n" + ALG + END},
    "a division, then a string over lines": {"a.js": "const p = [(w) / 2, `a/.b\n/*`];\n" + ALG + END},
    "a backtick in JSX text": {"a.jsx": "const H = () => <p>Press ` to open</p>;\nconst c = `\ninclude conf.d/*.conf;\n`;\n" + ALG + END},
    "two backticks in JSX text": {"a.jsx": "const A = () => <p>Use the ` key</p>;\nconst u = `\n//${f(x, 'RS256')}\n`;\nconst B = () => <p>and ` again</p>;\n"},
    "a backtick in a comment after a word": {"a.jsx": "const a = b/* ` */;\nconst u = `\n//${f(x, 'RS256')}\n`;\nconst c = a/* ` */;\nconst t = <p>x</p>;\n"},
    "a Groovy division": {"Jenkinsfile": DIVISION + GR + END},
    "a Groovy division, Gradle": {"build.gradle": DIVISION + GR + END},
    "code in a Groovy slashy string": {"a.groovy": "def u = /${a / b} /* x/\n" + GR + END},
    "a dollar in a Groovy dollar slashy string": {"a.groovy": "def s = $/\n$/$$ closing /*\n/$\n" + GR + END},
    "a Groovy slashy string after assert": {"a.groovy": "assert /[/*]/ != s\n" + GR + END},
    "two dollars before a Kotlin string": {"a.kt": 'val s = $$"""\n  ${ /* """\nval c = "nistp384"\n// */ } """\n'},
    "a C# string that starts with a quote": {"a.cs": 'var a = @"""x"" y";\nvar b = @"""x""\n  /*.txt";\nvar c = "nistp384";\n// */\n'},
    "three braces in a C# string": {"a.cs": 'var a = $"{{{f("/*")}}}";\nvar c = "nistp384";\n// */\n'},
    "three braces in a C# string over lines": {"a.cs": 'var a = $@"\n{{{f("/*")}}}";\nvar c = "nistp384";\n// */\n'},
    "three quotes in a raw Swift string": {"a.swift": 'let t = #"""\n """\n /*\n"""#\nlet c = "nistp384"\n// */\nlet u = """\n x\n"""\n'},
    "a Swift regex between number signs": {"a.swift": 'let r = #/a//*b/#\nlet c = "nistp384"\n// */\n'},
    "a form feed before Python quotes": {"a.py": '\x0c"""doc\n"""\ncurve = "nistp384"\nz = """x"""\n'},
    "a form feed in a continued C line": {"a.c": 'char *s = "a\\\x0c\n /* b"; char *alg = "RS256";\n/* end */\n'},
    "a script string in the page around PHP": {"a.php": "<script>\nx = `\n// `; alg = 'RS256';\n</script>\n<?php $a = 1;\n"},
    "a script line that goes on in the page around PHP": {"a.php": "<script>\nx = 'a\\\n// '; alg = 'RS256';\n</script>\n<?php $a = 1;\n"},
    "quotes in an f-string": {"a.py": 'd = {" #": 1}\nv = f"{d[" #"]}"; alg = "RS256"\n'},
}
# text after a # that is no code: 0.16.0 blocked or left each, and a name in the comment changes nothing
HASH = {"a.yaml": ("alg: RS256", "kem: none"), "a.toml": ("alg = 'RS256'", "kem = 'none'"), "a.sh": ("alg=RS256", "kem=none"), "a.py": ("alg = 'RS256'", "kem = 'none'"),
        "a.rb": ("alg = 'RS256'", "kem = 'none'"), "a.tf": ("alg = \"RS256\"", "kem = \"none\"")}


class Reading(unittest.TestCase):
    def test_comments_of_each_language(self):
        for name, marked in READ.items():
            with self.subTest(name):
                text, want = "", []
                for i, part in enumerate(marked.replace("]]", "[[").split("[[")):
                    if i % 2:
                        want.append(part)
                    text += part
                comments, _ = ccomments.spans(text, name)
                self.assertEqual([text[a:b] for a, b in comments], want)

    def test_every_type_residue_reads_with_these_marks_is_known(self):
        text = (PROOF / "scan" / "residue.sh").read_text(encoding="utf-8")
        listed = next(x for x in text.split("\n") if 'return "c"' in x).split("\\.(", 1)[1].split(")", 1)[0].split("|")
        # residue.sh reads a .mts, .cts, .hxx, .ipp, .tpp, .inl, .ino, .cu or .less file as 0.16.0 did, so a name in a comment there stops as well: test_the_reading_of_0_16_0_has_not_changed
        self.assertEqual(sorted(ccomments.KIND), sorted(listed + ["cts", "mts", "hxx", "ino", "ipp", "tpp", "inl", "cu", "less"]))

    def test_the_list_only_adds_code(self):
        for name, marked in READ.items():
            data = marked.replace("[[", "").replace("]]", "").encode()
            for no, code in ccomments.not_comments(data, name):
                line = data.split(b"\n")[no - 1]
                self.assertEqual(len(code), len(line))
                self.assertTrue(all(a == b or a == 32 for a, b in zip(code, line)), name)
        self.assertEqual(ccomments.not_comments(b"/* a\n b */ c // d\n", "a.js"), [])
        self.assertEqual(ccomments.not_comments(b"r = /[/*]/; // x\nrsa()\n", "a.js"), [(1, b"r = /[/*]/;     "), (2, b"rsa()")])

    def test_the_simple_reading_is_the_one_of_residue(self):
        """That the list only adds code rests on this: SIMPLE takes for comments what splitc() does."""
        awk = "function splitc" + (PROOF / "scan" / "residue.sh").read_text(encoding="utf-8").split("function splitc", 1)[1].split("\n}\n", 1)[0] + "\n}\n{ splitc($0); print CODE }\n"
        for name, marked in {**READ, "marks.js": "a = \"//\"; b = '/*' /* c */ + `x\\` // d\n'x\\' /* e\n f */ \"\\\"/*\" // g\n/*/ h */ i //*/ j\n"}.items():
            text = marked.replace("[[", "").replace("]]", "").replace("\0", "")
            with self.subTest(name):
                got = subprocess.run(["awk", awk], input=text.encode(), capture_output=True, env={**os.environ, "LC_ALL": "C"}, check=True).stdout.decode("latin-1")
                data = text.encode().decode("latin-1")
                want = verify.blank(data, [m.span() for m in ccomments.SIMPLE.finditer(data) if m[0][0] == "/"])
                self.assertEqual([re.sub(r"\s", "", x) for x in got.split("\n")[:-1]], [re.sub(r"\s", "", x) for x in want.removesuffix("\n").split("\n")])

    def test_a_comment_does_not_hide_that_a_patch_weakens(self):
        """Only one of the readings may call the text code: it must not count as there before, nor as still there."""
        was = "f({\n  keepAlive: true /* only here:\n  rejectUnauthorized: false, */\n}); x = '</b>';\n"
        now = "f({\n  keepAlive: true,\n  rejectUnauthorized: false,\n}); x = '</b>';\n"
        self.assertEqual(len(verify.weakening({"a.js": (was, now)})), 1)
        self.assertEqual(verify.weakening({"a.js": (was, was)}), [])
        call, gone = "const ok = crypto.verify(null, d, k, s); x = '</b>';\n", "const ok = true /* was:\n crypto.verify(null, d, k, s) */; x = '</b>';\n"
        self.assertEqual([f["before"] for f in verify.review({"a.js": (call, gone)})], [1])
        hidden = "const re = /[/*]/;\nconst o = {rejectUnauthorized: false};\n"
        self.assertEqual(len(verify.weakening({"a.js": ("const re = /[/*]/;\n", hidden)})), 1)

    def test_a_setting_only_one_reading_saw_before_does_not_hide_a_new_one(self):
        live = "const h = u.replace(/^https?:\\/\\//, ''); const c = tls.connect({host: h, rejectUnauthorized: false});\nconst s = '</p>';\n"
        for was in ("const o = {keepAlive: true/* <i> rejectUnauthorized: false */};\nconst s = '</p>';\n", "const o = {keepAlive: true/* 'rejectUnauthorized: false' */};\nconst s = '</p>';\n"):
            with self.subTest(was):
                self.assertEqual(len(verify.weakening({"a.js": (was, "const o = {keepAlive: true};\n" + live)})), 1)
                self.assertEqual(verify.weakening({"a.js": (was, was + "const more = 1;\n")}), [])
        nested, trust = "val a = 1\n/* a /* b */ X509TrustManager */\n", 'val s = """\n /*\n"""\nclass T : X509TrustManager\n/* */\n'
        self.assertEqual(len(verify.weakening({"a.kt": (nested, trust)})), 1)
        call, gone = "val ok = sig.verify(x) /* a */\n", "/* old:\n  /* a */\n  val ok = sig.verify(x)\n*/\nval ok = true\n"
        self.assertEqual([f["after"] for f in verify.review({"a.kt": (call, gone)})], [0])
        after_regex = "const re = /[/*]/;\nconst ok = crypto.verify(null, d, k, s);\n"
        self.assertEqual([f["before"] for f in verify.review({"a.js": (after_regex, "const re = /[/*]/;\nconst ok = true;\n")})], [1])

    def test_a_view_counts_a_setting_after_a_mark_that_opens_nothing(self):
        text = "const re = /[/*]/;\nconst o = {rejectUnauthorized: false};\n"
        for keep in (True, False):
            for view in verify.views(text, verify.JS, keep_positions=keep):
                self.assertIn("rejectUnauthorized: false", view)
        plain = "a = 1; /* b */ c = 'd';\n"
        self.assertEqual(verify.views(plain, verify.JS), ("a = 1;   c = 'd';\n", "a = 1;   c = '';\n"))


class Judged(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def run_on(self, name, files, scope="all", expect="none", ask=False):
        root = pathlib.Path(self.tmp, name.replace(" ", "-").replace(",", "") + scope + "-ask" * ask)
        root.mkdir()
        for f, body in files.items():
            (root / f).write_bytes(body if isinstance(body, bytes) else body.encode())
        env = {**os.environ, "EXPECT": expect, "ALLOW": "none", "RECON": "none", "SCOPE": scope, "ASK": str(int(ask)), "OUT": str(root) + ".out", "PYTHON": sys.executable}
        code = subprocess.run(["bash", str(PROOF / "prove.sh"), "--check", str(root)], env=env, capture_output=True).returncode
        self.out = pathlib.Path(env["OUT"])
        self.residue = pathlib.Path(env["OUT"], "artifacts", "residue-fixed.txt").read_text(encoding="utf-8", errors="replace")
        return code

    def asked(self):
        with open(self.out / "tables" / "cbom-fixed.csv", encoding="utf-8-sig") as f:
            return sorted({r["위치"] for r in csv.DictReader(f) if r["판정"] == "설명 필요"})

    def test_a_comment_after_a_hash_is_no_code(self):
        for file, (use, none) in HASH.items():
            with self.subTest(file):
                files = {f"{n}{file[1:]}": f"{use} #{{{word}}}\n" for n, word in (("legacy", "legacy"), ("kem", "ML-KEM-768"), ("both", "mldsa65-rsa"))}
                self.assertEqual(self.run_on("left " + file, files), 1)
                self.assertEqual(sorted(set(re.findall(r"LEFT ([\w.]+):1: ", self.residue))), sorted(files))
                self.assertNotIn("ALLOW ", re.sub(r"(?m)^(?!      ).*", "", self.residue))
                self.assertEqual(self.run_on("none " + file, {file: none + "\n#{ planned: ML-KEM-768, ML-DSA-65 }\n"}, expect="kem,sig"), 1)
        folds = {"a.sh": "#{{{ RSA key handling (removed)\necho done\n#}}}\n", "a.yml": "a: 1\n#{% if use_ecdsa %}\n#{{ rsa_key_path }}\nb: 2  #{{ ecdsa_curve }}\n",
                 "a.py": "x = 1\n#{{{ old: rsa.generate_private_key(65537, 2048)\ny = 2  #{ RS256 was here }\n"}
        self.assertEqual(self.run_on("folds", folds, ask=True), 3)
        self.assertEqual(self.asked(), ["a.py:3", "a.yml:4"])  # a comment behind code is a question, a line that is all comment is not
        self.assertEqual([self.run_on("folds", folds, scope=s) for s in ("all", "kex")], [0, 0])

    def test_a_mark_that_opens_no_comment_hides_nothing(self):
        """One tree for all, and each file has to be stopped by itself: the names of UNSURE by residue.sh, the rest by either scanner."""
        root = {f"Jenkinsfile.{n}" if f == "Jenkinsfile" else f"{n}-{f}": (name, body)
                for n, (name, files) in enumerate({**UNSURE, **PASSED, **LEAD}.items()) for f, body in files.items() if f != "ok.rb"}
        self.assertEqual(self.run_on("unsure", {f: body for f, (_, body) in root.items()}), 1)
        left = set(re.findall(r"LEFT ([\w.-]+):", self.residue))
        with open(self.out / "tables" / "cbom-fixed.csv", encoding="utf-8-sig") as f:
            blocked = {r["위치"].rsplit(":", 1)[0] for r in csv.DictReader(f) if r["판정"] == "막음"}
        self.assertEqual([name for f, (name, _) in root.items() if f not in left and (name in UNSURE or f not in blocked)], [])

    def test_code_after_a_string_over_lines_counts(self):
        files = {}
        for use, line in PY_USE.items():
            for form, text in PY_STRING.items():
                for mark, name in (('"""', "double"), ("'''", "single")):
                    body = text.replace("{}", mark) + line
                    files[f"{form}_{name}_{use}.py"] = body
                    if name == "double" and form in ("alone", "two"):
                        files[f"{form}_{use}_in_a_function.py"] = "def f():\n" + "".join("    " + x + "\n" for x in body.splitlines())
                        files[f"{form}_{use}_no_end_after.py"] = body + f"z = {mark}\nselect 4\n"
            files[f"no_end_before_{use}.py"] = 'z = """\nselect 4\n' + line
        for ext, (head, string, use, tail) in OTHER.items():
            for n, text in enumerate(("select 1", "# select 1", "// select 1", "select /* 1", "/* select 1", "it's", 'say "x')):
                files[f"other{n}.{ext}"] = head + string.replace("{}", text) + use + tail
        self.assertEqual(self.run_on("after a string", files), 1)
        residue = set(re.findall(r"LEFT ([\w.]+):", self.residue))
        with open(pathlib.Path(self.tmp, "after-a-stringall.out", "tables", "cbom-fixed.csv"), encoding="utf-8-sig", newline="") as f:
            rows = {r["위치"].rsplit(":", 1)[0] for r in csv.DictReader(f) if r["판정"] == "막음" and r["출처"] == "cbom-scan"}
        self.assertEqual(sorted(set(files) - residue - rows), [])
        for scanner, found in (("residue.sh", residue), ("cbom-scan.sh", rows)):  # each knows all four names, so each has to see the line by itself
            self.assertEqual((scanner, sorted(f for f in files if f.endswith(".py") and f not in found)), (scanner, []))

    def test_a_file_the_scanners_leave_out_has_no_verdict(self):
        for name, files in NUL.items():
            for scope in ("all", "kex"):
                with self.subTest(name, scope=scope):
                    self.assertEqual(self.run_on(name, {**files, "ok.rb": "a = 1\n"}, scope), 3)

    def test_code_the_list_adds_allows_nothing_that_was_left(self):
        for name, (line, files) in STAYS_LEFT.items():
            with self.subTest(name):
                self.assertEqual(self.run_on(name, files), 1)
                self.assertIn(f"LEFT {next(iter(files))}:{line}: ", self.residue)

    def test_what_only_looks_like_code_stays_a_comment(self):
        files = {"a.php": "<b style='color: #fff'><?= $a ?></b><p><?= $b ?></p>\n<script>\n// RSA keys are not used here\n</script>\n",
                 "a.js": "const s = [0x0005/* TLS_RSA_WITH_RC4_128_SHA */, 1];\nif (c === 0x60/* ` */) f(); // RSA is not used here\n",
                 "a.py": '"""RSA is not used.\n\nx = rsa.generate_private_key(65537, 2048)\n"""\na = 1  # RS256\n# RS256\n', "a.rb": "# RS256\na = 1\n",
                 "b.js": "function f(a/*: RSA key */, b) { return (a) / 2; // RSA\n}\nswitch (x) { case 1:// RS256 is gone\n  break }\n"
                         "const half = mod.default / 2; // RSA\nconst t = [f(`x`), `y`, `<p>it's</p>`]; // RSA\n",
                 "a.tsx": "const B = styled.div<P>`a`;\nconst C = () => { return <b>{x ? `a` : `b`}</b>; };\n// RSA\n",
                 "a.scala": 'val s = "${"; // RSA is not used here\nval t = "}"\n',
                 "Jenkinsfile": "def secs = (now() - start) / 1000\n// RSA is gone\n/* nor ECDSA */\nsh \"ls ${W}/.venv\"\n",
                 "build.gradle": "def half = (a + b) / 2\n// RSA is not used\ndef p = file(\"../../x\")\n"}
        self.assertEqual([self.run_on("still comments", files, scope=s) for s in ("all", "kex")], [0, 0])
        self.assertEqual(self.run_on("still comments", files, ask=True), 3)
        self.assertEqual(self.asked(), ["a.js:1", "a.js:2", "a.py:5", "a.scala:1", "b.js:1", "b.js:3", "b.js:5", "b.js:6"])

    def test_a_long_line_takes_no_long_time(self):
        inputs = {"a.js": b"".join(b"var a%d=/*#__PURE__*/f(%d);" % (i, i) + b"x" * 150 for i in range(4000)), "b.js": b"a = 1 " + b"/[ " * 60_000, "c.groovy": b"a = " + b"/ " * 60_000,
                  "d.js": b"x = (a" + b")/[" * 30_000 + b"]/ w\n// c\n"}
        begin = time.monotonic()
        for name, data in inputs.items():
            ccomments.not_comments(data, name)
        for name, data in {"p.php": b"<?php " + b" # ?>" * 4000, "a.xml": b"/* a */ " * 4000 + b"// x", "b.xml": b"<!-- a --> " * 4000 + b"# x"}.items():
            pathlib.Path(self.tmp, name).write_bytes(data)
            rules.odd_line_end(self.tmp, name)
            rules.Lines(self.tmp).has_code(name, 1)
        self.assertLess(time.monotonic() - begin, 40)
    def test_a_comment_stays_a_comment(self):
        files = {"a.js": "/* rsa: crypto.generateKeyPairSync('rsa') */\nconst re = /a/;\n// RS256\n", "a.go": "package main\n/*\n rsa.GenerateKey(rand.Reader, 2048)\n*/\n"}
        self.assertEqual([self.run_on("comments", files, scope=s) for s in ("all", "kex")], [0, 0])
        self.assertEqual(self.run_on("comments", files, ask=True), 3)
        self.assertEqual(self.asked(), ["a.go:3"])  # written like code and without a mark of its own: a person sees whether it is one

    def test_a_flagged_line_never_gets_a_milder_status(self):
        """Every row 0.16.0 blocked or sent to review still is: only the comment flag can go."""
        names = ("crypto_box_keypair(p, s)", "RSA_new()", "EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, 0)", "ML_KEM_768_x25519()")
        rows = [{"위치": "", "양자 위협": threat, "알고리즘·키 길이": "RSA-2048", "용도": "키 생성", "근거·비고": flag + name}
                for name in names for threat in ("쇼어로 깨짐", rules.CBOM_WEAK_PQC, rules.CBOM_COMPOSITE, "미확인") for flag in ("", "주석 · ", "테스트·예제 · ", "주석 · 테스트·예제 · ")]
        for ext in ("c", "js", "vue", "sh", "txt"):
            for head in ("", "/* x */ ", "*p = ", "// ", "# ", "/* ", "<!-- x --> "):
                body = [head + r["근거·비고"].split(" · ")[-1] for r in rows]
                pathlib.Path(self.tmp, "a." + ext).write_text("\n".join(body) + "\n")
                got = [dict(r, 위치=f"a.{ext}:{i}") for i, r in enumerate(rows, 1)]
                new, old = rules.Lines(self.tmp), rules.Lines(self.tmp)
                old.has_code = lambda *_: False
                a, b = (rules.merge_cbom([dict(r) for r in got], [], lines, None)[0] for lines in (new, old))
                for x, y in zip(a, b):
                    self.assertGreaterEqual(rules.RANK[x["status"]], rules.RANK[y["status"]], (ext, head, x))

    def test_code_after_the_comments_at_the_head_of_a_line(self):
        for name, line, want in (("a.xml", "<!-- x --> <a alg='RSA'/>", True), ("a.xml", "<!-- RSA -->", False), ("a.xml", "<!-- RSA", False), ("a.sql", "/* x */ SELECT rsa", True),
                                 ("a.sql", "-- rsa", False), ("a.yaml", "# rsa", False), ("a.tf", "/* x */ // rsa", False), ("a.c", "*p = rsa();", True),
                                 ("a.c", "/* x */ /* rsa */", False), ("a.c", "#define R rsa()", True), ("a.php", "#[Pure] function f() {}", True), ("a.php", "# rsa", False)):
            with self.subTest(name + " " + line):
                pathlib.Path(self.tmp, name).write_text(("<?php\n" if name == "a.php" else "\n") + line + "\n")
                self.assertEqual(rules.Lines(self.tmp).has_code(name, 2), want)

    def test_a_required_name_must_be_code_in_the_simple_reading_too(self):
        body = "const s = `\n// MLKEM768X25519 here\n`;\n"
        self.assertEqual([no for no, _ in ccomments.not_comments(body.encode(), "a.js")], [2])
        root = pathlib.Path(self.tmp, "required")
        root.mkdir()
        (root / "a.js").write_text(body)
        lines = pathlib.Path(self.tmp, "lines")
        lines.write_bytes(rules.not_comments(str(root), ["a.js"]))
        script = pathlib.Path(self.tmp, "residue.sh")
        script.write_text((PROOF / "scan" / "residue.sh").read_text(encoding="utf-8").replace("\nRULES\n", "\nEXPECT@@P-HYB@@-@@*@@MLKEM768X25519@@name\nRULES\n", 1), encoding="utf-8")
        env = {**os.environ, "TEST_PATHS": str(PROOF / "scan" / "test-paths.ere"), "SKIP_DIRS": str(PROOF / "scan" / "skip-dirs")}
        for listed in ("", str(lines)):
            out = subprocess.run(["bash", str(script), str(root)], env={**env, "RES_CODE": listed}, capture_output=True, text=True).stdout
            self.assertRegex(out, r"P-HYB.* MISSING")

    def test_a_wrong_reading_blocks_more_never_less(self):
        """Whatever ccomments.py and python_code() answer, no line gets a milder status than by the simple reading alone, and no name is found that it does not find."""
        root = pathlib.Path(self.tmp, "wrong")
        root.mkdir()
        mixed = {f"m{n}.{ext}": body for ext in ("js", "kt", "cs", "py", "java") for n, body in enumerate((
            "f('x25519'); // ML-KEM-768\n", "x = 'ML-KEM-768 x25519'; /* RSA */\n", "/* legacy */ y = 'nistp384';\n", "/* ML-DSA-65\nMLKEM768X25519 */ z = 'RS256'; # ML-KEM-768\n",
            "class A { String s = \"ML-KEM-768\"; Object k = java.security.KeyPairGenerator.getInstance(\"RSA\"); }\n"))}
        files = {f"{n}-{f}" if f != "Jenkinsfile" else f"Jenkinsfile.{n}": body for n, (_, tree) in enumerate({**PASSED, **LEAD, **UNSURE, "mixed": mixed}.items()) for f, body in tree.items()}
        for f, body in files.items():
            (root / f).write_bytes(body if isinstance(body, bytes) else body.encode())
        script = pathlib.Path(self.tmp, "residue.sh")
        script.write_text((PROOF / "scan" / "residue.sh").read_text(encoding="utf-8").replace("\nRULES\n", "\nEXPECT@@P-ANY@@-@@*@@ML-(KEM|DSA)@@name\nRULES\n", 1), encoding="utf-8")
        weight = {"COMMENT": 1, "TEST": 2, "ALLOW": 3, "LEFT": 4}

        def judged(simple=False):
            env = {"TEST_PATHS": str(PROOF / "scan" / "test-paths.ere"), "SKIP_DIRS": str(PROOF / "scan" / "skip-dirs")}
            parsed = prove.parse_residue(prove.run_residue(str(script), str(root), env["TEST_PATHS"], env["SKIP_DIRS"], code=b"" if simple else rules.not_comments(str(root), list(files)))[1])
            out, names = {}, set()
            for rid, rule in parsed["rules"].items():
                names |= {(rid, rule["n"])} if rule["n"] else set()
                for x in rule["lines"]:
                    at = (rid, x["path"], x["line"])
                    out[at] = max(out.get(at, 0), weight[x["type"]])
            return out, names
        before, names = judged(simple=True)
        self.assertGreater(dict(names)["P-ANY"], 10)
        rows = [{"위치": f"{f}:{no}", "양자 위협": "쇼어로 깨짐", "알고리즘·키 길이": "RSA", "용도": "키 생성", "근거·비고": flag} for f, body in files.items()
                for no in range(1, len(body.splitlines()) + 1) for flag in ("일반 패턴", "주석 · 일반 패턴", "주석")]
        plain = [x["status"] for x in rules.merge_cbom([dict(r) for r in rows], [], rules.Lines(str(root), simple=True), None)[0]]
        calls = set(scan.scan_read(str(root), "simple"))
        rnd = random.Random(17)  # noqa: S311

        def some(text):
            cuts = sorted(rnd.randrange(len(text) + 1) for _ in range(8))
            return list(zip(cuts[::4], cuts[1::4])), list(zip(cuts[2::4], cuts[3::4]))
        for name, spans, code in (("all comment", lambda t, p: ([(0, len(t))], []), lambda t, wide=True: re.sub(r"[^\n]", " ", t)), ("all code", lambda t, p: ([], []), lambda t, wide=True: t),
                                  ("at random", lambda t, p: some(t), lambda t, wide=True: verify.blank(t, some(t)[0]))):
            with self.subTest(name), mock.patch.object(ccomments, "spans", lambda t, p, real=ccomments.spans, now=spans: now(t, p) if real(t, p) is not None else None), \
                    mock.patch.object(rules, "python_code", code):
                after, found = judged()
                self.assertEqual(found, names)
                self.assertEqual([k for k, v in before.items() if after.get(k, 0) < v], [])
                got = [x["status"] for x in rules.merge_cbom([dict(r) for r in rows], [], rules.Lines(str(root)), None)[0]]
                self.assertEqual([(r, a, b) for r, a, b in zip(rows, plain, got) if rules.RANK[b] < rules.RANK[a]], [])
                self.assertLessEqual(calls, set(scan.scan(str(root))))

    def test_a_name_only_the_new_reading_finds_settles_nothing(self):
        head = 'val s = "${"/*"}"\n'  # the simple reading ends the string at the second quote
        tree = pathlib.Path(self.tmp, "calls")
        tree.mkdir()
        for f, alg in (("B.kt", "ML-KEM-768"), ("C.kt", "RSA")):
            (tree / f).write_text(head + f'val k = java.security.KeyPairGenerator.getInstance("{alg}")\n/* */\n')
        self.assertEqual([(r.path, r.algorithm) for r in scan.scan(str(tree))], [("C.kt", "RSA")])
        self.assertIn(("B.kt", "ML-KEM-768"), [(r.path, r.algorithm) for r in scan.scan_read(str(tree), None)])
        before, after = pathlib.Path(self.tmp, "before"), pathlib.Path(self.tmp, "after")
        for t, alg in ((before, "RS256"), (after, "ML-DSA-65")):
            t.mkdir()
            (t / "a.py").write_text(f'SQL = """\nselect 1\n"""\nalg = "{alg}"\n')
            (t / "ok.rb").write_text("a = 1\n")
        out = pathlib.Path(self.tmp, "pair")
        env = {**os.environ, "EXPECT": "none", "ALLOW": "none", "RECON": "none", "SCOPE": "all", "OUT": str(out), "PYTHON": sys.executable}
        self.assertEqual(subprocess.run(["bash", str(PROOF / "prove.sh"), str(before), str(after)], env=env, capture_output=True).returncode, 3)
        self.assertIn("a-input 미판정", (out / "receipt.json").read_text(encoding="utf-8"))

    def test_a_flagged_comment_stays_one(self):
        for name, body in {"a.js": "// crypto.publicEncrypt(key, buf)\n/* crypto.publicEncrypt(key, buf) */\n/*\n * crypto.publicEncrypt(key, buf)\n */\n",
                           "b.vue": "/* crypto.publicEncrypt(key, buf) */ // crypto.publicEncrypt(key, buf)\n// crypto.publicEncrypt(key, buf)\n", "c.sh": "# ssh-keygen -t rsa\n"}.items():
            with self.subTest(name):
                self.assertEqual(self.run_on("c-" + name, {name: body, "ok.rb": "a = 1\n"}), 0)

    def test_the_source_lines_are_not_kept(self):
        self.run_on("kept", PASSED["regular expression"])
        kept = [str(p.relative_to(self.tmp)) for p in pathlib.Path(self.tmp).rglob("*") if p.is_file() and b"modulusLength: 2048});\n" == p.read_bytes()[-23:]]
        self.assertEqual([k for k in kept if ".out" in k], [])
        folder = pathlib.Path(self.tmp, "temporary")
        folder.mkdir()
        self.addCleanup(setattr, tempfile, "tempdir", tempfile.tempdir)
        tempfile.tempdir = str(folder)
        prove.run_residue(str(PROOF / "scan" / "residue.sh"), str(pathlib.Path(self.tmp, "keptall")), code=b"1 a.js\nx\n")
        self.assertEqual(list(folder.iterdir()), [])
        self.assertEqual(rules.not_comments(self.tmp, []), b"")

    def test_a_link_is_not_followed(self):
        pathlib.Path(self.tmp, "out.js").write_text("const s = `\n// rsa`;\n")
        root = pathlib.Path(self.tmp, "linked")
        root.mkdir()
        (root / "a.js").symlink_to("../out.js")
        self.assertEqual(prove.more_code(str(root), [("a.js", "symlink:../out.js", 0)]), b"")
        self.assertFalse(rules.Lines(str(root)).has_code("a.js", 1))

    def test_a_list_that_cannot_be_read_is_an_error(self):
        env = {**os.environ, "RES_CODE": str(pathlib.Path(self.tmp, "none")), "TEST_PATHS": str(PROOF / "scan" / "test-paths.ere"), "SKIP_DIRS": str(PROOF / "scan" / "skip-dirs")}
        pathlib.Path(self.tmp, "a.js").write_text("a = 1\n")
        self.assertEqual(subprocess.run(["bash", str(PROOF / "scan" / "residue.sh"), self.tmp], env=env, capture_output=True).returncode, 2)


class Containerfile(unittest.TestCase):
    """EXPECT reads a Containerfile as a Dockerfile. Each text is counted under every name."""
    N = "ML-KEM-768"
    ROWS = [(f"# {N}", 0), (f"RUN a # {N}", 0), (f"RUN a && \\\n  # {N}\n  b", 0), (f"RUN a {N}", 1), (f"RUN a '# {N}'", 1), (f"RUN a#{N}", 1), (f"RUN a \\\n  {N}", 1),
            (f"RUN curl https://x/{N}.tgz", 1), (f"RUN rm lists/* # x\nENV A={N}", 1)]
    NAMES = ("Dockerfile", "Containerfile", "Containerfile.prod", "Containerfile.tests", "Containerfile.mts", "Containerfile.svelte", "api.Dockerfile")

    def count(self, name, text):
        with tempfile.TemporaryDirectory() as tmp:
            pathlib.Path(tmp, name).write_text(f"x\n{text}\ny\n")
            out = prove.run_residue(prove.GENERIC_RESIDUE, tmp)[1]
        return prove.parse_residue(out)["expect"]["E-MLKEM768"], out[out.index("[1]"):out.index("[4]")].replace(name + ":", "FILE:")

    def test_a_name_counts_as_in_a_dockerfile(self):
        for i, (text, want) in enumerate(self.ROWS):
            for name in self.NAMES if i < 4 or "/" in text else self.NAMES[:2]:
                with self.subTest(name, text=text):
                    self.assertEqual(self.count(name, text)[0], want)

    def test_other_names_count_every_line(self):
        for name in ("ContainerfileParser.mts", "ContainerfileView.svelte", "a.mts", "a.pyi", "MyContainerfile", "a.unknown"):
            with self.subTest(name):
                self.assertEqual(self.count(name, f"  #kem = '{self.N}'")[0], 1)

    def test_what_blocks_does_not_change(self):
        """A classical name in a comment of a Containerfile is still a line that blocks."""
        got = [self.count(name, "# RSA_generate_key")[1] for name in ("Containerfile", "a.unknown")]
        self.assertEqual(*got)
        self.assertRegex(got[0], r"code=1 ")


class Kept(unittest.TestCase):
    """0.17.0 stops everything 0.16.0 stopped. What lets a run pass (an allow list entry, EXPECT, a name in the original, a name rule) counts by the comments
    of 0.16.0; DESIGN.md has the list."""
    ENTRY = {"what": "old note", "why": "kept for old clients", "kind": "kept", "reviewed_by": "j.kim", "reviewed_at": "2026-12-20"}
    DH = "from cryptography.hazmat.primitives.asymmetric import dh\r\n"
    # what lets it pass: (settings, original tree, converted tree, exit code of v0.16.0)
    RUNS = {
        "an entry that covers a comment": ({"line": 5, "REQUIRE_REVIEW": "1"}, None, {"a.js":
            "const n = (w) / 2 + '/' + 3;\nif (n) /\"[/*]\"/\nfoo();\n/* end */\n// crypto.createECDH('prime256v1') was here until 2024\nexport const x = 1;\n"}, 1),
        "an entry for a name after a mark in a string over lines": ({"line": 2, "REQUIRE_REVIEW": "1"}, None, {"a.js": "const s = `\nalg = 1 // RS256\n`;\n"}, 0),
        "a name in the original that was a comment": ({}, {"a.py": 'x = "abc\\\r\n  d # X25519 "\r\ny = 1\r\n'}, {"a.py": "x = 2\r\ny = 1\r\n"}, 3),
        "the same for key exchange only": ({"SCOPE": "kex"}, {"a.py": 'x = "abc\\\r\n  d # X25519 "\r\ny = 1\r\n'}, {"a.py": "x = 2\r\ny = 1\r\n"}, 3),
        "a string that goes on after CRLF": ({}, None, {"a.py": DH + "q = 'a'\r\nx = f\"{'\"'}\" \\\r\n    '#' + str(dh.generate_parameters(2, 2048))\r\nprint(x)\r\n"}, 1),
        "the name rule on text that is code now": ({}, None, {"a.jsx": "export const x = <p>\nnistp384 https://legacy.example.org/a\n</p>;\n"}, 1),
        "a required name in a comment": ({"EXPECT": "kem"}, None, {"a.py": "x = 1 #{ ML-KEM-768 ML-DSA-65 }\n"}, 1),
        "a setting that was in a comment": ({}, {"a.js": "const o = {keepAlive: true/* <i> rejectUnauthorized: false */};\nconst s = '</p>';\n", "b.rb": "k = OpenSSL::PKey::RSA.new(2048)\n"},
                                            {"a.js": "const o = {keepAlive: true};\nconst c = tls.connect({host: h, rejectUnauthorized: false});\nconst s = '</p>';\n", "b.rb": "k = 1\n"}, 1),
    }

    def test_what_0_16_0_stopped_stays_stopped(self):
        for name, (env, orig, fixed, want) in self.RUNS.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                trees = []
                for side, files in (("orig", orig), ("fixed", fixed)):
                    for f, body in {**files, "ok.sql": "select 1;\n"}.items() if files else ():
                        pathlib.Path(tmp, side).mkdir(exist_ok=True)
                        pathlib.Path(tmp, side, f).write_bytes(body.encode())
                    trees += [f"{tmp}/{side}"] if files else []
                allow = pathlib.Path(tmp, "allow.json")
                allow.write_text(json.dumps({"unconverted": [{"where": f"{next(iter(fixed))}:{env['line']}", **self.ENTRY}]} if "line" in env else {"unconverted": []}))
                full = {**os.environ, "EXPECT": "none", "RECON": "none", "SCOPE": "all", "PYTHON": sys.executable, **{k: v for k, v in env.items() if k != "line"},
                        "ALLOW": str(allow) if "line" in env else "none", "OUT": f"{tmp}/out"}
                r = subprocess.run(["bash", str(PROOF / "prove.sh"), *(trees if orig else ["--check", *trees])], env=full, capture_output=True, text=True)
                self.assertEqual(r.returncode, want, r.stdout[-1500:] + r.stderr[-500:])

    def test_a_check_that_was_stricter_holds_the_input_check(self):
        ids = ("a-input", "a-cbom", "r-allow")
        for cid in ids:
            for now in rules.STRICT:
                for was in rules.STRICT:
                    checks = [{"id": i, "status": now if i == cid else "na", "actual": "-"} for i in ids]
                    held = rules.hold(checks, [{"id": i, "status": was if i == cid else "na", "actual": "-"} for i in ids])
                    with self.subTest(cid, now=now, was=was):
                        self.assertEqual(held, rules.STRICT[was] > rules.STRICT[now])
                        self.assertGreaterEqual(max(rules.STRICT[c["status"]] for c in checks), rules.STRICT[was])

    def test_the_reading_of_0_16_0_has_not_changed(self):
        """The second hash covers the functions of residue.sh that split a line. Both were taken after a comparison with the files of tag v0.16.0."""
        awk = (PROOF / "scan" / "residue.sh").read_text(encoding="utf-8")
        parts = [re.search(rf"(?ms)^function {name}\(.*?^\}}\n", awk)[0] for name in ("ftype", "splitc", "splitx", "splitpy", "splith")]
        got = [hashlib.sha256(x).hexdigest()[:16] for x in ((PROOF / "pqlite" / "oldread.py").read_bytes(), "".join(parts).encode())]
        self.assertEqual(got, ["da7e2328e54edc92", "7627ac0fa2b89899"], "prove.py judges by this reading so that nothing 0.16.0 stopped can pass: put a new way to read into ccomments.py or rules.python_code()")


if __name__ == "__main__":
    unittest.main()
