#!/usr/bin/env python3
"""Before a release: put each name that no longer blocks on the same line as everything the last release blocked, and list what passes now.

  git worktree add --detach /tmp/last v0.15.0
  python3 tests/name_combinations.py /tmp/last [--lines more.json] [--jobs 4] [--part 1/200]

The lines come from the tests and the examples of the last release; --lines adds [[text, extension], ...]. Every line is taken with the name
before and after it, spelled with '-' and with '_', as a statement of its own and inside the first value. Exit 1 when a line that the last
release blocked in that form passes now, unless the line holds post-quantum names alone. The whole run takes minutes, so CI has a small fixed
sample of it in test_blocked_before.py."""
import argparse
import ast
import collections
import concurrent.futures
import json
import pathlib
import re
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
NAMES = [("ml_dsa_65", "ml-dsa-65"), ("slh_dsa_sha2_192s", "slh-dsa-sha2-192s"), ("ml_dsa_87", "ml-dsa-87"), ("SLHDSA_SHA2_192s", "SLHDSA-SHA2-192s"),
         ("slh_dsa_pure_sha2_192s", "slh-dsa-pure-sha2-192s"), ("SLHDSAParameters.sha2_192s", "SLHDSAParameters.sha2-192s")]
CONFIG = {"yml", "yaml", "conf", "cnf", "cfg", "ini", "toml", "properties", "json", "xml", "env", "tf", "txt", "md"}
SCRIPT, HASH = {"js", "ts", "tsx", "jsx", "mjs", "cjs"}, {"py", "rb", "sh"}
HINT = re.compile(r"(?i)rsa|ec|dh|25519|448|sig|key|dsa|gamal|crypt|tls|ssl|box|p-|gost|sm2|mqv|wallet|curve")
WORKER = ("import json, sys; sys.path.insert(0, sys.argv[1]); import test_blocked_before as t; import pathlib, prove; "
          "assert pathlib.Path(prove.__file__).parent == pathlib.Path(sys.argv[1]).parent; "
          "json.dump(t.blocked(json.load(open(sys.argv[2]))), open(sys.argv[3], 'w'))")


def scan(tests, cases, jobs, size=1500):
    """Where each one-line file of cases is blocked, by the scanners beside the folder tests."""
    with tempfile.TemporaryDirectory(prefix="pqproof-combine-") as d:
        def part(k):
            src, dst = pathlib.Path(d, f"{k}.in"), pathlib.Path(d, f"{k}.out")
            src.write_text(json.dumps(cases[k:k + size]), encoding="utf-8")
            subprocess.run([sys.executable, "-B", "-c", WORKER, str(tests), str(src), str(dst)], check=True)
            return json.loads(dst.read_text(encoding="utf-8"))
        with concurrent.futures.ThreadPoolExecutor(jobs) as ex:
            return [x for got in ex.map(part, range(0, len(cases), size)) for x in got]


def lines_of(old, more):
    """One-line samples of the last release: the recorded lines, every string of its tests, its examples, and more."""
    out = {(t, x) for t, x, _ in json.loads((HERE / "fixtures" / "blocked-0.15.0.json").read_text(encoding="utf-8"))["lines"]} | {(t, x) for t, x in more}
    for f in sorted((old / "tests").glob("*.py")):
        for n in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and len(n.value) < 4000:
                out |= {(t.strip(), x) for t in n.value.splitlines() if HINT.search(t) for x in ("js", "py", "java", "go", "yml", "conf")}
    for f in sorted((old / "examples").rglob("*.*")):
        if f.is_file() and f.stat().st_size < 400000:
            out |= {(t.strip(), f.suffix[1:]) for t in f.read_text(encoding="utf-8", errors="replace").splitlines() if HINT.search(t)}
    return sorted([t, x] for t, x in out if t and x and len(t) < 400 and "\0" not in t)


def combine(text, ext, name, n):
    if ext in CONFIG:
        yield f"{name} {text}"
        yield f"{text} {name}"
    else:
        call = f'q0 = "{name}"' if ext in HASH else f"const q0 = {'crypto.generateKeyPairSync' if n % 2 else ''}('{name}');" if ext in SCRIPT else f'String q0 = "{name}";'
        yield f"{call}{';' if ext in HASH else ''} {text}"
        yield f"{text}{'' if text[-1] in ';{}' else ';'} {call}"
    m = re.search(r"""(["'])([^"'\\]{2,})\1""", text) or ext in CONFIG and re.match(r"([^:=\s]+\s*[:=\s]\s*)(.*?)(;?)$", text)
    if m and m[2]:
        yield text[:m.start(2)] + name + "," + text[m.start(2):]
        yield text[:m.end(2)] + "," + name + text[m.end(2):]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("old", type=pathlib.Path, help="a checkout of the last release")
    ap.add_argument("--lines", type=pathlib.Path)
    ap.add_argument("--jobs", type=int, default=2)
    ap.add_argument("--part", default="1/1", help="every n-th combination only: k/n")
    a = ap.parse_args()
    old, new = a.old.resolve(), HERE
    same = old / "tests" / "test_blocked_before.py"
    if not same.exists():
        sys.exit(f"copy {HERE / 'test_blocked_before.py'} to {same} first: it runs the scanners of its own checkout")
    pool = lines_of(old, json.loads(a.lines.read_text(encoding="utf-8")) if a.lines else [])
    k, n = map(int, a.part.split("/"))
    base = [(c, set(w)) for c, w in zip(pool, scan(old / "tests", pool, a.jobs)) if w]
    alone = [set(w) - set(g) for (_, w), g in zip(base, scan(new, [c for c, _ in base], a.jobs))]
    cases = [(i, [c, ext]) for i, ((text, ext), _) in enumerate(base) for j in range(3) for name in NAMES[(i + j) % len(NAMES)] for c in combine(text, ext, name, i)][k - 1::n]
    missed = [(i, c, set(g)) for (i, c), g in zip(cases, scan(new, [c for _, c in cases], a.jobs)) if base[i][1] - set(g)]
    was = scan(old / "tests", [c for _, c, _ in missed], a.jobs)
    lost = [(c, bool(alone[i])) for (i, c, now), w in zip(missed, was) if base[i][1] & set(w) - now]
    both = collections.Counter("nothing blocks" if not now else "one place fewer" for (i, _, now), w in zip(missed, was) if not base[i][1] & set(w) - now)
    bad = [c for c, names_only in lost if not names_only]
    print(f"{len(base)} lines, {len(cases)} combinations: {len(bad)} blocked before and free now, {len(lost) - len(bad)} of post-quantum names alone; both versions: {dict(both)}")
    print("\n".join(f"  {ext}: {text}" for text, ext in bad[:50]))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
