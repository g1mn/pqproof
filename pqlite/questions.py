# Runs after rules.merge_cbom and residue.sh. It never changes what they block or send to review.
"""What a person has to answer: every known classical name that no rule gave a state, and every line that only a guess of the rules allowed."""
import functools
import hashlib
import itertools
import json
import os
import re

from . import allowlist as al
from . import ccomments, rules
from . import scan as scanmod
from . import skipdirs

TOOL = "questions.py"
SOURCE = "이름 훑기"
# The rules of 0.17.0 that allow a line for the text around it. With ASK=1 they are a hint for the person who answers.
# A composite name gives a row of its own, for review: an allowed row beside it is about another call on that line.
GUESSES = (rules.COMPOSITE_REASON, *rules.LEGACY_REASONS, "같은 줄 ML-KEM(하이브리드)", rules.HYBRID_REASON, rules.HYBRID_REASON + "에서만 쓰는 import")

_ANY = (r"rsa(?:ssa|es)?|ecdsa|eddsa|ecdhe?|dsa|dss|dhe|dh_?params?|diffie[-_]?hellman|elgamal|ecies|(?:ec)?mqv|x3dh|xdh|sm2|(?:ec)?gost3410|ed[-_]?25519|ed448|x25519|x448|"
        r"curve[-_]?(?:25519|448)|secp\d+[rk][12]|sect\d+[rk][12]|prime\d+v\d|nistp\d+|ffdhe\d+|brainpool|gen[rd]sa|rsautl|dsaparam")
_CAMEL = (r"Rsa|Ecdsa|EcDsa|Eddsa|EdDsa|Ecdhe?|EcDh|Dsa|Dss|Dhe|DiffieHellman|ElGamal|Elgamal|Ecies|Mqv|Ed25519|Ed448|X25519|X448|Curve(?:25519|448)|Secp\d+[RrKk][12]|"
          r"Prime\d+[Vv]\d|Nistp\d+|Ffdhe\d+|Brainpool")
SHAPES = (
    rf"(?i:(?<![a-z])(?:{_ANY})(?![a-z]))",  # rsa_key, Curve_CURVE25519, RSA2048
    rf"(?<![A-Z])(?:{_ANY.upper().replace(chr(92) + 'D', chr(92) + 'd').replace('(?:', '(?:')})(?=[A-Z][a-z])",  # newRSAKey
    rf"(?<=[a-z])(?:{_ANY.upper().replace(chr(92) + 'D', chr(92) + 'd')})(?![A-Za-z])",  # CertKeyTypeRSA2048
    rf"(?<![A-Za-z])(?:{_ANY})(?=[A-Z])",  # rsaKey
    rf"(?:{_CAMEL})(?![a-z])",  # newRsaKey
    r"(?i:(?<![a-z0-9])[rpe]s(?:256|384|512)(?![a-z0-9]))|(?<=[a-z])[RPE][Ss](?:256|384|512)(?!\d)",
    r"(?i:sha[0-9]*with(?:rsa|ecdsa|dsa)[a-z]*)",
    r"(?i:(?<![a-z0-9])p[-_]?(?:192|224|256|384|521)(?!\d|k(?!1|ey)|x\d|\.(?:png|jpe?g|svg|webp|gif|ico)))",
    r"(?<![A-Za-z0-9])(?:(?:DSA|RSA)(?=::|_)|EC(?=::|_)|DH(?![A-Za-z0-9]|_(?:USER|PASS|TOKEN|REPO|HOST)))|(?i:(?<=[a-z0-9]_)dh(?![a-z0-9]))|^\s+dh,\s*$|mbedtls_dhm|(?i:(?<![a-z0-9])modp[-_]?\d{3,})|(?<![A-Za-z])DH(?=[A-Z][a-z])|(?<![A-Za-z])Ec(?:Private|Public)",
    r"(?i:dhSinglePass|mqvSinglePass)",
    # Glued to another word. These letters are in no ordinary word; RSA and EC need capitals or a word of cryptography after them.
    r"(?i:ecdsa|eddsa|(?<![a-z0-9])ecdhe?(?=[a-z])|(?<![a-z])(?:new|gen|my|use|is|get|parse|load|sign|verify|ssh|l)(?:ed|x)(?:25519|448)|(?<![a-z0-9])(?:cv25519|ecp(?:192|224|256|384|521)(?!\d))|openssl ec(?![a-z-]))|(?<![A-Za-z0-9])k256(?=::|\s*=|\")|(?:ED|X)(?:25519|448)(?=[A-Z])|(?<=[a-zA-Z])ED(?:25519|448)",
    r"(?<=[a-z])(?:(?:RSA|DSA)(?=[a-zA-Z])|DH(?=[A-Z][a-z]))|RSA(?=SHA|\d{4}(?!\d))|(?i:(?<![a-z])rsa(?:key|pub|priv|sign|verif|encr|decr|sha\d|with|pss|oaep)|with(?:rsa|dsa))",
    r"(?<![A-Za-z])DH(?=\d{3})|(?i:(?<![a-z0-9])dh_?(?:key|group|param|pub|priv|secret|shared|prime|bits))|Dh(?=Key|Group|Param|Pub|Priv|Secret|Shared)|"
    r"(?i:(?<![a-z0-9])ec_?(?:key|sign|priv|pub|param|point(?!_format))(?![a-z]))|(?<![A-Za-z0-9])ec(?=Key|Priv|Pub(?!lish)|Param)|Ec(?=Key|Private|Public)|(?<![A-Za-z])EC(?=Key|256|384|521)|(?:Sm2|Xdh|X3dh)(?![a-z0-9])|"
    r"(?<=[a-z])EC(?=Key|Pub|Priv|Param|SEC)|(?<![A-Za-z])EC(?=KeyPair|Private|Public)|(?<=KeyType)EC(?![a-z])",
)
# A list, not a rule: packages and calls whose names do not say the algorithm, each from its own documentation.
#   wgtypes  https://pkg.go.dev/golang.zx2c4.com/wireguard/wgctrl/wgtypes
#   crypto_box, crypto_kx, crypto_scalarmult (X25519)  https://doc.libsodium.org (crypto_sign is left out: ML-DSA code uses that name too)
#   elliptic  https://pkg.go.dev/crypto/elliptic, https://www.npmjs.com/package/elliptic; jsrsasign, ecpair, jsencrypt, tweetnacl  the npm packages of these names
#   1.2.840.113549.1.1.1 (RSA), 1.2.840.10045.2.1 (EC), 1.2.840.10040.4.1 (DSA)  RFC 3279 2.3
#   ecrecover (secp256k1)  https://docs.soliditylang.org/en/latest/units-and-global-variables.html
#   resty.dh  https://github.com/fffonion/lua-resty-openssl
#   dh (Python)  https://cryptography.io/en/latest/hazmat/primitives/asymmetric/dh/
LIBRARIES = (r"(?<![A-Za-z0-9])wgtypes(?![A-Za-z0-9])|(?<![A-Za-z0-9])crypto_(?:box|kx|scalarmult)(?![A-Za-z0-9])|"
             r"(?<=[/<\"])(?:dh|rsa|dsa|ec)(?=\.h[>\"])|(?<=kex)DH(?![A-Za-z])|^\s*import dh\s*$|(?<=resty\.)dh(?!\w)|(?<=resty\.openssl\.)dh(?!\w)|(?<=default-)dh(?=-param)|(?<=_)dh(?=\d+_param)|(?<![A-Za-z])Dh(?=::)|(?<![A-Za-z])Ec(?=Group)|EllipticCurve|(?<![\w:]):dh(?!\w)|(?<![A-Za-z0-9])(?:mbedtls_ecp_|wc_Dh)|(?<![A-Za-z])EC(?=Pair|Parameters)|(?<![A-Za-z0-9])dh(?=_file)|(?<![\d.])1, ?2, ?840, ?(?:113549, ?1, ?1, ?1|10045, ?2, ?1|10040, ?4, ?1)(?!\d|, ?\d)|(?<=[\"'/])elliptic(?=[\"'])|elliptic[-_]curve|(?<![\w.])elliptic(?=\.[A-Z])|"
             r"(?<![\w-])(?:jsrsasign|jsencrypt|tweetnacl|ecpair)(?![\w-])|(?<![A-Za-z])k?(?:EDH|ADH|AECDH)(?![A-Za-z])|(?i:(?<![a-z0-9])dh-group)|kexAlgoDH|(?i:ffdhe-\d{4}|edwards25519)|(?<![\d.])1\.2\.840\.(?:113549\.1\.1\.1|10045\.2\.1|10040\.4\.1)(?![\d.])|(?<!\w)ecrecover(?=\()|"
             r"(?<=asymmetric\.)dh(?!\w)|(?<=asymmetric )import \(?(?:\w+, *)*dh(?!\w)|(?<![\w.])dh(?=\.(?:generate_parameters|DH[A-Z]))")
# A name that is a whole answer by itself: the TLS and SSH hybrid groups, the composite signatures, and names of settings or of other algorithms.
WHOLE = (re.compile(r"(?i)(?<![a-z0-9])(?:x25519[-_]?ml[-_]?kem[-_]?768|secp256r1[-_]?ml[-_]?kem[-_]?768|secp384r1[-_]?ml[-_]?kem[-_]?1024|x25519[-_]?kyber[-_]?768(?:draft00)?|"
                    r"ml[-_]?kem[-_]?(?:768(?:x25519|nistp256)|1024nistp384)(?:-sha\d+)?|sntrup761x25519(?:-sha512)?|mlkem(?:768-(?:x25519|p256)|1024-p384))(?![a-z0-9])|"
                    r"(?-i:X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024)(?!\d)"),
         # the composite name with its parameters: MLDSA65-ECDSA-P256-SHA512, MLDSA65-RSA3072-PSS-SHA512
         re.compile(scanmod.COMPOSITE_NAME.pattern + r"(?:[-_]?\d{4}(?!\d)|[-_](?:p\d{3}|brainpoolp\d{3}[rt]1|pss|pkcs15|sha\d{3}|shake\d{3})(?![a-z0-9]))*"),
         # "fn dsa_sign" is a Rust function, and "htmlDsa" has no ML-DSA in it.
         re.compile(r"(?:(?<![A-Za-z])(?i:ml[-_ ]?|slh[-_ ]?|fn[-_]?)|(?<=[a-z0-9])(?:ML|SLH|FN|Ml|Slh|Fn)[-_]?)(?i:dsa)|(?<![A-Za-z0-9])(?:ecdhCurve|ecdh_curve|ECDH_CURVE)|(?i:pci[-_ /]{0,3}dss)|DSA-\d{4}-\d+|"
                    # a hash table, and the signing envelope of in-toto
                    r"DHT(?=able)|DSSE(?![a-z]{2})|(?<![A-Za-z0-9])(?:es|qu)_EC(?![A-Za-z0-9_]|::)"),
         # Letters that spell no word: an npm integrity value and a go.sum hash at their full length, a data: URL, a number in hexadecimal, the size of a picture.
         re.compile(r"(?i:(?<![a-z0-9])sha)(?:1-[A-Za-z0-9+/]{27}=|256-[A-Za-z0-9+/]{43}=|384-[A-Za-z0-9+/]{64}(?![A-Za-z0-9+/])|512-[A-Za-z0-9+/]{86}==)|(?<![A-Za-z0-9])h1:[A-Za-z0-9+/]{43}=|(?<![A-Za-z0-9])sha256=[\w-]{43}(?![\w-])|"
                    r"(?<=;base64,)[A-Za-z0-9+/=]+|(?<![A-Za-z0-9])0[xX][0-9A-Fa-f]+|(?<![A-Za-z0-9])\d{2,5}x(?!25519)\d{2,5}(?![A-Za-z0-9])"))
# An elliptic curve call that names no curve. Beside a composite signature the scanners' row for it is taken for the composite's own.
EC_CALL = re.compile(r"(?<![\w.])ec\.[A-Za-z]\w*|[\"'`](?:ec|EC)[\"'`]|\bimport \(?(?:\w+(?: as \w+)?, *)*ec(?!\w)")
DH_ARGUMENT = re.compile(r"\s+dh,\s*")  # the size of a picture in other languages than Python
PYTHON = re.compile(r"(?i)\.py[ixw]?$")
BASE64 = re.compile(r"[A-Za-z0-9+/]{60,}")
# The usual name of a parameter of the type DigitallySignedStruct in a certificate verifier for rustls.
RUSTLS_DSS = re.compile(r"(?<![-\w\"'. ])dss(?=[.,)])|(?<=[(, ])dss(?=: &|[.,)])|^\s*dss(?=: &|[.,)])")
WORD = re.compile(r"[A-Z]{2,}\d*|[A-Z]\d+|[A-Z]?[a-z]+\d*|[A-Z]$|^\d+")
SIGNATURE = re.compile(r"(?i)rsa|dsa|dss|ed25519|ed448|[rpe]s\d{3}|pkcs|oaep|mgf1|psource|nonewith|with")
USE = re.compile(r"(?i)generate|get_?instance|openssl|keygen|gen[rd]sa|dh_?param|create_?diffie|shared_?secret|exchange|_(?:gen|new)\b|new_?(?:private|public)|25519\(|448\(|\bsign|verify|agree|encrypt|decrypt|derive|key_?pair|from_(?:private|secret|parts|bytes)|new_?key|\bnew\b|::new|jwt|construct|scalar_?mult|parse_?key|import_?key|"
                 r"create_?(?:sign|verify|ecdh|private|public)")
# Text to read. A JSON, HTML or lock file is not here: it can be what a program runs with.
# Lists that a build or a server reads end in .txt too, and a script without an ending can be called license-server.
PROSE = re.compile(r"(?i)(?:^|/)[^/]+\.(?:mdx?|markdown|adoc|rst|pod|pdf)$|(?:^|/)man\d?/(?:.*/)?[^/]+\.\d$|(?:^|/)(?:readme|licen[cs]e|copying|changelog)$|"
                   r"(?:^|/)(?-i:README|LICEN[CS]ES?|NOTICE|COPYING|COPYRIGHT|CHANGELOG|CHANGES|HISTORY|AUTHORS|CONTRIBUTING|NEWS|TODO)(?:[-_][^/.]*)?$|"
                   r"(?:^|/)(?:docs?|licenses?)/(?:.*/)?(?![^/]*(?:requirements|constraints|cmakelists|cipher))[^/]+\.txt$|"
                   r"(?:^|/)(?![^/]*(?:requirements|constraints|cmakelists|cipher))(?:readme|copying|copyright|changelog|changes|history|authors|credits|contributing|install|todo|news|release[-_]?notes|llms|third[-_]?party)(?:[-_.][^/]*)?\.txt$|"
                   r"(?:^|/)[^/]*(?:licen[cs]es?|notices?)(?:[-_.][^/]*)?\.txt$")
# Settings and data a program can run with. One too large to read is asked about when a name stands in it.
DATA = re.compile(r"(?i)\.(?:jsonc?|json5|html?|lock|txt|csv|cfg|tf|hcl|service|plist|ipynb|sql|proto|xml)$")
MORE_CODE = re.compile(r"(?i)\.(?:vue|svelte|astro|hh|hxx|cxx|ipp|tpp|inl|ino|cu|mm?|dart|vb|fs|ps1|pl|lua|exs?|sol|bash|zsh|ksh|jsp|ejs|erb)$")
# JavaScript inside markup: a line there starts with '#' (a private field), '*' (a generator), ';' or '--' without being a comment.
MARKUP = re.compile(r"(?i)\.(?:vue|svelte|astro|html?|jsp|ejs|erb)$")
PAGE_COMMENT = re.compile(r"\s*(?://|<!--|/\*(?:(?!\*/).)*(?:\*/\s*)?$)")
# A line read as the inside of a block comment although nothing marks it as one and it is written like code. ccomments.py can lose its place in a file.
# "*p = f();" is no mark: a star that decorates a comment has a space, a slash or another star after it.
MARKED = re.compile(r"\s*(?://|/\*|\*(?![\w$(])|#|<!--)")
CODE_SHAPE = re.compile(r"[\w$]\(|[\w$)\]]\s*[;{]\s*$|[\w$)\]]\s*:?=\s*\S|=>")
SEEMS = {"inside": "주석 안으로 읽힘","hybrid": "하이브리드로 보임", "legacy": "옛 데이터 읽기로 보임", "comment": "줄 끝 주석으로 보임", "check": "이름을 모르는 API", "name": "이름만 있음"}


@functools.lru_cache(maxsize=None)
def known():
    """The names to look for: those of the nine families of scan/residue.sh, SHAPES and LIBRARIES."""
    with open(os.path.join(os.path.dirname(rules.PROFILES_FILE), "residue.sh"), encoding="utf-8") as f:
        fams = [m[2] for m in re.finditer(r"(?m)^GEN@@([A-Z0-9-]+)@@-@@\*@@(.+?)@@", f.read()) if m[1] in rules.FAMILIES]
    if len(fams) != len(rules.FAMILIES):
        raise RuntimeError("scan/residue.sh: a family of the name sweep is missing")
    return re.compile("|".join(f"(?:{x})" for x in (*fams, *SHAPES, LIBRARIES)))


def _no_blob(m):
    """A long run of base64 letters, without its long parts that do not read as words (a word has three letters or more on average). A path or a sum of names keeps its names."""
    path = (12 if len(m[0]) < 200 else 16) * sum(c in "+/" for c in m[0]) >= len(m[0])  # in base64 one letter in 32
    if not path and len(m[0]) in (64, 76) and m[0] == m.string.strip() and sum(map(len, re.findall(r"[A-Za-z][a-z]{3,}|[A-Z]{4,}", m[0]))) * 3 < len(m[0]):  # a line of a PEM block
        return " "
    slack = 16 if path or len(m[0]) < 200 else 5  # a certificate on one line is longer than a path
    return re.sub(r"[A-Za-z0-9]{17,}", lambda p: " " if len(WORD.findall(p[0])) * 4 > len(p[0]) + slack else p[0], m[0])


@functools.lru_cache(maxsize=1 << 12)
def names(text):
    """The known classical names of a text, however they are used."""
    if not known().search(text):
        return ()
    for rx in WHOLE:
        text = rx.sub(" ", text)
    text = BASE64.sub(_no_blob, text)
    return tuple(dict.fromkeys(m[0].strip(" \t\"'(:=,.-_/|") for m in known().finditer(text)))


def digest_of(rows):
    """What a person approves: the paths, the names and the text of their lines, in order. Line numbers are left out, so code added above changes nothing."""
    return hashlib.sha256(json.dumps(rows, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "surrogatepass")).hexdigest()[:32]


def unread(root, path):
    """(why, digest of the bytes) of a code or settings file that the rules do not read, or None."""
    data_file = path.endswith(".min.js") or not (al.KEEP_FILE.search(path) or MORE_CODE.search(path))
    script = data_file and "." not in path.rsplit("/", 1)[-1]
    if data_file and not (script or DATA.search(path) or path.endswith(".min.js")):
        return None
    try:
        with open(os.path.join(root, *path.split("/")), "rb") as f:
            if (script or data_file and PROSE.search(path)) and f.read(2) != b"#!":
                return None
            f.seek(0)
            data = f.read(rules.MAX_TEXT + 1)
            why = f"크기가 {rules.MAX_TEXT:,}바이트를 넘음" if len(data) > rules.MAX_TEXT else "NUL 이 있음" if b"\0" in data else ""
            if not why:
                try:
                    data.decode("utf-8")
                    return None
                except UnicodeDecodeError:
                    why = "UTF-8 이 아님"
            h, found, tail = hashlib.sha256(data), False, b""
            for block in itertools.chain((data,), iter(lambda: f.read(1 << 20), b"")):
                if block is not data:
                    h.update(block)
                if data_file and not found:
                    block = tail + block.replace(b"\0", b"")
                    found, tail = any(names.__wrapped__(x) for x in block.decode("latin-1").split("\n")), block[-200:]
            if data_file and not found:
                return None
    except OSError as e:
        return f"열지 못함({e.strerror})", digest_of([path, e.errno])
    return why, h.hexdigest()[:32]


def _digest_of_bytes(root, path):
    h = hashlib.sha256()
    with open(os.path.join(root, *path.split("/")), "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()[:32]


def is_prose(lines, path):
    """A document by its name. A script is none, whatever it is called."""
    return bool(PROSE.search(path)) and not (lines.get(path, 1) or "").startswith("#!")


def in_code(lines, path, no, text):
    """Is this line code? Beyond Lines.has_code(): markup with JavaScript in it, and a line that only seems to be inside a block comment."""
    return bool(lines.has_code(path, no) or MARKUP.search(path) and not PAGE_COMMENT.match(text)
                or ccomments.kind_of(path) and not MARKED.match(text) and CODE_SHAPE.search(text))


def sweep(lines, settled, composite=frozenset()):
    """[(path, line or None, names, text, state)] of what has no state yet: 'comment', 'prose', 'test' (a name on a test path), 'use' (and used on that
    line), 'name', 'file' (the name of the file says it), 'unread' (text is then the digest of the bytes)."""
    out = []
    for path, _, kind in skipdirs.walk(lines.root, scanmod.SKIP_RULES)[0]:
        if kind != "file":
            continue
        test, new, before = scanmod.is_test(path), path not in lines.cache, len(out)
        whole, prose = unread(lines.root, path), is_prose(lines, path)
        if whole is not None:
            out.append((path, None, [whole[0]], whole[1], "test" if test else "unread"))
        rustls = any("DigitallySignedStruct" in x for x in lines.all(path) or [])
        for no, text in enumerate(lines.all(path) or [], 1):
            got = names(RUSTLS_DSS.sub(" ", text) if rustls else text)
            if f"{path}:{no}" in composite and (m := EC_CALL.search(text)):
                got = (*got, m[0])
            if DH_ARGUMENT.fullmatch(text) and not PYTHON.search(rules.COPY_OF.sub("", path)) and not re.match("#!.*python", lines.get(path, 1) or ""):
                continue
            if not got or f"{path}:{no}" in settled:
                continue
            state = "prose" if prose else "comment" if not in_code(lines, path, no, text) else "name" if not test else "use" if USE.search(text) else "test"
            out.append((path, no, got, text, state))
        stem = names(path.rsplit("/", 1)[-1].rsplit(".", 1)[0]) if al.CODE_FILE.search(path) or MORE_CODE.search(path) else []
        if stem and whole is None and path not in settled and all(x[4] in ("comment", "test") for x in out[before:]) and not any(k.rpartition(":")[0] == path for k in settled):
            out.append((path, None, stem, _digest_of_bytes(lines.root, path), "test" if test else "file"))
        if new:  # a large tree does not fit in memory
            for c in (lines.cache, lines.views, lines.bare):
                c.pop(path, None)
    return out


def settle(items, lines, scope, ask, allow, stopped=frozenset(), answered=frozenset()):
    """Adds the questions to the rows of merge_cbom (changed in place) and returns (counts of the locations by state, number of locations). stopped: the lines residue.sh
    left. answered: lines of residue.sh that an entry of the allowlist covers, an import among them. In a file that a rule already stops, or that has another question, a name is shown beside it ('attached') and asked about when nothing else in the file is left. Review
    does not stop a run, so it does not hold a question back. Without ask no row of a rule changes, and the only rows added are
    'unasked': names in code that no rule judged. With SCOPE=all a line that residue.sh left was judged (c-classic stops it); with kex a signature is out of scope."""
    if ask:
        for it in items:
            path, line = rules.split_loc(it["loc"])
            guess, check = it["status"] == "allow" and it["reason"] in GUESSES, it["status"] == "check" and it["use"] != "base-image"
            if not guess and not check:
                continue
            # The class blocks or has its entry in the allowlist, so a question for each of its callers would ask the same again.
            if check and (is_prose(lines, path) or rules.OWN_CLASS.search(it["alg"])):
                continue
            if check and ("테스트·예제" in rules.cbom_flags(it["note"]) or scanmod.is_test(path) or line and not in_code(lines, path, line, lines.get(path, line) or "")):
                it["status"] = "comment"
                continue
            e = allow.match(path, line)
            if e is None:
                hint = it["reason"] or SEEMS["check"]
                it["name_rule"] = it["reason"] in rules.LEGACY_REASONS
                it["status"], it["reason"] = "explain", hint if check or hint == rules.COMPOSITE_REASON else f"{SEEMS['legacy' if it['reason'] in rules.LEGACY_REASONS else 'hybrid']}: {hint}"
                continue
            write = guess and rules.write_near(lines, path, line, lines.get(path, line) if line else None)
            it["status"] = "review" if write else "allow"
            it["reason"] = f"허용 목록 #{e['n']}({e['kind'] or '종류 없음'}): {e['why'][:140]}"
            al.answer(e, it["loc"], "review" if write else "allowed")
    state = {}
    for it in items:
        if rules.RANK[it["status"]] > rules.RANK.get(state.get(it["loc"]), 0):
            state[it["loc"]] = it["status"]
    paths = lambda *want: {rules.split_loc(loc)[0] for loc, s in state.items() if s in want}  # noqa: E731
    left = set(stopped) if scope == "all" else set()
    stopped = {rules.split_loc(x)[0] for x in stopped} | paths("block")
    for it in items:
        if it["status"] == "explain" and rules.split_loc(it["loc"])[0] in stopped:
            it["status"], it["reason"] = "attached", f"이 파일의 막음과 함께 본다: {it['reason']}"
    # A composite signature speaks for its own name, not for another one on its line. A key or a call that could not be read speaks for none.
    own_name = (rules.COMPOSITE_REASON, rules.UNRESOLVED_KEY, rules.UNRESOLVED_API)
    composite = {it["loc"] for it in items if it["reason"] in own_name} - {
        it["loc"] for it in items if it["reason"] not in own_name and it["status"] in ("block", "explain", "review", "allow")}
    # A caller of a key class says nothing about the names on its line, in scope or not.
    callers = {it["loc"] for it in items if rules.OWN_CLASS.search(it["alg"])} - {it["loc"] for it in items if not rules.OWN_CLASS.search(it["alg"])}
    rows = sweep(lines, {loc for loc, s in state.items() if s in ("block", "explain", "review", "allow", "scope")} - composite - callers | set(answered), composite)
    asked, tests = {}, [x for x in rows if x[4] == "use"]
    for path, line, got, text, st in rows:
        it = {"loc": f"{path}:{line}" if line else path, "tool": TOOL, "use": "이름" if line else "파일", "alg": ",".join(got)[:80], "threat": "쇼어로 깨짐" if st != "unread" else "미확인",
              "note": SOURCE, "source": SOURCE, "reason": ""}
        if not ask:
            if st in ("comment", "test", "use", "prose") or it["loc"] in left or scope != "all" and st != "unread" and all(SIGNATURE.search(n) for n in got):
                continue
            it["status"], it["reason"] = "unasked", f"읽지 못한 파일: {got[0]}" if st == "unread" else "SCOPE=all 과 ASK=1 이 아니면 이름만 있는 곳을 묻지 않는다"
        elif st in ("comment", "test"):
            it["status"], it["note"] = "comment", SOURCE if st == "comment" else f"테스트·예제 · {SOURCE}"
        elif st == "prose":
            it["status"], it["reason"] = "info", "문서의 이름"
        elif st == "use":
            it["status"], it["use"] = "explain", "시험 코드"
            asked.setdefault(None, []).append((it, [path, got, text.rstrip()]))
        else:
            it["status"] = "explain"
            it["reason"] = f"읽지 못한 파일: {got[0]}" if st == "unread" else "파일 이름" if st == "file" else SEEMS["name" if names(lines.code_text(path, line)) else "comment" if lines.has_code(path, line) else "inside"]
            asked.setdefault(path, []).append((it, [path, got, text.rstrip()]))
        items.append(it)
    own = {rules.split_loc(it["loc"])[0] for it in items if it["status"] == "explain" and it["tool"] != TOOL}
    for path, group in asked.items():
        digest = digest_of([x for _, x in group])
        e = allow.match_names(path, digest)
        for it, _ in group:
            it["names_digest"] = digest
            if e is not None:
                it["status"], it["reason"] = "allow", f"허용 목록 #{e['n']}({e['kind'] or '종류 없음'}): {e['why'][:140]}"
                al.answer(e, it["loc"])
            elif path is None:
                n = len({x[0] for x in tests})
                it["reason"] = f"시험 코드 확인 하나에 포함(파일 {n}개 {len(tests)}줄, tests_digest {digest})"
            else:
                seen = path in stopped or path in own
                it["status"] = "attached" if seen else "explain"
                it["reason"] = ("이 파일의 " + ("막음과" if path in stopped else "다른 물음과") + " 함께 본다" if seen else "이 파일 확인에 포함") + f"(names_digest {digest}): {it['reason']}"
    return rules.count(items)
