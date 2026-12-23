# Standard library only, no imports from other pqlite modules.
"""Algorithm names: one table, read name by name. A name counts only when all of it resolves into table pieces."""
import functools
import re

# Pieces are lower case without separators. Kinds:
#   sig    classical, never half of a hybrid key exchange       dh      classical finite-field Diffie-Hellman without a named TLS group, not taken as a half either
#   half   classical, may be the classical half of a hybrid     curve, ec  say nothing about the use: the other rules decide
#   pq     post-quantum, category 3 or 5                        pqweak  post-quantum below category 3
#   pqfam  post-quantum without a category in the name          word    hashes, modes, encodings that stand inside such names
# Sources: OpenSSL and the CycloneDX cryptography definitions (Apache-2.0), liboqs and Bouncy Castle (MIT), the IANA TLS, SSH, JOSE and COSE registries.
# FIPS 205 section 10.2.2: the digest of a pre-hash name needs 2n bytes, SHA-256 and SHAKE128 fit category 1 only
_WEAKHASH = r"(?:sha2(?:224|256|512224|512256)|sha3(?:224|256)|shake128)prehash"
_PREHASH = r"(?:sha2(?:224|256|384|512(?:224|256)?)|sha3(?:224|256|384|512)|shake(?:128|256))prehash"
_SLH = r"slhdsa(?:parameters)?(?:(?:(?:pure|(?:sha[23](?:384|512)|shake256)prehash)?(?:sha2|shake)192)|(?:(?:pure|(?:sha[23]512|shake256)prehash)?(?:sha2|shake)256))[sf]"
TABLE = {
    "pqweak": r"mlkem512|(?:hash)?mldsa44|hashslhdsa(?:sha2|shake)128[sf]|slhdsa(?:parameters)?(?:pure|" + _PREHASH + r")?(?:sha2|shake)128[sf]?|"
              r"slhdsa128[sf]|slhdsa(?:parameters)?" + _WEAKHASH + r"(?:sha2|shake)(?:192|256)[sf]|slhdsa(?:parameters)?(?:sha2384|sha3384)prehash(?:sha2|shake)256[sf]|kyber512|dilithium2|falcon(?:padded)?512|fndsa(?:padded)?512",
    "pq": r"mlkem(?:768|1024)|mldsa(?:65|87)|" + _SLH + r"|"
          r"kyber(?:768|1024)|dilithium[35]|falcon(?:padded)?1024|fndsa(?:padded)?1024|sntrup761|xmss(?:mt)?|lms|hss|haetae[35]|"
          r"aimer(?:192|256)?[sf]?|smaugt[35]?|ntruplus\d*",
    "pqfam": r"mlkem|mldsa|slhdsa(?:parameters)?(?:pure|sha2|shake)?|hashmldsa|hashslhdsa|kyber|dilithium|falcon|fndsa|sphincs(?:plus)?|"
             r"haetae2?|aimer128[sf]?|smaugt1?|hqc[135]?|bikel?[135]?|e?frodokem\d*|classicmceliece|mceliece|mayo[1235]?|faest|"
             r"ntru(?:hps|hrss)?|crossrsdpg?|snova|sqisign|sdith3?|mqom3?|qruov|uov",
    "sig": r"rsa(?:ssa|es)?|rsa1_?5|rsae|dsa|dss|ecdsa|eddsa|ed25519(?:ctx|ph)?|ed448(?:ph)?|es256k?|es384|es512|rs1|[rp]s(?:256|384|512)|"
           r"(?:ec)?kcdsa|elgamal|sm2(?:sig)?|(?:ec)?gostr?3410(?:2012)?(?:(?:256|512)[abcd]?)?|ecnr|(?:ec)?(?:ddsa|detdsa)|detecdsa|"
           r"eckaeg|etsikem|dstu4145(?:le)?|sm9|(?:dh|x|ec)?ies|eccsi|isoibs[12]|isochineseibs|bignwithhbelt|bignwithbash(?:384|512)",
    "half": r"x25519|x448|xdh|ecdhe?|ecdhc?u?|eccdhu?|x(?:25519|448)u|curve25519|curve448|ecmqv|mqv|"
            r"ffdhe(?:2048|3072|4096|6144|8192)",  # RFC 7919 groups: OpenSSL 3.5 offers two of them by default beside X25519MLKEM768 and X25519
    "dh": r"dhe?|edh|ecdhe?anon|dhu|dhx|diffiehellman|ffdhe?|ffmqv|x3dh|dhkeyagreement|dhpublicnumber|dhkem|"
          r"gss(?:gex|group\d+|nistp\d+|curve25519|curve448)|hpke[0-7](?:ke)?",
    "curve": r"secp\d{3}[rk][123]|sect\d{3}[rk][12]|prime\d{3}v[123]|brainpoolp\d{3}[rt]1(?:tls13)?|nistp\d{3}|nist[bkp]\d{3}|"
             r"p(?:192|224|256|384|521)|c2[pt]nb\d{3}[vwr]\d|gc(?:256|512)[abcd]|curvesm2|bigncurve\d{3}v1",
    "ec": r"ec|ecc|ecpublickey",
    "word": r"with|and|sha|sha1|sha(?:224|256|384|512)|sha2|sha3|shake|shake(?:128|256)|md[245]|ripemd160|sm3|hmac|sha2(?:224|256|384|512)|"
            r"sha3(?:224|256|384|512)|sha512(?:224|256)|id|alg|ssh|x509v3|pkcs1|v15|pss|oaep|encryption|old|legacy|tls(?:13?)?|spki|pgp|sign|"
            r"es|a(?:128|192|256)kw|group|exchange|draft00|openssl|\d{1,5}|public|private|key|keys|only|aes|em|none|raw|[ch]?kdf|mgf1|cbc|"
            r"gcm|ccm|ccm8|chacha20|poly1305|desede|blake2[bs]|whirlpool|ripemd(?:128|256)|kts|kem|kws|kex|sig|enc|gost3411|inp1363(?:format)?|"
            r"2001|2002|psk|anon|null|export|camellia|aria|seed|idea|rc[24]|arcfour|des(?:40)?|ede|ssl|sk|cert|v01|asn1",
}
_PIECE = {k: re.compile(v) for k, v in TABLE.items()}
_ANY = re.compile("|".join(TABLE.values()))
_SEP = re.compile(r"[-_.]")
# In an OpenSSL cipher string !DH and :-DH take the name out
TOKEN = re.compile(r"(?<![A-Za-z0-9}!$])(?<!:-)(?<!\}[-_.])[A-Za-z0-9]+(?:[-_.][A-Za-z0-9]+)*")
TURNED_OFF = re.compile(r"""["']?\s*[:=]\s*["']?(?i:false|no|off|disabled)\b""")  # dh: false
# SSH takes every name of a list that starts with '-' out of its defaults
SSH_REMOVES = re.compile(r"(?i)^\s*[a-z]*(?:algorithms|keytypes)\s*[\s=]\s*\"?-")
# /api/v1/dh, mongodb://rs1-0:27017, ./dh, @scope/dh, github.com/x/dh
PATH = re.compile(r"""(?:(?<=[\s"'=(,])|^)(?:(?:[a-z][a-z0-9+.-]*:/)?/|\.\.?/|@[\w.-]+/|(?:[a-z0-9-]+\.)+[a-z]{2,}(?::[0-9]+)?/|localhost:[0-9]+/)[^\s"']*""")
# '${dh:-0}', '%(dh)s', '{dh}' and '{dh:02d}' insert a variable. {dh: 2048} is YAML.
VARIABLE = re.compile(r"\$\{[A-Za-z0-9_.]+(?:[:}\[]|[-+?=#%/])|%\([A-Za-z0-9_.]+\)|\{[A-Za-z0-9_.]+(?:![rsa])?(?::[^\s{}]+)?\}")
PLAIN_WORD = re.compile(r"[A-Za-z][a-z]+")
ESCAPE = re.compile(r"\\[abfnrtv0]")
# %dh is a number and an h. The mark that replaces a specifier keeps '%s-DH' one unread name instead of a new name DH.
FORMAT = re.compile(r"%[-+#0 ]*(?:[1-9][0-9]*|\*)?(?:\.[0-9*]+)?(?:hh|h|ll|l|z|j|t|L)?[diouxXeEfFgGaAcspqvTtUbw]")
BASE64 = re.compile(r"sha(?:1|256|384|512)-[A-Za-z0-9+/]{27,}={0,2}|[A-Za-z0-9+/]{22,}={1,2}|[A-Za-z0-9+/]{60,}")
DENY_LIST = re.compile(r"jdk\.(?:tls|certpath|jar)\.disabledAlgorithms")
LOWER_WORDS = ("ies", "rs1", "sm2", "sm9", "dhu")  # word endings, a RISC-V register, CSS sizes. IES, RS1, SM2 and SM9 are read.
MAX_NAME = 80
LONG_NUMBER = re.compile(r"[0-9]{9}")
COMPOSITE_SIG = re.compile(r"rsa(?:ssa|es)?|ecdsa|eddsa|ed25519(?:ph)?|ed448(?:ph)?")


@functools.lru_cache(maxsize=1 << 17)
def kinds(name):
    """The kinds in one name, or {'unread'} when a part of it is not in the table."""
    parts = _SEP.split(name.lower())
    s = "".join(parts)
    if len(s) > MAX_NAME or len(name) <= 3 and name not in (name.upper(), name.lower()) or s == "dss" or LONG_NUMBER.search(name):  # PCI DSS. ssh-dss is read.
        return frozenset({"unread"})
    dead, joints = set(), {sum(map(len, parts[:n])) for n in range(1, len(parts))}
    ends, cased = joints | {0, len(s)}, _SEP.sub("", name)

    def whole(i, j):
        """Not d.h read as dh, and not rs1-0, Oldies or SKIES read as RS1 and IES."""
        if s[i:j] in LOWER_WORDS and (cased[i:j].upper() != cased[i:j] or s[i:j] == "ies" and not {i, j} <= ends):
            return False
        return j - i > 3 or joints.isdisjoint(range(i + 1, j))

    def rest(i):
        if i == len(s):
            return ()
        if i in dead or not _ANY.match(s, i):
            return None
        found = ((j, k) for j in range(len(s), i, -1) for k, rx in _PIECE.items() if rx.fullmatch(s, i, j) and (k == "word" or whole(i, j)))
        for j, k in found:
            tail = rest(j)
            if tail is not None:
                return ((k, s[i:j]),) + tail
        dead.add(i)
        return None

    got = rest(0)
    if got is None:
        return frozenset({"unread"})
    pieces, got = got, frozenset(k for k, _ in got) - {"word"}
    if not got & {"pq", "pqfam"} or got & {"pqweak", "dh"} or not got & {"sig", "half"}:
        return got
    # X25519MLKEM768 or MLDSA65-ECDSA-P256: the hybrid and composite rules decide on these. They know no other pair, so MLDSA65-SM2 blocks.
    known = "mlkem" in s and "sig" not in got or "mldsa" in s and "half" not in got and all(COMPOSITE_SIG.fullmatch(p) for k, p in pieces if k == "sig")
    return frozenset({"composite"}) if known else got


def read(text):
    """[(name, kinds)] of one string or configuration line. [] for a sentence: the other rules decide on prose."""
    text = BASE64.sub(lambda m: " " if all(re.search(x, m[0]) for x in ("[0-9]", "[a-z]", "[A-Z]")) else m[0], ESCAPE.sub(" ", text))
    text = PATH.sub(" ", FORMAT.sub("q0q", VARIABLE.sub("q0q", text)))
    got = [(m[0], kinds(m[0])) for m in TOKEN.finditer(text) if not TURNED_OFF.match(text, m.end())]
    if sum(1 for n, k in got if "unread" in k and PLAIN_WORD.fullmatch(n)) >= 3:
        return []
    return got


# The file kinds scan/cbom-scan.sh greps (CODE, CFG, NOLOCK there; tests/test_names.py compares the lists) and .kts, which pqlite/scan.py reads
CODE = frozenset("java kt kts scala groovy py js mjs cjs ts jsx tsx go rb php cs c h cc cpp rs swift".split())
CFG = frozenset("yml yaml properties toml ini env tf tfvars xml json conf cfg cnf sh bash".split())
# The files scan_ssh of cbom-scan.sh reads, without the manual pages (sshd_config.5)
SSH_FILE = re.compile(r"(?:^|/)(?:sshd_config(?!\.[0-9])[^/]*|ssh_config|sshd?_config\.d/[^/]+|\.ssh/config)$")
NOLOCK = re.compile(r"(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|.*\.min\.js|.*\.lock)")
C_LIKE = frozenset("jsx tsx cs c h cc cpp rs swift php tf tfvars".split())  # kinds with C comments that the language tokenizer does not read
HASH_TOO = (".php", ".tf", ".tfvars")  # '#' starts a comment there as well
C_START = re.compile(r"""/\*|(?:^|(?<=[\s;]))//[^\n]*|["'`]""", re.M)  # what can start a comment, or a string that holds the marks of one
RUST_START = re.compile(r'/\*|(?:^|(?<=[\s;]))//[^\n]*|"', re.M)
XML_START = re.compile(r"<!--")
CLOSE = {"/*": "*/", "<!--": "-->"}
ON_ONE_LINE = {q: re.compile(rf"{q}(?:\\.|[^{q}\\\n])*{q}", re.S) for q in "\"'"} | {"`": re.compile(r"`[^`\n]*`")}
DIGITS = re.compile(r"(?<=[0-9])'(?=[0-9])")  # 1'000 in C++
STRING = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`[^`]*`')
# A module path is not a use: '@noble/curves/ed25519' exports X25519 too. The import rules of pqlite/rules.py decide.
MODULE = re.compile(r"""\b(?:from\s*|import(?:\s*\(\s*|\s*)|require\s*\(\s*)(?:"[^"]*"|'[^']*')""")
SHELL = re.compile(r"(?:\.(?:sh|bash)|/Makefile|/Dockerfile[^/]*)$|^(?:Makefile|Dockerfile[^/]*)$")
ASSIGNED = re.compile(r"(?:^|(?<=[\s;]))[A-Za-z_][A-Za-z0-9_]*(?:[+?]?=|\s*[:+?]=|\s+=(?=\s))")  # dh=$(date +%H), DH := 100
QUOTED = re.compile(r'"(?:\\.|[^"\\])*"|\'[^\']*\'')
KEY = re.compile(r"</?[A-Za-z][\w.:-]*|(?:^|(?<=[\s,{]))[A-Za-z][a-z]+(?:[A-Z][a-z]*)*(?=\s*=)")
INI_COMMENT = re.compile(r"^\s*;.*")
PROPERTIES_COMMENT = re.compile(r"^\s*!.*")
DEBHELPER = re.compile(r"^\s*dh\s+(?:\$@|--)")


def file_kind(path):
    """'code', 'config' or None (a file cbom-scan.sh does not grep either)."""
    name = path.rsplit("/", 1)[-1]
    ext = name.rsplit(".", 1)[-1] if "." in name else ""
    if NOLOCK.fullmatch(name):
        return None
    if ext in CODE:
        return "code"
    return "config" if ext in CFG or name.startswith((".env", "Dockerfile")) or name == "Makefile" or SSH_FILE.search(path) else None


def uncommented(path, text):
    """The text of a file with its comments blanked and its lines kept, or None for a file that is read line by line."""
    ext = path.rsplit(".", 1)[-1]
    rx = XML_START if ext == "xml" else RUST_START if ext == "rs" else C_START if ext in C_LIKE or ext == "json" else None
    if rx is None:
        return None
    out, pos, done, skip = [], 0, 0, {}  # skip: up to where a mark has no end, which keeps the time linear
    while m := rx.search(text, pos):
        mark, pos = m[0], m.end()
        if mark in ON_ONE_LINE:
            s = m.start() >= skip.get(mark, 0) and ON_ONE_LINE[mark].match(text, m.start())
            if s:
                pos = s.end()
            elif m.start() >= skip.get(mark, 0):
                skip[mark] = text.find("\n", pos) % (len(text) + 1)
            continue
        if mark in CLOSE:
            at = -1 if mark in skip else text.find(CLOSE[mark], pos)
            if at < 0:
                skip[mark] = len(text)
                continue
            pos = at + len(CLOSE[mark])
        out += [text[done:m.start()], re.sub(r"[^\n]", " ", text[m.start():pos])]
        done = pos
    return "".join(out) + text[done:]


def strings(code, quotes="\"'`", rx=STRING):
    """The matches of the strings of a line. A quote without an end is skipped, and so is every later one of its kind: that keeps the time linear."""
    pos, found = 0, []
    while quotes and (m := re.compile(f"[{quotes}]").search(code, pos)):
        s = rx.match(code, m.start())
        if s:
            found.append(s)
        else:
            quotes = quotes.replace(m[0], "")
        pos = (s or m).end()
    return found


def texts(path, code):
    """The parts of a line (comments already removed) that can hold a name: every string of a code line, all of a configuration line.
    ponytail: a string over several lines is read as code, so names in it are left to the other rules."""
    if DENY_LIST.search(code):
        return []
    if file_kind(path) == "config":
        code = INI_COMMENT.sub("", code) if path.endswith((".ini", ".cfg", ".cnf")) else code
        code = PROPERTIES_COMMENT.sub("", code) if path.endswith(".properties") else code
        if SSH_REMOVES.match(code):
            return []
        if SSH_FILE.search(path):  # scan_ssh decides on these files, except that it lets any fallback stand beside a hybrid
            return [n for n, k in read(code) if "dh" in k]
        if SHELL.search(path):
            code = ASSIGNED.sub(" ", DEBHELPER.sub(" ", code))
        # Each quoted value by itself, or the keys of a one-line JSON or XML element make it a sentence
        quoted = strings(code, "\"'", QUOTED)
        ends = [0] + [m.end() for m in quoted]
        rest = '""'.join(code[a:b] for a, b in zip(ends, [m.start() for m in quoted] + [len(code)]))
        return [m[0][1:-1] for m in quoted if not TURNED_OFF.match(code, m.end() - 1)] + [KEY.sub(" ", rest)]
    code = MODULE.sub(" ", DIGITS.sub("", code))
    return [m[0][1:-1] for m in strings(code, '"' if path.endswith(".rs") else "\"'`")]  # ' starts a lifetime in Rust


KEM = re.compile(r"(?i)ml[-_.]?kem|kyber|sntrup|ntru|smaug|hqc|bike|frodo|mceliece")
ML_KEM = re.compile(r"(?i)ml[-_.]?kem")


def finding(parts, kex=False):
    """What a line's names add: (names, 'weak'|'classical', key exchange?, alone?) or None. alone: a hybrid rule must not allow the line.
    kex: only names of a key exchange. The hybrid rules decide on a line whose only classical names can be a half."""
    got = [x for p in parts for x in read(p)]
    if sum(1 for n, k in got if "unread" in k and len(n) == 2) >= 3:  # DH in a list of two-letter codes (countries, x86 registers)
        got = [(n, k) for n, k in got if n.lower() != "dh"]
    dh = [n for n, k in got if "dh" in k]
    half = [n for n, k in got if "half" in k]
    sig = [n for n, k in got if "sig" in k]
    weak = [n for n, k in got if "pqweak" in k]
    weak_kem = [n for n in weak if KEM.search(n)]
    if kex and (dh or half or weak_kem):
        sig, weak = [], weak_kem
    if (dh or sig or weak) and not kex and any(ML_KEM.search(n) for n, _ in got):
        half = []  # the line blocks for the other names
    names = list(dict.fromkeys(weak + dh + sig + half))
    if not names:
        return None
    return names, "weak" if weak else "classical", bool(dh or half or weak_kem), bool(dh or sig or weak)
