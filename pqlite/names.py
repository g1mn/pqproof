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
_PREHASH = r"(?:sha2(?:224|256|384|512(?:224|256)?)|sha3(?:224|256|384|512)|shake256)prehash"
TABLE = {
    "pqweak": r"mlkem512|(?:hash)?mldsa44|hashslhdsa(?:sha2|shake)128[sf]|slhdsa(?:parameters)?(?:pure|" + _PREHASH + r")?(?:sha2|shake)128[sf]?|"
              r"slhdsa128[sf]|slhdsa(?:parameters)?shake128prehash(?:sha2|shake)(?:128|192|256)[sf]?|kyber512|dilithium2|falcon(?:padded)?512|fndsa(?:padded)?512",
    "pq": r"mlkem(?:768|1024)|mldsa(?:65|87)|slhdsa(?:parameters)?(?:pure|" + _PREHASH + r")?(?:sha2|shake)(?:192|256)[sf]|"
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
PATH = re.compile(r"""(?:(?<=[\s"'=(,])|^)(?:[a-z][a-z0-9+.-]*:/)?/[^\s"']*""")  # /api/v1/dh, mongodb://rs1-0:27017
PLAIN_WORD = re.compile(r"[A-Za-z][a-z]+")
ESCAPE = re.compile(r"\\[abfnrtv0]")
# %dh is a number and an h. The mark that replaces a specifier keeps '%s-DH' one unread name instead of a new name DH.
FORMAT = re.compile(r"%[-+#0 ]*(?:[1-9][0-9]*|\*)?(?:\.[0-9*]+)?(?:hh|h|ll|l|z|j|t|L)?[diouxXeEfFgGaAcspqvTtUbw]")
BASE64 = re.compile(r"[A-Za-z0-9+/]{60,}={0,2}")
DENY_LIST = re.compile(r"disabledAlgorithms")  # jdk.tls.disabledAlgorithms, jdk.certpath.disabledAlgorithms
LOWER_WORDS = ("ies", "rs1", "sm2")  # a word ending, a RISC-V register and terminfo capability, a CSS size. IES, RS1 and SM2 are read.
MAX_NAME = 80


@functools.lru_cache(maxsize=1 << 17)
def kinds(name):
    """The kinds in one name, or {'unread'} when a part of it is not in the table."""
    parts = _SEP.split(name.lower())
    s = "".join(parts)
    if len(s) > MAX_NAME or len(name) <= 3 and name not in (name.upper(), name.lower()) or s == "dss":  # PCI DSS. ssh-dss is read.
        return frozenset({"unread"})
    dead, joints = set(), {sum(map(len, parts[:n])) for n in range(1, len(parts))}

    def whole(i, j):
        """Not d.h read as dh, and not rs1-0 or oldies read as RS1 and IES."""
        return j - i > 3 or joints.isdisjoint(range(i + 1, j)) and not (s[i:j] in LOWER_WORDS and name.islower())

    def rest(i):
        if i == len(s):
            return ()
        if i in dead or not _ANY.match(s, i):
            return None
        found = ((j, k) for j in range(len(s), i, -1) for k, rx in _PIECE.items() if rx.fullmatch(s, i, j) and (k == "word" or whole(i, j)))
        for j, k in found:
            tail = rest(j)
            if tail is not None:
                return (k,) + tail
        dead.add(i)
        return None

    got = rest(0)
    if got is None:
        return frozenset({"unread"})
    got = frozenset(got) - {"word"}
    # X25519MLKEM768 or MLDSA65-ECDSA-P256: the hybrid and composite rules decide on these. Neither has a part below category 3 or plain DH.
    return frozenset({"composite"}) if got & {"pq", "pqfam"} and got & {"sig", "half"} and not got & {"pqweak", "dh"} else got


def read(text):
    """[(name, kinds)] of one string or configuration line. [] for a sentence: the other rules decide on prose."""
    if SSH_REMOVES.match(text):
        return []
    text = PATH.sub(" ", FORMAT.sub("q0q", ESCAPE.sub(" ", text)))
    text = BASE64.sub(lambda m: " " if all(re.search(x, m[0]) for x in ("[0-9]", "[a-z]", "[A-Z]")) else m[0], text)
    got = [(m[0], kinds(m[0])) for m in TOKEN.finditer(text)
           if not (text[m.start() - 1:m.start()] == "{" and text[m.end():m.end() + 1] == "}" or TURNED_OFF.match(text, m.end()))]
    if sum(1 for n, k in got if "unread" in k and PLAIN_WORD.fullmatch(n)) >= 3:
        return []
    return got


# The file kinds scan/cbom-scan.sh greps (CODE, CFG, NOLOCK there; tests/test_names.py compares the lists) and .kts, which pqlite/scan.py reads
CODE = frozenset("java kt kts scala groovy py js mjs cjs ts jsx tsx go rb php cs c h cc cpp rs swift".split())
CFG = frozenset("yml yaml properties toml ini env tf tfvars xml json conf cfg cnf sh bash".split())
NOLOCK = re.compile(r"(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|.*\.min\.js|.*\.lock)")
C_LIKE = frozenset("jsx tsx cs c h cc cpp rs swift".split())  # code kinds the language tokenizer does not read and '#' is no comment in
_TICK = r"|'(?:\\.|[^'\\\n])*'|`[^`\n]*`"
_C_COMMENT = r'(/\*.*?\*/|(?:^|(?<=[\s;]))//[^\n]*)|"(?:\\.|[^"\\\n])*"'
C_COMMENT = re.compile(_C_COMMENT + _TICK, re.S | re.M)
RUST_COMMENT = re.compile(_C_COMMENT, re.S | re.M)
XML_COMMENT = re.compile(r"(<!--.*?-->)", re.S)
DIGITS = re.compile(r"(?<=[0-9])'(?=[0-9])")  # 1'000 in C++
STRING = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`[^`]*`')
# A module path is not a use: '@noble/curves/ed25519' exports X25519 too. The import rules of pqlite/rules.py decide.
MODULE = re.compile(r"""\b(?:from\s*|import(?:\s*\(\s*|\s*)|require\s*\(\s*)(?:"[^"]*"|'[^']*')""")
SHELL = re.compile(r"(?:\.(?:sh|bash)|/Makefile|/Dockerfile[^/]*)$|^(?:Makefile|Dockerfile[^/]*)$")
ASSIGNED = re.compile(r"(?:^|(?<=[\s;]))[A-Za-z_][A-Za-z0-9_]*=")  # dh=$(date +%H)
QUOTED = re.compile(r'"(?:\\.|[^"\\])*"|\'[^\']*\'')
KEY = re.compile(r"</?[A-Za-z][\w.:-]*|(?:^|(?<=[\s,{]))[A-Za-z][a-z]+(?:[A-Z][a-z]*)*(?=\s*=)")
INI_COMMENT = re.compile(r"^\s*;.*")
RUST_STRING = re.compile(r'"(?:\\.|[^"\\])*"')  # ' starts a lifetime there


def file_kind(path):
    """'code', 'config' or None (a file cbom-scan.sh does not grep either)."""
    name = path.rsplit("/", 1)[-1]
    ext = name.rsplit(".", 1)[-1] if "." in name else ""
    if NOLOCK.fullmatch(name):
        return None
    if ext in CODE:
        return "code"
    return "config" if ext in CFG or name.startswith((".env", "Dockerfile")) or name == "Makefile" else None


def uncommented(path, text):
    """The text of a file with its comments blanked and its lines kept, or None for a file that is read line by line."""
    ext = path.rsplit(".", 1)[-1]
    rx = XML_COMMENT if ext == "xml" else RUST_COMMENT if ext == "rs" else C_COMMENT if ext in C_LIKE or ext == "json" else None
    return rx and rx.sub(lambda m: re.sub(r"[^\n]", " ", m[0]) if m[1] else m[0], text)


def texts(path, code):
    """The parts of a line (comments already removed) that can hold a name: every string of a code line, all of a configuration line.
    ponytail: a string over several lines is read as code, so names in it are left to the other rules."""
    if DENY_LIST.search(code):
        return []
    if file_kind(path) == "config":
        code = INI_COMMENT.sub("", code) if path.endswith(".ini") else code
        if SHELL.search(path):
            code = ASSIGNED.sub(" ", code)
        # Each quoted value by itself, or the keys of a one-line JSON or XML element make it a sentence
        return [m[0][1:-1] for m in QUOTED.finditer(code) if not TURNED_OFF.match(code, m.end() - 1)] + [KEY.sub(" ", QUOTED.sub('""', code))]
    code = MODULE.sub(" ", DIGITS.sub("", code))
    return [m[0][1:-1] for m in (RUST_STRING if path.endswith(".rs") else STRING).finditer(code)]


KEM = re.compile(r"(?i)ml[-_.]?kem|kyber|sntrup|ntru|smaug|hqc|bike|frodo|mceliece")


def finding(parts, kex=False):
    """What a line's names add: (names, 'weak'|'classical', key exchange?, alone?) or None. alone: a hybrid rule must not allow the line.
    kex: only names of a key exchange. A half name beside a post-quantum KEM is left to the hybrid rules."""
    got = [x for p in parts for x in read(p)]
    if sum(1 for n, k in got if "unread" in k and len(n) == 2) >= 3:  # DH in a list of two-letter codes (countries, x86 registers)
        got = [(n, k) for n, k in got if n.lower() != "dh"]
    dh = [n for n, k in got if "dh" in k]
    beside_kem = any(k & {"pq", "pqweak", "pqfam", "composite"} and KEM.search(n) for n, k in got)
    half = [n for n, k in got if "half" in k and not beside_kem]
    sig = [n for n, k in got if "sig" in k]
    weak = [n for n, k in got if "pqweak" in k]
    weak_kem = [n for n in weak if KEM.search(n)]
    if kex and (dh or half or weak_kem):
        sig, weak = [], weak_kem
    names = list(dict.fromkeys(weak + dh + sig + half))
    if not names:
        return None
    return names, "weak" if weak else "classical", bool(dh or half or weak_kem), bool(dh or sig or weak)


# The only place that lifts a block of the other rules: complete post-quantum names they read as DSA.
RELEASED = re.compile(r"(?i)ml_dsa_(?:65|87)|slh[-_]?dsa(?:parameters)?[-_.]?(?:pure[-_]?|(?:sha2[-_]?(?:224|256|384|512(?:[-_/]?(?:224|256))?)|"
                      r"sha3[-_]?(?:224|256|384|512)|shake[-_]?256)[-_]?prehash[-_.]?)?(?:sha2|shake)[-_]?(?:192|256)[sf]")
KEY_SIZE = re.compile(r"(?i)^(ml_dsa_(?:65|87))-[0-9]{3,5}$")  # cbom-scan.sh refine adds a size it finds on the next lines
CLASSICAL_KINDS = {"sig", "dh", "half", "curve", "ec"}
CLASSICAL_HINT = re.compile(r"(?i)rsa|dsa|dss|dh|diffie|ecd|ecies|25519|448|gamal|secp|mqv|gost|sm2|(?<![a-z])ec(?![a-z])|(?<![a-z])p-?(?:256|384|521)")


VALUE = re.compile(r"""[\s{\[-]*(?:["']?[A-Za-z][\w.-]*["']?\s*[:=])?(.*)""")


def released(alg, code, plain=False):
    """Is a row for alg (names joined with commas) blocked only because of a RELEASED name? The reading as DSA also blocked whatever else
    stood on the line, known to a rule or not, so only a line with nothing else is lifted: every string holds post-quantum names alone and
    there is one call at most. plain: a configuration line, `key: value`, where the whole value holds them."""
    parts = [KEY_SIZE.sub(r"\1", x.strip()) for x in alg.split(",")]
    if not any(RELEASED.fullmatch(x) for x in parts) or not all(RELEASED.fullmatch(x) or kinds(x) == {"pq"} for x in parts):
        return False

    def rest(text, *ok):
        return TOKEN.sub(lambda m: " " if RELEASED.fullmatch(m[0]) or kinds(m[0]) in ({"pq"}, *ok) else m[0], text)
    if any(re.search(r"\w", rest(x)) for x in ([VALUE.match(code)[1]] if plain else [m[0][1:-1] for m in STRING.finditer(code)])):
        return False
    bare = STRING.sub('""', code)
    if not plain and (bare.count("(") > 1 or ";" in bare.rstrip("; \t\r\n}") or re.search("[\"'`]", bare.replace('""', ""))):
        return False
    left = rest(code, {"pqfam"})
    return not CLASSICAL_HINT.search(left) and not any(kinds(m[0]) & CLASSICAL_KINDS for m in TOKEN.finditer(left))
