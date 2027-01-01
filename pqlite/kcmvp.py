"""Compare CBOM names with the KCMVP tables printed in the NIS key management guideline (draft, 2026-12, tables 1 to 8).
Display only: no verdict reads it. The names come from that document alone, so a name it does not print is 'not in the tables',
which is not the same as 'not validated'. Whether a cryptographic module holds a KCMVP certificate cannot be seen from code."""
import re

from .rules import cbom_flags

LISTED, CANDIDATE, CHECK, ABSENT = "표에 있음", "후보군", "확인 필요", "표에 없음"
EN = {LISTED: "in the tables", CANDIDATE: "PQC candidate", CHECK: "needs a look", ABSENT: "not in the tables"}
ORDER = (ABSENT, CHECK, CANDIDATE, LISTED)
SKIP_USE = re.compile(r"라이브러리|toolchain|provider|base-image|프로토콜|파일|TLS 엔드포인트")
SKIP_ALG = re.compile(r"go [0-9.]+ \(go\.mod\)|/\S*")

_F = re.IGNORECASE
_B, _E = r"(?<![a-z0-9])", r"(?![a-z0-9])"


def _rx(s):
    return re.compile(s, _F)


CURVE_OK = _rx(rf"secp?-?(?:224|256)r1|prime256v1|{_B}(?:nist|curve)?p[-_]?(?:224|256)(?![0-9k])|sect(?:233|283)[rk]1|{_B}[bk]-(?:233|283){_E}|{_B}es256{_E}")
EC = _rx(rf"ecdsa|ecdh|kcdsa|elliptic|{_B}ecc?{_E}|{_B}ec_")
RSA = _rx(rf"(?<!ive)rsa|{_B}(?:rs|ps)256{_E}")
RSA_SIZE = _rx(r"rsa(?:(?:(?!kem|ml|dsa|dh)[^0-9,:/+]){0,40}(?<![a-z]))?([0-9]{4,5})(?![0-9])"
               r"|rsa(?:(?!kem|ml|dsa|dh)[^,:+]){0,40}?-([0-9]{4,5})(?![0-9])|(?<!jwt )rsa[-_ ]?(512|768)(?![0-9])")
RULES = (
    (_rx(r"secp?-?(?!(?:224|256)r1)[0-9]{3}|brainpool|prime(?:192|239)|sect(?!(?:233|283)[rk]1)[0-9]+|c2[pt]nb|(?<![a-z0-9])sm2(?![0-9a-z])|"
         rf"{_B}(?:nist|curve)?p[-_]?(?:192|384|521)(?![0-9])|{_B}(?:es256k|es384|es512|ecdsa-(?:384|521)){_E}"), ABSENT, "곡선이 표 6·7에 없다"),
    (_rx(r"x25519|x448|curve25519|curve448|ed25519|ed448|eddsa|sr25519|crypto_(?:box|scalarmult|sign|kx)|tweetnacl"), ABSENT, "표 6·7에 없는 알고리즘"),
    (_rx(r"(?<![a-z0-9-])(?<!ml_)(?<!slh_)(?<!fn_)(?<!ec_)(?<!kc_)dsa(?![a-z0-9])|ssh-dss|with-?dsa|elgamal"), ABSENT, "DSA·ElGamal은 표에 없다"),
    (_rx(r"fn[-_]?dsa|falcon|sntrup|kyber|dilithium|sphincs|hqc|mceliece|frodo|xmss|" + rf"{_B}(?:lms|hss)(?![a-z])"), ABSENT, "후보군에 없는 양자내성암호"),
    (_rx(rf"(?:{_B}|triple|3)des3?{_E}|desede|tdes|tdea|camellia|salsa20|{_B}(?:sm4|rc5){_E}|des-(?:ede|cbc)|{_B}a?rc[24]{_E}|arcfour|blowfish|chacha|{_B}(?:cast5|idea){_E}"), ABSENT, "표 2에 없는 암호"),
    (_rx(rf"md[245](?![0-9])|{_B}sm3{_E}|whirlpool|sha[-_]?1(?![0-9])|(?:^|[-_])sha(?=$|[:,\s])|{_B}ssh-rsa{_E}|ripemd|blake"), ABSENT, "표 1에 없는 해시"),
    (_rx(rf"{_B}(?:rs|ps)(?:384|512){_E}|sha-?(?:384|512)with-?(?:rsa|ecdsa)|ecdsa-with-sha-?(?:384|512)|rsa-sha2?-?(?:384|512)|jwt rsa(?:384|512)|rsa_(?:pkcs1|pss_[a-z]{{1,8}})_sha(?:384|512)"), ABSENT, "이 해시와의 조합은 표 6에 없다"),
    (_rx(r"sha-?512[/_-](?:224|256)(?![0-9])"), ABSENT, "SHA-512/224와 SHA-512/256은 표 1에 없다"),
    (_rx(r"hight[-_ ]{0,2}gmac|gmac[-_ (]{0,2}hight"), ABSENT, "HIGHT 기반 GMAC은 표 3에 없다"),
    (_rx(rf"(?:{_B}dhe?|ffdhe|diffie[-_ ]?hellman)[-_ ]?(?!(?:2048|3072)(?![0-9]))[0-9]{{3,5}}"), ABSENT, "DH 키 길이가 표 7에 없다"),
    (_rx(r"umac|poly1305"), ABSENT, "표 3에 없는 메시지 인증 코드"),
    (_rx(r"hkdf|scrypt|bcrypt|argon2|dual[-_]?ec"), ABSENT, "표 4·8에 없는 알고리즘"),
    (_rx(r"ml[-_]?kem|smaug|ntru\+|ntru_?plus|ml[-_]?dsa|slh[-_]?dsa|haetae|aimer"), CANDIDATE, "2026년 9월 발표된 양자내성암호 후보군이고 아직 검증대상이 아니다"),
    (_rx(rf"(?<!rs)aes|{_B}(?:aria|lea|seed|hight)(?![a-z])"), LISTED, "표 2의 블록암호(운영모드는 따로 확인)"),
    (_rx(rf"{_B}hs(?:256|384|512){_E}|hmac[-_]?sha-?(?:2|3|256|384|512)|[cg]mac"), LISTED, "표 3의 메시지 인증 코드"),
    (_rx(r"kbkdf|pbkdf"), LISTED, "표 4의 키 유도 함수"),
    (_rx(r"(?:ctr|hash|hmac)[-_]?drbg"), LISTED, "표 8의 난수발생기"),
    (_rx(r"sha-?(?:(?:2|3|224|256|384)(?![0-9])|512(?![0-9]|[/_-](?:224|256)(?![0-9])))|" + rf"{_B}lsh(?![a-z])"), LISTED, "표 1의 해시"),
)


def judge(alg):
    """(label, reason) for one algorithm cell. Several names in one cell: the label furthest from the tables wins and every reason is kept."""
    a = re.sub(r"![^:,\s]+|\([^()/]*/[^()]*\)", "", alg or "")  # an OpenSSL cipher string names what it excludes with '!'; a file path in brackets is no name
    hits = [(label, why) for rx, label, why in RULES if rx.search(a)]
    if RSA.search(a):
        sizes = [m[1] or m[2] or m[3] for m in RSA_SIZE.finditer(a)]
        hits += [(LISTED, "표 5·6의 RSA 길이(패딩과 해시는 따로 확인)") if n in ("2048", "3072") else
                 (ABSENT, f"RSA {n}비트는 표 5·6에 없다") for n in sizes] or [(CHECK, "RSA 키 길이를 이 줄에서 알 수 없다(표에는 2048·3072)")]
    if CURVE_OK.search(a):
        hits.append((LISTED, "표 6·7의 곡선(해시는 따로 확인)"))
    elif EC.search(a) and not RULES[0][0].search(a) and not RULES[1][0].search(a):
        hits.append((CHECK, "곡선이나 키 길이를 이 줄에서 알 수 없다"))
    if re.search(rf"{_B}dhe?{_E}|diffie|ffdhe", a, _F):
        hits.append((CHECK, "DH는 표 7의 공개 키·개인 키 길이와 맞는지 확인한다"))
    if not hits:
        return CHECK, "표와 대조할 알고리즘 이름이 없다"
    label = min((h[0] for h in hits), key=ORDER.index)
    return label, " · ".join(dict.fromkeys(w for _, w in sorted(hits, key=lambda h: ORDER.index(h[0]))))


def table(items):
    """Rows (location, use, algorithm, label, reason), one per location and name; comments and test-only rows are left out."""
    rows = {}
    for it in items:
        alg = (it["alg"] or "").strip()
        if it["status"] == "comment" or it["status"] not in ("block", "review", "allow") and cbom_flags(it.get("note")) or not alg or SKIP_USE.match(it["use"] or "") or SKIP_ALG.fullmatch(alg):
            continue
        rows.setdefault((it["loc"], alg), [it["loc"], it["use"], alg, *judge(alg)])
    return sorted(rows.values(), key=lambda r: (ORDER.index(r[3]), r[0], r[2]))


def tally(rows):
    return {k: sum(1 for r in rows if r[3] == k) for k in ORDER}
