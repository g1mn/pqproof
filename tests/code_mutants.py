#!/usr/bin/env python3
# Rule mutants skip the hash-pinned tests and the verdict golden file: any rule file change fails them, which would hide whether a behaviour test caught it. A row with a sixth field names its own tests (the --verify rows).
"""Plant small code mutations in the rule code and the --verify evidence check, and count the ones the tests miss."""
import argparse
import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COPY = ("prove.sh", "prove.py", "pqlite", "scan", "src", "tests", "tools", "examples", "CHANGELOG.md", "DESIGN.md")
TESTS = ("test_rules", "test_rule_sync", "test_testpaths")
RECEIPT_TESTS = ("test_receipt", "test_evidence_strict", "test_golden")
MUTANTS = [
    ("m01", "scan/residue.sh", "|[Bb][Rr][Aa][Ii][Nn][Pp][Oo][Oo][Ll]|", "|", "G-CURVE 에서 brainpool 대안 삭제"),
    ("m02", "scan/residue.sh", '|ssh-dss|ElGamal|ECIES@@', '|ssh-dss@@', "G-DH-DSA 에서 ElGamal·ECIES 삭제"),
    ("m03", "pqlite/rules.py", "HYB_WINDOW = 12", "HYB_WINDOW = 40", "하이브리드 창 12줄을 40줄로"),
    ("m04", "pqlite/rules.py", "MIN_COMMON = 0.5", "MIN_COMMON = 0.05", "a-input 공통 파일 50% 를 5% 로"),
    ("m05", "pqlite/verify.py", r'SECLEVEL\s*=\s*0\b', r'SECLEVEL\s*=\s*00\b', "보안 수준 0 규칙이 00 만 보게"),
    ("m06", "pqlite/rules.py", r'publicEncrypt\s*\(|', "", "허용 목록 쓰기 경로에서 publicEncrypt 삭제"),
    ("m07", "scan/test-paths.ere", "|/conftest[.]py$", "", "시험 경로에서 conftest.py 삭제"),
    ("m08", "scan/residue.sh", "RES_WRITEOPS='ENCRYPT_MODE|WRAP_MODE|initSign|", "RES_WRITEOPS='ENCRYPT_MODE|WRAP_MODE|",
     "residue 쓰기 연산에서 initSign 삭제"),
    ("m09", "scan/residue.sh", "같은 줄 ML-KEM 이면 하이브리드 허용)@@[Mm][Ll][-_]?[Kk][Ee][Mm]", "같은 줄 ML-KEM 이면 하이브리드 허용)@@",
     "G-X25519 같은 줄 ML-KEM 허용 삭제"),
    ("m10", "scan/residue.sh", 'if (b ~ /\\.sql$/) return "sql"', 'if (b ~ /\\.sqlx$/) return "sql"', "SQL 주석(--)을 코드로"),
    ("m11", "scan/residue.sh", "if ((ISLEG || c ~ ALLOWLINE) && c !~ ALLOWWR && ID[r]", "if (ISLEG && c !~ ALLOWWR && ID[r]", "같은 줄 legacy 허용 삭제"),
    ("m12", "scan/residue.sh", ")(RS|ES|PS)(256|384|512)", ")(RS|ES)(256|384|512)", "G-JWT-ALG 에서 PS 삭제"),
    ("m13", "pqlite/verify.py", '(?:--insecure|-k)', '(?:--insecure)', "curl -k 규칙 삭제"),
    ("m14", "pqlite/verify.py", 'OLD_PROTOCOLS = {"sslv2", "sslv3", "tlsv1", "tlsv1.1"}', 'OLD_PROTOCOLS = {"sslv2", "sslv3", "tlsv1"}',
     "nginx 옛 프로토콜에서 TLSv1.1 삭제"),
    ("m15", "pqlite/verify.py", "GODEBUG_DEFAULT_MIN = 23", "GODEBUG_DEFAULT_MIN = 20", "godebug default 문턱 Go 1.23 을 1.20 으로"),
    ("m16", "pqlite/rules.py", "range(line + 1, line + 4)", "range(line + 1, line + 5)", "허용 목록 쓰기 경로를 아래 4줄까지"),
    ("m17", "pqlite/rules.py", 'LEGACY_FILE = re.compile(r"(?:^|/)Legacy', 'LEGACY_FILE = re.compile(r"Legacy', "Legacy*.java 이름 규칙의 경로 앞 경계 삭제"),
    ("m18", "pqlite/rules.py", '"G-X25519", "G-DH-DSA"]', '"G-X25519"]', "공개키 9계열에서 G-DH-DSA 삭제"),
    ("m19", "src/pqproof/sarif.py", '"G-DH-DSA", "G-WEAK-PQC"}', '"G-DH-DSA"}', "SARIF 가 세는 규칙에서 G-WEAK-PQC 삭제"),
    ("m20", "src/pqproof/deps.py", '"/usr/local/opt/openssl@3/bin/openssl", ', "", "doctor 의 OpenSSL 후보에서 한 곳 삭제"),
    ("m21", "pqlite/verify.py", r'r"\bX509(?:Extended)?TrustManager\b|', r'r"\bX509ExtendedTrustManager\b|', "trust-all 규칙이 X509TrustManager 를 놓치게"),
    ("m22", "scan/residue.sh", "if (ISTEST) { add(r, \"TEST\", FNR, s); continue }", "", "시험 경로 줄을 TEST 로 따로 세지 않게"),
    ("m23", "pqlite/rules.py", "ALLOWLINE.search(code_part(text))", "ALLOWLINE.search(text)", "이름 규칙이 주석의 legacy 도 세게(X01)"),
    ("m24", "scan/residue.sh", " && c !~ ALLOWWR && ID[r]", " && ID[r]", "residue 이름 규칙이 모든 언어 쓰기 연산을 안 보게(X01)"),
    ("m25", "scan/skip-dirs", "main /src/main/\n", "", "운영 소스 표시를 지워 src/main 아래 산출물 이름 폴더도 건너뛰게(X02·X03)"),
    ("m26", "pqlite/rules.py", 'if threat in ("쇼어로 깨짐", CBOM_WEAK_PQC):', 'if threat == "쇼어로 깨짐":', "cbom-scan 의 보안레벨 3 미만 행을 참고로(X07)"),
    ("m27", "pqlite/rules.py", "        if part not in CBOM_FLAGS:\n            break", "        if part not in CBOM_FLAGS:\n            continue",
     "비고 맨 앞이 아닌 '테스트·예제'도 표시로(X06)"),
    ("m28", "pqlite/rules.py", 'if norm == ".." or norm.startswith("../"):', 'if norm == "..":', "상대 경로로 트리 밖을 가리키는 링크를 놓치게(X04)"),
    ("m29", "pqlite/rules.py", "                again += 1\n", "                continue\n", "residue 가 허용한 쓰기 경로 줄을 다시 세지 않게(X01)"),
    ("m30", "pqlite/skipdirs.py", "        if not parent_rel or beside_build:\n            return \"output\"",
     "        if True:\n            return \"output\"", "산출물 이름 폴더를 어디서나 건너뛰게(X02·X03·X09)"),
    ("m31", "pqlite/rules.py", '    if c and c[1] != "44":\n        return COMPOSITE_REASON', "", "복합 서명을 다른 허용 규칙으로 넘기게(X26)"),
    ("m32", "scan/residue.sh", "    if (index(substr(t, 4), d) == 0) INDOC = d\n", "", "여러 줄 독스트링을 첫 줄만 주석으로(X22)"),
    ("m33", "scan/test-paths.ere", "|/tests?[.]py$", "", "시험 경로에서 Django tests.py 삭제(X24)"),
    ("m34", "pqlite/verify.py", "TLS13 = 0x0304", "TLS13 = 0x0303", "TLS 1.2 상한을 약화로 안 보게(X18)"),
    ("m35", "pqlite/rules.py", '    if not re.search(r"\\w", cv):\n        return True', '    if not re.search(r"\\w", cv):\n        return False',
     "cbom 행의 주석·독스트링 판정 끄기(X22)"),
    ("m36", "scan/residue.sh", "ParameterSpec|Curve|[^A-Za-z0-9:]|$)", "ParameterSpec|Curve|[^A-Za-z]|$)", "G-EC 가 EC2·AWS::EC2 를 다시 잡게(X23)"),
    ("m37", "scan/profiles.json", '"kem": ["E-MLKEM1024"],', '"kem": ["E-MLKEM768", "E-MLKEM1024"],', "cnsa2 프로필이 ML-KEM-768 도 세게(X11)"),
    ("m38", "pqlite/rules.py", '(it["tool"] == "cbom-scan" and "일반 패턴" not in it["note"])', '(it["tool"] == "cbom-scan")',
     "EXPECT_FROM=api 가 이름만 맞은 일반 패턴 행도 세게(X30)"),
    ("m39", "pqlite/rules.py", '            status, reason = "review", UNRESOLVED_KEY\n', '            status = "check"\n',
     "열지 못한 키 자료를 다시 '확인'으로(X27)"),
    ("m40", "scan/residue.sh", "|(^|[^A-Za-z0-9])(ed25519|ed448|eddsa|curve25519|ED25519|ED448)@@", "@@",
     "G-EDDSA 가 소문자 ed25519 를 놓치게(X19)"),
    ("m41", "pqlite/skipdirs.py", '                return "output" if beside_build else None', '                return "any"',
     "main 아래 venv 같은 이름 폴더를 늘 건너뛰게"),
    ("m42", "pqlite/skipdirs.py", '            return "any" if not parent_rel or beside_build else "output"', '            return "any"',
     "엉뚱한 곳의 의존성 폴더를 세지 않게"),
    ("m43", "scan/cbom-scan.sh", '      $8 = f n (r == "" ? "" : sep r) }', '      $8 = n ($8 == "" ? "" : sep $8) }',
     "인증서 짝 비고를 시험 표시 앞에 붙이게"),
    ("m44", "pqlite/rules.py", 'elif in_st in ("pass", "review", "na"):', 'elif in_st in ("pass", "review"):',
     "한 트리 점검에서 트리 밖 코드 링크를 미판정으로 안 올리게"),
    ("p01", "scan/cbom-scan.sh", 'odd_names "$1" && grep_ok || exit 2', "grep_ok || exit 2", "cbom-scan 이 이름을 먼저 보지 않음", ("test_odd_names",)),
    ("p02", "scan/residue.sh", 'odd_names "$GIVEN" || exit 2', ":", "residue 가 이름을 먼저 보지 않음", ("test_odd_names",)),
    ("p03", "scan/cbom-scan.sh", '&& pwd -P && echo .)', '&& pwd && echo .)', "cbom-scan 이 링크가 가리키는 폴더 이름을 보지 않음", ("test_odd_names",)),
    ("p04", "scan/residue.sh", '&& pwd -P && echo .)', '&& pwd && echo .)', "residue 가 링크가 가리키는 폴더 이름을 보지 않음", ("test_odd_names",)),
    ("p05", "scan/cbom-scan.sh", "/ {exit 3} {print}'", "/ {next} {print}'", "꼴이 다른 grep 줄을 말없이 버림", ("test_odd_names",)),
    ("p06", "scan/cbom-scan.sh", "''|*[!0-9]*) lost; return 1;;", "''|*[!0-9]*) return 1;;", "숫자가 아닌 줄 번호를 말없이 건너뜀", ("test_odd_names",)),
    ("p07", "scan/cbom-scan.sh", 'win() { isln "$2" || return 0; ', "win() { ", "줄 번호를 보지 않고 산술식에 넣음", ("test_odd_names",)),
    ("p08", "scan/cbom-scan.sh", '  isln "$ln" || continue\n', "", "줄 번호를 보지 않고 sed 에 넣음", ("test_odd_names",)),
    ("p09", "scan/residue.sh", """| R="$ROOT/" awk 'index($0, ENVIRON["R"]) == 1 { $0 = substr($0, length(ENVIRON["R"]) + 1) } { print }' |""", '| sed "s#^$ROOT/##" |',
     "체크아웃 경로를 sed 프로그램에 넣음", ("test_odd_names",)),
    ("p10", "scan/cbom-scan.sh", """R="$ROOT" awk 'substr($0,1,2)=="./" {$0 = ENVIRON["R"] substr($0,2)} {print}'""", """awk -v r="$ROOT" 'substr($0,1,2)=="./" {$0 = r substr($0,2)} {print}'""",
     "체크아웃 경로의 역슬래시를 awk 가 풀어 파일을 못 찾음", ("test_odd_names",)),
    ("p11", "scan/cbom-scan.sh", '"$1" && grep_ok || exit 2', '"$1" || exit 2', "필요한 선택지가 없는 grep 을 그대로 씀", ("test_odd_names",)),
    ("p12", "scan/cbom-scan.sh", '  set -- "${@//[$TAB$NL]/ }"', "  :", "값의 탭이 행의 칸을 밀게", ("test_odd_names",)),
    ("p13", "scan/cbom-scan.sh", "in_root() { case \"$1\" in */../*|*/..) return 1;; ", 'in_root() { case "$1" in ', "'..' 으로 트리 밖을 가리키는 경로를 엶", ("test_odd_names",)),
    ("p14", "scan/cbom-scan.sh", '    in_root "$x" && continue', '    case "$x" in "$ROOT"/*) continue;; esac', "'..' 이 든 인증서 경로를 말없이 건너뜀", ("test_odd_names",)),
    ("p15", "scan/cbom-scan.sh", 'while IFS="$FS" read -r al et n pk sg u; do', "tr '\\034' '\\t' | while IFS=\"$TAB\" read -r al et n pk sg u; do", "이름이 빈 키 저장소 항목의 칸을 밀게", ("test_odd_names",)),
    ("p16", "scan/cbom-scan.sh", 'lost() { : > "$TMP/werr"; kill -USR1 "$$"; }', "lost() { :; }", "잃은 행이 있어도 스캔을 끝난 것으로 셈", ("test_odd_names",)),
    ("p17", "scan/cbom-scan.sh", ' || n ~ /:[0-9]+: /', "", "다른 파일의 행처럼 보이는 이름을 그대로 읽음", ("test_odd_names",)),
    ("p19", "scan/cbom-scan.sh", '"$d/out/c.js"; rmdir "$d/out" "$d"', '"$d/out/c.js"', "임시 폴더에 확인용 폴더를 남김", ("test_odd_names",)),
    ("p18", "prove.py", 'out.decode("utf-8", "replace"), err', 'out.decode("utf-8", "replace").replace("\\r", "\\n"), err', "줄 속 CR 을 줄바꿈으로 읽음", ("test_odd_names",)),
    ("q01", "pqlite/rules.py", '        if in_st != "fail":\n            in_st = "undecided"\n', "", "언어와 다른 줄로 읽히는 파일이 있어도 통과", ("test_time_and_lines",)),
    ("q02", "pqlite/rules.py", 'rb"\\r(?!\\n)"', 'rb"\\r\\r(?!\\n)"', "CR 만 있는 줄 끝을 놓침", ("test_time_and_lines",)),
    ("q03", "pqlite/rules.py", "0[aAdD]|2[27aAfF]|5[cC]", "0[aAdD]", "유니코드 이스케이프로 적은 따옴표와 주석 표시를 놓침", ("test_time_and_lines",)),
    ("q04", "pqlite/rules.py", "[\\xa8\\xa9]", "\\xa8", "U+2029 를 놓침", ("test_time_and_lines",)),
    ("q05", "pqlite/rules.py", 'rb"\\xc2\\x85"', 'rb"\\xc2\\x86"', "C# 의 U+0085 를 놓침", ("test_time_and_lines",)),
    ("q06", "prove.py", "and not scanmod.is_test(r) for w in", "and scanmod.is_test(r) for w in", "제품 코드의 줄 끝을 보지 않음", ("test_time_and_lines",)),
    ("q10", "prove.py", "            _kill_group(p)\n            try:\n                p.communicate(timeout=10)  #", "            p.kill()\n            try:\n                p.communicate(timeout=10)  #", "멈춘 스캐너가 띄운 프로세스를 남김", ("test_time_and_lines",)),
    ("q11", "prove.py", "run_scanner(script, root, env, timeout or 900)", "run_scanner(script, root, env, 900)", "SCAN_TIMEOUT 이 cbom-scan.sh 에 안 걸림", ("test_time_and_lines",)),
    ("q13", "prove.py", "old[sig] = signal.signal(sig, _stopped)", "pass", "CI 취소나 창 닫기 뒤에 스캐너가 남음", ("test_time_and_lines",)),
    ("q14", "pqlite/rules.py", '(r"\\.py$", rb"\\A', '(r"\\.pyx$", rb"\\A', "파이썬 인코딩 선언을 보지 않음", ("test_time_and_lines",)),
    ("q15", "pqlite/rules.py", '[jt]sx|jsonc|vue|svelte|astro|cs|swift|dart|sol|php', '[jt]sx|vue|svelte|astro|cs|swift|dart|sol|php', "주석을 가려 읽는 파일 종류 하나가 줄 끝 목록에서 빠짐", ("test_time_and_lines",)),
    ("q16", "pqlite/rules.py", 'rb"\\0", "NUL', 'rb"\\0\\0\\0", "NUL', "NUL 이나 UTF-16 이 든 소스를 말없이 뺌", ("test_comments",)),
    ("q17", "pqlite/ccomments.py", 'REGEX = {"js", "groovy", "swift"}', 'REGEX = {"groovy", "swift"}', "JS 정규식 속 /* 를 주석 시작으로 읽음", ("test_comments",)),
    ("q18", "pqlite/ccomments.py", 'kind in ("js", "go", "php"), BACKSLASH', 'kind in ("go", "php"), BACKSLASH', "여러 줄 템플릿 문자열 속 /* 를 주석 시작으로 읽음", ("test_comments",)),
    ("q19", "scan/residue.sh", 'MORE = ((FNR " " REL) in NOTCOM) ? NOTCOM[FNR " " REL] : ""', 'MORE = ""', "residue.sh 가 코드 줄 목록을 쓰지 않음", ("test_comments",)),
    ("q20", "pqlite/verify.py", "if keep_positions or both != old:", "if False:", "잘못 읽은 주석이 TLS 약화 검사와 표에서 줄을 숨김", ("test_comments",)),
    ("q21", "pqlite/ccomments.py", "return ([], []) if stack else (comments, strings)", "return comments, strings", "끝나지 않는 문자열이 있는 파일의 주석을 그대로 믿음", ("test_comments",)),
    ("q24", "pqlite/verify.py", "for path, name, why in _weakening(changed, reading):", "for path, name, why in _weakening(changed, None):", "주석 속 설정을 전부터 있던 것으로 세어 약화를 놓침", ("test_comments",)),
    ("q25", "pqlite/verify.py", "for f in _review(changed, reading):", "for f in _review(changed, None):", "주석으로 바꾼 서명 검증을 남아 있는 것으로 셈", ("test_comments",)),
    ("q26", "pqlite/rules.py", 'read = (lambda data: python_not_comments(data, wide)) if rel.endswith(".py") else', 'read = None if rel.endswith(".py") else', "파이썬 문자열 뒤의 코드를 주석으로 셈", ("test_comments",)),
    ("q30", "pqlite/rules.py", 'more = python_code(text, self.wide) if kind == verify.PY else', 'more = text if False else "\\n".join(v) if kind == verify.PY else', "파이썬 문자열 뒤의 코드가 든 행을 설명글로 셈", ("test_comments",)),
    ("q27", "scan/residue.sh", 'ST = judged(r, CODE); if', 'ST = (MORE != "") ? "" : judged(r, CODE); if', "두 읽기 가운데 새 읽기만 봄", ("test_comments",)),
    ("q31", "pqlite/ccomments.py", "if j is None:", "if False:", "나눗셈인지 정규식인지 모르는 빗금 뒤의 주석을 믿음", ("test_comments",)),
    ("q32", "pqlite/ccomments.py", 'if t == "`" and at < jsx and _maybe_text(text, at, strings):', 'if t == "`" and at < jsx and False:', "JSX 글자 속 백틱을 문자열의 시작으로 읽음", ("test_comments",)),
    ("q33", "pqlite/verify.py", 'READINGS = ("simple", None, "language")', 'READINGS = ("simple", None)', "두 트리를 언어대로 읽기만으로는 세지 않음", ("test_comments",)),
    ("q34", "pqlite/verify.py", "if _reads_apart(*texts, p)", "if False", "읽기마다 다른 줄이 새 설정을 가림", ("test_comments",)),
    ("q28", "scan/residue.sh", 'if (!ISTEST && EXP ~ RE[r])', 'if (!ISTEST && (EXP " " MORE) ~ RE[r])', "새로 코드가 된 글자로 필요한 이름을 채움", ("test_comments",)),
    ("q35", "pqlite/scan.py", "if r not in known and r.threat != PQC]", "if r not in known]", "새로 코드가 된 글자의 양자내성 이름을 표에 더함", ("test_comments",)),
    ("q36", "pqlite/scan.py", 'rows = scan_read(root, "simple")', "rows = []", "자바 표를 새 읽기로만 만듦", ("test_comments",)),
    ("q37", "prove.py", "    if rules.hold(checks, checks_was):\n", "    if False:\n", "0.16.0 의 주석 읽기로 멈추던 것을 통과시킴", ("test_comments",)),
    ("q39", "prove.py", 'params.scope, allow_was if side == "fixed" else None))', 'params.scope, allow if side == "fixed" else None))', "옛 읽기에서 쓰인 허용 항목을 안 쓰인 것으로 셈", ("test_comments",)),
    ("q40", "prove.py", 'params.scan_timeout) if more else got\n', 'params.scan_timeout) if False else got\n', "옛 읽기의 줄 수를 새 읽기에서 가져옴", ("test_comments",)),
    ("q41", "prove.py", 'crow, was[side], Lines(root, simple=True)', 'crow, was[side], Lines(root)', "옛 읽기의 표를 새 읽기로 만듦", ("test_comments",)),
    ("q42", "scan/residue.sh", '!= "" && ST != "LEFT") ST = st', '!= "" && ST == "") ST = st', "새 읽기가 막은 줄을 옛 읽기의 허용으로 덮음", ("test_comments",)),
    ("q43", "prove.py", ' and not d.startswith("symlink:")], wide)', '], wide)', "코드 줄 목록이 링크 밖의 파일을 읽음", ("test_comments",)),
    ("q44", "pqlite/rules.py", "if os.path.isfile(full) and not os.path.islink(full):\n                with open(full, \"rb\") as f:  # of", "if os.path.isfile(full):\n                with open(full, \"rb\") as f:  # of", "주석 표시를 볼 때 링크 밖의 파일을 읽음", ("test_comments",)),
    ("q45", "scan/residue.sh", 'if (got < 0) {', 'if (0) {', "코드 줄 목록을 못 읽어도 말하지 않음", ("test_comments",)),
    ("q46", "pqlite/ccomments.py", 'at if j == -1 else -j', 'at if j == -1 else 0', "나눗셈으로 읽은 빗금마다 줄을 다시 읽음", ("test_comments",)),
    ("q38", "scan/residue.sh", 'if (c == "#" && (i == 1', 'if (c == "#" && substr(s, i + 1, 1) != "{" && (i == 1', "#{ 로 시작하는 주석을 코드로 셈", ("test_comments",)),
    ("q49", "prove.py", "if r not in out and not d", "if not d", "뺀 파일을 읽으려다 도구 오류로 끝남", ("test_time_and_lines",)),
    ("q50", "prove.py", 'extra["line_ends"] if x[0] not in ex]', 'extra["line_ends"]]', "뺀 파일의 줄 끝 때문에 멈춤", ("test_time_and_lines",)),
    ("q48", "pqlite/ccomments.py", '"c": re.compile(r"(?:', '"-": re.compile(r"(?:', "C 에서 다음 줄로 이어지는 주석을 그 줄에서 끝냄", ("test_comments",)),
    ("q29", "prove.py", "os.killpg(p.pid, signal.SIGTERM)  #", "pass  #", "멈춘 스캐너의 임시 폴더가 남음", ("test_time_and_lines",)),
    ("q23", "scan/residue.sh", 'ST = judged(r, CODE); if', 'ST = judged(r, CODE " " MORE); if', "새로 코드가 된 글자가 전부터 남던 이름을 허용함", ("test_comments",)),
    ("q22", "pqlite/rules.py", 'flags.discard("주석")', "pass", "주석 표시로 시작하는 줄의 코드를 주석으로 셈", ("test_comments",)),
    ("q12", "prove.py", 'return None, f"timeout after {timeout or 600}s\\n"', 'return 0, "LEFT 0\\n"', "멈춘 residue.sh 를 끝난 것으로 셈", ("test_time_and_lines",)),
    ("u01", "pqlite/questions.py", "guess, check = it[\"status\"] == \"allow\" and it[\"reason\"] in GUESSES,", "guess, check = False,", "하이브리드·legacy 추측을 다시 저절로 허용함", ("test_questions",)),
    ("u02", "pqlite/questions.py", "it[\"status\"] == \"check\" and it[\"use\"] != \"base-image\"", "False", "알고리즘을 못 읽은 호출을 묻지 않음", ("test_questions",)),
    ("u03", "pqlite/questions.py", "\n                or ccomments.kind_of(path) and not MARKED.match(text) and CODE_SHAPE.search(text)", "", "주석 안으로 잘못 읽힌 코드의 이름을 묻지 않음", ("test_questions",)),
    ("u04", "pqlite/questions.py", "seen = path in stopped or path in own", "seen = True", "막지 않은 파일의 이름도 '함께 알림'으로만 둠", ("test_questions",)),
    ("u05", "pqlite/questions.py", "asked.setdefault(path, []).append((it, [path, got, text.rstrip()]))", "asked.setdefault(path, []).append((it, [path, got]))", "줄이 바뀌어도 이름 확인이 남음", ("test_questions",)),
    ("u06", "pqlite/questions.py", "asked.setdefault(path, []).append((it, [path, got, text.rstrip()]))", "asked.setdefault(path, []).append((it, [got, text.rstrip()]))", "다른 파일의 이름 확인을 받아 줌", ("test_questions",)),
    ("u07", "pqlite/questions.py", 'it["status"], it["use"] = "explain", "시험 코드"', 'it["status"], it["use"] = "comment", "시험 코드"', "시험 코드를 묻지 않음", ("test_questions",)),
    ("u08", "pqlite/questions.py", "out.append((path, None, [whole[0]], whole[1], \"test\" if test else \"unread\"))", "pass", "읽지 못한 파일을 묻지 않음", ("test_questions",)),
    ("u09", "pqlite/allowlist.py", 'if e["names_digest"] and not names:', "if False:", "이름 확인으로 막는 줄을 허용함", ("test_questions",)),
    ("u10", "pqlite/allowlist.py", "                if e[key] == digest:", "                if e[key]:", "이름 확인의 해시를 보지 않음", ("test_questions",)),
    ("u11", "pqlite/rules.py", "\"undecided\" if not scan_ok or cf.get(\"explain\") else", "\"undecided\" if not scan_ok else", "물음이 남아도 통과함"),
    ("u12", "pqlite/receipt.py", "if n not in known or os.path.islink(os.path.join(base, n))", "if n not in known", "in/ 안의 링크를 받아 줌", ("test_receipt",)),
    ("u13", "pqlite/receipt.py", "or not os.path.isdir(tree) or not inside:", "or not os.path.isdir(tree):", "폴더 밖을 가리키는 입력 트리를 받아 줌", ("test_receipt",)),
    ("u14", "pqlite/questions.py", 'paths("block")', 'paths("block", "review")', "검토만 있는 파일의 이름을 묻지 않음", ("test_questions",)),
    ("u15", "pqlite/questions.py", '- composite | set(answered)', "| set(answered)", "복합 서명과 같은 줄의 다른 이름을 묻지 않음", ("test_questions",)),
    ("u16", "pqlite/rules.py", "and not (wide and argument(", "and not (wide and bool(", "값으로 쓰는 문자열을 독스트링으로 봄", ("test_questions",)),
    ("u17", "pqlite/receipt.py", 'out.append((got == inp["view_sha256"],', "out.append((True,", "제외하고 남긴 사본이 바뀌어도 받아 줌", ("test_allowlist",)),
    ("u18", "pqlite/receipt.py", 'if n != counts.get(key)]', "if False]", "표와 다른 물음 수를 받아 줌", ("test_receipt",)),
    ("u19", "pqlite/rules.py", 'worst[it["loc"]] in ("review", "explain")})', 'worst[it["loc"]] == "review"})', "물음이 REQUIRE_RESOLVED 가 볼 자리를 가림", ("test_questions",)),
    ("u20", "pqlite/questions.py", 'it["name_rule"] = it["reason"] in rules.LEGACY_REASONS', 'it["name_rule"] = False', "물음이 된 legacy 줄이 REQUIRE_REVIEW 에서 빠짐", ("test_questions",)),
    ("u21", "pqlite/rules.py", 'or dashes and s.startswith("--")', 'or s.startswith("--")', "언어에 없는 '--' 를 주석으로 봄", ("test_questions",)),
    ("u22", "pqlite/questions.py", ' and not (lines.get(path, 1) or "").startswith("#!")', "", "문서 이름의 스크립트를 묻지 않음", ("test_questions",)),
    ("u23", "pqlite/questions.py", "got = (*got, m[0])", "pass", "복합 서명 옆의 EC 호출을 묻지 않음", ("test_questions",)),
    ("u24", "pqlite/rules.py", "return lost or depth > 0", "return depth > 0", "따옴표가 겹친 f-string 뒤의 값을 독스트링으로 봄", ("test_questions",)),
    ("u25", "pqlite/rules.py", 'else ("<!--",) if PLAIN.search(name) else', "else", "셸과 루비의 코드를 주석으로 봄", ("test_questions",)),
    ("u26", "pqlite/questions.py", "own_name = (rules.COMPOSITE_REASON, rules.UNRESOLVED_KEY, rules.UNRESOLVED_API)", "own_name = (rules.COMPOSITE_REASON,)", "읽지 못한 호출 옆의 이름을 묻지 않음", ("test_questions",)),
    ("u27", "pqlite/receipt.py", "return orig if not orig[0] else _table_record(", "return _table_record(", "원본 표의 수를 다시 세지 않음", ("test_receipt",)),
    ("u28", "pqlite/receipt.py", 'inp["root"].split("/")[:2] != ["in", side] or', "", "다른 쪽 폴더를 가리키는 트리를 받음", ("test_receipt",)),
    ("u29", "pqlite/rules.py", 's, cut = (m[1] or "") if m else line, True', 's, cut = "", True', "0.17.0 이 코드로 본 줄이 주석이 됨", ("test_questions",)),
    ("u30", "pqlite/rules.py", "or _open_field(t, True)", "", "f-string 필드 안 문자열의 괄호가 필드를 닫음", ("test_questions",)),
    ("u31", "pqlite/rules.py", 'early = m.start() if bare.count("{") > bare.count("}") else early', "pass", "0.17.0 이 막던 f-string 뒤의 글이 주석이 됨", ("test_questions",)),
    ("u32", "pqlite/questions.py", "GUESSES = (rules.COMPOSITE_REASON, *", "GUESSES = (*", "복합 서명 옆의 다른 호출을 묻지 않음", ("test_questions",)),
    ("u33", "pqlite/questions.py", "stem, _digest_of_bytes(lines.root, path),", 'stem, "",', "이름으로 물은 파일의 답이 내용에 묶이지 않음", ("test_questions",)),
    ("u34", "pqlite/receipt.py", 'if by["a-cbom"] != want:', "if False:", "숫자와 다른 검사 칸을 받아 줌", ("test_receipt",)),
    ("u35", "pqlite/questions.py", "    if not path and len(m[0]) in (64, 76)", "    if len(m[0]) in (64, 76)", "64자 경로의 이름을 묻지 않음", ("test_questions",)),
    ("u36", "pqlite/rules.py", '(?!\\"\\"\\"|\'\'\')(?:', "(?:", "f-string 필드 안의 끝나지 않은 세 겹 따옴표를 끊어 읽음", ("test_questions",)),
    ("u37", "pqlite/questions.py", "    if ask:\n        for it in items:", "    if True:\n        for it in items:", "ASK=1 없이도 규칙의 줄을 물음으로 바꿈", ("test_questions",)),
    ("u44", "pqlite/rules.py", 'if it["status"] != "unasked" and RANK', "if RANK", "확인하지 않은 이름이 확인 줄의 수를 가림", ("test_questions",)),
    ("u45", "pqlite/rules.py", '    counts["unasked"] = len({it["loc"] for it in items if it["status"] == "unasked"})\n', "", "다른 상태와 겹친 이름을 세지 않음", ("test_questions",)),
    ("u46", "pqlite/rules.py", "and not (wide and argument(", "and not (argument(", "ASK=1 없이 괄호 안의 글을 코드로 읽음", ("test_questions",)),
    ("u47", "pqlite/rules.py", "    if not wide:\n", "    if False:\n", "ASK=1 없이 새 주석 읽기를 씀", ("test_questions",)),
    ("u53", "prove.py", "ex_f, params.ask)", "ex_f)", "기본값의 residue.sh 가 새 주석 읽기를 씀", ("test_prove",)),
    ("u54", "pqlite/ccomments.py", "if wide or ext == ext.lower() and ext not in LATER else None", "", "기본값이 0.17.0 이 모르던 확장자를 새로 읽음", ("test_questions",)),
    ("u48", "prove.py", "Lines(root_sf, wide=params.ask)", "Lines(root_sf)", "기본값의 규칙이 새 주석 읽기를 씀", ("test_prove",)),
    ("u49", "prove.py", "lines_f if params.ask else Lines(root_sf)", "lines_f", "0.17.0 이 주석으로 본 이름을 보이지 않음", ("test_prove",)),
    ("u50", "pqlite/rules.py", 'rel if wide else C_PARTS.sub(".", rel)', "rel", "0.17.0 이 보지 않던 .inl 이 미판정을 만듦", ("test_time_and_lines",)),
    ("u55", "pqlite/rules.py", 'rel if wide else C_PARTS.sub(".", rel)', 'rel if wide or not C_PARTS.search(rel) else "."', "앞 이름으로 보던 Jenkinsfile.inl 의 줄 끝을 보지 않음", ("test_time_and_lines",)),
    ("u57", "pqlite/receipt.py", '[x for x in parts if x.strip().startswith("아는 이름 가운데")] != none_left', '("아는 이름 가운데" in said) != bool(none_left)', "파일 이름에 든 문구로 멀쩡한 증적을 거부함", ("test_prove",)),
    ("u58", "pqlite/rules.py", '.replace("\\u00b7", "?")', "", "경로의 가운뎃점이 a-cbom 의 칸이 됨", ("test_prove",)),
    ("u59", "pqlite/receipt.py", "len(got) != bool(n) or n and", "n and got and", "덧붙이거나 지운 a-cbom 의 칸을 받음", ("test_prove",)),
    ("u60", "pqlite/allowlist.py", "        if self.ask:\n            return self._invalid(e, why)\n", "        return self._invalid(e, why)\n", "잘못 적은 답 항목을 기본값에서 세지 않음", ("test_allowlist",)),
    ("u61", "pqlite/allowlist.py", ", names=not self.ask)", ")", "지운 파일을 가리킨 names_digest 항목을 기본값에서 세지 않음", ("test_allowlist",)),
    ("u64", "pqlite/console.py", ', k.replace("\\u00b7", "?")', "", "가운뎃점이 든 경로가 있으면 영어 줄이 한국어로 남음", ("test_prove",)),
    ("u56", "pqlite/receipt.py", '(["ASK=1"] if p.get("ask") else [])', "[]", "report.md 의 명령에 ASK=1 이 없음", ("test_prove",)),
    ("u62", "pqlite/receipt.py", 'rest is not None and re.match(r"(?: · 실행 기록 [A-Za-z0-9._-]+)?\\n\\n", rest) is not None', "rest is not None", "report.md 의 판정 바로 뒤에 붙인 말을 받음", ("test_prove",)),
    ("u63", "pqlite/receipt.py", '(md[len(s):] for s in (report_start(r, e) for e in ("bash prove.sh", "pqproof")) if md.startswith(s))', '(md.split(s)[1] for s in ("판정 **" + verdict_text(r) + "**",) if s in md)', "주석에 숨긴 판정과 명령 줄을 받음", ("test_prove",)),
    ("u65", "pqlite/receipt.py", '.replace("`", "\'")', "", "폴더 이름의 백틱이 report.md 의 명령 칸을 끝냄", ("test_prove",)),
    ("u66", "scan/residue.sh", "EXP = CODE; CODE = c0; COM = m0", "EXP = c0; CODE = c0; COM = m0", "Containerfile 의 주석에만 있는 이름을 EXPECT 가 셈", ("test_comments",)),
    ("u67", "scan/residue.sh", "EXP = CODE; CODE = c0; COM = m0", "EXP = CODE", "막는 규칙까지 새 파일의 주석을 뺌", ("test_comments",)),
    ("u51", "pqlite/receipt.py", "if ask is None or ask and", "if ask and", "ask 칸을 지운 증적을 받음", ("test_prove",)),
    ("u52", "pqlite/receipt.py", " or not ask and q:", ":", "물음이 있는데 묻지 않았다고 적은 증적을 받음", ("test_prove",)),
    ("u38", "pqlite/questions.py", 'left = set(stopped) if scope == "all" else set()', "left = set()", "c-classic 이 막은 줄을 확인하지 않은 이름으로 셈", ("test_questions",)),
    ("u39", "pqlite/questions.py", 'left = set(stopped) if scope == "all" else set()', "left = set(stopped)", "kex 에서 판정하지 않은 줄을 막은 줄로 셈", ("test_questions",)),
    ("u41", "pqlite/receipt.py", 'q = ((r.get("cbom") or {}).get("fixed") or {}).get("unasked") or 0 if format_version(r) >= 6 else 0', "q = 0", "판정 줄에 확인하지 않은 이름 수가 없음", ("test_prove",)),
    ("u42", "pqlite/receipt.py", "        v = n = w = u = m = c = x = k = 0\n        rv = []\n", '        return ""\n', "실패와 미판정에는 확인하지 않은 이름 수가 없음", ("test_prove",)),
    ("u43", "pqlite/rules.py", '" · 아는 이름 가운데 설명 안 된 것 0" if ask and', '" · 아는 이름 가운데 설명 안 된 것 0" if', "묻지 않은 판이 이름을 다 설명했다고 씀", ("test_questions",)),
    ('m45', 'pqlite/receipt.py', '    if "undecided" in statuses:\n        return "undecided"\n',
     '', '판정 합성이 undecided 를 pass 로', RECEIPT_TESTS),
    ('m46', 'pqlite/receipt.py', 'ok = digest == item["sha256"] and len(data) == item["bytes"]',
     'ok = len(data) == item["bytes"]', '같은 크기로 바꾼 산출물을 놓치게', RECEIPT_TESTS),
    ('m47', 'pqlite/receipt.py', '        if path not in listed:\n            out.append((False, f"{path}: in the receipt directory but not in the receipt"))',
     '        if False:\n            out.append((False, f"{path}: in the receipt directory but not in the receipt"))', '목록에 없는 파일을 놓치게', RECEIPT_TESTS),
    ('m48', 'pqlite/receipt.py', 'out.append((got == receipt["receipt_id"], ',
     'out.append((True, ', 'receipt_id 재계산 불일치를 통과로', RECEIPT_TESTS),
    ('m49', 'pqlite/receipt.py', 'out.append((got == inp["tree_sha256"], ',
     'out.append((True, ', 'in/ 트리 해시 불일치를 통과로', RECEIPT_TESTS),
    ('m50', 'pqlite/receipt.py', '        return _impl_consistency(r)\n    out = []\n    want = derive_verdict(r["checks"])\n    if r["verdict"] != want:\n',
     '        return _impl_consistency(r)\n    out = []\n    want = derive_verdict(r["checks"])\n    if False:\n', '판정 칸과 검사 칸의 어긋남을 놓치게', RECEIPT_TESTS),
    ('m51', 'pqlite/receipt.py', 'bad = [(w, p, d) for w, p, d in refs if listed.get(p) != d]',
     'bad = []', 'receipt 안 *_sha256 참조를 안 맞춰 보게', RECEIPT_TESTS),
    ('m52', 'pqlite/receipt.py', 'same = raw == dumps(receipt).encode("utf-8")',
     'same = True', 'receipt.json 바이트가 도구 직렬화와 달라도 통과', RECEIPT_TESTS),
    ('m53', 'pqlite/receipt.py', 'same = page == render_html(receipt)',
     'same = True', 'receipt.html 을 다시 그려 비교하지 않게', RECEIPT_TESTS),
    ('m54', 'pqlite/receipt.py', '            out.append(f"c-classic is {by[\'c-classic\']}, but residue counts {left} classical lines")',
     '            pass', 'c-classic 과 residue 숫자 어긋남을 놓치게', RECEIPT_TESTS),
    ('m55', 'pqlite/receipt.py', 'if not single and "b-weakening" in by and (by["b-weakening"] == "pass") != (not r["weakening"]["deny"]):',
     'if False:', 'b-weakening 과 weakening.deny 어긋남을 놓치게', RECEIPT_TESTS),
    ('m56', 'pqlite/receipt.py', '        elif by["r-allow"] != want:',
     '        elif False:', 'r-allow 와 허용 항목 확인 기록 어긋남을 놓치게', RECEIPT_TESTS + ("test_allowlist",)),
    ('m57', 'pqlite/receipt.py', 'out.append((not vp, msg if not vp',
     'out.append((True, msg if not vp', '증적 판 기록 검사(version_problems) 전체를 통과로', RECEIPT_TESTS + ("test_versioning.FormatTwo",)),
    ('m58', 'pqlite/receipt.py', '    elif os.path.lexists(os.path.join(root, "deck.json")):',
     '    elif False:', 'deck_meta 없는 증적의 deck.json 을 놓치게', RECEIPT_TESTS),
    ('m59', 'pqlite/receipt.py', 'same = _read_nofollow(root, "README.txt").decode("utf-8") == render_readme(receipt)',
     'same = True', 'README.txt 를 다시 그려 비교하지 않게', RECEIPT_TESTS),
    ('m60', 'pqlite/receipt.py', '        if not stat.S_ISREG(st.st_mode):',
     '        if False:', '일반 파일이 아닌 산출물(FIFO 등)을 읽게', RECEIPT_TESTS),
    ('m61', 'pqlite/receipt.py', '    if any(part in ("", ".", "..") for part in rel.split("/")):',
     '    if False:', '산출물 경로의 .. 를 막지 않게', RECEIPT_TESTS),
    ('m62', 'pqlite/receipt.py', 'return os.open(parts[-1], flags | os.O_NOFOLLOW, dir_fd=fd)',
     'return os.open(parts[-1], flags, dir_fd=fd)', '산출물 심볼릭 링크를 따라가게', RECEIPT_TESTS),
    ('m63', 'pqlite/receipt.py', 'if r["tls"]["targets"] and by["b-tls"] == "pass" and not all(t.get("ok") for t in r["tls"]["targets"]):',
     'if False:', '실패한 TLS 대상이 있는데 b-tls pass 를 놓치게', RECEIPT_TESTS),
    ('m64', 'pqlite/receipt.py', '        if (by["a-cbom"] == "fail") != (fixed["blocking"] > 0 or not fixed["cbom_scan_ok"] or resolved_fail):',
     '        if False:', 'a-cbom 과 cbom.fixed.blocking 어긋남을 놓치게', RECEIPT_TESTS),
    ('m65', 'pqlite/receipt.py', '    if fv not in reads:',
     '    if False:', '읽지 못하는 증적 형식을 받게', RECEIPT_TESTS + ("test_versioning.FormatTwo",)),
]


def apply(root, rel, find, repl):
    path = os.path.join(root, *rel.split("/"))
    with open(path, encoding="utf-8") as f:
        text = f.read()
    n = text.count(find)
    if n != 1:
        return f"{rel}: anchor found {n} times (the mutant table is stale): {find[:60]!r}"
    with open(path, "w", encoding="utf-8") as f:
        f.write(text.replace(find, repl))
    return None


def copy_tree(dst):
    for name in COPY:
        src = os.path.join(ROOT, name)
        if os.path.isdir(src):
            shutil.copytree(src, os.path.join(dst, name), ignore=shutil.ignore_patterns("__pycache__"))
        elif os.path.isfile(src):
            shutil.copy2(src, os.path.join(dst, name))


def run_tests(root, timeout, tests=TESTS):
    env = {k: v for k, v in os.environ.items() if k not in ("STRICT", "OUT", "ALLOW", "RESIDUE", "CBOM_SCAN")}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    t = time.time()
    r = subprocess.run([sys.executable, "-I", "-B", os.path.join(root, "tests", "run_unit.py"), *(f"{t}.*" for t in tests)], capture_output=True, text=True,
                       errors="replace", timeout=timeout, env=env, stdin=subprocess.DEVNULL, cwd=root)
    line = next((x for x in reversed(r.stdout.splitlines()) if x.startswith("unit: ")), "")
    return r.returncode, line, r.stdout + r.stderr, time.time() - t


def one(work, m, timeout):
    mid, rel, find, repl, what = m[:5]
    d = os.path.join(work, mid)
    os.makedirs(d)
    copy_tree(d)
    bad = apply(d, rel, find, repl)
    if bad:
        return {"id": mid, "file": rel, "what": what, "status": "STALE", "detail": bad, "seconds": 0}
    try:
        code, line, log, secs = run_tests(d, timeout, m[5] if len(m) > 5 else TESTS)
    except subprocess.TimeoutExpired:
        return {"id": mid, "file": rel, "what": what, "status": "TIMEOUT", "detail": f"no result in {timeout}s", "seconds": timeout}
    with open(os.path.join(d, "unit.log"), "w", encoding="utf-8") as f:
        f.write(log)
    return {"id": mid, "file": rel, "what": what, "status": "KILLED" if code != 0 else "SURVIVED", "detail": line,
            "seconds": round(secs, 1)}


def main(argv=None):
    ap = argparse.ArgumentParser(description="PQ-Proof code mutants")
    ap.add_argument("--only", default="", help="comma separated mutant ids")
    ap.add_argument("-j", "--jobs", type=int, default=min(4, os.cpu_count() or 1))
    ap.add_argument("--json", default=None, help="write the results as JSON")
    ap.add_argument("--keep", action="store_true", help="keep the work folder")
    ap.add_argument("--timeout", type=int, default=900)
    ap.add_argument("--baseline", action="store_true", help="also run the tests on an unmutated copy (must pass)")
    a = ap.parse_args(argv)
    muts = MUTANTS
    if a.only:
        want = {x.strip() for x in a.only.split(",") if x.strip()}
        unknown = want - {m[0] for m in MUTANTS}
        if unknown:
            print(f"unknown mutant ids: {sorted(unknown)}", file=sys.stderr)
            return 2
        muts = [m for m in MUTANTS if m[0] in want]
    work = tempfile.mkdtemp(prefix="pqproof-codemut-")
    t0 = time.time()
    tests = tuple(dict.fromkeys(t for m in muts for t in (m[5] if len(m) > 5 else TESTS)))
    print(f"PQ-Proof code mutants: {len(muts)} · tests {' '.join(tests)} · jobs {a.jobs} · work {work}")
    if a.baseline:
        base = os.path.join(work, "baseline")
        os.makedirs(base)
        copy_tree(base)
        code, line, _, _ = run_tests(base, a.timeout, tests)
        print(f"baseline: exit {code} {line}")
        if code != 0:
            print("the unmutated copy fails its own tests; fix that first", file=sys.stderr)
            return 2
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, a.jobs)) as ex:
        rows = []
        for r in ex.map(lambda m: one(work, m, a.timeout), muts):  # one line as soon as it is known: a run that is cut off keeps what it found
            rows.append(r)
            print(f"{r['status']:<9}{r['id']}  {r['file']:<22}{r['what']}  {r['detail']}", flush=True)
    count = {s: sum(1 for r in rows if r["status"] == s) for s in ("KILLED", "SURVIVED", "STALE", "TIMEOUT")}
    print(f"code mutants: killed {count['KILLED']}/{len(rows)} · survived {count['SURVIVED']} · stale {count['STALE']} · timeout {count['TIMEOUT']} · "
          f"{time.time() - t0:.1f}s")
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump({"format": "pqproof code mutants 1", "tests": list(tests), "counts": count, "results": rows}, f, ensure_ascii=False,
                      indent=1)
    if a.keep:
        print(f"kept: {work}")
    else:
        shutil.rmtree(work, ignore_errors=True)
    return 2 if count["STALE"] else (1 if count["SURVIVED"] or count["TIMEOUT"] else 0)


if __name__ == "__main__":
    sys.exit(main())
