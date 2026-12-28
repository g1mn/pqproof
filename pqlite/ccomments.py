"""Where the comments of a file in a C-like language are. residue.sh and verify.py's JavaScript view read a comment mark the simple way: a mark in a
regular expression (`/[/*]/`) or in a string that spans lines (`include conf.d/*.conf;`) opened a comment there, and the code after it was not
counted. rules.not_comments() compares that reading with this one, and only what both call a comment stays one.

What cannot be told apart is code: a file whose last string or comment has no end, and in JavaScript a mark right after a word (`<code>src/*</code>`
is JSX text)."""
import re

NAMES = {"js": "js mjs cjs jsx ts tsx mts cts jsonc", "go": "go", "java": "java", "kotlin": "kt kts", "scala": "scala", "groovy": "groovy gradle", "swift": "swift",
         "dart": "dart", "cs": "cs", "rust": "rs", "php": "php", "c": "c cc cpp cxx h hpp hh hxx ipp tpp inl ino cu m mm", "css": "css scss less", "sol": "sol"}
KIND = {ext: kind for kind, exts in NAMES.items() for ext in exts.split()}
NESTED = {"kotlin", "scala", "swift", "dart", "rust"}  # /* /* */ */ is one comment
REGEX = {"js", "groovy", "swift"}
SLASHY = re.compile(r"/(?![*/])(?:\\[^\n]|\[(?:\\[^\n]|[^\]\\\n])*\]|[^/\\\[\n])+/[a-z]*")
REST_OF_LINE = re.compile(r"[^\n]*")
LINE_COMMENT = {"php": re.compile(r"(?:(?!\?>)[^\n])*"), "c": re.compile(r"(?:\\[ \t\r\f\v]*\n|[^\n])*")}  # C joins a line that ends in a backslash with the next one first
MAX_FAILED = 20_000_000  # characters read for a regular expression that does not end; a file past it has no comments, so all of it is code
WORD_BEFORE_REGEX = {"return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "else", "do", "instanceof", "yield", "await", "default", "break", "continue"}
GROOVY_WORDS = {"as", "assert", "case", "def", "default", "do", "else", "in", "instanceof", "new", "return", "throw", "yield", "break", "continue"}
RUST_CHAR = re.compile(r"'(?:\\(?:u\{[^}']*\}|x[0-9a-fA-F]{2}|.)|[^\\'\n])'")
PHP_OPEN = re.compile(r"<\?(?!xml)")
PAGE_COMMENT = re.compile(r"^[ \t]*(//[^\n]*)", re.M)
C_RAW = re.compile(r'(?<![\w$])(?:u8|[uUL])?R"([^()\\\s]{0,16})\(')
RUST_RAW = re.compile(r'(?<![\w$])(?:b|c)?r(#*)"')
HEREDOC = re.compile(r"<<<[ \t]*(['\"]?)([A-Za-z_]\w*)\1[ \t]*\r?\n")
SWIFT_REGEX = re.compile(r"(#+)/")
TOKEN = re.compile(r"""/[/*]|["'`{}()#/]|\?>|<<<|\$/""")


LATER = {"hxx", "ipp", "tpp", "inl", "ino", "cu", "less"}


def kind_of(path, wide=True):
    """wide=False: without the endings 0.17.0 did not know, LATER and those in capitals."""
    base = path.rsplit("/", 1)[-1]
    ext = base.rsplit(".", 1)[-1] if "." in base else ""
    return "groovy" if base.startswith("Jenkinsfile") else KIND.get(ext.lower()) if wide or ext == ext.lower() and ext not in LATER else None


HOLE = {"kotlin": r"\$\{", "groovy": r"\$\{", "scala": r"\$\{", "dart": r"\$\{", "swift": r"\\\(", "php": r"\{(?=\$)|\$\{"}  # code inside a string
TRIPLE = {"java": '"', "kotlin": '"', "scala": '"', "swift": '"', "groovy": "\"'", "dart": "\"'"}
BACKSLASH, BACKSLASH_C = r"\\(?:\r\n|.)", r"\\(?:[ \t\f\v]*\r?\n|.)"  # C compilers join lines with a space after the \ too


def _string(text, i, end, lines, esc, hole):
    """From i, inside a string: (index after its end or after the start of the code in it, whether that is code). -1: nothing ends it."""
    rx = re.compile((f"(?P<hole>{hole})|" if hole else "") + (f"(?P<esc>{esc})|" if esc else "") + f"(?P<end>{end})" + ("" if lines else r"|\n"), re.S)
    while m := rx.search(text, i):
        if m.lastgroup != "esc":
            return m.end(), m.lastgroup == "hole"
        i = m.end()
    return -1 if lines else len(text), False


def _quote(text, i, kind):
    """(index after the opening, pattern of the end, whether it spans lines, pattern of an escape, pattern of the start of code) of the string at i."""
    q, before = text[i], re.search(r"[\w$@#]*$", text[max(0, i - 8):i])[0]
    three, hole = text.startswith(q * 3, i), HOLE.get(kind) if q == '"' or kind == "dart" else None
    if q == "`":
        return i + 1, "`", kind in ("js", "go", "php"), BACKSLASH if kind != "go" else None, r"\$\{" if kind == "js" else None
    if kind == "cs" and q == '"':
        hole, two = (r"\{(?!\{)", r"|\{\{") if "$" in before else (None, "")  # {{ is a brace, so in {{{ the third one starts the code
        if three and "@" not in before:
            run = re.compile('"+').match(text, i)[0]
            return i + len(run), run, True, None, None
        return (i + 1, '"', True, '""' + two, hole) if "@" in before else (i + 1, '"', False, BACKSLASH + two, hole)
    if kind == "scala" and not re.search(r"\w$", before):
        hole = None
    if kind == "kotlin" and (dollars := re.search(r"\$*$", before)[0])[1:]:  # after $$ the code in a string starts at $${
        hole = re.escape(dollars) + r"\{"
    if kind == "swift" and before.endswith("#"):  # the end of the string, an escape and the start of code all carry the #
        h = re.search("#+$", before)[0]
        return i + (3 if three else 1), q * (3 if three else 1) + h, three, rf"\\{h}[^(]", rf"\\{h}\("
    if three and q in TRIPLE.get(kind, ""):
        raw = kind in ("kotlin", "scala") or kind == "dart" and before == "r"
        return i + 3, q * 3 + ('"*' if kind in ("kotlin", "scala") else ""), True, None if raw else BACKSLASH, None if raw and kind == "dart" else hole
    if kind == "dart" and before == "r":
        return i + 1, q, False, None, None
    return i + 1, q, kind == "php" or kind == "rust" and q == '"', BACKSLASH_C if kind == "c" else BACKSLASH, hole


def _regex_end(text, i, comments, kind, nested):
    """Index after the regular expression that starts at i, 0 or less when the slash divides (-1: read to the end of the line for that, less: that many
    characters), None when it can be either and the comments after it depend on which."""
    j, k = i, len(comments) - 1
    while j and text[j - 1].isspace() or k >= 0 and comments[k][1] == j:
        if text[j - 1].isspace():
            j -= 1
        else:
            j, k = comments[k][0], k - 1
    c = text[j - 1] if j else ""
    if c and (c.isalnum() or c in "_$"):
        if re.search(r"\.?[\w$]+$", text[max(0, j - 12):j])[0] not in (GROOVY_WORDS if kind == "groovy" else WORD_BEFORE_REGEX):
            return 0
    if c in ("]", "<", '"', "'", "`", ".") or text[max(0, j - 2):j] in ("++", "--"):
        return 0
    if kind == "groovy":  # its lexer divides after a closing bracket
        return 0 if c in (")", "}") else i + 1
    m = SLASHY.match(text, i)
    if not m:
        return -1
    if c not in (")", "}", ">") or text[j - 2:j] == "=>":
        return m.end()
    body, after = text[i + 1:text.rindex("/", i, m.end())], text[m.end():m.end() + 80]
    marks = re.search(r"[\"'`]|/\*|//", body)
    outside = re.search(r"[\"'`]|/\*|//", re.sub(r"\\.|\[(?:\\.|[^\]\\])*\]", "", body))
    if re.match(r"\.[A-Za-z_$]", after) and not marks or re.match(r"\.(?:test|exec)\(", after) and not outside:
        return m.end()
    if re.match(r"[ \t]*[\w$\"'`(/*{<]", after):
        return i - m.end()
    if "\\" in body and not marks:
        return m.end()  # no code has a \ here
    if marks or not re.search(r"[\w$)\]]\s*$", body) or nested and re.search(r"[{}()]", body):
        return None
    return m.end()


def _maybe_text(text, at, strings):
    """In JavaScript with tags: can the backtick at `at` stand in the text between two of them? There it opens no string, and every string after it
    would be read inside out."""
    low = max(strings[-1][1] if strings else 0, at - 2000)
    close = max(text.rfind(c, low, at) for c in "{}>")
    if close < 0 or text[close] == "{" or text[close - 1:close + 1] == "=>":
        return False
    between = text[close + 1:at]
    if text[close] == ">" and re.search(r"[\w$]<[^<>]*$", text[low:close]) or text[close] == "}" and not re.search(r"\w", between):
        return False  # a type argument before a template, or `}, ` and a template
    return not re.search(r"[=;]|[\w$]\($|(?<![\w$])(?:return|const|let|var|await|case|throw|export|import|else)(?![\w$])", between)


def spans(text, path):
    """(comments, strings): lists of (start, end). ([], []) when the file cannot be read to its end; None for a language not listed here."""
    kind = kind_of(path)
    if not kind:
        return None
    n, i, stack, comments, strings, failed = len(text), 0, [], [], [], 0
    jsx, seen = text.rfind("</") if kind == "js" else -1, {}

    def nearest(mark, at):  # each stretch of the text is searched once, however long its line is
        if seen.get(mark, -1) < at:
            p = text.find(mark, at)
            seen[mark] = p if p >= 0 else n
        return seen[mark]
    opener, closer = ("(", ")") if kind == "swift" else ("{", "}")
    if kind == "php":
        i = _page(text, 0, comments)
    while True:
        m = TOKEN.search(text, i)
        if not m:
            return ([], []) if stack else (comments, strings)
        t, at = m[0], m.start()
        i = m.end()
        glued = t == "/*" and at < jsx and _glued(text, at, nearest)
        if glued is None:
            return [], []
        if t == "/*" and not glued:
            depth, j = 1, i
            while depth:
                e = re.compile(r"\*/|/\*" if kind in NESTED else r"\*/").search(text, j)
                if not e:
                    return [], []
                depth += 1 if e[0] == "/*" else -1
                j = e.end()
            comments.append((at, j))
            i = j
        elif t == "//" and not (at < jsx and re.search(r"[A-Za-z]{2}:$", text[max(0, at - 3):at]) and re.match(r"[\w$\[{]", text[i:i + 1])) or t == "#" and kind == "php" and text[i:i + 1] != "[":
            i = LINE_COMMENT.get(kind, REST_OF_LINE).match(text, i).end()
            comments.append((at, i))
        elif t == "?>" and kind == "php":
            i = _page(text, i, comments)
        elif t == "<<<" and kind == "php" and (h := HEREDOC.match(text, at)):
            e = re.compile(rf"^[ \t]*{h[2]}\b", re.M).search(text, h.end())
            if not e:
                return [], []
            strings.append((h.end(), e.start()))
            i = e.end()
        elif t == "$/" and kind == "groovy":
            if not re.match(r"[\w$]", text[at - 1:at]):
                i = _run(text, i, (r"/\$", True, r"\$/\$|\$\$|\$/", r"\$\{"), stack, strings)
        elif t == "#" and kind == "swift" and (h := SWIFT_REGEX.match(text, at)):
            i = _run(text, h.end(), ("/" + h[1], True, r"\\.", None), stack, strings)
        elif t == "/" and kind in REGEX:
            j = _regex_end(text, at, comments, kind, bool(stack))
            if j is None:
                return [], []
            if j > 0 and kind == "groovy":
                j = _run(text, j, ("/", True, r"\\/", r"\$\{"), stack, strings)
                if j < 0:
                    return [], []
            if j < 0:
                failed += nearest("\n", at) - at if j == -1 else -j
                if failed > MAX_FAILED:
                    return [], []
            i = max(i, j)
        elif t == opener and stack:
            stack[-1][1] += 1
        elif t == closer and stack:
            if stack[-1][1]:
                stack[-1][1] -= 1
                continue
            args = stack.pop()[0]
            i = _run(text, i, args, stack, strings)
        elif t in "\"'`":
            if kind == "rust" and t == "'":
                c = RUST_CHAR.match(text, at)
                i = c.end() if c else i
                continue
            if kind == "c" and t == "'" and re.search(r"(?<![\w'])\d[\w']*$", text[max(0, at - 24):at]):
                continue  # a digit separator
            raw = t == '"' and (kind == "c" and _ends(C_RAW, text, at) or kind == "rust" and _ends(RUST_RAW, text, at))
            if raw:
                end = f'){raw[1]}"' if kind == "c" else '"' + raw[1]
                j = text.find(end, raw.end())
                if j < 0:
                    return [], []
                strings.append((raw.end(), j))
                i = j + len(end)
                continue
            if t == "`" and at < jsx and _maybe_text(text, at, strings):
                return [], []
            start, *args = _quote(text, at, kind)
            i = _run(text, start, args, stack, strings)
        if i < 0:
            return [], []


SIMPLE = re.compile(r"\"(?:\\[^\n]|[^\"\\\n])*(?:\"|\\?$)|'(?:\\[^\n]|[^'\\\n])*(?:'|\\?$)|`(?:\\[^\n]|[^`\\\n])*(?:`|\\?$)|//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)", re.M)


def not_comments(data, path):
    """[(line, code)] for the lines on which splitc() in residue.sh takes code for a comment; code is what is left without the real comments. Bytes."""
    text = data.decode("latin-1")
    simple = [m.span() for m in SIMPLE.finditer(text) if m[0][0] == "/"]
    if not simple or (found := spans(text, path)) is None:
        return []
    was, now = _mask(text, simple), _mask(text, found[0])
    if not int.from_bytes(was, "big") & ~int.from_bytes(now, "big"):  # one step for the usual file, where nothing differs
        return []
    out, at = [], 0
    for no, line in enumerate(text.split("\n"), 1):
        a, b = was[at:at + len(line)], now[at:at + len(line)]
        if any(x and not y and not c.isspace() for x, y, c in zip(a, b, line)):
            out.append((no, "".join(" " if x and y else c for x, y, c in zip(a, b, line)).encode("latin-1")))
        at += len(line) + 1
    return out


def _mask(text, found):
    m = bytearray(len(text))
    for s, e in found:
        m[s:e] = b"\1" * (e - s)
    return m


def _ends(rx, text, at):
    """The raw-string opening whose quote is at `at`, or None."""
    for back in range(at, max(-1, at - 40), -1):
        m = rx.match(text, back)
        if m and text.find('"', back) == at:
            return m
    return None


def _run(text, start, args, stack, strings):
    """Read one string from start and note it; the code inside it goes on the stack until its bracket closes."""
    j, code = _string(text, start, *args)
    strings.append((start, j if j >= 0 else len(text)))
    if code:
        stack.append([args, 0])
    return j


def _page(text, i, comments):
    """The page around the PHP code from i on: its // lines are comments of a script. Index after the next opening tag."""
    m = PHP_OPEN.search(text, i)
    end = m.start() if m else len(text)
    tick = text.find("`", 0, end)  # a string of a script can span lines
    comments += [c.span(1) for c in PAGE_COMMENT.finditer(text, i, end if tick < 0 else max(i, tick))
                 if not text[max(0, c.start() - 3):c.start()].rstrip("\r\n").endswith("\\")]
    return m.end() if m else end


def _glued(text, at, nearest):
    """In JavaScript: is this /* rather JSX text? Right after a word or a path, or after a word with no end on the line. One that ends on the line is
    a comment when no tag or code can start in it. None: a quote in it, which opens a string only in text. The caller asks only before an end tag, which JSX text has."""
    line = text[max(text.rfind("\n", max(0, at - 200), at) + 1, at - 200):at]
    e = nearest("*/", at + 2)
    ends = e < nearest("\n", at)
    if re.search(r"[\w/>.$*-]$", line):
        if not ends or re.search(r"(?<![\w$.])\d[\w.]*$", line):
            return not ends
        inside = text[at:e]
        return None if re.search(r"[`\"']", inside) else bool(re.search(r"[<{]", inside))
    return bool(re.search(r"[\w>.][ \t]+$", line)) and not ends
