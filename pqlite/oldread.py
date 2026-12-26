"""How 0.16.0 read comments. Frozen: prove.py also judges by this reading alone, and what it stops stays stopped, so a change here could let through
what 0.16.0 blocked. tests/test_comments.py compares the hash of this file. Other ways to read belong in ccomments.py and rules.python_code()."""
import re

GO, GOMOD, NGINX, PY, JS, ANY = "go", "go.mod", "nginx", "python", "js", "any"
JAVA = "java"

GO_TOKENS = re.compile(r"//[^\n]*|/\*.*?(?:\*/|\Z)|\"(?:\\.|[^\"\\\n])*(?:\"|$)|'(?:\\.|[^'\\\n])*(?:'|$)|`[^`]*(?:`|\Z)",
                       re.S | re.M)
GOMOD_TOKENS = re.compile(r"//[^\n]*|\"(?:\\.|[^\"\\\n])*(?:\"|$)|`[^`]*(?:`|\Z)", re.S | re.M)  # go.mod has no /* */
JS_TOKENS = re.compile(r"//[^\n]*|/\*.*?(?:\*/|\Z)|\"(?:\\.|[^\"\\\n])*(?:\"|$)|'(?:\\.|[^'\\\n])*(?:'|$)|`(?:\\.|[^`\\])*(?:`|\Z)",
                       re.S | re.M)
PY_TOKENS = re.compile(r"#[^\n]*|\"\"\"(?:\\.|[^\\])*?(?:\"\"\"|\Z)|'''(?:\\.|[^\\])*?(?:'''|\Z)|"
                       r"\"(?:\\.|[^\"\\\n])*(?:\"|$)|'(?:\\.|[^'\\\n])*(?:'|$)", re.S | re.M)
JAVA_TOKENS = re.compile(r"//[^\n]*|/\*.*?(?:\*/|\Z)|\"\"\"(?:\\.|[^\\])*?(?:\"\"\"|\Z)|\"(?:\\.|[^\"\\\n])*(?:\"|$)|"
                         r"'(?:\\.|[^'\\\n])*(?:'|$)", re.S | re.M)
LINE_COMMENT = re.compile(r"^[ \t]*#[^\n]*", re.M)
DOCSTRING = re.compile(r"(?m)^([ \t]*)[rRuUbB]?(\"\"\"|\'\'\')[\s\S]*?(?:\2|\Z)")


def _spaces(t):
    return re.sub(r"[^\n]", " ", t)


def _views(text, tokens, keep_positions=False):
    """(code, bare): comments removed; bare also empties string and rune literals. With
    keep_positions, what is removed becomes spaces (newlines kept), so offsets and line numbers
    stay: the CBOM scanner (scan.py) reads files this way to report lines."""
    def drop(t):
        return _spaces(t) if keep_positions else ""

    def code(m):
        t = m[0]
        if t.startswith("//"):
            return t if t.startswith("//go:") else drop(t)
        if t.startswith("/*"):
            return _spaces(t) if keep_positions else ("\n" if "\n" in t else " ")
        if t.startswith("#"):
            return drop(t)
        return t

    def bare(m):
        t = m[0]
        if t[:1] in "\"'`":
            q = t[:3] if t[:3] in ('"""', "'''") else t[:1]
            return q + _spaces(t[len(q):]) if keep_positions else q + q
        return code(m)
    return tokens.sub(code, text), tokens.sub(bare, text)


def views(text, kind, keep_positions=False):
    """(code, bare) of text in a language other than nginx."""
    if kind in (GO, GOMOD, JS, PY, JAVA):
        return _views(text, {GO: GO_TOKENS, GOMOD: GOMOD_TOKENS, JS: JS_TOKENS, PY: PY_TOKENS, JAVA: JAVA_TOKENS}[kind],
                      keep_positions)
    v = LINE_COMMENT.sub(lambda m: _spaces(m[0]) if keep_positions else "", text)
    return v, v


def code_lines(text, kind):
    """The code part of every line, Python docstrings left out."""
    v = views(text, kind, keep_positions=True)[0]
    if kind == PY:
        v = DOCSTRING.sub(lambda m: m[1] + re.sub(r"[^\n]", " ", m[0][len(m[1]):]), v)
    return v.split("\n")
