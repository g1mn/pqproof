# Allowlist

A migration often keeps a few classical lines on purpose: a reader for data sealed before the change, or a check of a partner's signature until the partner moves. The allowlist records each such place with a reason. Allowed lines leave the blocking count but stay in the evidence with their reason. The tool cannot judge a reason, so a person has to read it.

## Write one

```json
{"unconverted": [
  {"where": "src/main/java/com/acme/vault/OldKeyReader.java:18-41",
   "what": "RSA-OAEP unwrap of data keys sealed before the migration",
   "why": "Reads records written before the switch and re-seals them with ML-KEM-768. Delete after the re-seal job reports zero old records.",
   "kind": "fallback"}
]}
```

`examples/allowlist/unconverted.json` has a second, reviewed entry, and `schemas/unconverted.schema.json` is the schema. Pass the file with `ALLOW=path`, or keep it at `<W>/notes/unconverted.json` next to `<W>/orig`.

- `where`: `file:line`, `file:start-end`, `file:15,24-40`, a path, or a glob, in the fixed tree. A bare file name must match exactly one file. A line range past the end of the file, a missing file or a glob over several code files makes the whole entry invalid, so shifted line numbers are never trusted.
- `why`: required. Say why the line stays and when it goes.
- `kind`: one of `fallback` (reads data from before the change), `boundary` (a partner or system outside the migration), `kept`, `exception` (an accepted risk), `false-positive` (the name matched but it is not classical cryptography) or `vendored`. Another word gets a warning and the entry still counts.
- `what`: free text.
- `expires_at` (optional, `YYYY-MM-DD`): after this date the entry still allows its lines, but `r-allow` needs review, or fails under `REQUIRE_REVIEW=1`, and the verdict line counts it. Thirty days before, the run warns. A value that is not a `YYYY-MM-DD` date gets a warning and is ignored, so the entry never expires; check the warnings, even under `REQUIRE_REVIEW=1`.
- `approval_ref` (optional): a ticket or approval number, copied to the evidence.
- `residual_risk`, `compensating_control`, `replacement_plan` (optional, from 0.6.0): for a place that cannot move yet, the risk that remains, what limits it meanwhile, and when and how it gets replaced. They stay in the copy of the list in the evidence (`artifacts/allow-list.json`). An `exception` entry in use with any of the three missing gets a warning, and `r-allow` counts how many exception entries have all three. The verdict does not change.
- Any other field gets a warning, because the tool does not read it.

Some lines never get an entry. ML-KEM-512, ML-DSA-44, SLH-DSA 128, Falcon-512 and FN-DSA-512 are never allowed, and from 0.6.0 neither is a classical key whose stated size is below 112-bit security: RSA, DSA, DH or ElGamal under 2048 bits, or a curve under 224 bits (P-192, secp160, sect163).

Without `ASK=1`, some lines need no entry. An X25519 or ECDH line in the same function as ML-KEM code counts as the classical half of a hybrid. A line in a `Legacy*.java` file, or one with `legacy` in its code (not in a comment), is allowed when neither it nor the three lines below it writes (no key generation, signing, token or certificate signing, or encryption). With `ASK=1` (0.18.0) such a line is a question.

## Answer a question

From 0.18.0 on, a run with `ASK=1` asks about what it can see and not judge. Each question keeps `a-cbom` undecided (exit 3) until the code changes or a person writes the reason. `tables/report.md` lists the questions with the field to copy.

| The question | How to answer it |
|---|---|
| A line that looks like half of a hybrid or like the reading of old data, or an API call whose algorithm the scanner could not read | an entry with that line in `where` |
| A file that has a classical name and nothing that blocks | an entry with the file in `where` and its `names_digest` |
| Test code that uses classical algorithms, one question for the whole tree | an entry with a test folder or file in `where` and the `tests_digest` |

```json
{"unconverted": [
  {"where": "src/net/curves.go", "names_digest": "8b0c235c2218b2f1b67c348af02d0d3f",
   "why": "The table names the groups a peer can offer. The server picks from the list in config.go, which has X25519MLKEM768 only.",
   "kind": "false-positive"},
  {"where": "tests", "tests_digest": "2f6c1f5a0be1b7d0c3a4e5968778695a",
   "why": "The tests open files sealed before the change.", "kind": "fallback"}
]}
```

- A digest covers the file paths, the names and the text of their lines. When a name is added or one of the lines changes, the entry stops counting and the question comes back with a warning. Code added above the line changes nothing.
- An entry with `names_digest` is for one file, without a line range or a glob, and answers for the names only. It never allows a line that blocks.
- `tests_digest` covers every test line that uses a classical algorithm in the tree. The run lists all of them. Product code has no such entry: each file is answered on its own.
- In a file that already blocks, in the scan or in the `c-classic` check, the other names are shown beside that finding ("shown beside a stop") and are asked about once the finding is gone. Names in a file with another open question are shown beside that question.
- Without `ASK=1` nothing is asked. The verdict line says how many places were not checked, for example `VERDICT=PASS (3 places with classical names not checked)`. `tables/report.md` lists them for up to 20 files, and `tables/cbom-fixed.csv` lists all. With `SCOPE=kex`, names that only signatures use are left out. A code or settings file that could not be read counts as one place. Names in comments, documents and test code that no rule judged are listed with `ASK=1` only. An entry that only answers a question counts as unused in such a run, so give every run of a tree the same setting.

## Review it

A person who read an entry adds `reviewed_by` (a name or account) and `reviewed_at` (`2026-11-18`, `2026-11-18T10:30` or with an offset). For a list whose entries have no pair of their own, one pair at the top works with a `reviewed_digest` that the run prints:

```
사람 확인: ... 맨 위에 reviewed_by·reviewed_at 과 reviewed_digest="f80af1efdb7c95c5" 를 적는다
```

```json
{"reviewed_by": "j.kim", "reviewed_at": "2026-11-18T10:30:00+09:00", "reviewed_digest": "f80af1efdb7c95c5",
 "unconverted": [ ... ]}
```

Adding or editing an entry changes the digest, and every entry under the top pair then counts as not reviewed again. `expires_at`, `approval_ref` and the three exception fields are part of the digest when they are set, so moving a date or rewriting a plan needs a new review. With `REVIEW_MAX_AGE_DAYS=N`, a review older than N days counts as missing.

Without `REQUIRE_REVIEW=1`, unreviewed entries keep the pass and show on the verdict line (`VERDICT=PASS (2 allowed entries not yet reviewed by a person)`). With `REQUIRE_REVIEW=1` they fail `r-allow`. Use `1` for real reviews.

## What else it checks

- **Unused entries.** An entry that covers no classical line in the fixed tree would hide lines when the same list is run against another tree, such as the original. It fails `r-allow` under `REQUIRE_REVIEW=1`. Delete it, unless it answers a question of the runs with `ASK=1`.
- **Write paths.** An allowed line, or one of the three lines below it in the same function, that creates a key, a signature or ciphertext goes to "needs review" with its location.
- **Removed files.** An entry for a file the fix deleted counts as unused when it covers classical lines in the original.

## Keep it with a person

Whoever writes the code should not also approve its allowlist. In CI, read the list from the base commit, so a pull request cannot add an entry and its review fields together, and require a security owner for the file with CODEOWNERS. The examples in [ci.md](ci.md) do both. The full rules are in [DESIGN.md](../DESIGN.md#allow-rules).
