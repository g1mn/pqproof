<p align="center">
  <a href="https://g1mn.github.io/pqproof/?lang=en">
    <img src="https://raw.githubusercontent.com/g1mn/pqproof/main/assets/hero-readme.svg" alt="PQ-Proof" width="100%">
  </a>
</p>

<p align="center"><b>English</b> · <a href="https://github.com/g1mn/pqproof/blob/main/README.ko.md">한국어</a></p>

<p align="center">
  <a href="https://github.com/g1mn/pqproof/actions/workflows/ci.yml"><img src="https://github.com/g1mn/pqproof/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://pypi.org/project/pqproof/"><img src="https://img.shields.io/badge/pypi-v0.20.0-blue" alt="PyPI"></a>
  <a href="https://github.com/g1mn/pqproof/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/g1mn/pqproof"><img src="https://api.scorecard.dev/projects/github.com/g1mn/pqproof/badge" alt="OpenSSF Scorecard"></a>
  <a href="https://www.bestpractices.dev/projects/16982"><img src="https://www.bestpractices.dev/projects/16982/badge" alt="OpenSSF Best Practices"></a>
</p>

<p align="center">
  <b>Finds RSA, ECDSA and other quantum-vulnerable public-key crypto in your code, before and after a PQC migration.</b><br>
  Offline static analysis. Your code is not run or sent anywhere, and no AI model takes part in the verdict.
</p>

```bash
uvx pqproof inventory .                      # with uv, no install, at the top of your repository
pip install pqproof && pqproof inventory .   # the same with pip
```

<p align="center"><img src="https://raw.githubusercontent.com/g1mn/pqproof/main/assets/inventory.svg" alt="pqproof inventory on the bundled example: classical public-key lines per family, then file, line and algorithm from the CBOM" width="100%"></p>
<p align="center"><sub>Real output of pqproof 0.20.0 on the bundled example, with two lines left out and long paths shortened.</sub></p>

| When | Command | What you get |
|---|---|---|
| Before a migration | `pqproof inventory .` | where classical public-key crypto is used, as a CBOM (CSV and CycloneDX 1.7), no verdict |
| After it | `pqproof before/ after/` | one verdict from the same rules on both trees, and evidence anyone can recompute |
| In CI | `pqproof check .` | a verdict on the tree as it is now, so classical crypto does not come back unnoticed |

**It misses some.** On 459 files that use classical public-key crypto, from 51 public repositories it had not seen before, 0.18.0 missed 42 (9.2%, or 16.6% when files are weighted by how they were sampled) and 23 with `ASK=1` (5.0%, weighted 11.5%). The target set before measuring is 2%. When nothing is found, still check production settings and vendor components.

**You need** Python 3.9+, bash 3.2+ and OpenSSL, on Linux or macOS. On Windows, run it inside WSL. In a container or CI job, set `PQPROOF_LANG=en` for English output.

## Quick start

The result folder lands in the folder you run from, or next to the checked folder when you run from inside it (in a container where that parent folder is read-only, set `OUT`). After `pip install pqproof`, or with `uvx` in front:

```bash
pqproof check .                      # the tree as it is now, with a verdict
pqproof before/ after/               # after the migration: judge both trees by the same rules
pqproof --verify <output folder>     # recompute the evidence hash and every file hash
pqproof doctor                       # what it found on this machine and what is missing
```

To see a passing verdict, run the bundled before and after trees, where RSA and ECDSA moved to ML-KEM-768 and ML-DSA-65:

```bash
ex=$(pqproof examples)
pqproof "$ex/classic" "$ex/pqc"       # a pass
```

When the rules cannot tell what a classical name is for, the run lists it and leaves it out of the verdict. With `ASK=1` the tool asks about each one, and the run is undecided (exit code 3) until the code changes or a person writes the reason in the allowlist ([answer a question](https://github.com/g1mn/pqproof/blob/main/guide/allowlist.md#answer-a-question)).

In GitHub Actions, start with `mode: inventory` before a migration. With `mode: check`, the lines still left show up as code scanning alerts. Pin commit SHAs in your own workflow; the [CI guide](https://github.com/g1mn/pqproof/blob/main/guide/ci.md) has full examples.

```yaml
permissions:
  contents: read
  security-events: write
  actions: read
steps:
  - uses: actions/checkout@v7
  - uses: g1mn/pqproof@v0.20.0
    id: pqproof
    with: { mode: check, converted: ., fail-on: never }
  - uses: github/codeql-action/upload-sarif@v4
    if: steps.pqproof.outputs.sarif-file != ''
    with: { sarif_file: "${{ steps.pqproof.outputs.sarif-file }}" }
```

Guides: [Quick start](https://github.com/g1mn/pqproof/blob/main/guide/quickstart.md) · [Configuration](https://github.com/g1mn/pqproof/blob/main/guide/configuration.md) · [Allowlist](https://github.com/g1mn/pqproof/blob/main/guide/allowlist.md) · [Systems](https://github.com/g1mn/pqproof/blob/main/guide/systems.md) · [Outputs](https://github.com/g1mn/pqproof/blob/main/guide/outputs.md) · [CI](https://github.com/g1mn/pqproof/blob/main/guide/ci.md) · [Implementation check](https://github.com/g1mn/pqproof/blob/main/guide/impl.md) · [Design](https://github.com/g1mn/pqproof/blob/main/DESIGN.md) · [History](https://github.com/g1mn/pqproof/blob/main/HISTORY.md) · [Changelog](https://github.com/g1mn/pqproof/blob/main/CHANGELOG.md) · [Contributing](https://github.com/g1mn/pqproof/blob/main/CONTRIBUTING.md) · [Roadmap](https://github.com/g1mn/pqproof/blob/main/ROADMAP.md) · [Standards mappings](https://github.com/g1mn/pqproof/tree/main/mappings) · [Security](https://github.com/g1mn/pqproof/blob/main/SECURITY.md)

<p align="center"><img src="https://raw.githubusercontent.com/g1mn/pqproof/main/assets/demo.svg" alt="pqproof judging the bundled before and after trees, then re-checking the evidence" width="100%"></p>
<p align="center"><sub>Real output of pqproof 0.20.0 with <code>--lang en</code>. Without it the console follows the locale: Korean for a Korean, C or POSIX locale, English for any other. The result folder is the same either way.</sub></p>

Tried PQ-Proof on something? If you like, leave a line in [Show and tell](https://github.com/g1mn/pqproof/discussions/categories/show-and-tell) about what you ran it on, for example "inventory on a Go service, two false hits". What did not fit is just as useful. It helps decide what to work on next, and no company name or code is needed.

## More

[g1mn.github.io/pqproof](https://g1mn.github.io/pqproof/?lang=en) has what it judges, public test results, limits, release notes, and mappings to NIST IR 8547, the Korean pilot call, the KISA private-sector guide draft and AI security manual, and draft NIS guidelines, among others. For KpqC algorithms, the [implementation check](https://github.com/g1mn/pqproof/blob/main/guide/impl.md) matches answers against pinned reference KATs without running the implementation.

<p align="center">
  <a href="https://g1mn.github.io/pqproof/?lang=en#sec-flow"><img src="https://raw.githubusercontent.com/g1mn/pqproof/main/assets/how-it-works.en.gif" alt="How PQ-Proof works: the trees before and after go through the same fixed rules to one verdict and an evidence hash anyone can recompute" width="100%"></a>
</p>

Built for the 2026 PQC Transition Hackathon in Korea, where the entry that used it won the Grand Prize (Deputy Prime Minister's Award). The Ministry of Science and ICT, KISA, and the National Intelligence Service (NIS) have not reviewed or endorsed it.

## Contributing

Issues, pull requests and mapping corrections are welcome; start from [good first issues](https://github.com/g1mn/pqproof/contribute). PQC migration experience is enough for a mapping correction, and English is fine everywhere.

Read [CONTRIBUTING.md](https://github.com/g1mn/pqproof/blob/main/CONTRIBUTING.md) for local checks and the [Code of Conduct](https://github.com/g1mn/pqproof/blob/main/CODE_OF_CONDUCT.md). How the project is run is in [GOVERNANCE.md](https://github.com/g1mn/pqproof/blob/main/GOVERNANCE.md), and the security reasoning in [ASSURANCE.md](https://github.com/g1mn/pqproof/blob/main/ASSURANCE.md).

## Related

[PQ-Proof Agent](https://github.com/g1mn/pq-proof) (`g1mn/pq-proof`, a Vultr Agent Rush entry) is the AI agent that does the migration; this repository is the offline check. [pq-verify](https://pypi.org/project/pq-verify/) audits NIST PQC libraries, and `pqproof impl judge --pq-verify` puts that audit into the same evidence.

## License

MIT © 2026 [g1mn](https://github.com/g1mn)

Quotes from the AI Security Threat Mitigation Manual (Ministry of Science and ICT and KISA) on the site and in its data are not covered by MIT; they follow KOGL Type 4 (attribution, non-commercial, no derivatives). Short quotes from public documents in `mappings/` are not covered by MIT either; each file names its source. Fonts embedded in docs/index.html are under the SIL Open Font License 1.1, and the page includes the license text.
