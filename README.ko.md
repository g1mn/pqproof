<p align="center">
  <a href="https://g1mn.github.io/pqproof/?lang=ko">
    <img src="https://raw.githubusercontent.com/g1mn/pqproof/main/assets/hero-readme.svg" alt="PQ-Proof" width="100%">
  </a>
</p>

<p align="center"><a href="https://github.com/g1mn/pqproof/blob/main/README.md">English</a> · <b>한국어</b></p>

<p align="center">
  <a href="https://github.com/g1mn/pqproof/actions/workflows/ci.yml"><img src="https://github.com/g1mn/pqproof/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://pypi.org/project/pqproof/"><img src="https://img.shields.io/badge/pypi-v0.19.0-blue" alt="PyPI"></a>
  <a href="https://github.com/g1mn/pqproof/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/g1mn/pqproof"><img src="https://api.scorecard.dev/projects/github.com/g1mn/pqproof/badge" alt="OpenSSF Scorecard"></a>
  <a href="https://www.bestpractices.dev/projects/16982"><img src="https://www.bestpractices.dev/projects/16982/badge" alt="OpenSSF Best Practices"></a>
</p>

<p align="center">
  <b>PQC 전환 전후에, 코드 속 RSA·ECDSA 같은 양자 취약 공개키 암호를 찾습니다.</b><br>
  오프라인 정적 분석 도구입니다. 코드를 실행하거나 밖으로 보내지 않고, 판정에 AI 모델을 쓰지 않습니다.
</p>

```bash
uvx pqproof inventory .                      # uv가 있으면 설치 없이, 저장소 맨 위에서
pip install pqproof && pqproof inventory .   # pip로 같은 일
```

<p align="center"><img src="https://raw.githubusercontent.com/g1mn/pqproof/main/assets/inventory.ko.svg" alt="번들 예제에 pqproof inventory를 돌린 화면: 계열별 기존 공개키 줄 수와 CBOM의 파일, 줄, 알고리즘" width="100%"></p>
<p align="center"><sub>번들 예제에 pqproof 0.19.0을 돌린 실제 출력입니다. 두 줄을 빼고 긴 경로를 줄였습니다.</sub></p>

| 언제 | 명령 | 얻는 것 |
|---|---|---|
| 전환 전 | `pqproof inventory .` | 기존 공개키 암호를 쓰는 위치를 적은 CBOM(CSV, CycloneDX 1.7). 판정은 하지 않음 |
| 전환 뒤 | `pqproof before/ after/` | 두 트리를 같은 규칙으로 본 판정과 누구나 다시 계산할 수 있는 검증 증적 |
| CI | `pqproof check .` | 지금 트리의 판정. 기존 암호가 다시 들어오면 알 수 있음 |

**미탐이 있습니다.** 처음 보는 공개 저장소 51곳에서 기존 공개키 암호를 쓰는 파일 459개로 쟀더니 0.18.0은 42개를 놓쳤습니다(9.2%, 표본을 뽑은 비율로 가중하면 16.6%). `ASK=1`로는 23개입니다(5.0%, 가중 11.5%). 측정 전에 정한 목표는 2%입니다. 아무것도 나오지 않아도 운영 설정과 공급업체 제품은 따로 확인하세요.

**필요한 것:** Linux나 macOS, Python 3.9 이상, bash 3.2 이상, OpenSSL. Windows에서는 WSL 안에서 돌립니다. 컨테이너나 CI에서 영어로 보려면 `PQPROOF_LANG=en`을 줍니다.

## 빠른 시작

결과 폴더는 명령을 실행한 폴더에 생깁니다. 검사하는 폴더 안에서 실행하면 그 폴더 옆에 생깁니다(그 부모 폴더에 쓸 수 없는 컨테이너에서는 `OUT`을 줍니다). `pip install pqproof` 뒤에, 또는 앞에 `uvx`를 붙여서 씁니다.

```bash
pqproof check .                      # 지금 트리 하나를 판정
pqproof before/ after/               # 전환 뒤: 두 트리를 같은 규칙으로 판정
pqproof --verify <output folder>     # 증적 해시와 모든 파일 해시를 다시 계산
pqproof doctor                       # 이 컴퓨터에서 찾은 것과 빠진 것
```

통과 판정을 직접 보려면 RSA·ECDSA를 ML-KEM-768·ML-DSA-65로 바꾼 번들 예제를 돌립니다.

```bash
ex=$(pqproof examples)
pqproof "$ex/classic" "$ex/pqc"       # 통과
```

옛 암호 이름이 보이는데 규칙이 쓰임새를 판단하지 못하면 목록으로 보여 주고 판정에는 넣지 않습니다. `ASK=1`을 주면 하나씩 묻습니다. 그때는 판정이 미판정(종료 코드 3)이 되고, 코드를 고치거나 사람이 까닭을 허용 목록에 적으면 풀립니다([물음에 답하기](https://github.com/g1mn/pqproof/blob/main/guide/allowlist.md#answer-a-question)).

GitHub Actions에서는 전환 전이라면 `mode: inventory`로 시작하세요. `mode: check`를 쓰면 남은 줄이 code scanning 경고로 뜹니다. 실제 워크플로에서는 커밋 SHA로 고정하세요. 전체 예시는 [CI 안내](https://github.com/g1mn/pqproof/blob/main/guide/ci.md)에 있습니다.

```yaml
permissions:
  contents: read
  security-events: write
  actions: read
steps:
  - uses: actions/checkout@v7
  - uses: g1mn/pqproof@v0.19.0
    id: pqproof
    with: { mode: check, converted: ., fail-on: never }
  - uses: github/codeql-action/upload-sarif@v4
    if: steps.pqproof.outputs.sarif-file != ''
    with: { sarif_file: "${{ steps.pqproof.outputs.sarif-file }}" }
```

안내 문서(기여 방법 말고는 영어): [빠른 시작](https://github.com/g1mn/pqproof/blob/main/guide/quickstart.md) · [설정](https://github.com/g1mn/pqproof/blob/main/guide/configuration.md) · [허용 목록](https://github.com/g1mn/pqproof/blob/main/guide/allowlist.md) · [시스템](https://github.com/g1mn/pqproof/blob/main/guide/systems.md) · [출력](https://github.com/g1mn/pqproof/blob/main/guide/outputs.md) · [CI](https://github.com/g1mn/pqproof/blob/main/guide/ci.md) · [구현 검증](https://github.com/g1mn/pqproof/blob/main/guide/impl.md) · [설계](https://github.com/g1mn/pqproof/blob/main/DESIGN.md) · [대회 이야기](https://github.com/g1mn/pqproof/blob/main/HISTORY.md) · [변경 기록](https://github.com/g1mn/pqproof/blob/main/CHANGELOG.md) · [기여 방법](https://github.com/g1mn/pqproof/blob/main/CONTRIBUTING.ko.md) · [로드맵](https://github.com/g1mn/pqproof/blob/main/ROADMAP.md) · [기준 대응표](https://github.com/g1mn/pqproof/tree/main/mappings) · [보안 신고](https://github.com/g1mn/pqproof/blob/main/SECURITY.md)

<p align="center"><img src="https://raw.githubusercontent.com/g1mn/pqproof/main/assets/demo.ko.svg" alt="pqproof가 내장 예제의 전환 전·후 트리를 판정하고 증적을 다시 확인하는 화면" width="100%"></p>
<p align="center"><sub>pqproof 0.19.0 실제 출력입니다. <code>--lang</code>을 주지 않으면 화면은 로캘을 따릅니다. 한국어·C·POSIX 로캘이면 한국어, 그 밖이면 영어로 나옵니다(결과 폴더는 같습니다).</sub></p>

PQ-Proof를 한 번이라도 돌려 보셨다면, 원하실 때 [Show and tell](https://github.com/g1mn/pqproof/discussions/categories/show-and-tell)에 무엇에 돌렸는지 한 줄 남겨 주세요. "Go 서비스에 inventory, 잘못 잡은 곳 2곳" 정도면 됩니다. 안 맞았던 점도 좋습니다. 다음에 손볼 곳을 정할 때 참고하고, 회사 이름이나 코드는 필요 없습니다.

## 더 보기

[g1mn.github.io/pqproof](https://g1mn.github.io/pqproof/?lang=ko)에 판정 기준, 공개 시험 결과, 한계, 릴리스 기록과 대응표(NIST IR 8547, 2026 시범전환 공모안내서, KISA 민간 전환 가이드 초안, KISA AI 보안 위협 대응 매뉴얼, 국정원 가이드라인 초안 등)가 있습니다. KpqC 알고리즘은 [구현 검증](https://github.com/g1mn/pqproof/blob/main/guide/impl.md)에서 답안을 미리 고정해 둔 참조 버전 KAT와 대조합니다. 구현은 실행하지 않습니다.

<p align="center">
  <a href="https://g1mn.github.io/pqproof/?lang=ko#sec-flow"><img src="https://raw.githubusercontent.com/g1mn/pqproof/main/assets/how-it-works.ko.gif" alt="PQ-Proof 동작 흐름: 전환 전과 후의 트리를 같은 규칙으로 검사해 판정과 누구나 다시 계산할 수 있는 증적 해시를 남긴다" width="100%"></a>
</p>

2026년 양자내성암호 전환 해커톤을 위해 만들었고, 이 도구를 쓴 출품작이 대상(부총리상)을 받았습니다. 과학기술정보통신부, KISA, 국가정보원 어느 곳도 이 도구를 검토하거나 보증하지 않았습니다.

## 기여

이슈, 풀 리퀘스트, 대응표 정정을 환영합니다. [처음 기여하기 좋은 이슈](https://github.com/g1mn/pqproof/contribute)부터 보세요. 대응표 정정은 PQC 전환 경험만으로 할 수 있고, 어디서든 영어로 써도 됩니다.

로컬 확인 방법은 [CONTRIBUTING.ko.md](https://github.com/g1mn/pqproof/blob/main/CONTRIBUTING.ko.md)와 [행동 강령](https://github.com/g1mn/pqproof/blob/main/CODE_OF_CONDUCT.md)을 보세요. 프로젝트 운영 방식은 [GOVERNANCE.md](https://github.com/g1mn/pqproof/blob/main/GOVERNANCE.md)에, 보안 근거는 [ASSURANCE.md](https://github.com/g1mn/pqproof/blob/main/ASSURANCE.md)에 있습니다.

## 관련 저장소

[PQ-Proof Agent](https://github.com/g1mn/pq-proof)(`g1mn/pq-proof`, Vultr Agent Rush 출품작)는 전환을 실행하는 AI 에이전트이고, 이 저장소는 오프라인 검증 도구입니다. [pq-verify](https://pypi.org/project/pq-verify/)는 NIST PQC 라이브러리를 감사하는 도구이며, `pqproof impl judge --pq-verify`를 쓰면 그 감사 결과가 같은 증적에 들어갑니다.

## 라이선스

MIT © 2026 [g1mn](https://github.com/g1mn)

사이트와 그 데이터에 실린 「AI 보안 위협 대응 매뉴얼」(과학기술정보통신부·KISA) 인용문은 MIT가 아니라 공공누리 제4유형(출처표시, 상업적 이용금지, 변경금지)을 따릅니다. `mappings/`에 실린 공개 문서의 짧은 인용도 MIT 대상이 아니며, 파일마다 출처를 적었습니다. docs/index.html에 넣은 글꼴은 SIL Open Font License 1.1을 따르고, 라이선스 원문은 페이지에 있습니다.
