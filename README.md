# NTFS Anti-Forensics Detector

`$MFT`, `$UsnJrnl:$J`, `$LogFile`을 파싱하여 DuckDB에 적재하고, 기법별
Feature를 추출한 뒤 Hiding, Wiping, Timestomping 모델을 순차 실행하는
파일 단위 NTFS 안티포렌식 탐지 도구입니다.

전체 실행 흐름은 다음과 같습니다.

```text
입력 검증
  → Rust Parser 실행
  → Parser CSV 3종 검증·DuckDB 적재
  → 기법별 Feature Parquet 생성
  → Hiding → Wiping → Timestomping 모델 실행
  → 터미널 결과 및 result.csv 생성
```

현재 포함된 모델 번들은 다음과 같으며, 각 번들의 manifest와 Feature Schema를
실행 계약으로 사용합니다.

| 기법 | 모델 형식 | 모델 Feature 수 | 결측값 처리 |
|---|---|---:|---|
| Hiding | XGBoost UBJ (`model.ubj`) | 9 | XGBoost 내부 처리 |
| Wiping | CatBoost CBM (`model.cbm`) | 9 | CatBoost 내부 처리 |
| Timestomping | scikit-learn Pipeline (`model.joblib`) | 7 | Pipeline 내부 중앙값 대치 |

세 번들은 모두 `bundle_version=v2`입니다. Adapter는 모델의 positive class
확률을 `predict_proba()`로 얻어 각 manifest의 임계값과 비교하며, 현재 세
임계값은 모두 `0.5`입니다.

## 실행 환경

- Python `3.12.x` (`>=3.12,<3.13`)
- Rust stable toolchain 및 Cargo: 소스에서 Parser를 빌드할 때 필요
- 지원 Parser 대상
  - Linux x86-64
  - Windows x86-64
  - macOS Apple Silicon
  - macOS Intel

Docker 배포는 사용하지 않습니다. Python과 Rust 설치 여부는 다음 명령으로
확인할 수 있습니다.

```shell
python3.12 --version
rustc --version
cargo --version
```

macOS에서는 XGBoost 실행에 OpenMP 런타임이 필요합니다. Homebrew를 사용하는
경우 다음 명령으로 설치합니다.

```shell
brew install libomp
```

## Git clone 후 운영체제별 빌드 및 설치

아래 과정은 모델과 현재 운영체제용 Rust Parser를 포함한 도구를 소스에서
빌드하여 Python 가상환경에 설치합니다. 지원·검증된 대상은 Linux x86-64,
Windows x86-64, macOS Apple Silicon 및 macOS Intel입니다. Git, Python
3.12.x, Rust stable toolchain과 Cargo가 먼저 설치되어 있어야 합니다.

### macOS

Python 3.12와 `libomp`가 없다면 먼저 설치합니다. Rust가 없다면 공식
`rustup` 설치 명령을 실행한 뒤 새 셸을 열거나 Cargo 환경을 불러옵니다.

```shell
brew install python@3.12 libomp
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"

git --version
python3.12 --version
rustc --version
cargo --version

git clone https://github.com/firstAlcoholNextNoodles/NTFS_Anti_Forensics_Detector.git
cd NTFS_Anti_Forensics_Detector

python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip setuptools wheel
python scripts/build_parser.py
python -m pip install .
ntfs-af --help
```

이미 설치된 Python, Rust 또는 `libomp`는 다시 설치할 필요가 없습니다.

### Linux x86-64

배포판에 맞는 방법으로 Git과 Python 3.12를 먼저 설치합니다. Rust가 없다면
다음 `rustup` 명령으로 설치합니다.

```shell
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"

git --version
python3.12 --version
rustc --version
cargo --version

git clone https://github.com/firstAlcoholNextNoodles/NTFS_Anti_Forensics_Detector.git
cd NTFS_Anti_Forensics_Detector

python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip setuptools wheel
python scripts/build_parser.py
python -m pip install .
ntfs-af --help
```

### Windows x86-64 PowerShell

Git, Python 3.12, Rust stable 및 MSVC C++ Build Tools를 먼저 설치합니다. 새
PowerShell에서 다음 순서로 실행합니다.

```powershell
git --version
py -3.12 --version
rustc --version
cargo --version

git clone https://github.com/firstAlcoholNextNoodles/NTFS_Anti_Forensics_Detector.git
Set-Location NTFS_Anti_Forensics_Detector

py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip setuptools wheel
python scripts/build_parser.py
python -m pip install .
ntfs-af --help
```

PowerShell 실행 정책 때문에 가상환경 활성화가 차단되면 조직 또는 시스템의
보안 정책을 확인한 뒤 허용된 방법으로 활성화해야 합니다.

### 분석 실행

가상환경이 활성화된 상태에서 대화형으로 실행할 수 있습니다.

```shell
ntfs-af
```

또는 네 경로를 모두 단축 옵션으로 지정합니다. macOS와 Linux 예시는 다음과
같습니다.

```shell
ntfs-af \
  -m '/evidence/$MFT' \
  -j '/evidence/$J' \
  -l '/evidence/$LogFile' \
  -o '/analysis/output'
```

Windows PowerShell에서는 다음과 같이 실행합니다.

```powershell
ntfs-af `
  -m 'C:\evidence\$MFT' `
  -j 'C:\evidence\$J' `
  -l 'C:\evidence\$LogFile' `
  -o 'C:\analysis\output'
```

두 실행 방식 모두 입력 요약을 확인한 뒤 `Y`를 입력해야 분석을 시작합니다.

## 로컬 개발용 editable 설치

소스 수정 내용을 재설치 없이 반영하려면 저장소 루트에서 Python 3.12
가상환경을 만들고 editable 모드로 설치합니다.

macOS 또는 Linux:

```shell
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
```

Windows PowerShell:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
```

현재 OS와 CPU에 맞는 Rust Parser를 빌드하여 Python 패키지 리소스에
설치한 뒤 프로젝트를 설치합니다.

```shell
python scripts/build_parser.py
python -m pip install -e .
ntfs-af --help
```

`scripts/build_parser.py`는 생성한 실행 파일과 SHA-256 manifest를 다음
경로에 배치합니다.

```text
src/ntfs_anti_forensics_detector/resources/parser/<rust-target>/
```

다른 Rust target과 해당 target용 링커·컴파일 도구를 로컬에 준비했다면 다음처럼
지정할 수 있습니다. `rustup target add`는 Rust 표준 라이브러리만 추가하므로
다른 운영체제로 크로스 컴파일할 때 필요한 링커까지 설치하지는 않습니다.

```shell
rustup target add x86_64-unknown-linux-gnu
python scripts/build_parser.py --target x86_64-unknown-linux-gnu
```

## Wheel 빌드와 설치

현재 플랫폼용 Parser를 포함하는 Wheel은 다음 순서로 생성합니다.

```shell
python scripts/build_parser.py
python -m pip wheel . --no-deps --wheel-dir dist
python -m pip install dist/ntfs_anti_forensics_detector-*.whl
```

로컬에서 만든 Wheel에는 현재 빌드한 Parser target만 포함됩니다. 네 가지
지원 target을 모두 포함한 배포 Wheel은 GitHub의 `Build parser binaries`
Actions workflow에서 생성합니다.

1. GitHub 저장소의 **Actions** 탭을 엽니다.
2. **Build parser binaries** workflow를 선택합니다.
3. **Run workflow**를 실행합니다.
4. 모든 matrix job과 package job이 성공하면
   `ntfs-anti-forensics-detector-wheel` artifact를 내려받습니다.
5. artifact의 Wheel을 Python 3.12 환경에 설치합니다.

```shell
python3.12 -m pip install ntfs_anti_forensics_detector-*.whl
ntfs-af --help
```

배포 Wheel에는 지원 플랫폼별 Parser와 Hiding, Wiping, Timestomping 모델
번들이 패키지 리소스로 포함됩니다. 실행 시 현재 플랫폼과 일치하는 Parser만
선택하고 manifest와 파일 SHA-256을 검증합니다.

## 입력 준비

도구에는 디스크 이미지 자체가 아니라 이미지에서 확보한 다음 세 NTFS
아티팩트가 필요합니다.

```text
$MFT
$UsnJrnl의 $J 스트림
$LogFile
```

세 입력은 서로 다른 비어 있지 않은 일반 파일이어야 합니다. 입력 파일은
읽기 전용으로 사용하며, Parser 실행 전후의 크기와 SHA-256을 비교합니다.

출력 루트는 심볼릭 링크가 아닌 디렉터리여야 하며, 존재하지 않는 경우 도구가
생성합니다. 출력 루트가 존재하면 해당 디렉터리에, 존재하지 않으면 그 상위
디렉터리에 쓰기 권한이 있어야 합니다.

셸에서 `$`는 변수 기호로 해석될 수 있으므로 경로를 따옴표로 감싸는 것을
권장합니다.

## 사용 방법

### 대화형 실행

```shell
ntfs-af
```

화면 안내에 따라 `$MFT`, `$J`, `$LogFile`, 출력 루트 경로를 차례로 입력한
후 최종 확인 단계에서 분석을 승인합니다. 파일을 터미널에 끌어다 놓아 경로를
입력할 수도 있습니다.

### 직접 옵션 실행

```shell
ntfs-af \
  -m '/evidence/$MFT' \
  -j '/evidence/$J' \
  -l '/evidence/$LogFile' \
  -o '/analysis/output'
```

직접 옵션 실행에서도 입력 요약과 최종 확인 과정이 표시됩니다. `-m`, `-j`,
`-l`, `-o`는 모두 지정하거나 모두 생략해야 하며, 확인 입력을 위해 대화형
TTY에서 실행해야 합니다.

| 옵션 | 의미 |
|---|---|
| `-m` | `$MFT` 파일 경로 |
| `-j` | `$UsnJrnl:$J` 파일 경로 |
| `-l` | `$LogFile` 파일 경로 |
| `-o` | 분석별 디렉터리를 생성할 출력 루트 |
| `--help` | 도움말 출력 |

## 진행 상태와 탐지 결과

분석 중에는 다음 7단계 상태가 순서대로 출력됩니다.

```text
1. Input Validation
2. Parsing
3. CSV Validation
4. Database Load
5. Feature Extraction
6. Model Inference
7. Result Generation
```

각 모델은 파일 단위로 `DETECTED` 또는 `NOT DETECTED`를 반환하며 터미널에는
Hiding, Wiping, Timestomping 순서로 표시됩니다.

```text
HIDING: entry=47 filename=carrier_1.txt DETECTED
WIPING: entry=6 filename=$Bitmap NOT DETECTED
TIMESTOMPING: entry=39 filename=normal_1.dat DETECTED
```

한 모델이 실패하면 성공한 모델의 결과는 계속 출력하고 전체 실행을 부분 성공으로
처리합니다. 0행 Feature Parquet도 해당 모델만 실패하며 다른 모델은 계속
실행합니다. 세 모델이 모두 실패하면 전체 분석이 실패합니다.

## 출력 구조

출력 루트 아래에 매 실행마다 고유한 `analysis_id` 디렉터리가 생성됩니다.

```text
<output-root>/<YYYYMMDD-HHMMSS-8hex>/
├── parsed/
│   ├── mft.csv
│   ├── usn.csv
│   └── logfile.csv
├── features/
│   ├── hiding.parquet
│   ├── wiping.parquet
│   └── timestomping.parquet
├── NTFS_Anti_Forensics_Detector.duckdb
└── result.csv
```

기존 출력 루트는 사용할 수 있지만 기존 `analysis_id` 디렉터리나 결과 파일을
덮어쓰지 않습니다. 분석 DB에는 단계, 최종 상태, 시작·종료 시각, 결과 경로,
모델 성공·실패 수와 오류 메시지가 저장됩니다.

`result.csv`의 열은 과제 지침에 따라 다음 세 개로 고정됩니다.

```csv
entry,filename,label
47,carrier_1.txt,Hiding
6,$Bitmap,Wiping
```

CSV에는 `DETECTED` 행만 기록하며 `label` 값은 `Hiding`, `Wiping`,
`Timestomping` 중 하나입니다. `NOT DETECTED` 행은 터미널에는 표시하지만
CSV에는 기록하지 않습니다.

## 종료 코드

| 코드 | 의미 |
|---:|---|
| `0` | 세 모델을 포함한 분석 성공 |
| `1` | 파이프라인 실행 실패 |
| `2` | 옵션 또는 입력 경로 오류 |
| `3` | 일부 모델만 성공 |
| `4` | 입력 무결성 변경 감지 |
| `130` | 사용자가 취소하거나 인터럽트 발생 |

## 테스트

Python 전체 테스트:

```shell
python -m unittest discover -s tests -p 'test_*.py'
```

Rust Parser 테스트:

```shell
cargo test --manifest-path native/AdvancedParser/Cargo.toml
```

Wheel 빌드 검증:

```shell
python scripts/build_parser.py
python -m pip wheel . --no-deps --wheel-dir dist
python -m pip install --force-reinstall dist/ntfs_anti_forensics_detector-*.whl
ntfs-af --help
```

## Python API

Parser만 직접 실행할 수 있습니다.

```python
from ntfs_anti_forensics_detector.parsing import run_parser

result = run_parser(
    mft_path="/evidence/$MFT",
    j_path="/evidence/$J",
    logfile_path="/evidence/$LogFile",
    output_directory="/analysis/parsed",
)
```

`output_directory`는 Parser가 원자적으로 생성하므로 호출 전에 존재하지 않아야
합니다. 이미 존재하는 디렉터리나 파일은 덮어쓰지 않습니다.

전체 파이프라인은 검증된 `ArtifactPaths`와 오케스트레이터로 실행합니다.

```python
from ntfs_anti_forensics_detector.intake import ArtifactPaths
from ntfs_anti_forensics_detector.orchestrator import run_analysis

result = run_analysis(
    ArtifactPaths(
        mft="/evidence/$MFT",
        j="/evidence/$J",
        logfile="/evidence/$LogFile",
        output="/analysis/output",
    )
)
print(result.report.path)
```

## Feature 후보와 Wiping 추적 메타데이터

세 기법 모두 MFT, USN, LogFile의 파일 키를 UNION하여 후보를 만든 뒤 세
아티팩트 집계를 LEFT JOIN합니다. 따라서 한 아티팩트에만 존재하는 정확한
`entry_number + sequence_number` 키도 Feature 후보에서 제외되지 않습니다.
현재 v2 spec에 따라 Hiding 9개, Wiping 9개, Timestomping 7개의 Feature를
각 Parquet에 기록합니다.

`wiping.parquet`에는 식별자와 spec에 정의된 모델 Feature 뒤에 다음 후보 추적
메타데이터가 함께 저장됩니다.

```text
filename_source
filename_resolved
observed_in_mft
observed_in_usn
observed_in_logfile
mft_state
```

USN의 최신 파일명을 우선 사용하고 정확한 MFT 파일명으로 보완합니다. 이름을
복원할 수 없는 LogFile-only 후보는 `UNKNOWN_ENTRY_<entry>_SEQ_<sequence>`
placeholder로 보존합니다. Ground truth와 학습 label은 도구 Feature 추출에
사용하지 않습니다. 모델 Adapter는 각 번들의 `feature_schema.json`에 명시된
Feature만 선택하므로 Wiping 추적 메타데이터는 모델 입력에서 제외됩니다.
