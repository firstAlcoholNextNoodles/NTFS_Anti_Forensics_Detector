# Model bundles

이 디렉터리는 외부에서 학습을 완료한 Hiding, Wiping, Timestomping 모델
번들을 보관한다. 도구는 모델을 학습하거나 수정하지 않으며, 구성 파일과
SHA-256을 검증한 뒤 각 기법의 Feature Parquet을 대응 모델에 전달한다.

## Directory contract

```text
src/ntfs_anti_forensics_detector/resources/models/
├── hiding/
│   ├── model.joblib
│   ├── manifest.json
│   ├── feature_schema.json
│   └── preprocessing.json
├── wiping/
│   ├── model.ubj
│   ├── manifest.json
│   ├── feature_schema.json
│   └── preprocessing.json
└── timestomping/
    ├── model.ubj
    ├── manifest.json
    ├── feature_schema.json
    └── preprocessing.json
```

모델을 교체하지 않는 현재 설계에서는 별도의 버전 하위 디렉터리를 두지
않는다. 번들 버전은 각 `manifest.json`의 `bundle_version`으로 식별한다.

## File meanings

- `model.joblib` 또는 `model.ubj`: 학습이 끝난 모델 본체다.
- `manifest.json`: 번들 버전, 탐지 기법, 런타임, 구성 파일 경로와
  SHA-256, 판정 임계값 및 출력 형식을 선언한다.
- `feature_schema.json`: 해당 모델이 입력받는 Feature의 이름과 순서를
  정의한다. 기법별 스키마는 서로 다르다.
- `preprocessing.json`: 무한대·결측값·데이터 타입 및 missing indicator
  처리 등 학습 시 적용한 전처리 계약을 정의한다.

## Technique-specific input contract

| 기법 | 입력 Parquet | 원본 Feature | 모델 입력 | 모델 |
| --- | --- | ---: | ---: | --- |
| Hiding | `hiding.parquet` | 25 | 25 | scikit-learn Pipeline joblib |
| Wiping | `wiping.parquet` | 38 | 64 | XGBoost UBJ |
| Timestomping | `timestomping.parquet` | 20 | 20 | XGBoost UBJ |

각 Parquet에는 추적용 식별자인 `analysis_id`, `entry_number`,
`sequence_number`, `filename`이 포함되지만 모델 입력에는 사용하지 않는다.
Adapter는 `feature_schema.json`에 선언된 Feature만 선언 순서대로 선택한다.

공통 전처리 순서는 다음과 같다.

1. 양·음의 무한대를 NaN으로 변환한다.
2. Feature를 `float32`로 변환한다.
3. 기법별 전처리를 적용한다.
4. 모델의 `predict()`를 호출해 0 또는 1을 받는다.
5. 1은 `Detected`, 0은 `Not Detected`로 변환한다.

기법별 전처리는 다음과 같다.

- Hiding: joblib Pipeline에 포함된
  `SimpleImputer(strategy="median", keep_empty_features=True)`가 결측값을
  처리한다.
- Wiping: `preprocessing.json`에 저장된 중앙값으로 38개 Feature를 대치한
  뒤 지정된 26개 missing indicator를 추가해 64개 입력을 만든다.
- Timestomping: 별도 대치 없이 NaN을 XGBoost의 native missing value로
  전달한다.

Wiping Adapter는 결측 여부를 대치 전에 기록한다. 38개 Feature를
`statistics_by_feature`로 대치한 뒤 `source_feature_indices` 순서의 26개
indicator를 뒤에 붙여 64개를 만들고 `XGBClassifier.predict()`를 호출한다.

기법별 Parquet이 0행이면 해당 기법은 분석 실패로 기록하고 나머지
모델은 Hiding, Wiping, Timestomping 순서로 계속 실행한다.

## Verified reference runtime

세 모델은 다음 기준 환경에서 실제 로드와 NaN 포함 예측을 검증했다.

- Python 3.12.13
- NumPy 2.0.2
- pandas 2.2.3
- scikit-learn 1.6.1
- joblib 1.5.3
- XGBoost 3.4.0
- macOS XGBoost 실행 시 OpenMP 런타임(`libomp`)

CLI·오케스트레이터와 모델 Adapter는 모델 기준 환경과 동일한 Python 3.12
런타임에서 동작한다.

## Integrity and trust

Adapter는 모델을 역직렬화하기 전에 `manifest.json`에 선언된 모델,
Feature Schema 및 전처리 파일의 SHA-256을 모두 검증해야 한다. joblib은
로드 과정에서 코드를 실행할 수 있으므로 신뢰할 수 있는 번들만 사용한다.

세 모델의 판정은 서로 독립적이므로 동일 파일에서 둘 이상의 기법이 동시에
`Detect`로 판정될 수 있다.

## Packaging

모델 번들은 `ntfs_anti_forensics_detector/resources/models/` package data로
Wheel에 포함한다. 런타임은 직접 소스 경로를 조합하지 않고
`open_packaged_model_bundle()`을 사용해 리소스를 실제 파일 경로로
materialize하고 manifest, Feature Schema, 전처리 계약과 SHA-256을 먼저
검증해야 한다.
