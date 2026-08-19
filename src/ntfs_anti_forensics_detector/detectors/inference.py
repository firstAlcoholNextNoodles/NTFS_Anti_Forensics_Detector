"""File-level inference adapters for the three packaged detector models."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
from pathlib import Path
from typing import Final

from .bundles import ModelBundle, open_packaged_model_bundle
from .errors import ModelBundleError, ModelInferenceError


DETECTOR_ORDER: Final = ("hiding", "wiping", "timestomping")
IDENTIFIER_COLUMNS: Final = (
    "analysis_id",
    "entry_number",
    "sequence_number",
    "filename",
)


class DetectionLabel(IntEnum):
    """Stable binary model output contract."""

    NOT_DETECTED = 0
    DETECTED = 1

    @property
    def display(self) -> str:
        return "DETECTED" if self is DetectionLabel.DETECTED else "NOT DETECTED"


@dataclass(frozen=True, slots=True)
class ModelParquetInputs:
    """One independently generated Feature Parquet per detector."""

    hiding: Path
    wiping: Path
    timestomping: Path

    def path_for(self, technique: str) -> Path:
        if technique not in DETECTOR_ORDER:
            raise ValueError(f"Unsupported detector technique: {technique}")
        return Path(getattr(self, technique))


@dataclass(frozen=True, slots=True)
class FileDetectionResult:
    """One model prediction tied to its source NTFS file key."""

    analysis_id: str
    entry_number: int
    sequence_number: int
    filename: str
    technique: str
    label: DetectionLabel


@dataclass(frozen=True, slots=True)
class TechniqueInferenceResult:
    """All successful file predictions for one detector."""

    technique: str
    parquet_path: Path
    rows: tuple[FileDetectionResult, ...]


@dataclass(frozen=True, slots=True)
class TechniqueInferenceFailure:
    """One isolated detector failure that did not stop the remaining models."""

    technique: str
    parquet_path: Path
    stage: str
    message: str


@dataclass(frozen=True, slots=True)
class ModelInferenceRunResult:
    """Sequential three-model run with per-technique partial failure state."""

    results: tuple[TechniqueInferenceResult, ...]
    failures: tuple[TechniqueInferenceFailure, ...]

    @property
    def is_partial_success(self) -> bool:
        return bool(self.results) and bool(self.failures)

    @property
    def succeeded(self) -> bool:
        return len(self.results) == len(DETECTOR_ORDER) and not self.failures


def _inference_error(
    message: str,
    *,
    stage: str,
    technique: str,
    path: Path | None = None,
) -> ModelInferenceError:
    return ModelInferenceError(
        message,
        stage=stage,
        technique=technique,
        path=path,
    )


def _read_feature_parquet(parquet_path: str | Path, *, technique: str):
    try:
        import duckdb
    except ImportError as error:
        raise _inference_error(
            "DuckDB is required for model inference",
            stage="runtime_dependency",
            technique=technique,
        ) from error

    source_value = Path(parquet_path).expanduser()
    if source_value.is_symlink():
        raise _inference_error(
            f"Feature Parquet cannot be a symbolic link: {source_value}",
            stage="input_validation",
            technique=technique,
            path=source_value,
        )
    try:
        source = source_value.resolve(strict=True)
    except OSError as error:
        raise _inference_error(
            f"Cannot resolve {technique} Feature Parquet: {error}",
            stage="input_validation",
            technique=technique,
            path=source_value,
        ) from error
    if not source.is_file():
        raise _inference_error(
            f"Feature Parquet is not a file: {source}",
            stage="input_validation",
            technique=technique,
            path=source,
        )

    try:
        with duckdb.connect(database=":memory:") as connection:
            frame = connection.execute(
                "SELECT * FROM read_parquet(?)",
                [str(source)],
            ).fetchdf()
    except (duckdb.Error, OSError) as error:
        raise _inference_error(
            f"Cannot read {technique} Feature Parquet: {error}",
            stage="parquet_read",
            technique=technique,
            path=source,
        ) from error

    if frame.empty:
        raise _inference_error(
            f"{technique} Feature Parquet has zero rows",
            stage="empty_input",
            technique=technique,
            path=source,
        )
    return source, frame


def _select_features(frame, bundle: ModelBundle):
    try:
        import numpy as np
        import pandas as pd
    except ImportError as error:
        raise _inference_error(
            "NumPy and pandas are required for model inference",
            stage="runtime_dependency",
            technique=bundle.technique,
            path=bundle.root,
        ) from error

    columns = tuple(str(value) for value in frame.columns)
    if len(set(columns)) != len(columns):
        raise _inference_error(
            f"{bundle.technique} Feature Parquet contains duplicate columns",
            stage="schema_validation",
            technique=bundle.technique,
        )
    required = (*IDENTIFIER_COLUMNS, *bundle.feature_names)
    missing = tuple(name for name in required if name not in columns)
    if missing:
        raise _inference_error(
            f"{bundle.technique} Feature Parquet is missing columns: {missing}",
            stage="schema_validation",
            technique=bundle.technique,
        )

    try:
        selected = frame.loc[:, bundle.feature_names].apply(
            pd.to_numeric,
            errors="raise",
        )
        selected = selected.astype(np.float32)
        selected = selected.replace([np.inf, -np.inf], np.nan)
    except (TypeError, ValueError) as error:
        raise _inference_error(
            f"{bundle.technique} Feature values cannot be converted to float32: {error}",
            stage="feature_conversion",
            technique=bundle.technique,
        ) from error
    return selected


def _required_list(
    value: object,
    *,
    field: str,
    bundle: ModelBundle,
) -> list[object]:
    if not isinstance(value, list):
        raise _inference_error(
            f"{bundle.technique} preprocessing field {field} must be a list",
            stage="preprocessing_contract",
            technique=bundle.technique,
            path=bundle.preprocessing_path,
        )
    return value


def _prepare_wiping_features(features, bundle: ModelBundle):
    try:
        import numpy as np
        import pandas as pd
    except ImportError as error:
        raise _inference_error(
            "NumPy and pandas are required for Wiping preprocessing",
            stage="runtime_dependency",
            technique=bundle.technique,
            path=bundle.root,
        ) from error

    preprocessing = bundle.preprocessing
    if (
        preprocessing.get("input_dtype") != "float32"
        or preprocessing.get("model_input_dtype") != "float32"
        or preprocessing.get("replace_positive_infinity_with") != "NaN"
        or preprocessing.get("replace_negative_infinity_with") != "NaN"
    ):
        raise _inference_error(
            "Wiping preprocessing numeric conversion contract is invalid",
            stage="preprocessing_contract",
            technique=bundle.technique,
            path=bundle.preprocessing_path,
        )
    input_order = _required_list(
        preprocessing.get("input_feature_order"),
        field="input_feature_order",
        bundle=bundle,
    )
    if input_order != list(bundle.feature_names):
        raise _inference_error(
            "Wiping preprocessing input order does not match Feature Schema",
            stage="preprocessing_contract",
            technique=bundle.technique,
            path=bundle.preprocessing_path,
        )

    imputation = preprocessing.get("imputation")
    if (
        not isinstance(imputation, dict)
        or imputation.get("strategy") != "median"
        or imputation.get("keep_empty_features") is not True
    ):
        raise _inference_error(
            "Wiping preprocessing must declare median imputation",
            stage="preprocessing_contract",
            technique=bundle.technique,
            path=bundle.preprocessing_path,
        )
    statistics = imputation.get("statistics_by_feature")
    if not isinstance(statistics, dict) or set(statistics) != set(bundle.feature_names):
        raise _inference_error(
            "Wiping median statistics do not match Feature Schema",
            stage="preprocessing_contract",
            technique=bundle.technique,
            path=bundle.preprocessing_path,
        )
    try:
        median_values = np.asarray(
            [statistics[name] for name in bundle.feature_names],
            dtype=np.float32,
        )
    except (TypeError, ValueError) as error:
        raise _inference_error(
            f"Wiping median statistics are invalid: {error}",
            stage="preprocessing_contract",
            technique=bundle.technique,
            path=bundle.preprocessing_path,
        ) from error
    if not np.isfinite(median_values).all():
        raise _inference_error(
            "Wiping median statistics must all be finite",
            stage="preprocessing_contract",
            technique=bundle.technique,
            path=bundle.preprocessing_path,
        )

    indicator = preprocessing.get("missing_indicator")
    if (
        not isinstance(indicator, dict)
        or indicator.get("enabled") is not True
        or indicator.get("append_after_imputed_features") is not True
    ):
        raise _inference_error(
            "Wiping missing indicators must be enabled",
            stage="preprocessing_contract",
            technique=bundle.technique,
            path=bundle.preprocessing_path,
        )
    indices = _required_list(
        indicator.get("source_feature_indices"),
        field="missing_indicator.source_feature_indices",
        bundle=bundle,
    )
    names = _required_list(
        indicator.get("source_feature_names"),
        field="missing_indicator.source_feature_names",
        bundle=bundle,
    )
    if (
        not indices
        or any(not isinstance(index, int) for index in indices)
        or len(set(indices)) != len(indices)
        or any(index < 0 or index >= len(bundle.feature_names) for index in indices)
        or names != [bundle.feature_names[index] for index in indices]
    ):
        raise _inference_error(
            "Wiping missing indicator indices and names do not match",
            stage="preprocessing_contract",
            technique=bundle.technique,
            path=bundle.preprocessing_path,
        )

    try:
        missing_indicator_value = np.float32(indicator["indicator_value_when_missing"])
        present_indicator_value = np.float32(indicator["indicator_value_when_present"])
    except (KeyError, TypeError, ValueError, OverflowError) as error:
        raise _inference_error(
            f"Wiping missing indicator values are invalid: {error}",
            stage="preprocessing_contract",
            technique=bundle.technique,
            path=bundle.preprocessing_path,
        ) from error
    if not (
        np.isfinite(missing_indicator_value)
        and np.isfinite(present_indicator_value)
    ):
        raise _inference_error(
            "Wiping missing indicator values must be finite",
            stage="preprocessing_contract",
            technique=bundle.technique,
            path=bundle.preprocessing_path,
        )

    raw_values = features.to_numpy(dtype=np.float32, copy=True)
    missing_before_imputation = np.isnan(raw_values)
    imputed_values = np.where(
        missing_before_imputation,
        median_values[np.newaxis, :],
        raw_values,
    ).astype(np.float32, copy=False)
    indicators = np.where(
        missing_before_imputation[:, indices],
        missing_indicator_value,
        present_indicator_value,
    ).astype(np.float32, copy=False)
    model_values = np.concatenate((imputed_values, indicators), axis=1)

    model_order = _required_list(
        preprocessing.get("model_input_order"),
        field="model_input_order",
        bundle=bundle,
    )
    expected_order = [
        *bundle.feature_names,
        *(f"{bundle.feature_names[index]}__missing" for index in indices),
    ]
    if model_order != expected_order or model_values.shape[1] != bundle.model_input_count:
        raise _inference_error(
            "Wiping 38-to-64 model input contract does not match preprocessing.json",
            stage="preprocessing_contract",
            technique=bundle.technique,
            path=bundle.preprocessing_path,
        )
    return pd.DataFrame(model_values, columns=model_order, dtype=np.float32)


def _load_model(bundle: ModelBundle):
    if bundle.technique == "hiding":
        try:
            import joblib
        except ImportError as error:
            raise _inference_error(
                "joblib is required for Hiding inference",
                stage="runtime_dependency",
                technique=bundle.technique,
                path=bundle.model_path,
            ) from error
        try:
            return joblib.load(bundle.model_path)
        except Exception as error:
            raise _inference_error(
                f"Cannot load Hiding model: {error}",
                stage="model_load",
                technique=bundle.technique,
                path=bundle.model_path,
            ) from error

    try:
        from xgboost import XGBClassifier
    except ImportError as error:
        raise _inference_error(
            "XGBoost is required for model inference",
            stage="runtime_dependency",
            technique=bundle.technique,
            path=bundle.model_path,
        ) from error
    try:
        model = XGBClassifier()
        model.load_model(bundle.model_path)
        return model
    except Exception as error:
        raise _inference_error(
            f"Cannot load {bundle.technique} model: {error}",
            stage="model_load",
            technique=bundle.technique,
            path=bundle.model_path,
        ) from error


def _validate_model_input_count(model: object, bundle: ModelBundle) -> None:
    actual = getattr(model, "n_features_in_", None)
    if actual is None and hasattr(model, "get_booster"):
        actual = model.get_booster().num_features()
    if actual is None or int(actual) != bundle.model_input_count:
        raise _inference_error(
            f"{bundle.technique} model expects {actual!r} Features; "
            f"manifest requires {bundle.model_input_count}",
            stage="model_contract",
            technique=bundle.technique,
            path=bundle.model_path,
        )


def _predict_labels(model: object, model_input, bundle: ModelBundle):
    try:
        import numpy as np
    except ImportError as error:
        raise _inference_error(
            "NumPy is required for model inference",
            stage="runtime_dependency",
            technique=bundle.technique,
        ) from error

    _validate_model_input_count(model, bundle)
    predict = getattr(model, "predict", None)
    if not callable(predict):
        raise _inference_error(
            f"{bundle.technique} model has no predict() method",
            stage="model_contract",
            technique=bundle.technique,
            path=bundle.model_path,
        )
    try:
        values = np.asarray(predict(model_input))
    except Exception as error:
        raise _inference_error(
            f"{bundle.technique} model prediction failed: {error}",
            stage="model_predict",
            technique=bundle.technique,
            path=bundle.model_path,
        ) from error
    if values.ndim != 1 or len(values) != len(model_input):
        raise _inference_error(
            f"{bundle.technique} model returned an invalid prediction shape: "
            f"{values.shape}",
            stage="prediction_contract",
            technique=bundle.technique,
            path=bundle.model_path,
        )

    labels: list[DetectionLabel] = []
    for value in values:
        scalar = value.item() if hasattr(value, "item") else value
        if scalar not in (0, 1):
            raise _inference_error(
                f"{bundle.technique} model returned a non-binary value: {scalar!r}",
                stage="prediction_contract",
                technique=bundle.technique,
                path=bundle.model_path,
            )
        labels.append(DetectionLabel(int(scalar)))
    return tuple(labels)


def _required_text(value: object, *, field: str, technique: str) -> str:
    try:
        import pandas as pd
    except ImportError as error:
        raise _inference_error(
            "pandas is required for result validation",
            stage="runtime_dependency",
            technique=technique,
        ) from error
    if pd.isna(value) or not str(value):
        raise _inference_error(
            f"{technique} result identifier {field} is missing",
            stage="identifier_validation",
            technique=technique,
        )
    return str(value)


def _required_integer(value: object, *, field: str, technique: str) -> int:
    try:
        import pandas as pd
    except ImportError as error:
        raise _inference_error(
            "pandas is required for result validation",
            stage="runtime_dependency",
            technique=technique,
        ) from error
    if pd.isna(value) or isinstance(value, bool):
        raise _inference_error(
            f"{technique} result identifier {field} is missing or invalid",
            stage="identifier_validation",
            technique=technique,
        )
    try:
        converted = int(value)
    except (TypeError, ValueError, OverflowError) as error:
        raise _inference_error(
            f"{technique} result identifier {field} is invalid: {value!r}",
            stage="identifier_validation",
            technique=technique,
        ) from error
    if isinstance(value, str):
        if value.strip() != str(converted):
            raise _inference_error(
                f"{technique} result identifier {field} is not an integer: {value!r}",
                stage="identifier_validation",
                technique=technique,
            )
    elif value != converted:
        raise _inference_error(
            f"{technique} result identifier {field} is not an integer: {value!r}",
            stage="identifier_validation",
            technique=technique,
        )
    return converted


def _filename_text(value: object, *, technique: str) -> str:
    """Preserve a missing parser filename as an empty report field."""

    try:
        import pandas as pd
    except ImportError as error:
        raise _inference_error(
            "pandas is required for result validation",
            stage="runtime_dependency",
            technique=technique,
        ) from error
    if pd.isna(value):
        return ""
    return str(value)


def _build_results(frame, labels, *, technique: str) -> tuple[FileDetectionResult, ...]:
    results: list[FileDetectionResult] = []
    seen_keys: set[tuple[str, int, int]] = set()
    expected_analysis_id: str | None = None
    for row_values, label in zip(
        frame.loc[:, IDENTIFIER_COLUMNS].itertuples(index=False, name=None),
        labels,
        strict=True,
    ):
        analysis_id = _required_text(
            row_values[0],
            field="analysis_id",
            technique=technique,
        )
        if expected_analysis_id is None:
            expected_analysis_id = analysis_id
        elif analysis_id != expected_analysis_id:
            raise _inference_error(
                f"{technique} Feature Parquet contains multiple analysis IDs",
                stage="identifier_validation",
                technique=technique,
            )
        entry_number = _required_integer(
            row_values[1],
            field="entry_number",
            technique=technique,
        )
        sequence_number = _required_integer(
            row_values[2],
            field="sequence_number",
            technique=technique,
        )
        filename = _filename_text(row_values[3], technique=technique)
        key = (analysis_id, entry_number, sequence_number)
        if key in seen_keys:
            raise _inference_error(
                f"{technique} Feature Parquet contains a duplicate file key: {key}",
                stage="identifier_validation",
                technique=technique,
            )
        seen_keys.add(key)
        results.append(
            FileDetectionResult(
                analysis_id=analysis_id,
                entry_number=entry_number,
                sequence_number=sequence_number,
                filename=filename,
                technique=technique,
                label=label,
            )
        )
    return tuple(results)


def run_technique_inference(
    technique: str,
    parquet_path: str | Path,
) -> TechniqueInferenceResult:
    """Run one model and return validated file-level 0/1 labels."""

    if technique not in DETECTOR_ORDER:
        raise ValueError(f"Unsupported detector technique: {technique}")
    source, frame = _read_feature_parquet(parquet_path, technique=technique)
    try:
        with open_packaged_model_bundle(technique) as bundle:
            features = _select_features(frame, bundle)
            model_input = (
                _prepare_wiping_features(features, bundle)
                if technique == "wiping"
                else features
            )
            model = _load_model(bundle)
            labels = _predict_labels(model, model_input, bundle)
    except ModelInferenceError:
        raise
    except ModelBundleError as error:
        raise _inference_error(
            f"Cannot validate {technique} model bundle: {error}",
            stage="bundle_validation",
            technique=technique,
            path=Path(error.path) if error.path is not None else None,
        ) from error

    return TechniqueInferenceResult(
        technique=technique,
        parquet_path=source,
        rows=_build_results(frame, labels, technique=technique),
    )


def run_model_inference(inputs: ModelParquetInputs) -> ModelInferenceRunResult:
    """Run Hiding, Wiping, and Timestomping sequentially with isolated failures."""

    results: list[TechniqueInferenceResult] = []
    failures: list[TechniqueInferenceFailure] = []
    for technique in DETECTOR_ORDER:
        parquet_path = inputs.path_for(technique)
        try:
            results.append(run_technique_inference(technique, parquet_path))
        except ModelInferenceError as error:
            failures.append(
                TechniqueInferenceFailure(
                    technique=technique,
                    parquet_path=parquet_path.expanduser().resolve(strict=False),
                    stage=error.stage,
                    message=str(error),
                )
            )
        except Exception as error:
            failures.append(
                TechniqueInferenceFailure(
                    technique=technique,
                    parquet_path=parquet_path.expanduser().resolve(strict=False),
                    stage="unexpected_error",
                    message=f"Unexpected {technique} inference error: {error}",
                )
            )
    return ModelInferenceRunResult(
        results=tuple(results),
        failures=tuple(failures),
    )
