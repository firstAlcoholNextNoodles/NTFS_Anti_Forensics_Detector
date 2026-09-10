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
    score: float | None = None
    threshold: float | None = None
    model_bundle_version: str | None = None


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


def _load_model(bundle: ModelBundle):
    runtime = bundle.manifest["model_runtime"]
    if runtime == "scikit-learn/joblib":
        try:
            import joblib
        except ImportError as error:
            raise _inference_error(
                "joblib is required for scikit-learn model inference",
                stage="runtime_dependency",
                technique=bundle.technique,
                path=bundle.model_path,
            ) from error
        try:
            return joblib.load(bundle.model_path)
        except Exception as error:
            raise _inference_error(
                f"Cannot load {bundle.technique} joblib model: {error}",
                stage="model_load",
                technique=bundle.technique,
                path=bundle.model_path,
            ) from error

    if runtime == "xgboost":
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
                f"Cannot load {bundle.technique} XGBoost model: {error}",
                stage="model_load",
                technique=bundle.technique,
                path=bundle.model_path,
            ) from error

    if runtime == "catboost":
        try:
            from catboost import CatBoostClassifier
        except ImportError as error:
            raise _inference_error(
                "CatBoost is required for model inference",
                stage="runtime_dependency",
                technique=bundle.technique,
                path=bundle.model_path,
            ) from error
        try:
            model = CatBoostClassifier()
            model.load_model(str(bundle.model_path), format="cbm")
            return model
        except Exception as error:
            raise _inference_error(
                f"Cannot load {bundle.technique} CatBoost model: {error}",
                stage="model_load",
                technique=bundle.technique,
                path=bundle.model_path,
            ) from error

    raise _inference_error(
        f"Unsupported model runtime: {runtime!r}",
        stage="model_contract",
        technique=bundle.technique,
        path=bundle.model_path,
    )


def _validate_model_input_count(model: object, bundle: ModelBundle) -> None:
    actual = getattr(model, "n_features_in_", None)
    model_feature_names = getattr(model, "feature_names_in_", None)
    if actual in (None, 0):
        actual = getattr(model, "feature_count_", None)
    if actual in (None, 0):
        model_feature_names = getattr(model, "feature_names_", None)
        if model_feature_names is not None and len(model_feature_names) > 0:
            actual = len(model_feature_names)
    if actual in (None, 0) and hasattr(model, "get_booster"):
        booster = model.get_booster()
        actual = booster.num_features()
        if model_feature_names is None:
            model_feature_names = booster.feature_names
    if actual is None or int(actual) != bundle.model_input_count:
        raise _inference_error(
            f"{bundle.technique} model expects {actual!r} Features; "
            f"manifest requires {bundle.model_input_count}",
            stage="model_contract",
            technique=bundle.technique,
            path=bundle.model_path,
        )
    if model_feature_names is not None and tuple(
        str(name) for name in model_feature_names
    ) != bundle.feature_names:
        raise _inference_error(
            f"{bundle.technique} model Feature order does not match Feature Schema",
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
    predict_proba = getattr(model, "predict_proba", None)
    if not callable(predict_proba):
        raise _inference_error(
            f"{bundle.technique} model has no predict_proba() method",
            stage="model_contract",
            technique=bundle.technique,
            path=bundle.model_path,
        )

    classes = getattr(model, "classes_", None)
    class_values = np.asarray(classes) if classes is not None else np.asarray([])
    if class_values.ndim != 1 or len(class_values) < 2:
        raise _inference_error(
            f"{bundle.technique} model has invalid classes_: {classes!r}",
            stage="model_contract",
            technique=bundle.technique,
            path=bundle.model_path,
        )
    positive_class = bundle.manifest["positive_class"]
    positive_indices = tuple(
        index
        for index, value in enumerate(class_values.tolist())
        if value == positive_class
    )
    if len(positive_indices) != 1:
        raise _inference_error(
            f"{bundle.technique} model classes_ does not contain exactly one "
            f"positive class {positive_class!r}: {class_values.tolist()!r}",
            stage="model_contract",
            technique=bundle.technique,
            path=bundle.model_path,
        )
    try:
        probabilities = np.asarray(predict_proba(model_input), dtype=np.float64)
    except Exception as error:
        raise _inference_error(
            f"{bundle.technique} model prediction failed: {error}",
            stage="model_predict",
            technique=bundle.technique,
            path=bundle.model_path,
        ) from error
    expected_shape = (len(model_input), len(class_values))
    if probabilities.shape != expected_shape:
        raise _inference_error(
            f"{bundle.technique} model returned an invalid probability shape: "
            f"{probabilities.shape}; expected {expected_shape}",
            stage="prediction_contract",
            technique=bundle.technique,
            path=bundle.model_path,
        )
    if not np.isfinite(probabilities).all():
        raise _inference_error(
            f"{bundle.technique} model returned a non-finite probability",
            stage="prediction_contract",
            technique=bundle.technique,
            path=bundle.model_path,
        )
    if ((probabilities < 0) | (probabilities > 1)).any():
        raise _inference_error(
            f"{bundle.technique} model returned a probability outside [0, 1]",
            stage="prediction_contract",
            technique=bundle.technique,
            path=bundle.model_path,
        )

    threshold = float(bundle.manifest["threshold"])
    scores = probabilities[:, positive_indices[0]]
    labels = tuple(
        DetectionLabel.DETECTED if score >= threshold else DetectionLabel.NOT_DETECTED
        for score in scores
    )
    return labels, tuple(float(score) for score in scores)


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


def _build_results(
    frame,
    labels,
    scores,
    *,
    technique: str,
    threshold: float,
    model_bundle_version: str,
) -> tuple[FileDetectionResult, ...]:
    results: list[FileDetectionResult] = []
    seen_keys: set[tuple[str, int, int]] = set()
    expected_analysis_id: str | None = None
    for row_values, label, score in zip(
        frame.loc[:, IDENTIFIER_COLUMNS].itertuples(index=False, name=None),
        labels,
        scores,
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
                score=score,
                threshold=threshold,
                model_bundle_version=model_bundle_version,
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
            model = _load_model(bundle)
            labels, scores = _predict_labels(model, features, bundle)
            threshold = float(bundle.manifest["threshold"])
            model_bundle_version = bundle.bundle_version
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
        rows=_build_results(
            frame,
            labels,
            scores,
            technique=technique,
            threshold=threshold,
            model_bundle_version=model_bundle_version,
        ),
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
