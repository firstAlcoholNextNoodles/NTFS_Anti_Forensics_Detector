"""Read-only discovery and validation of packaged detector model bundles."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
from importlib import resources
import json
from pathlib import Path
import re
from typing import Final, Iterator

from .errors import ModelBundleError


SUPPORTED_TECHNIQUES: Final = ("hiding", "wiping", "timestomping")
_PACKAGE_NAME: Final = "ntfs_anti_forensics_detector"
_REQUIRED_MANIFEST_FIELDS: Final = frozenset(
    {
        "bundle_version",
        "technique",
        "feature_set",
        "feature_schema_version",
        "source_artifacts",
        "model_runtime",
        "runtime_version",
        "model_file",
        "feature_schema_file",
        "preprocessing_file",
        "model_input_feature_count",
        "model_input_features",
        "threshold",
        "output_type",
        "detect_label",
        "not_detect_label",
        "positive_class",
        "negative_class",
        "sha256",
    }
)
_SAFE_FILENAME: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_SHA256: Final = re.compile(r"^[0-9a-f]{64}$")
_RUNTIME_MODEL_SUFFIXES: Final = {
    "xgboost": ".ubj",
    "catboost": ".cbm",
    "scikit-learn/joblib": ".joblib",
}


@dataclass(frozen=True, slots=True)
class ModelBundle:
    """Validated model files whose paths remain valid within the open context."""

    technique: str
    root: Path
    manifest_path: Path
    model_path: Path
    feature_schema_path: Path
    preprocessing_path: Path
    manifest: dict[str, object]
    feature_schema: dict[str, object]
    preprocessing: dict[str, object]
    feature_names: tuple[str, ...]

    @property
    def bundle_version(self) -> str:
        return str(self.manifest["bundle_version"])

    @property
    def model_input_count(self) -> int:
        return int(self.manifest["model_input_feature_count"])


@dataclass(frozen=True, slots=True)
class ModelBundleSummary:
    """Serializable result of validating one packaged bundle."""

    technique: str
    bundle_version: str
    raw_feature_count: int
    model_input_count: int


def _error(
    message: str,
    *,
    stage: str,
    technique: str,
    path: Path | None = None,
) -> ModelBundleError:
    return ModelBundleError(
        message,
        stage=stage,
        technique=technique,
        path=path,
    )


def _read_json(path: Path, *, technique: str, label: str) -> dict[str, object]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise _error(
            f"Cannot read {technique} {label}: {error}",
            stage="json_validation",
            technique=technique,
            path=path,
        ) from error
    if not isinstance(value, dict):
        raise _error(
            f"{technique} {label} must contain a JSON object",
            stage="json_validation",
            technique=technique,
            path=path,
        )
    return value


def _required_filename(
    manifest: dict[str, object],
    field: str,
    *,
    technique: str,
    root: Path,
) -> str:
    value = manifest.get(field)
    if not isinstance(value, str) or _SAFE_FILENAME.fullmatch(value) is None:
        raise _error(
            f"Invalid {technique} manifest filename in {field}: {value!r}",
            stage="manifest_validation",
            technique=technique,
            path=root / "manifest.json",
        )
    return value


def _required_file(root: Path, filename: str, *, technique: str) -> Path:
    path = root / filename
    if path.is_symlink() or not path.is_file():
        raise _error(
            f"Missing or unsafe {technique} bundle file: {filename}",
            stage="file_validation",
            technique=technique,
            path=path,
        )
    return path


def _feature_names(
    schema: dict[str, object],
    *,
    technique: str,
    path: Path,
) -> tuple[str, ...]:
    columns = schema.get("feature_columns")
    if not isinstance(columns, list) or not columns:
        raise _error(
            f"{technique} feature_schema.json has no feature_columns",
            stage="schema_validation",
            technique=technique,
            path=path,
        )

    names: list[str] = []
    for expected_index, item in enumerate(columns):
        if isinstance(item, str):
            name = item
        elif isinstance(item, dict):
            name = item.get("name")
            index = item.get("index")
            if index is not None and index != expected_index:
                raise _error(
                    f"{technique} Feature index is not contiguous at {expected_index}",
                    stage="schema_validation",
                    technique=technique,
                    path=path,
                )
        else:
            name = None
        if not isinstance(name, str) or not name:
            raise _error(
                f"{technique} Feature name is invalid at index {expected_index}",
                stage="schema_validation",
                technique=technique,
                path=path,
            )
        names.append(name)

    if len(set(names)) != len(names):
        raise _error(
            f"{technique} feature_schema.json contains duplicate Feature names",
            stage="schema_validation",
            technique=technique,
            path=path,
        )
    return tuple(names)


def _verify_integrity(
    root: Path,
    manifest: dict[str, object],
    *,
    technique: str,
    required_filenames: tuple[str, ...],
) -> None:
    declared = manifest.get("sha256")
    if not isinstance(declared, dict):
        raise _error(
            f"{technique} manifest sha256 must be a JSON object",
            stage="manifest_validation",
            technique=technique,
            path=root / "manifest.json",
        )

    for filename in required_filenames:
        expected = declared.get(filename)
        if expected is None:
            raise _error(
                f"{technique} manifest has no integrity record for {filename}",
                stage="manifest_validation",
                technique=technique,
                path=root / "manifest.json",
            )
        if not isinstance(expected, str) or _SHA256.fullmatch(expected) is None:
            raise _error(
                f"{technique} manifest has an invalid SHA-256 for {filename}",
                stage="manifest_validation",
                technique=technique,
                path=root / "manifest.json",
            )
        file_path = _required_file(root, filename, technique=technique)
        actual = sha256(file_path.read_bytes()).hexdigest()
        if actual != expected:
            raise _error(
                f"{technique} bundle SHA-256 mismatch for {filename}",
                stage="integrity_validation",
                technique=technique,
                path=file_path,
            )


def validate_model_bundle_directory(
    directory: str | Path,
    technique: str,
) -> ModelBundle:
    """Validate one unpacked model bundle without deserializing its model."""

    if technique not in SUPPORTED_TECHNIQUES:
        raise ModelBundleError(
            f"Unsupported detector technique: {technique}",
            stage="technique_validation",
            technique=technique,
        )

    root_value = Path(directory)
    if root_value.is_symlink():
        raise _error(
            f"Model bundle directory cannot be a symbolic link: {root_value}",
            stage="directory_validation",
            technique=technique,
            path=root_value,
        )
    try:
        root = root_value.resolve(strict=True)
    except OSError as error:
        raise _error(
            f"Cannot resolve {technique} model bundle: {error}",
            stage="directory_validation",
            technique=technique,
            path=root_value,
        ) from error
    if not root.is_dir():
        raise _error(
            f"Model bundle path is not a directory: {root}",
            stage="directory_validation",
            technique=technique,
            path=root,
        )

    manifest_path = _required_file(root, "manifest.json", technique=technique)
    manifest = _read_json(
        manifest_path,
        technique=technique,
        label="manifest.json",
    )
    missing_fields = sorted(_REQUIRED_MANIFEST_FIELDS - manifest.keys())
    if missing_fields:
        raise _error(
            f"{technique} manifest is missing required fields: {missing_fields}",
            stage="manifest_validation",
            technique=technique,
            path=manifest_path,
        )
    if manifest["technique"] != technique:
        raise _error(
            f"Manifest technique does not match directory: {manifest['technique']!r}",
            stage="manifest_validation",
            technique=technique,
            path=manifest_path,
        )

    model_filename = _required_filename(
        manifest,
        "model_file",
        technique=technique,
        root=root,
    )
    schema_filename = _required_filename(
        manifest,
        "feature_schema_file",
        technique=technique,
        root=root,
    )
    preprocessing_filename = _required_filename(
        manifest,
        "preprocessing_file",
        technique=technique,
        root=root,
    )
    required_filenames = (
        model_filename,
        schema_filename,
        preprocessing_filename,
    )
    if len(set(required_filenames)) != len(required_filenames):
        raise _error(
            f"{technique} manifest bundle filenames must be distinct",
            stage="manifest_validation",
            technique=technique,
            path=manifest_path,
        )
    runtime = manifest["model_runtime"]
    expected_suffix = _RUNTIME_MODEL_SUFFIXES.get(runtime)
    if expected_suffix is None or not model_filename.endswith(expected_suffix):
        raise _error(
            f"{technique} model runtime and filename do not match: "
            f"{runtime!r}, {model_filename!r}",
            stage="manifest_validation",
            technique=technique,
            path=manifest_path,
        )
    if not isinstance(manifest["runtime_version"], str) or not manifest["runtime_version"]:
        raise _error(
            f"{technique} runtime_version must be a non-empty string",
            stage="manifest_validation",
            technique=technique,
            path=manifest_path,
        )

    _verify_integrity(
        root,
        manifest,
        technique=technique,
        required_filenames=required_filenames,
    )

    model_path = _required_file(root, model_filename, technique=technique)
    schema_path = _required_file(root, schema_filename, technique=technique)
    preprocessing_path = _required_file(
        root,
        preprocessing_filename,
        technique=technique,
    )
    schema = _read_json(
        schema_path,
        technique=technique,
        label="feature_schema.json",
    )
    preprocessing = _read_json(
        preprocessing_path,
        technique=technique,
        label="preprocessing.json",
    )
    names = _feature_names(schema, technique=technique, path=schema_path)

    if manifest["feature_schema_version"] != schema.get("schema_version"):
        raise _error(
            f"{technique} manifest and Feature Schema versions do not match",
            stage="schema_validation",
            technique=technique,
            path=schema_path,
        )
    if schema.get("technique") != technique:
        raise _error(
            f"{technique} Feature Schema technique does not match directory",
            stage="schema_validation",
            technique=technique,
            path=schema_path,
        )
    if schema.get("feature_set") != manifest["feature_set"]:
        raise _error(
            f"{technique} manifest and Feature Schema sets do not match",
            stage="schema_validation",
            technique=technique,
            path=schema_path,
        )
    if schema.get("prediction_unit") != "file":
        raise _error(
            f"{technique} Feature Schema prediction_unit must be file",
            stage="schema_validation",
            technique=technique,
            path=schema_path,
        )
    schema_count = schema.get("feature_count")
    if schema_count is not None and schema_count != len(names):
        raise _error(
            f"{technique} feature_count does not match feature_columns",
            stage="schema_validation",
            technique=technique,
            path=schema_path,
        )

    manifest_names = manifest.get("model_input_features")
    if manifest_names != list(names):
        raise _error(
            f"{technique} manifest Feature order does not match Feature Schema",
            stage="schema_validation",
            technique=technique,
            path=manifest_path,
        )
    preprocessing_names = preprocessing.get("input_feature_columns")
    if preprocessing_names != list(names):
        raise _error(
            f"{technique} preprocessing Feature order does not match Feature Schema",
            stage="preprocessing_validation",
            technique=technique,
            path=preprocessing_path,
        )
    if (
        preprocessing.get("column_selection")
        != "select_by_name_in_declared_order"
        or preprocessing.get("dtype") != "float32"
        or preprocessing.get("infinity_handling")
        != "replace_positive_and_negative_infinity_with_null"
        or preprocessing.get("categorical_encoding") is not None
        or preprocessing.get("log_transform") is not None
        or preprocessing.get("scaling") is not None
    ):
        raise _error(
            f"{technique} preprocessing numeric contract is invalid",
            stage="preprocessing_validation",
            technique=technique,
            path=preprocessing_path,
        )
    missing_contract = preprocessing.get("missing_value_handling")
    if not isinstance(missing_contract, dict):
        raise _error(
            f"{technique} preprocessing missing-value contract is invalid",
            stage="preprocessing_validation",
            technique=technique,
            path=preprocessing_path,
        )
    if runtime in {"xgboost", "catboost"}:
        valid_missing_contract = (
            missing_contract.get("included_in_model") is True
            and missing_contract.get("method") == "model_native"
        )
    else:
        valid_missing_contract = (
            missing_contract.get("included_in_model_pipeline") is True
            and missing_contract.get("method") == "median"
            and missing_contract.get("keep_empty_features") is True
            and missing_contract.get("add_indicator") is False
        )
    if not valid_missing_contract:
        raise _error(
            f"{technique} preprocessing missing-value contract is unsupported",
            stage="preprocessing_validation",
            technique=technique,
            path=preprocessing_path,
        )

    model_input_count = manifest["model_input_feature_count"]
    if (
        not isinstance(model_input_count, int)
        or isinstance(model_input_count, bool)
        or model_input_count != len(names)
    ):
        raise _error(
            f"{technique} model_input_feature_count does not match Feature Schema",
            stage="manifest_validation",
            technique=technique,
            path=manifest_path,
        )
    threshold = manifest["threshold"]
    if (
        not isinstance(threshold, (int, float))
        or isinstance(threshold, bool)
        or not 0 <= threshold <= 1
    ):
        raise _error(
            f"{technique} threshold must be between 0 and 1",
            stage="manifest_validation",
            technique=technique,
            path=manifest_path,
        )
    if (
        manifest["output_type"] != "binary_label"
        or manifest["detect_label"] != "Detect"
        or manifest["not_detect_label"] != "Not Detect"
        or manifest["positive_class"] != 1
        or manifest["negative_class"] != 0
    ):
        raise _error(
            f"{technique} manifest has an invalid binary output contract",
            stage="manifest_validation",
            technique=technique,
            path=manifest_path,
        )

    return ModelBundle(
        technique=technique,
        root=root,
        manifest_path=manifest_path,
        model_path=model_path,
        feature_schema_path=schema_path,
        preprocessing_path=preprocessing_path,
        manifest=manifest,
        feature_schema=schema,
        preprocessing=preprocessing,
        feature_names=names,
    )


@contextmanager
def open_packaged_model_bundle(technique: str) -> Iterator[ModelBundle]:
    """Yield one verified Wheel resource bundle as real filesystem paths."""

    if technique not in SUPPORTED_TECHNIQUES:
        raise ModelBundleError(
            f"Unsupported detector technique: {technique}",
            stage="technique_validation",
            technique=technique,
        )
    root_reference = (
        resources.files(_PACKAGE_NAME)
        .joinpath("resources")
        .joinpath("models")
        .joinpath(technique)
    )
    if not root_reference.is_dir():
        raise ModelBundleError(
            f"Packaged model bundle is missing: {technique}",
            stage="resource_validation",
            technique=technique,
        )
    try:
        with resources.as_file(root_reference) as root:
            yield validate_model_bundle_directory(root, technique)
    except ModelBundleError:
        raise
    except OSError as error:
        raise ModelBundleError(
            f"Cannot materialize packaged model bundle {technique}: {error}",
            stage="resource_validation",
            technique=technique,
        ) from error


def validate_packaged_model_bundles() -> tuple[ModelBundleSummary, ...]:
    """Validate every packaged bundle and return stable metadata."""

    summaries: list[ModelBundleSummary] = []
    for technique in SUPPORTED_TECHNIQUES:
        with open_packaged_model_bundle(technique) as bundle:
            summaries.append(
                ModelBundleSummary(
                    technique=technique,
                    bundle_version=bundle.bundle_version,
                    raw_feature_count=len(bundle.feature_names),
                    model_input_count=bundle.model_input_count,
                )
            )
    return tuple(summaries)
