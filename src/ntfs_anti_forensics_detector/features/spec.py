"""Loading and validation of the packaged Feature rule archive."""

from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from .errors import FeatureSpecError

SUPPORTED_TECHNIQUES: Final = ("hiding", "wiping", "timestomping")
_EXPECTED_HEADERS: Final = (
    "technique",
    "feature_order",
    "feature_name",
    "category",
    "subcategory",
    "source_artifacts",
    "parser_output_fields",
    "calculation",
    "dtype",
    "unit_or_range",
    "entity_key",
    "missing_value_semantics",
    "definition",
    "detection_rationale",
    "normal_counterexample",
    "limitations",
    "final_validation_decision",
)


@dataclass(frozen=True, slots=True)
class FeatureDefinition:
    """One named model Feature and its documented calculation rule."""

    feature_name: str
    duckdb_formula: str
    meaning: str


@dataclass(frozen=True, slots=True)
class FeatureSpec:
    """Validated Feature definitions for one detector."""

    technique: str
    path: Path
    definitions: tuple[FeatureDefinition, ...]

    @property
    def feature_names(self) -> tuple[str, ...]:
        return tuple(item.feature_name for item in self.definitions)


def _spec_path(technique: str) -> Path:
    if technique not in SUPPORTED_TECHNIQUES:
        raise FeatureSpecError(f"Unsupported Feature technique: {technique}")
    return Path(__file__).with_name("featureSpec") / f"{technique}_feature_spec.csv"


def load_feature_spec(technique: str) -> FeatureSpec:
    """Read one CSV specification and reject ambiguous model input contracts."""

    path = _spec_path(technique)
    try:
        with path.open("r", encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream, strict=True)
            if tuple(reader.fieldnames or ()) != _EXPECTED_HEADERS:
                raise FeatureSpecError(
                    f"Invalid Feature specification header in {path}: "
                    f"expected {_EXPECTED_HEADERS}, got {tuple(reader.fieldnames or ())}"
                )
            rows = list(reader)
    except FeatureSpecError:
        raise
    except (OSError, UnicodeError, csv.Error) as error:
        raise FeatureSpecError(f"Cannot read Feature specification {path}: {error}") from error

    definitions: list[FeatureDefinition] = []
    seen_names: set[str] = set()
    for row_number, row in enumerate(rows, start=2):
        name = row["feature_name"].strip()
        formula = row["calculation"].strip()
        meaning = row["definition"].strip()
        if not name or not formula or not meaning:
            raise FeatureSpecError(
                f"Blank required value in {path} at CSV row {row_number}"
            )
        if row["technique"].strip().lower() != technique:
            raise FeatureSpecError(
                f"Technique mismatch in {path} at CSV row {row_number}"
            )
        try:
            feature_order = int(row["feature_order"])
        except ValueError as error:
            raise FeatureSpecError(
                f"Invalid feature_order in {path} at CSV row {row_number}"
            ) from error
        if feature_order != row_number - 1:
            raise FeatureSpecError(
                f"Non-sequential feature_order in {path} at CSV row {row_number}: "
                f"expected {row_number - 1}, got {feature_order}"
            )
        if row["dtype"].strip() != "float32":
            raise FeatureSpecError(
                f"Unsupported dtype in {path} at CSV row {row_number}: "
                f"{row['dtype']!r}"
            )
        if name in seen_names:
            raise FeatureSpecError(f"Duplicate Feature name in {path}: {name}")
        seen_names.add(name)
        definitions.append(
            FeatureDefinition(
                feature_name=name,
                duckdb_formula=formula,
                meaning=meaning,
            )
        )

    if not definitions:
        raise FeatureSpecError(f"Feature specification has no rows: {path}")
    return FeatureSpec(
        technique=technique,
        path=path,
        definitions=tuple(definitions),
    )
