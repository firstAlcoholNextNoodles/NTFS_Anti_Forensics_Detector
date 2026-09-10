"""Tests for file-level model inference adapters."""

from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

import duckdb
import numpy as np
import pandas as pd

from ntfs_anti_forensics_detector.detectors import (
    DETECTOR_ORDER,
    DetectionLabel,
    ModelInferenceError,
    ModelParquetInputs,
    open_packaged_model_bundle,
    run_model_inference,
    run_technique_inference,
)
from ntfs_anti_forensics_detector.detectors.inference import (
    _predict_labels,
    _select_features,
)


def _quote_identifier(value: str) -> str:
    return '"' + value.replace('"', '""') + '"'


def _quote_string(value: str | Path) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def _feature_names(technique: str) -> tuple[str, ...]:
    with open_packaged_model_bundle(technique) as bundle:
        return bundle.feature_names


def _write_feature_parquet(
    path: Path,
    technique: str,
    *,
    include_row: bool,
    filename: str | None = "default",
    missing_first_feature: bool = False,
) -> None:
    feature_names = _feature_names(technique)
    feature_columns = ",\n                ".join(
        (
            "NULL::FLOAT"
            if missing_first_feature and index == 0
            else "0.0::FLOAT"
        )
        + f" AS {_quote_identifier(name)}"
        for index, name in enumerate(feature_names)
    )
    where_clause = "" if include_row else "WHERE FALSE"
    filename_sql = (
        "NULL::VARCHAR"
        if filename is None
        else _quote_string(
            f"{technique}.txt" if filename == "default" else filename
        )
        + "::VARCHAR"
    )
    query = f"""
        SELECT
            'analysis-001'::VARCHAR AS analysis_id,
            42::UBIGINT AS entry_number,
            7::UINTEGER AS sequence_number,
            {filename_sql} AS filename,
            {feature_columns}
        {where_clause}
    """
    with duckdb.connect(database=":memory:") as connection:
        connection.execute(
            f"COPY ({query}) TO {_quote_string(path)} (FORMAT PARQUET)"
        )


class ModelInferenceTests(unittest.TestCase):
    def test_probability_threshold_uses_declared_positive_class_position(self) -> None:
        class ReversedClassModel:
            n_features_in_ = 2
            classes_ = np.asarray([1, 0])

            @staticmethod
            def predict_proba(model_input):
                return np.asarray(
                    [
                        [0.49, 0.51],
                        [0.50, 0.50],
                        [0.75, 0.25],
                    ]
                )

        bundle = SimpleNamespace(
            technique="test",
            model_path=Path("test-model"),
            model_input_count=2,
            feature_names=("feature_a", "feature_b"),
            manifest={"positive_class": 1, "threshold": 0.5},
        )
        model_input = np.zeros((3, 2), dtype=np.float32)

        labels, scores = _predict_labels(ReversedClassModel(), model_input, bundle)

        self.assertEqual(
            labels,
            (
                DetectionLabel.NOT_DETECTED,
                DetectionLabel.DETECTED,
                DetectionLabel.DETECTED,
            ),
        )
        self.assertEqual(scores, (0.49, 0.5, 0.75))

    def test_common_feature_conversion_replaces_infinities_with_nan(self) -> None:
        with open_packaged_model_bundle("wiping") as bundle:
            frame = pd.DataFrame(
                np.zeros((1, len(bundle.feature_names)), dtype=np.float64),
                columns=bundle.feature_names,
            )
            frame.insert(0, "filename", "sample.txt")
            frame.insert(0, "sequence_number", 7)
            frame.insert(0, "entry_number", 42)
            frame.insert(0, "analysis_id", "analysis-001")
            frame.loc[0, bundle.feature_names[1]] = np.inf
            frame.loc[0, bundle.feature_names[2]] = -np.inf

            converted = _select_features(frame, bundle)

        self.assertEqual(converted.dtypes.unique().tolist(), [np.dtype("float32")])
        self.assertTrue(np.isnan(converted.iloc[0, 1]))
        self.assertTrue(np.isnan(converted.iloc[0, 2]))

    def test_each_packaged_model_returns_one_binary_file_result(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            for technique in DETECTOR_ORDER:
                parquet_path = root / f"{technique}.parquet"
                _write_feature_parquet(
                    parquet_path,
                    technique,
                    include_row=True,
                )

                result = run_technique_inference(technique, parquet_path)

                self.assertEqual(result.technique, technique)
                self.assertEqual(len(result.rows), 1)
                row = result.rows[0]
                self.assertEqual(row.analysis_id, "analysis-001")
                self.assertEqual(row.entry_number, 42)
                self.assertEqual(row.sequence_number, 7)
                self.assertEqual(row.filename, f"{technique}.txt")
                self.assertIn(
                    row.label,
                    (DetectionLabel.NOT_DETECTED, DetectionLabel.DETECTED),
                )
                self.assertIsNotNone(row.score)
                self.assertGreaterEqual(row.score, 0.0)
                self.assertLessEqual(row.score, 1.0)
                self.assertEqual(row.threshold, 0.5)
                self.assertEqual(row.model_bundle_version, "v2")

    def test_packaged_models_match_v2_golden_predictions(self) -> None:
        fixture_root = (
            Path(__file__).parents[2] / "fixtures" / "model_bundles" / "v2_golden"
        )
        expected = pd.read_csv(fixture_root / "expected_predictions.csv")

        for technique in DETECTOR_ORDER:
            result = run_technique_inference(
                technique,
                fixture_root / f"{technique}.parquet",
            )
            expected_rows = expected.loc[expected["technique"] == technique]

            self.assertEqual(len(result.rows), 8)
            self.assertEqual(len(expected_rows), 8)
            for actual, reference in zip(
                result.rows,
                expected_rows.itertuples(index=False),
                strict=True,
            ):
                self.assertEqual(actual.analysis_id, reference.analysis_id)
                self.assertEqual(actual.entry_number, reference.entry_number)
                self.assertEqual(actual.sequence_number, reference.sequence_number)
                self.assertEqual(actual.filename, reference.filename)
                self.assertEqual(int(actual.label), reference.expected_label)
                self.assertAlmostEqual(actual.score, reference.probability, places=10)
                self.assertEqual(actual.threshold, reference.threshold)
                self.assertEqual(actual.model_bundle_version, "v2")

    def test_each_packaged_model_accepts_declared_missing_values(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            for technique in DETECTOR_ORDER:
                parquet_path = root / f"{technique}.parquet"
                _write_feature_parquet(
                    parquet_path,
                    technique,
                    include_row=True,
                    missing_first_feature=True,
                )

                result = run_technique_inference(technique, parquet_path)

                self.assertEqual(len(result.rows), 1)
                self.assertIn(
                    result.rows[0].label,
                    (DetectionLabel.NOT_DETECTED, DetectionLabel.DETECTED),
                )

    def test_zero_row_parquet_fails_only_its_technique(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            paths: dict[str, Path] = {}
            for technique in DETECTOR_ORDER:
                paths[technique] = root / f"{technique}.parquet"
                _write_feature_parquet(
                    paths[technique],
                    technique,
                    include_row=technique != "wiping",
                )

            result = run_model_inference(
                ModelParquetInputs(
                    hiding=paths["hiding"],
                    wiping=paths["wiping"],
                    timestomping=paths["timestomping"],
                )
            )

        self.assertTrue(result.is_partial_success)
        self.assertFalse(result.succeeded)
        self.assertEqual(
            [item.technique for item in result.results],
            ["hiding", "timestomping"],
        )
        self.assertEqual(len(result.failures), 1)
        self.assertEqual(result.failures[0].technique, "wiping")
        self.assertEqual(result.failures[0].stage, "empty_input")

    def test_direct_zero_row_inference_reports_empty_input(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            parquet_path = Path(temporary_directory) / "hiding.parquet"
            _write_feature_parquet(
                parquet_path,
                "hiding",
                include_row=False,
            )

            with self.assertRaises(ModelInferenceError) as raised:
                run_technique_inference("hiding", parquet_path)

        self.assertEqual(raised.exception.stage, "empty_input")
        self.assertEqual(raised.exception.technique, "hiding")

    def test_missing_filename_is_preserved_as_empty_text(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            parquet_path = Path(temporary_directory) / "hiding.parquet"
            _write_feature_parquet(
                parquet_path,
                "hiding",
                include_row=True,
                filename=None,
            )

            result = run_technique_inference("hiding", parquet_path)

        self.assertEqual(result.rows[0].filename, "")
