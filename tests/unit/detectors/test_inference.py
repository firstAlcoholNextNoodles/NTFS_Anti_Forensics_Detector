"""Tests for file-level model inference adapters."""

from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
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
    _prepare_wiping_features,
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
) -> None:
    feature_columns = ",\n                ".join(
        f"0.0::FLOAT AS {_quote_identifier(name)}"
        for name in _feature_names(technique)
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

    def test_wiping_preprocessing_records_missing_before_imputation(self) -> None:
        with open_packaged_model_bundle("wiping") as bundle:
            values = np.zeros((1, len(bundle.feature_names)), dtype=np.float32)
            values[0, 0] = 5.0
            values[0, 1] = np.nan
            values[0, 2] = np.nan
            values[0, 3] = np.nan
            features = pd.DataFrame(values, columns=bundle.feature_names)

            prepared = _prepare_wiping_features(features, bundle)
            statistics = bundle.preprocessing["imputation"]["statistics_by_feature"]

        self.assertEqual(prepared.shape, (1, 64))
        self.assertEqual(prepared.dtypes.unique().tolist(), [np.dtype("float32")])
        self.assertEqual(float(prepared.iloc[0, 0]), 5.0)
        self.assertEqual(
            float(prepared.iloc[0, 1]),
            float(statistics["mft_data_resident"]),
        )
        self.assertEqual(
            float(prepared.iloc[0, 2]),
            float(statistics["mft_resident_zero_ratio"]),
        )
        self.assertEqual(prepared.iloc[0, 38:41].tolist(), [1.0, 1.0, 1.0])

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
