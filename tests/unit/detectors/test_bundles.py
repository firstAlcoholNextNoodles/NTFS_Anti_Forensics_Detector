"""Tests for packaged model bundle discovery and integrity validation."""

from __future__ import annotations

import json
from importlib import resources
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest

from ntfs_anti_forensics_detector.detectors import (
    ModelBundleError,
    open_packaged_model_bundle,
    validate_model_bundle_directory,
    validate_packaged_model_bundles,
)
from ntfs_anti_forensics_detector.features import load_feature_spec


class ModelBundleTests(unittest.TestCase):
    def test_validates_all_packaged_model_bundles(self) -> None:
        summaries = validate_packaged_model_bundles()

        self.assertEqual(
            [
                (
                    item.technique,
                    item.raw_feature_count,
                    item.model_input_count,
                )
                for item in summaries
            ],
            [
                ("hiding", 31, 31),
                ("wiping", 47, 47),
                ("timestomping", 40, 40),
            ],
        )
        for summary in summaries:
            with open_packaged_model_bundle(summary.technique) as bundle:
                self.assertTrue(bundle.model_path.is_file())
                self.assertTrue(bundle.feature_schema_path.is_file())
                self.assertTrue(bundle.preprocessing_path.is_file())
                self.assertEqual(bundle.root, bundle.model_path.parent)
                self.assertEqual(
                    bundle.feature_names,
                    load_feature_spec(summary.technique).feature_names,
                )

    def test_rejects_unsupported_technique(self) -> None:
        with self.assertRaises(ModelBundleError) as raised:
            with open_packaged_model_bundle("unknown"):
                pass
        self.assertEqual(raised.exception.stage, "technique_validation")

    def test_rejects_tampered_model_file(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            destination = Path(temporary_directory) / "hiding"
            source = (
                resources.files("ntfs_anti_forensics_detector")
                .joinpath("resources")
                .joinpath("models")
                .joinpath("hiding")
            )
            with resources.as_file(source) as source_path:
                shutil.copytree(source_path, destination)
            with (destination / "model.ubj").open("ab") as stream:
                stream.write(b"tampered")

            with self.assertRaises(ModelBundleError) as raised:
                validate_model_bundle_directory(destination, "hiding")
            self.assertEqual(raised.exception.stage, "integrity_validation")

    def test_rejects_manifest_path_traversal(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            destination = Path(temporary_directory) / "wiping"
            source = (
                resources.files("ntfs_anti_forensics_detector")
                .joinpath("resources")
                .joinpath("models")
                .joinpath("wiping")
            )
            with resources.as_file(source) as source_path:
                shutil.copytree(source_path, destination)
            manifest_path = destination / "manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["model_file"] = "../model.cbm"
            manifest_path.write_text(
                json.dumps(manifest),
                encoding="utf-8",
            )

            with self.assertRaises(ModelBundleError) as raised:
                validate_model_bundle_directory(destination, "wiping")
            self.assertEqual(raised.exception.stage, "manifest_validation")
