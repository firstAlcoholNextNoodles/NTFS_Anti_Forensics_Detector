"""Tests for parser bundle selection and integrity verification."""

from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from ntfs_anti_forensics_detector.parsing import (
    ParserBinaryIntegrityError,
    resolve_bundled_parser,
    runtime_target,
)


class ParserBinaryTests(unittest.TestCase):
    def test_runtime_target_normalizes_supported_platforms(self) -> None:
        self.assertEqual(
            runtime_target(system="Darwin", machine="arm64"),
            "aarch64-apple-darwin",
        )
        self.assertEqual(
            runtime_target(system="Windows", machine="AMD64"),
            "x86_64-pc-windows-msvc",
        )

    def test_resolve_bundled_parser_verifies_sha256(self) -> None:
        target = runtime_target()
        binary_name = "ntfs_af_full.exe" if "windows" in target else "ntfs_af_full"

        with TemporaryDirectory() as temporary_directory:
            bundle_directory = Path(temporary_directory) / target
            bundle_directory.mkdir()
            binary_path = bundle_directory / binary_name
            binary_path.write_bytes(b"parser-binary")
            binary_path.chmod(0o755)
            expected_hash = sha256(binary_path.read_bytes()).hexdigest()
            (bundle_directory / "manifest.json").write_text(
                json.dumps(
                    {
                        "binary": binary_name,
                        "parser_name": "ntfs_af_full",
                        "parser_version": "0.1.0",
                        "schema_version": 1,
                        "sha256": expected_hash,
                        "target": target,
                    }
                ),
                encoding="utf-8",
            )

            resolved = resolve_bundled_parser(
                resource_root=temporary_directory, target=target
            )
            self.assertEqual(resolved.path, binary_path)
            self.assertEqual(resolved.sha256, expected_hash)

            binary_path.write_bytes(b"tampered")
            with self.assertRaises(ParserBinaryIntegrityError):
                resolve_bundled_parser(resource_root=temporary_directory, target=target)


if __name__ == "__main__":
    unittest.main()
