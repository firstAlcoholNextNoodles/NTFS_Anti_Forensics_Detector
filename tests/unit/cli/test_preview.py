"""Tests for the data-free CLI preview."""

from io import StringIO
import unittest

from ntfs_anti_forensics_detector.cli.preview import main


class PreviewTests(unittest.TestCase):
    def test_preview_renders_defined_screens_without_files(self) -> None:
        output = StringIO()

        result = main(
            output_stream=output,
            error_stream=StringIO(),
            width=120,
        )

        rendered = output.getvalue()
        self.assertEqual(result, 0)
        self.assertIn("[UI PREVIEW]", rendered)
        self.assertIn("/evidence/$MFT", rendered)
        self.assertIn("분석을 시작하시겠습니까? [Y/n] y", rendered)
        self.assertIn("[1/7] 입력 검증", rendered)
        self.assertIn("[2/7] NTFS 파싱", rendered)
        self.assertIn("진행 중", rendered)
        self.assertIn("[7/7] 결과 생성", rendered)
        self.assertNotIn("MFT 완료", rendered)


if __name__ == "__main__":
    unittest.main()
