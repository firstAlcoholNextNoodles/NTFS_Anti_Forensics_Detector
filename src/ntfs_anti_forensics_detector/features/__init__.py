"""Rule-based Feature extraction from an analysis DuckDB."""

from .errors import FeatureExtractionError, FeatureSpecError
from .extractor import (
    IDENTIFIER_COLUMNS,
    SUPPORTED_TECHNIQUES,
    WIPING_METADATA_COLUMNS,
    FeatureExtractionResult,
    FeatureParquetResult,
    extract_feature_parquets,
)
from .spec import FeatureDefinition, FeatureSpec, load_feature_spec

__all__ = [
    "IDENTIFIER_COLUMNS",
    "SUPPORTED_TECHNIQUES",
    "WIPING_METADATA_COLUMNS",
    "FeatureDefinition",
    "FeatureExtractionError",
    "FeatureExtractionResult",
    "FeatureParquetResult",
    "FeatureSpec",
    "FeatureSpecError",
    "extract_feature_parquets",
    "load_feature_spec",
]
