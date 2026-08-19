"""Deterministic Python UDFs used by DuckDB Feature queries."""

from __future__ import annotations

from collections import Counter
import math

import duckdb


def bytes_from_hex(value: object) -> bytes | None:
    """Decode parser HEX while preserving invalid and missing values as NULL."""

    if not isinstance(value, str) or value == "":
        return None
    try:
        return bytes.fromhex(value)
    except ValueError:
        return None


def hex_entropy(value: object) -> float | None:
    """Return Shannon entropy in bits per byte, or NULL without valid bytes."""

    data = bytes_from_hex(value)
    if not data:
        return None
    length = len(data)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in Counter(data).values()
    )


def hex_zero_ratio(value: object) -> float | None:
    """Return the fraction of zero bytes, or NULL without valid bytes."""

    data = bytes_from_hex(value)
    if not data:
        return None
    return data.count(0) / len(data)


def hex_nonzero_ratio(value: object) -> float | None:
    """Return the fraction of non-zero bytes, or NULL without valid bytes."""

    ratio = hex_zero_ratio(value)
    return None if ratio is None else 1.0 - ratio


def hex_nonzero_run_max(value: object) -> int | None:
    """Return the longest contiguous run of non-zero bytes."""

    data = bytes_from_hex(value)
    if not data:
        return None
    longest = 0
    current = 0
    for byte in data:
        if byte:
            current += 1
            longest = max(longest, current)
        else:
            current = 0
    return longest


def hex_pattern_score(value: object) -> float | None:
    """Score repeating non-zero patterns with periods from 1 to 32 bytes."""

    data = bytes_from_hex(value)
    if not data:
        return None
    period_max = min(32, len(data) // 2)
    if period_max < 1:
        return None

    best = 0.0
    for period in range(1, period_max + 1):
        pattern = data[:period]
        if not any(pattern):
            continue
        matched = sum(
            byte == pattern[index % period]
            for index, byte in enumerate(data)
        )
        best = max(best, matched / len(data))
    return best


def ntfs_filetime_ticks(value: object, field_index: int | None) -> int | None:
    """Read one little-endian FILETIME field from an SI HEX payload."""

    data = bytes_from_hex(value)
    if data is None or field_index is None or field_index < 0:
        return None
    start = field_index * 8
    end = start + 8
    if len(data) < end:
        return None
    ticks = int.from_bytes(data[start:end], byteorder="little", signed=False)
    # A non-zero FILETIME through 9999-12-31.  Values outside this range are
    # not accepted as Standard Information timestamp candidates.
    if ticks == 0 or ticks > 2_650_467_743_999_999_999:
        return None
    return ticks


def register_feature_udfs(connection: duckdb.DuckDBPyConnection) -> None:
    """Register all Feature UDFs on one analysis connection."""

    connection.create_function(
        "ntfs_af_hex_entropy",
        hex_entropy,
        ["VARCHAR"],
        "DOUBLE",
        null_handling="special",
    )
    connection.create_function(
        "ntfs_af_hex_zero_ratio",
        hex_zero_ratio,
        ["VARCHAR"],
        "DOUBLE",
        null_handling="special",
    )
    connection.create_function(
        "ntfs_af_hex_nonzero_ratio",
        hex_nonzero_ratio,
        ["VARCHAR"],
        "DOUBLE",
        null_handling="special",
    )
    connection.create_function(
        "ntfs_af_hex_nonzero_run_max",
        hex_nonzero_run_max,
        ["VARCHAR"],
        "UBIGINT",
        null_handling="special",
    )
    connection.create_function(
        "ntfs_af_hex_pattern_score",
        hex_pattern_score,
        ["VARCHAR"],
        "DOUBLE",
        null_handling="special",
    )
    connection.create_function(
        "ntfs_af_filetime_ticks",
        ntfs_filetime_ticks,
        ["VARCHAR", "INTEGER"],
        "BIGINT",
        null_handling="special",
    )
