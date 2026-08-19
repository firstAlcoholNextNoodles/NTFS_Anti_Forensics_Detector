CREATE TABLE parsed.mft_v3 (
    analysis_id VARCHAR NOT NULL,
    source_row_number UBIGINT NOT NULL,
    entry_number UBIGINT,
    sequence_number USMALLINT,
    record_index UBIGINT,
    signature VARCHAR,
    log_file_sequence_number UBIGINT,
    hard_link_count USMALLINT,
    in_use BOOLEAN,
    is_directory BOOLEAN,
    base_entry UBIGINT,
    base_sequence USMALLINT,
    is_extension_record BOOLEAN,
    used_size UINTEGER,
    allocated_size UINTEGER,
    fixup_valid BOOLEAN,
    first_attribute_offset USMALLINT,
    flags_raw USMALLINT,
    next_attribute_id USMALLINT,
    attribute_count UINTEGER,
    slack_hex VARCHAR,
    attr_attribute_id USMALLINT,
    attr_type_code UINTEGER,
    attr_type_name VARCHAR,
    attr_name VARCHAR,
    attr_non_resident BOOLEAN,
    attr_flags USMALLINT,
    attr_size UBIGINT,
    attr_start_vcn UBIGINT,
    attr_last_vcn UBIGINT,
    attr_allocated_size UBIGINT,
    attr_real_size UBIGINT,
    attr_initialized_size UBIGINT,
    attr_compression_unit USMALLINT,
    attr_data_run_count UINTEGER,
    attr_resident_data_hex VARCHAR,
    attr_attribute_list_json VARCHAR,
    run_run_index UINTEGER,
    run_vcn_start UBIGINT,
    run_lcn_start BIGINT,
    run_cluster_count UBIGINT,
    si_created TIMESTAMP_NS,
    si_modified TIMESTAMP_NS,
    si_mft_modified TIMESTAMP_NS,
    si_accessed TIMESTAMP_NS,
    si_file_attributes UINTEGER,
    si_max_versions UINTEGER,
    si_version UINTEGER,
    si_class_id UINTEGER,
    si_owner_id UINTEGER,
    si_security_id UINTEGER,
    si_quota_charged UBIGINT,
    si_usn UBIGINT,
    fn_parent_entry UBIGINT,
    fn_parent_sequence USMALLINT,
    fn_namespace VARCHAR,
    fn_name VARCHAR,
    fn_created TIMESTAMP_NS,
    fn_modified TIMESTAMP_NS,
    fn_mft_modified TIMESTAMP_NS,
    fn_accessed TIMESTAMP_NS,
    fn_alloc_size UBIGINT,
    fn_real_size UBIGINT,
    fn_flags UINTEGER,
    det_type_name VARCHAR,
    det_detail_json VARCHAR,
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO parsed.mft_v3 BY NAME
SELECT * REPLACE (
    CAST(NULLIF(si_created, '') AS TIMESTAMP_NS) AS si_created,
    CAST(NULLIF(si_modified, '') AS TIMESTAMP_NS) AS si_modified,
    CAST(NULLIF(si_mft_modified, '') AS TIMESTAMP_NS) AS si_mft_modified,
    CAST(NULLIF(si_accessed, '') AS TIMESTAMP_NS) AS si_accessed,
    CAST(NULLIF(fn_created, '') AS TIMESTAMP_NS) AS fn_created,
    CAST(NULLIF(fn_modified, '') AS TIMESTAMP_NS) AS fn_modified,
    CAST(NULLIF(fn_mft_modified, '') AS TIMESTAMP_NS) AS fn_mft_modified,
    CAST(NULLIF(fn_accessed, '') AS TIMESTAMP_NS) AS fn_accessed
)
FROM parsed.mft;

DROP INDEX IF EXISTS idx_mft_analysis_entry;
DROP TABLE parsed.mft;
ALTER TABLE parsed.mft_v3 RENAME TO mft;

CREATE INDEX idx_mft_analysis_entry
    ON parsed.mft (analysis_id, entry_number, sequence_number);

CREATE TABLE parsed.usn_v2 (
    analysis_id VARCHAR NOT NULL,
    source_row_number UBIGINT NOT NULL,
    usn UBIGINT,
    major_version USMALLINT,
    minor_version USMALLINT,
    record_length UINTEGER,
    record_byte_offset UBIGINT,
    entry_number UBIGINT,
    sequence_number USMALLINT,
    parent_entry_number UBIGINT,
    parent_sequence_number USMALLINT,
    file_reference_hex VARCHAR,
    parent_reference_hex VARCHAR,
    v3_entry_number VARCHAR,
    v3_sequence_number VARCHAR,
    timestamp TIMESTAMP_NS,
    reason UINTEGER,
    reason_names VARCHAR,
    source_info UINTEGER,
    source_info_names VARCHAR,
    security_id UINTEGER,
    file_attributes UINTEGER,
    file_name VARCHAR,
    file_name_length USMALLINT,
    file_name_offset USMALLINT,
    remaining_extents VARCHAR,
    number_of_extents VARCHAR,
    extent_size VARCHAR,
    extent_count UINTEGER,
    raw_record_hex VARCHAR,
    ext_extent_index VARCHAR,
    ext_offset VARCHAR,
    ext_length VARCHAR,
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO parsed.usn_v2 BY NAME
SELECT * REPLACE (
    CAST(v3_entry_number AS VARCHAR) AS v3_entry_number,
    CAST(v3_sequence_number AS VARCHAR) AS v3_sequence_number,
    CAST(NULLIF(timestamp, '') AS TIMESTAMP_NS) AS timestamp,
    CAST(remaining_extents AS VARCHAR) AS remaining_extents,
    CAST(number_of_extents AS VARCHAR) AS number_of_extents,
    CAST(extent_size AS VARCHAR) AS extent_size,
    CAST(ext_extent_index AS VARCHAR) AS ext_extent_index,
    CAST(ext_offset AS VARCHAR) AS ext_offset,
    CAST(ext_length AS VARCHAR) AS ext_length
)
FROM parsed.usn;

DROP INDEX IF EXISTS idx_usn_analysis_usn;
DROP TABLE parsed.usn;
ALTER TABLE parsed.usn_v2 RENAME TO usn;

CREATE INDEX idx_usn_analysis_usn
    ON parsed.usn (analysis_id, usn);
