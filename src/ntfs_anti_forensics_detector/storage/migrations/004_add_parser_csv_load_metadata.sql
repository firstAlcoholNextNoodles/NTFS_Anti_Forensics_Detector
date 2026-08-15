CREATE TABLE metadata.parser_csv_loads (
    analysis_id VARCHAR NOT NULL,
    artifact_type VARCHAR NOT NULL,
    csv_path VARCHAR NOT NULL,
    parser_schema_version UINTEGER NOT NULL,
    size_before UBIGINT,
    sha256_before VARCHAR,
    size_after UBIGINT,
    sha256_after VARCHAR,
    row_count UBIGINT,
    load_status VARCHAR NOT NULL,
    started_at TIMESTAMPTZ NOT NULL,
    finished_at TIMESTAMPTZ,
    warning_count UINTEGER NOT NULL DEFAULT 0,
    error_stage VARCHAR,
    error_code VARCHAR,
    error_message VARCHAR,
    PRIMARY KEY (analysis_id, artifact_type),
    CHECK (artifact_type IN ('mft', 'usn', 'logfile')),
    CHECK (
        load_status IN (
            'success',
            'failed',
            'rolled_back',
            'not_attempted'
        )
    )
);

CREATE TABLE metadata.parser_csv_warnings (
    analysis_id VARCHAR NOT NULL,
    artifact_type VARCHAR NOT NULL,
    warning_code VARCHAR NOT NULL,
    column_name VARCHAR NOT NULL DEFAULT '',
    affected_row_count UBIGINT NOT NULL,
    message VARCHAR NOT NULL,
    PRIMARY KEY (
        analysis_id,
        artifact_type,
        warning_code,
        column_name
    ),
    CHECK (artifact_type IN ('mft', 'usn', 'logfile'))
);
