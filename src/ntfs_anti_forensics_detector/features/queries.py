"""DuckDB queries that materialize the three model Feature sets."""

from typing import Final


HIDING_QUERY: Final = r"""
WITH requested_analysis AS (
    SELECT ?::VARCHAR AS analysis_id
),
mft_rows AS (
    SELECT *
    FROM parsed.mft
    WHERE analysis_id = (SELECT analysis_id FROM requested_analysis)
      AND entry_number IS NOT NULL
      AND sequence_number IS NOT NULL
      AND (run_run_index = 0 OR run_run_index IS NULL)
),
mft_candidate_keys AS (
    SELECT DISTINCT analysis_id, entry_number, sequence_number FROM mft_rows
),
usn_candidate_keys AS (
    SELECT DISTINCT analysis_id, entry_number, sequence_number
    FROM parsed.usn
    WHERE analysis_id = (SELECT analysis_id FROM requested_analysis)
      AND entry_number IS NOT NULL
      AND sequence_number IS NOT NULL
),
log_candidate_keys AS (
    SELECT DISTINCT
        analysis_id,
        target_entry AS entry_number,
        target_sequence AS sequence_number
    FROM parsed.logfile
    WHERE analysis_id = (SELECT analysis_id FROM requested_analysis)
      AND target_entry IS NOT NULL
      AND target_sequence IS NOT NULL
),
candidate_keys AS (
    SELECT * FROM mft_candidate_keys
    UNION
    SELECT * FROM usn_candidate_keys
    UNION
    SELECT * FROM log_candidate_keys
),
candidate_sources AS (
    SELECT
        c.*,
        m.entry_number IS NOT NULL AS observed_in_mft,
        u.entry_number IS NOT NULL AS observed_in_usn,
        l.entry_number IS NOT NULL AS observed_in_logfile
    FROM candidate_keys AS c
    LEFT JOIN mft_candidate_keys AS m USING (
        analysis_id, entry_number, sequence_number
    )
    LEFT JOIN usn_candidate_keys AS u USING (
        analysis_id, entry_number, sequence_number
    )
    LEFT JOIN log_candidate_keys AS l USING (
        analysis_id, entry_number, sequence_number
    )
),
mft_enriched AS (
    SELECT
        m.*,
        MAX(si_file_attributes) OVER file_window AS file_si_flags
    FROM mft_rows AS m
    WINDOW file_window AS (
        PARTITION BY analysis_id, entry_number, sequence_number
    )
),
mft_files AS (
    SELECT
        analysis_id,
        entry_number,
        sequence_number,
        (LIST(
            fn_name ORDER BY
                CASE
                    WHEN TRY_CAST(fn_namespace AS INTEGER) IN (1, 3) THEN 0
                    WHEN TRY_CAST(fn_namespace AS INTEGER) = 0 THEN 1
                    ELSE 2
                END,
                fn_name
        ) FILTER (WHERE fn_name IS NOT NULL))[1] AS filename,
        MAX(CAST(is_directory AS INTEGER)) AS is_directory,
        MAX(attribute_count) AS attribute_count,
        MAX(
            CAST(allocated_size AS BIGINT) - CAST(used_size AS BIGINT)
        ) AS record_slack_size,
        arg_max(slack_hex, length(slack_hex)) AS slack_hex,
        MAX(file_si_flags) AS si_flags,
        MAX(fn_flags) FILTER (WHERE fn_flags IS NOT NULL) AS fn_flags,
        MAX(
            bit_count(
                xor(
                    file_si_flags::UINTEGER & 7,
                    fn_flags::UINTEGER & 7
                )
            )
        ) FILTER (WHERE fn_flags IS NOT NULL) AS si_fn_mismatch_count,
        COUNT(*) FILTER (
            WHERE attr_type_code = 128
              AND attr_name IS NOT NULL
              AND attr_name <> ''
        ) AS ads_count,
        SUM(COALESCE(attr_real_size, attr_size)) FILTER (
            WHERE attr_type_code = 128
              AND attr_name IS NOT NULL
              AND attr_name <> ''
        ) AS ads_total_size,
        MAX(CASE
            WHEN attr_type_code = 128
             AND COALESCE(attr_name, '') <> ''
             AND attr_non_resident
            THEN 1 ELSE 0
        END) AS ads_any_nonresident,
        arg_max(attr_resident_data_hex, length(attr_resident_data_hex)) FILTER (
            WHERE attr_type_code = 128
              AND attr_name IS NOT NULL
              AND attr_name <> ''
              AND COALESCE(attr_non_resident, FALSE) = FALSE
        ) AS resident_ads_hex,
        MAX(COALESCE(attr_real_size, attr_size)) FILTER (
            WHERE attr_type_code = 128
              AND COALESCE(attr_name, '') = ''
        ) AS main_data_size,
        MAX(CASE WHEN attr_type_code = 224 THEN 1 ELSE 0 END)
            AS has_extended_attribute,
        MAX(attr_size) FILTER (WHERE attr_type_code = 224) AS ea_size
    FROM mft_enriched
    GROUP BY analysis_id, entry_number, sequence_number
),
usn_files AS (
    SELECT
        analysis_id,
        entry_number,
        sequence_number,
        (LIST(
            file_name ORDER BY
                usn DESC NULLS LAST,
                timestamp DESC NULLS LAST,
                source_row_number DESC
        ) FILTER (WHERE NULLIF(file_name, '') IS NOT NULL))[1]
            AS latest_filename,
        COUNT(*) AS observed_record_count,
        COUNT(*) FILTER (
            WHERE (COALESCE(reason, 0)::UBIGINT & 32768) <> 0
        ) AS basic_info_change_count,
        COUNT(*) FILTER (
            WHERE (COALESCE(reason, 0)::UBIGINT & 1024) <> 0
        ) AS ea_change_count,
        COUNT(*) FILTER (
            WHERE (COALESCE(reason, 0)::UBIGINT & 32) <> 0
        ) AS named_data_event_count,
        MIN(timestamp) FILTER (
            WHERE (COALESCE(reason, 0)::UBIGINT & 256) <> 0
        ) AS first_file_create,
        MIN(timestamp) FILTER (
            WHERE (COALESCE(reason, 0)::UBIGINT & 32) <> 0
        ) AS first_named_data_event
    FROM parsed.usn
    WHERE analysis_id = (SELECT analysis_id FROM requested_analysis)
      AND entry_number IS NOT NULL
      AND sequence_number IS NOT NULL
    GROUP BY analysis_id, entry_number, sequence_number
),
log_files AS (
    SELECT
        analysis_id,
        target_entry AS entry_number,
        target_sequence AS sequence_number,
        COUNT(*) AS observed_record_count,
        COUNT(*) FILTER (WHERE redo_op_name = 'CreateAttribute') AS attribute_add_count
    FROM parsed.logfile
    WHERE analysis_id = (SELECT analysis_id FROM requested_analysis)
      AND target_entry IS NOT NULL
      AND target_sequence IS NOT NULL
    GROUP BY analysis_id, target_entry, target_sequence
),
joined AS (
    SELECT
        c.*,
        COALESCE(
            NULLIF(u.latest_filename, ''),
            NULLIF(m.filename, ''),
            'UNKNOWN_ENTRY_' || c.entry_number::VARCHAR
                || '_SEQ_' || c.sequence_number::VARCHAR
        ) AS filename,
        NULLIF(u.latest_filename, '') IS NOT NULL
            OR NULLIF(m.filename, '') IS NOT NULL AS filename_resolved,
        m.is_directory,
        m.attribute_count,
        m.record_slack_size,
        m.slack_hex,
        m.si_flags,
        m.si_fn_mismatch_count,
        m.ads_count,
        m.ads_total_size,
        m.ads_any_nonresident,
        m.resident_ads_hex,
        m.main_data_size,
        m.has_extended_attribute,
        m.ea_size,
        u.basic_info_change_count AS usn_basic_info_change_count,
        u.ea_change_count AS usn_ea_change_count,
        u.named_data_event_count AS usn_named_data_event_count,
        epoch(u.first_named_data_event) - epoch(u.first_file_create)
            AS usn_create_to_ads_delay,
        l.attribute_add_count AS log_attribute_add_count
    FROM candidate_sources AS c
    LEFT JOIN mft_files AS m USING (analysis_id, entry_number, sequence_number)
    LEFT JOIN usn_files AS u USING (analysis_id, entry_number, sequence_number)
    LEFT JOIN log_files AS l USING (analysis_id, entry_number, sequence_number)
),
raw_features AS (
    SELECT
        *,
        ads_any_nonresident::FLOAT AS hiding_ads_any_nonresident,
        ntfs_af_hex_entropy(resident_ads_hex)::FLOAT
            AS hiding_ads_content_entropy,
        ads_count::FLOAT AS hiding_ads_count,
        CASE
            WHEN is_directory IS NULL THEN NULL
            WHEN is_directory = 1 AND COALESCE(ads_count, 0) > 0 THEN 1.0
            ELSE 0.0
        END::FLOAT AS hiding_ads_on_directory,
        CASE
            WHEN main_data_size > 0 AND ads_total_size IS NOT NULL
            THEN ads_total_size::DOUBLE / main_data_size
        END::FLOAT AS hiding_ads_to_main_size_ratio,
        ads_total_size::FLOAT AS hiding_ads_total_size,
        CASE
            WHEN si_flags IS NULL THEN NULL
            ELSE CAST((si_flags::UBIGINT & 2) <> 0 AS INTEGER)
        END::FLOAT AS hiding_attr_hidden,
        CASE
            WHEN si_flags IS NULL THEN NULL
            ELSE CAST(
                (si_flags::UBIGINT & 2) <> 0
                AND (si_flags::UBIGINT & 4) <> 0
                AS INTEGER
            )
        END::FLOAT AS hiding_attr_hidden_and_system,
        si_fn_mismatch_count::FLOAT AS hiding_attr_si_fn_mismatch_count,
        CASE
            WHEN si_flags IS NULL THEN NULL
            ELSE CAST((si_flags::UBIGINT & 4) <> 0 AS INTEGER)
        END::FLOAT AS hiding_attr_system,
        attribute_count::FLOAT AS hiding_attribute_count,
        ea_size::FLOAT AS hiding_ea_size,
        has_extended_attribute::FLOAT AS hiding_has_extended_attribute,
        log_attribute_add_count::FLOAT AS hiding_log_attribute_add_count,
        CASE WHEN filename_resolved
            THEN ntfs_af_filename_bidi_control_count(filename)
        END::FLOAT AS hiding_filename_bidi_control_count,
        CASE WHEN filename_resolved
            THEN ntfs_af_filename_zero_width_count(filename)
        END::FLOAT AS hiding_filename_zero_width_count,
        CASE WHEN filename_resolved THEN CAST(regexp_matches(
            filename,
            '(?i)^[^.]+[.](pdf|doc|docx|xls|xlsx|ppt|pptx|txt|rtf|jpg|jpeg|png|gif|zip|rar|7z)[.](exe|scr|com|bat|cmd|ps1|vbs|js|jse|msi|dll|lnk)$'
        ) AS INTEGER) END::FLOAT AS hiding_filename_double_extension,
        record_slack_size::FLOAT AS hiding_mft_record_slack_size,
        ntfs_af_hex_entropy(slack_hex)::FLOAT AS hiding_mft_slack_byte_entropy,
        ntfs_af_hex_prefix_nonzero_run(slack_hex)::FLOAT
            AS hiding_mft_slack_prefix_nonzero_run,
        ntfs_af_hex_prefix_printable_run(slack_hex)::FLOAT
            AS hiding_mft_slack_prefix_printable_run,
        ntfs_af_hex_printable_ratio(slack_hex)::FLOAT
            AS hiding_mft_slack_printable_ratio,
        ntfs_af_hex_nonzero_ratio(slack_hex)::FLOAT
            AS hiding_mft_slack_nonzero_ratio,
        ntfs_af_hex_nonzero_run_max(slack_hex)::FLOAT
            AS hiding_mft_slack_nonzero_run_max,
        usn_basic_info_change_count::FLOAT
            AS hiding_usn_basic_info_change_count,
        usn_create_to_ads_delay::FLOAT AS hiding_usn_create_to_ads_delay,
        usn_ea_change_count::FLOAT AS hiding_usn_ea_change_count,
        usn_named_data_event_count::FLOAT AS hiding_usn_named_data_event_count
    FROM joined
),
base_features AS (
    SELECT
        *,
        CASE
            WHEN ads_count IS NULL THEN NULL
            WHEN ads_count > 0
             AND COALESCE(usn_named_data_event_count, 0) = 0 THEN 1.0
            ELSE 0.0
        END::FLOAT AS hiding_cross_ads_usn_consistency,
        (
            CAST(observed_in_mft AS INTEGER)
            + CAST(observed_in_usn AS INTEGER)
            + CAST(observed_in_logfile AS INTEGER)
        )::FLOAT AS hiding_cross_artifact_presence_count,
        CASE
            WHEN hiding_attr_hidden IS NULL THEN NULL
            WHEN hiding_attr_hidden = 1
             AND COALESCE(usn_basic_info_change_count, 0) = 0 THEN 1.0
            ELSE 0.0
        END::FLOAT AS hiding_cross_attr_usn_consistency
    FROM raw_features
)
SELECT
    analysis_id,
    entry_number,
    sequence_number,
    filename,
    hiding_ads_any_nonresident,
    hiding_ads_content_entropy,
    hiding_ads_count,
    hiding_ads_on_directory,
    hiding_ads_to_main_size_ratio,
    hiding_ads_total_size,
    hiding_attr_hidden,
    hiding_attr_hidden_and_system,
    hiding_attr_si_fn_mismatch_count,
    hiding_attr_system,
    hiding_attribute_count,
    hiding_cross_ads_usn_consistency,
    hiding_cross_artifact_presence_count,
    hiding_cross_attr_usn_consistency,
    hiding_ea_size,
    hiding_has_extended_attribute,
    hiding_log_attribute_add_count,
    hiding_filename_bidi_control_count,
    hiding_filename_zero_width_count,
    hiding_filename_double_extension,
    hiding_mft_record_slack_size,
    hiding_mft_slack_byte_entropy,
    hiding_mft_slack_prefix_nonzero_run,
    hiding_mft_slack_prefix_printable_run,
    hiding_mft_slack_printable_ratio,
    hiding_mft_slack_nonzero_ratio,
    hiding_mft_slack_nonzero_run_max,
    hiding_usn_basic_info_change_count,
    hiding_usn_create_to_ads_delay,
    hiding_usn_ea_change_count,
    hiding_usn_named_data_event_count
FROM base_features
"""


TIMESTOMPING_QUERY: Final = r"""
WITH requested_analysis AS (
    SELECT ?::VARCHAR AS analysis_id
),
mft_rows AS (
    SELECT *
    FROM parsed.mft
    WHERE analysis_id = (SELECT analysis_id FROM requested_analysis)
      AND entry_number IS NOT NULL
      AND sequence_number IS NOT NULL
      AND (run_run_index = 0 OR run_run_index IS NULL)
),
mft_candidate_keys AS (
    SELECT DISTINCT analysis_id, entry_number, sequence_number FROM mft_rows
),
usn_candidate_keys AS (
    SELECT DISTINCT analysis_id, entry_number, sequence_number
    FROM parsed.usn
    WHERE analysis_id = (SELECT analysis_id FROM requested_analysis)
      AND entry_number IS NOT NULL
      AND sequence_number IS NOT NULL
),
log_candidate_keys AS (
    SELECT DISTINCT
        analysis_id,
        target_entry AS entry_number,
        target_sequence AS sequence_number
    FROM parsed.logfile
    WHERE analysis_id = (SELECT analysis_id FROM requested_analysis)
      AND target_entry IS NOT NULL
      AND target_sequence IS NOT NULL
),
candidate_keys AS (
    SELECT * FROM mft_candidate_keys
    UNION
    SELECT * FROM usn_candidate_keys
    UNION
    SELECT * FROM log_candidate_keys
),
candidate_sources AS (
    SELECT
        c.*,
        m.entry_number IS NOT NULL AS observed_in_mft,
        u.entry_number IS NOT NULL AS observed_in_usn,
        l.entry_number IS NOT NULL AS observed_in_logfile
    FROM candidate_keys AS c
    LEFT JOIN mft_candidate_keys AS m USING (
        analysis_id, entry_number, sequence_number
    )
    LEFT JOIN usn_candidate_keys AS u USING (
        analysis_id, entry_number, sequence_number
    )
    LEFT JOIN log_candidate_keys AS l USING (
        analysis_id, entry_number, sequence_number
    )
),
mft_si AS (
    SELECT
        analysis_id,
        entry_number,
        sequence_number,
        MAX(si_created) AS si_created,
        MAX(si_modified) AS si_modified,
        MAX(si_mft_modified) AS si_mft_modified,
        MAX(si_accessed) AS si_accessed,
        (LIST(
            fn_name ORDER BY
                CASE
                    WHEN TRY_CAST(fn_namespace AS INTEGER) IN (1, 3) THEN 0
                    WHEN TRY_CAST(fn_namespace AS INTEGER) = 0 THEN 1
                    ELSE 2
                END,
                fn_name
        ) FILTER (WHERE fn_name IS NOT NULL))[1] AS filename
    FROM mft_rows
    GROUP BY analysis_id, entry_number, sequence_number
),
mft_fn_distinct AS (
    SELECT DISTINCT
        analysis_id,
        entry_number,
        sequence_number,
        fn_namespace,
        fn_name,
        fn_created,
        fn_modified,
        fn_mft_modified,
        fn_accessed
    FROM mft_rows
    WHERE fn_name IS NOT NULL
),
mft_time_raw AS (
    SELECT
        s.analysis_id,
        s.entry_number,
        s.sequence_number,
        s.filename,
        s.si_created,
        s.si_modified,
        s.si_mft_modified,
        s.si_accessed,
        MAX(ABS(epoch_ns(s.si_created) - epoch_ns(f.fn_created)))::DOUBLE
            AS mft_created_abs_ns,
        MAX(ABS(epoch_ns(s.si_modified) - epoch_ns(f.fn_modified)))::DOUBLE
            AS mft_modified_abs_ns,
        MAX(ABS(epoch_ns(s.si_accessed) - epoch_ns(f.fn_accessed)))::DOUBLE
            AS mft_accessed_abs_ns,
        MEDIAN(
            (epoch_ns(s.si_created) - epoch_ns(f.fn_created)) / 1000000000.0
        ) AS created_fn_median_seconds,
        MEDIAN(
            (epoch_ns(s.si_modified) - epoch_ns(f.fn_modified)) / 1000000000.0
        ) AS modified_fn_median_seconds,
        MEDIAN(
            (epoch_ns(s.si_mft_modified) - epoch_ns(f.fn_mft_modified))
                / 1000000000.0
        ) AS entry_modified_fn_median_seconds,
        MEDIAN(
            (epoch_ns(s.si_accessed) - epoch_ns(f.fn_accessed)) / 1000000000.0
        ) AS accessed_fn_median_seconds
    FROM mft_si AS s
    LEFT JOIN mft_fn_distinct AS f USING (
        analysis_id, entry_number, sequence_number
    )
    GROUP BY
        s.analysis_id,
        s.entry_number,
        s.sequence_number,
        s.filename,
        s.si_created,
        s.si_modified,
        s.si_mft_modified,
        s.si_accessed
),
mft_features AS (
    SELECT
        *,
        SIGN(created_fn_median_seconds)
            * LN(1 + ABS(created_fn_median_seconds))
            AS created_fn_median_signed_log,
        SIGN(modified_fn_median_seconds)
            * LN(1 + ABS(modified_fn_median_seconds))
            AS modified_fn_median_signed_log,
        SIGN(entry_modified_fn_median_seconds)
            * LN(1 + ABS(entry_modified_fn_median_seconds))
            AS entry_modified_fn_median_signed_log,
        SIGN(accessed_fn_median_seconds)
            * LN(1 + ABS(accessed_fn_median_seconds))
            AS accessed_fn_median_signed_log
    FROM mft_time_raw
),
usn_files AS (
    SELECT
        analysis_id,
        entry_number,
        sequence_number,
        (LIST(
            file_name ORDER BY
                usn DESC NULLS LAST,
                timestamp DESC NULLS LAST,
                source_row_number DESC
        ) FILTER (WHERE NULLIF(file_name, '') IS NOT NULL))[1]
            AS latest_filename,
        COUNT(*) AS observed_record_count,
        MAX(timestamp) FILTER (
            WHERE (COALESCE(reason, 0)::UBIGINT & 32768) <> 0
               OR contains(COALESCE(reason_names, ''), 'BasicInfoChange')
        ) AS last_basic_info_timestamp,
        MIN(timestamp) FILTER (
            WHERE (COALESCE(reason, 0)::UBIGINT & 256) <> 0
        ) AS first_create_timestamp,
        COUNT(*) FILTER (
            WHERE (COALESCE(reason, 0)::UBIGINT & 256) <> 0
        ) AS create_count,
        COUNT(*) FILTER (
            WHERE (COALESCE(reason, 0)::UBIGINT & 32768) <> 0
        ) AS basic_info_count,
        COUNT(*) FILTER (
            WHERE (COALESCE(reason, 0)::UBIGINT & 2147483648) <> 0
        ) AS close_count,
        COUNT(*) FILTER (
            WHERE (COALESCE(reason, 0)::UBIGINT & 32768) <> 0
              AND (COALESCE(reason, 0)::UBIGINT & 2147483648) <> 0
        ) AS basic_close_same_record_count,
        MIN(usn) FILTER (
            WHERE (COALESCE(reason, 0)::UBIGINT & 32768) <> 0
        ) AS first_basic_usn,
        MAX(usn) FILTER (
            WHERE (COALESCE(reason, 0)::UBIGINT & 2147483648) <> 0
        ) AS last_close_usn
    FROM parsed.usn
    WHERE analysis_id = (SELECT analysis_id FROM requested_analysis)
      AND entry_number IS NOT NULL
      AND sequence_number IS NOT NULL
    GROUP BY analysis_id, entry_number, sequence_number
),
log_si_payloads AS (
    SELECT
        analysis_id,
        target_entry AS entry_number,
        target_sequence AS sequence_number,
        record_byte_offset,
        ntfs_af_filetime_unix_ns(redo_data_hex, 0) AS redo_created_ns,
        ntfs_af_filetime_unix_ns(redo_data_hex, 1) AS redo_modified_ns,
        ntfs_af_filetime_unix_ns(redo_data_hex, 2) AS redo_mft_modified_ns,
        ntfs_af_filetime_unix_ns(redo_data_hex, 3) AS redo_accessed_ns,
        ntfs_af_filetime_unix_ns(undo_data_hex, 0) AS undo_created_ns,
        ntfs_af_filetime_unix_ns(undo_data_hex, 1) AS undo_modified_ns,
        ntfs_af_filetime_unix_ns(undo_data_hex, 2) AS undo_mft_modified_ns,
        ntfs_af_filetime_unix_ns(undo_data_hex, 3) AS undo_accessed_ns
    FROM parsed.logfile
    WHERE analysis_id = (SELECT analysis_id FROM requested_analysis)
      AND target_entry IS NOT NULL
      AND target_sequence IS NOT NULL
      AND redo_op_name = 'UpdateResidentValue'
      AND length(redo_data_hex) = 144
      AND length(undo_data_hex) = 144
),
log_si_candidates AS (
    SELECT
        *,
        redo_created_ns - undo_created_ns AS created_delta_ns,
        redo_modified_ns - undo_modified_ns AS modified_delta_ns,
        redo_mft_modified_ns - undo_mft_modified_ns AS mft_modified_delta_ns,
        redo_accessed_ns - undo_accessed_ns AS accessed_delta_ns
    FROM log_si_payloads
    WHERE redo_created_ns IS NOT NULL
      AND redo_modified_ns IS NOT NULL
      AND redo_mft_modified_ns IS NOT NULL
      AND redo_accessed_ns IS NOT NULL
      AND undo_created_ns IS NOT NULL
      AND undo_modified_ns IS NOT NULL
      AND undo_mft_modified_ns IS NOT NULL
      AND undo_accessed_ns IS NOT NULL
),
log_files AS (
    SELECT
        c.analysis_id,
        c.entry_number,
        c.sequence_number,
        COUNT(DISTINCT c.record_byte_offset) AS candidate_count,
        (
            MAX(CAST(c.created_delta_ns > 0 AS INTEGER))
            + MAX(CAST(c.modified_delta_ns > 0 AS INTEGER))
            + MAX(CAST(c.mft_modified_delta_ns > 0 AS INTEGER))
            + MAX(CAST(c.accessed_delta_ns > 0 AS INTEGER))
        ) AS forward_field_count,
        (
            MAX(CAST(c.created_delta_ns < 0 AS INTEGER))
            + MAX(CAST(c.modified_delta_ns < 0 AS INTEGER))
            + MAX(CAST(c.mft_modified_delta_ns < 0 AS INTEGER))
            + MAX(CAST(c.accessed_delta_ns < 0 AS INTEGER))
        ) AS backward_field_count,
        (
            MAX(CAST(c.created_delta_ns <> 0 AS INTEGER))
            + MAX(CAST(c.modified_delta_ns <> 0 AS INTEGER))
            + MAX(CAST(c.accessed_delta_ns <> 0 AS INTEGER))
        ) AS mac_changed_field_count,
        (
            MAX(CAST(c.created_delta_ns < 0 AS INTEGER))
            + MAX(CAST(c.modified_delta_ns < 0 AS INTEGER))
            + MAX(CAST(c.accessed_delta_ns < 0 AS INTEGER))
        ) AS mac_backward_field_count,
        MAX(ABS(c.created_delta_ns)) AS created_max_abs_ns,
        MAX(ABS(c.modified_delta_ns)) AS modified_max_abs_ns,
        MAX(ABS(c.accessed_delta_ns)) AS accessed_max_abs_ns,
        COUNT(DISTINCT c.record_byte_offset) FILTER (
            WHERE c.created_delta_ns <> 0
        ) AS created_changed_count,
        COUNT(DISTINCT c.record_byte_offset) FILTER (
            WHERE c.modified_delta_ns <> 0
        ) AS modified_changed_count,
        COUNT(DISTINCT c.record_byte_offset) FILTER (
            WHERE c.mft_modified_delta_ns <> 0
        ) AS entry_modified_changed_count,
        COUNT(DISTINCT c.record_byte_offset) FILTER (
            WHERE c.accessed_delta_ns <> 0
        ) AS accessed_changed_count,
        COUNT(DISTINCT c.record_byte_offset) FILTER (
            WHERE c.created_delta_ns <> 0
              AND ABS(c.redo_created_ns - epoch_ns(m.si_created)) <= 1000
        ) AS created_after_matches_mft_count,
        COUNT(DISTINCT c.record_byte_offset) FILTER (
            WHERE c.modified_delta_ns <> 0
              AND ABS(c.redo_modified_ns - epoch_ns(m.si_modified)) <= 1000
        ) AS modified_after_matches_mft_count,
        COUNT(DISTINCT c.record_byte_offset) FILTER (
            WHERE c.mft_modified_delta_ns <> 0
              AND ABS(c.redo_mft_modified_ns - epoch_ns(m.si_mft_modified)) <= 1000
        ) AS entry_modified_after_matches_mft_count,
        COUNT(DISTINCT c.record_byte_offset) FILTER (
            WHERE c.accessed_delta_ns <> 0
              AND ABS(c.redo_accessed_ns - epoch_ns(m.si_accessed)) <= 1000
        ) AS accessed_after_matches_mft_count,
        arg_max(
            SIGN(c.created_delta_ns)
                * LN(1 + ABS(c.created_delta_ns) / 1000000000.0),
            ABS(SIGN(c.created_delta_ns)
                * LN(1 + ABS(c.created_delta_ns) / 1000000000.0))
        ) FILTER (
            WHERE c.created_delta_ns <> 0
              AND ABS(c.redo_created_ns - epoch_ns(m.si_created)) <= 1000
        ) AS created_matched_signed_log
    FROM log_si_candidates AS c
    LEFT JOIN mft_si AS m USING (analysis_id, entry_number, sequence_number)
    GROUP BY c.analysis_id, c.entry_number, c.sequence_number
),
joined AS (
    SELECT
        c.*,
        COALESCE(
            NULLIF(u.latest_filename, ''),
            NULLIF(m.filename, ''),
            'UNKNOWN_ENTRY_' || c.entry_number::VARCHAR
                || '_SEQ_' || c.sequence_number::VARCHAR
        ) AS filename,
        m.si_created,
        m.si_modified,
        m.si_mft_modified,
        m.si_accessed,
        m.mft_created_abs_ns,
        m.mft_modified_abs_ns,
        m.mft_accessed_abs_ns,
        m.created_fn_median_signed_log,
        m.modified_fn_median_signed_log,
        m.entry_modified_fn_median_signed_log,
        m.accessed_fn_median_signed_log,
        u.observed_record_count AS usn_record_count,
        u.last_basic_info_timestamp,
        u.first_create_timestamp,
        u.create_count,
        u.basic_info_count,
        u.close_count,
        u.basic_close_same_record_count,
        u.first_basic_usn,
        u.last_close_usn,
        epoch_ns(u.last_basic_info_timestamp) - epoch_ns(m.si_created)
            AS usn_created_gap,
        epoch_ns(u.last_basic_info_timestamp) - epoch_ns(m.si_modified)
            AS usn_modified_gap,
        epoch_ns(u.last_basic_info_timestamp) - epoch_ns(m.si_mft_modified)
            AS usn_mft_modified_gap,
        epoch_ns(u.last_basic_info_timestamp) - epoch_ns(m.si_accessed)
            AS usn_accessed_gap,
        l.candidate_count,
        l.forward_field_count,
        l.backward_field_count,
        l.mac_changed_field_count,
        l.mac_backward_field_count,
        l.created_max_abs_ns,
        l.modified_max_abs_ns,
        l.accessed_max_abs_ns,
        l.created_changed_count,
        l.modified_changed_count,
        l.entry_modified_changed_count,
        l.accessed_changed_count,
        l.created_after_matches_mft_count,
        l.modified_after_matches_mft_count,
        l.entry_modified_after_matches_mft_count,
        l.accessed_after_matches_mft_count,
        l.created_matched_signed_log
    FROM candidate_sources AS c
    LEFT JOIN mft_features AS m USING (analysis_id, entry_number, sequence_number)
    LEFT JOIN usn_files AS u USING (analysis_id, entry_number, sequence_number)
    LEFT JOIN log_files AS l USING (analysis_id, entry_number, sequence_number)
),
row_features AS (
    SELECT
        *,
        (
            COALESCE(CAST(usn_created_gap < 0 AS INTEGER), 0)
            + COALESCE(CAST(usn_modified_gap < 0 AS INTEGER), 0)
            + COALESCE(CAST(usn_mft_modified_gap < 0 AS INTEGER), 0)
            + COALESCE(CAST(usn_accessed_gap < 0 AS INTEGER), 0)
        )::FLOAT AS usn_si_future_count,
        (
            COALESCE(CAST(usn_created_gap > 0 AS INTEGER), 0)
            + COALESCE(CAST(usn_modified_gap > 0 AS INTEGER), 0)
            + COALESCE(CAST(usn_mft_modified_gap > 0 AS INTEGER), 0)
            + COALESCE(CAST(usn_accessed_gap > 0 AS INTEGER), 0)
        )::FLOAT AS usn_si_past_count,
        COALESCE(candidate_count, 0)::FLOAT AS log_si_candidate_count,
        COALESCE(forward_field_count, 0)::FLOAT
            AS log_si_forward_field_count,
        COALESCE(backward_field_count, 0)::FLOAT
            AS log_si_backward_field_count,
        COALESCE(mac_changed_field_count, 0)::FLOAT
            AS log_si_mac_changed_field_count,
        COALESCE(mac_backward_field_count, 0)::FLOAT
            AS log_si_mac_backward_field_count,
        (
            CAST(
                COALESCE(mft_created_abs_ns, 0) > 0
                AND COALESCE(created_max_abs_ns, 0) > 0 AS INTEGER
            )
            + CAST(
                COALESCE(mft_modified_abs_ns, 0) > 0
                AND COALESCE(modified_max_abs_ns, 0) > 0 AS INTEGER
            )
            + CAST(
                COALESCE(mft_accessed_abs_ns, 0) > 0
                AND COALESCE(accessed_max_abs_ns, 0) > 0 AS INTEGER
            )
        )::FLOAT AS cross_mft_log_mac_support_count,
        CAST(
            COALESCE(usn_record_count, 0) > 0
            AND COALESCE(candidate_count, 0) > 0 AS INTEGER
        )::FLOAT AS cross_usn_log_basic_info_both,
        CASE WHEN mft_created_abs_ns IS NOT NULL
            THEN LN(1 + mft_created_abs_ns / 1000000000.0)
        END::FLOAT AS ts_mft_created_abs_log_seconds,
        CASE WHEN usn_created_gap IS NOT NULL
            THEN LN(1 + ABS(usn_created_gap) / 1000000000.0)
        END::FLOAT AS ts_usn_created_abs_log_seconds,
        CASE WHEN usn_modified_gap IS NOT NULL
            THEN LN(1 + ABS(usn_modified_gap) / 1000000000.0)
        END::FLOAT AS ts_usn_modified_abs_log_seconds,
        CASE WHEN usn_mft_modified_gap IS NOT NULL
            THEN LN(1 + ABS(usn_mft_modified_gap) / 1000000000.0)
        END::FLOAT AS ts_usn_entry_modified_abs_log_seconds,
        CAST(observed_in_mft AS INTEGER)::FLOAT AS raw_mft_available,
        CAST(observed_in_usn AS INTEGER)::FLOAT AS raw_usn_available,
        CAST(observed_in_logfile AS INTEGER)::FLOAT AS raw_log_si_available,
        COALESCE(create_count, 0)::FLOAT AS usn_create_count,
        COALESCE(basic_info_count, 0)::FLOAT AS usn_basic_info_count,
        COALESCE(close_count, 0)::FLOAT AS usn_close_count,
        COALESCE(basic_close_same_record_count, 0)::FLOAT
            AS usn_basic_close_same_record_count,
        CAST(COALESCE(
            epoch_ns(si_created) - epoch_ns(first_create_timestamp) <= -5000000000,
            FALSE
        ) AS INTEGER)::FLOAT AS si_created_before_usn_create_5s,
        CAST(COALESCE(
            epoch_ns(si_created) - epoch_ns(first_create_timestamp)
                <= -2592000000000000,
            FALSE
        ) AS INTEGER)::FLOAT AS si_created_before_usn_create_30d,
        CASE
            WHEN si_created IS NULL OR si_modified IS NULL
              OR si_mft_modified IS NULL OR si_accessed IS NULL THEN NULL
            ELSE CAST(
                si_created = LEAST(
                    si_created, si_modified, si_mft_modified, si_accessed
                ) AS INTEGER
            )
        END::FLOAT AS si_created_is_oldest,
        CASE
            WHEN si_created IS NULL OR si_modified IS NULL
              OR si_mft_modified IS NULL OR si_accessed IS NULL THEN NULL
            ELSE CAST(
                si_created = GREATEST(
                    si_created, si_modified, si_mft_modified, si_accessed
                ) AS INTEGER
            )
        END::FLOAT AS si_created_is_newest,
        CASE
            WHEN si_created IS NULL OR si_modified IS NULL
              OR si_mft_modified IS NULL OR si_accessed IS NULL THEN NULL
            ELSE list_unique([
                si_created, si_modified, si_mft_modified, si_accessed
            ])
        END::FLOAT AS si_timestamp_unique_count,
        CAST(
            COALESCE(created_after_matches_mft_count, 0) > 0
            AND first_basic_usn IS NOT NULL
            AND last_close_usn >= first_basic_usn AS INTEGER
        )::FLOAT AS cross_log_current_match_usn_basic_close,
        created_fn_median_signed_log::FLOAT
            AS mft_created_fn_median_signed_log_seconds,
        COALESCE(created_changed_count, 0)::FLOAT AS log_created_changed_count,
        COALESCE(created_after_matches_mft_count, 0)::FLOAT
            AS log_created_after_matches_mft_count,
        created_matched_signed_log::FLOAT
            AS log_created_matched_signed_log_seconds,
        modified_fn_median_signed_log::FLOAT
            AS mft_modified_fn_median_signed_log_seconds,
        COALESCE(modified_changed_count, 0)::FLOAT
            AS log_modified_changed_count,
        COALESCE(modified_after_matches_mft_count, 0)::FLOAT
            AS log_modified_after_matches_mft_count,
        entry_modified_fn_median_signed_log::FLOAT
            AS mft_entry_modified_fn_median_signed_log_seconds,
        COALESCE(entry_modified_changed_count, 0)::FLOAT
            AS log_entry_modified_changed_count,
        COALESCE(entry_modified_after_matches_mft_count, 0)::FLOAT
            AS log_entry_modified_after_matches_mft_count,
        accessed_fn_median_signed_log::FLOAT
            AS mft_accessed_fn_median_signed_log_seconds,
        COALESCE(accessed_changed_count, 0)::FLOAT
            AS log_accessed_changed_count,
        COALESCE(accessed_after_matches_mft_count, 0)::FLOAT
            AS log_accessed_after_matches_mft_count,
        CASE WHEN si_created IS NOT NULL
               AND last_basic_info_timestamp IS NOT NULL
            THEN SIGN(
                epoch_ns(si_created) - epoch_ns(last_basic_info_timestamp)
            ) * LN(1 + ABS(
                epoch_ns(si_created) - epoch_ns(last_basic_info_timestamp)
            ) / 1000000000.0)
        END AS created_minus_usn_basic_signed_log
    FROM joined
),
case_centered AS (
    SELECT
        *,
        MEDIAN(created_minus_usn_basic_signed_log) OVER (
            PARTITION BY analysis_id
        ) AS case_median
    FROM row_features
),
case_scaled AS (
    SELECT
        *,
        MEDIAN(ABS(created_minus_usn_basic_signed_log - case_median)) OVER (
            PARTITION BY analysis_id
        ) AS case_mad
    FROM case_centered
)
SELECT
    analysis_id,
    entry_number,
    sequence_number,
    filename,
    usn_si_future_count,
    usn_si_past_count,
    log_si_candidate_count,
    log_si_forward_field_count,
    log_si_backward_field_count,
    log_si_mac_changed_field_count,
    log_si_mac_backward_field_count,
    cross_mft_log_mac_support_count,
    cross_usn_log_basic_info_both,
    ts_mft_created_abs_log_seconds,
    ts_usn_created_abs_log_seconds,
    ts_usn_modified_abs_log_seconds,
    ts_usn_entry_modified_abs_log_seconds,
    raw_mft_available,
    raw_usn_available,
    raw_log_si_available,
    usn_create_count,
    usn_basic_info_count,
    usn_close_count,
    usn_basic_close_same_record_count,
    si_created_before_usn_create_5s,
    si_created_before_usn_create_30d,
    si_created_is_oldest,
    si_created_is_newest,
    si_timestamp_unique_count,
    cross_log_current_match_usn_basic_close,
    mft_created_fn_median_signed_log_seconds,
    log_created_changed_count,
    log_created_after_matches_mft_count,
    log_created_matched_signed_log_seconds,
    mft_modified_fn_median_signed_log_seconds,
    log_modified_changed_count,
    log_modified_after_matches_mft_count,
    mft_entry_modified_fn_median_signed_log_seconds,
    log_entry_modified_changed_count,
    log_entry_modified_after_matches_mft_count,
    mft_accessed_fn_median_signed_log_seconds,
    log_accessed_changed_count,
    log_accessed_after_matches_mft_count,
    CASE WHEN created_minus_usn_basic_signed_log IS NOT NULL
        THEN (
            created_minus_usn_basic_signed_log - case_median
        ) / (case_mad + 0.000001)
    END::FLOAT AS mft_created_minus_usn_basic_signed_log_seconds__case_rz
FROM case_scaled
"""


WIPING_QUERY: Final = r"""
WITH requested_analysis AS (
    SELECT ?::VARCHAR AS analysis_id
),
mft_rows AS (
    SELECT *
    FROM parsed.mft
    WHERE analysis_id = (SELECT analysis_id FROM requested_analysis)
      AND entry_number IS NOT NULL
      AND sequence_number IS NOT NULL
      AND (run_run_index = 0 OR run_run_index IS NULL)
),
mft_candidate_keys AS (
    SELECT DISTINCT analysis_id, entry_number, sequence_number
    FROM mft_rows
),
usn_candidate_keys AS (
    SELECT DISTINCT analysis_id, entry_number, sequence_number
    FROM parsed.usn
    WHERE analysis_id = (SELECT analysis_id FROM requested_analysis)
      AND entry_number IS NOT NULL
      AND sequence_number IS NOT NULL
),
log_candidate_keys AS (
    SELECT DISTINCT
        analysis_id,
        target_entry AS entry_number,
        target_sequence AS sequence_number
    FROM parsed.logfile
    WHERE analysis_id = (SELECT analysis_id FROM requested_analysis)
      AND target_entry IS NOT NULL
      AND target_sequence IS NOT NULL
),
candidate_keys AS (
    SELECT * FROM mft_candidate_keys
    UNION
    SELECT * FROM usn_candidate_keys
    UNION
    SELECT * FROM log_candidate_keys
),
candidate_sources AS (
    SELECT
        c.*,
        (m.entry_number IS NOT NULL) AS observed_in_mft,
        (u.entry_number IS NOT NULL) AS observed_in_usn,
        (l.entry_number IS NOT NULL) AS observed_in_logfile
    FROM candidate_keys AS c
    LEFT JOIN mft_candidate_keys AS m USING (
        analysis_id, entry_number, sequence_number
    )
    LEFT JOIN usn_candidate_keys AS u USING (
        analysis_id, entry_number, sequence_number
    )
    LEFT JOIN log_candidate_keys AS l USING (
        analysis_id, entry_number, sequence_number
    )
),
mft_current_sequences AS (
    SELECT
        analysis_id,
        entry_number,
        COALESCE(
            MAX(sequence_number) FILTER (WHERE COALESCE(in_use, FALSE)),
            MAX(sequence_number)
        ) AS current_sequence
    FROM mft_rows
    GROUP BY analysis_id, entry_number
),
mft_current_state AS (
    SELECT
        s.analysis_id,
        s.entry_number,
        s.current_sequence,
        BOOL_OR(COALESCE(m.in_use, FALSE)) FILTER (
            WHERE m.sequence_number = s.current_sequence
        ) AS current_in_use
    FROM mft_current_sequences AS s
    JOIN mft_rows AS m USING (analysis_id, entry_number)
    GROUP BY s.analysis_id, s.entry_number, s.current_sequence
),
mft_files AS (
    SELECT
        analysis_id,
        entry_number,
        sequence_number,
        (LIST(
            fn_name ORDER BY
                CASE
                    WHEN TRY_CAST(fn_namespace AS INTEGER) IN (1, 3) THEN 0
                    WHEN TRY_CAST(fn_namespace AS INTEGER) = 0 THEN 1
                    ELSE 2
                END,
                fn_name
        ) FILTER (WHERE fn_name IS NOT NULL))[1] AS filename,
        BOOL_OR(COALESCE(in_use, FALSE)) AS in_use,
        MAX(si_created) AS si_created,
        MIN(fn_created) FILTER (WHERE fn_name IS NOT NULL) AS fn_created_min,
        MAX(fn_created) FILTER (WHERE fn_name IS NOT NULL) AS fn_created_max,
        MAX(CASE
            WHEN attr_type_name = '$DATA' AND COALESCE(attr_name, '') = ''
            THEN 1 ELSE 0
        END) AS unnamed_data_present,
        MAX(CAST(attr_non_resident AS INTEGER)) FILTER (
            WHERE attr_type_name = '$DATA' AND COALESCE(attr_name, '') = ''
        ) AS data_non_resident,
        arg_max(attr_resident_data_hex, length(attr_resident_data_hex)) FILTER (
            WHERE attr_type_name = '$DATA'
              AND COALESCE(attr_name, '') = ''
              AND COALESCE(attr_non_resident, FALSE) = FALSE
        ) AS resident_data_hex,
        MAX(attr_allocated_size) FILTER (
            WHERE attr_type_name = '$DATA'
              AND COALESCE(attr_name, '') = ''
              AND attr_non_resident
        ) AS data_allocated_size,
        MAX(attr_real_size) FILTER (
            WHERE attr_type_name = '$DATA'
              AND COALESCE(attr_name, '') = ''
              AND attr_non_resident
        ) AS data_real_size,
        MAX(attr_data_run_count) FILTER (
            WHERE attr_type_name = '$DATA'
              AND COALESCE(attr_name, '') = ''
              AND attr_non_resident
        ) AS data_run_count
    FROM mft_rows
    GROUP BY analysis_id, entry_number, sequence_number
),
mft_features AS (
    SELECT
        m.*,
        CASE
            WHEN data_non_resident = 0 THEN 1
            WHEN data_non_resident = 1 THEN 0
        END AS data_resident,
        CASE
            WHEN data_non_resident = 0
            THEN ntfs_af_hex_zero_ratio(resident_data_hex)
        END AS resident_zero_ratio,
        CASE
            WHEN data_non_resident = 0
            THEN ntfs_af_hex_pattern_score(resident_data_hex)
        END AS resident_pattern_score,
        CASE
            WHEN data_non_resident = 0
            THEN ntfs_af_hex_entropy(resident_data_hex)
        END AS resident_entropy,
        GREATEST(
            ABS(epoch(si_created) - epoch(fn_created_min)),
            ABS(epoch(si_created) - epoch(fn_created_max))
        ) AS si_fn_created_delta_seconds,
        CASE
            WHEN data_non_resident = 1 AND data_real_size > 0
            THEN data_allocated_size::DOUBLE / data_real_size
        END AS allocated_to_real_ratio
    FROM mft_files AS m
),
usn_files AS (
    SELECT
        analysis_id,
        entry_number,
        sequence_number,
        (LIST(
            file_name ORDER BY
                usn DESC NULLS LAST,
                timestamp DESC NULLS LAST,
                source_row_number DESC
        ) FILTER (WHERE NULLIF(file_name, '') IS NOT NULL))[1]
            AS latest_filename,
        COUNT(*) AS target_record_count,
        COUNT(*) FILTER (
            WHERE contains(COALESCE(reason_names, ''), 'DataOverwrite')
        ) AS overwrite_count,
        COUNT(*) FILTER (
            WHERE contains(COALESCE(reason_names, ''), 'FileDelete')
        ) AS delete_count,
        COUNT(*) FILTER (
            WHERE contains(COALESCE(reason_names, ''), 'DataOverwrite')
              AND contains(COALESCE(reason_names, ''), 'Close')
        ) AS overwrite_close_count,
        LEAST(
            COUNT(*) FILTER (
                WHERE contains(COALESCE(reason_names, ''), 'RenameOldName')
            ),
            COUNT(*) FILTER (
                WHERE contains(COALESCE(reason_names, ''), 'RenameNewName')
            )
        ) AS rename_pair_count,
        COUNT(*) FILTER (
            WHERE contains(COALESCE(reason_names, ''), 'NamedData')
               OR contains(COALESCE(reason_names, ''), 'StreamChange')
        ) AS named_data_count,
        MIN(usn) FILTER (
            WHERE contains(COALESCE(reason_names, ''), 'DataOverwrite')
        ) AS first_overwrite_usn,
        MIN(usn) FILTER (
            WHERE contains(COALESCE(reason_names, ''), 'FileDelete')
        ) AS first_delete_usn,
        MIN(timestamp) AS first_timestamp,
        MAX(timestamp) AS last_timestamp
    FROM parsed.usn
    WHERE analysis_id = (SELECT analysis_id FROM requested_analysis)
      AND entry_number IS NOT NULL
      AND sequence_number IS NOT NULL
    GROUP BY analysis_id, entry_number, sequence_number
),
usn_features AS (
    SELECT
        *,
        CASE
            WHEN overwrite_count = 0 OR delete_count = 0 THEN 'no_pair'
            WHEN first_overwrite_usn < first_delete_usn THEN 'overwrite_before_delete'
            WHEN first_delete_usn < first_overwrite_usn THEN 'delete_before_overwrite'
            ELSE 'no_pair'
        END AS usn_order,
        CASE
            WHEN target_record_count >= 2 AND last_timestamp > first_timestamp
            THEN target_record_count::DOUBLE
                / (epoch(last_timestamp) - epoch(first_timestamp))
        END AS target_record_rate
    FROM usn_files
),
log_rows AS (
    SELECT
        *,
        CASE
            WHEN redo_op_name = 'UpdateResidentValue'
            THEN ntfs_af_hex_zero_ratio(redo_data_hex)
        END AS redo_zero_ratio,
        CASE
            WHEN redo_op_name = 'UpdateResidentValue'
            THEN ntfs_af_hex_pattern_score(redo_data_hex)
        END AS redo_pattern_score,
        CASE
            WHEN redo_op_name = 'UpdateResidentValue'
                 AND ntfs_af_hex_zero_ratio(redo_data_hex) IS NOT NULL
            THEN length(redo_data_hex) / 2.0
        END AS zero_weight,
        CASE
            WHEN redo_op_name = 'UpdateResidentValue'
                 AND ntfs_af_hex_pattern_score(redo_data_hex) IS NOT NULL
            THEN length(redo_data_hex) / 2.0
        END AS pattern_weight
    FROM parsed.logfile
    WHERE analysis_id = (SELECT analysis_id FROM requested_analysis)
      AND target_entry IS NOT NULL
      AND target_sequence IS NOT NULL
),
log_files AS (
    SELECT
        analysis_id,
        target_entry AS entry_number,
        target_sequence AS sequence_number,
        COUNT(*) AS target_record_count,
        COUNT(*) FILTER (
            WHERE redo_op_name = 'UpdateResidentValue'
        ) AS resident_update_count,
        COUNT(*) FILTER (
            WHERE redo_op_name = 'DeallocateFileRecordSegment'
        ) AS deallocate_count,
        COUNT(*) FILTER (
            WHERE redo_op_name = 'DeleteAttribute'
        ) AS delete_attribute_count,
        MIN(lsn) FILTER (
            WHERE redo_op_name = 'UpdateResidentValue'
        ) AS first_update_lsn,
        MIN(lsn) FILTER (
            WHERE redo_op_name = 'DeallocateFileRecordSegment'
        ) AS first_deallocate_lsn,
        SUM(redo_zero_ratio * zero_weight)
            / NULLIF(SUM(zero_weight), 0) AS resident_redo_zero_ratio,
        SUM(redo_pattern_score * pattern_weight)
            / NULLIF(SUM(pattern_weight), 0) AS resident_redo_pattern_score
    FROM log_rows
    GROUP BY analysis_id, target_entry, target_sequence
),
log_features AS (
    SELECT
        *,
        CASE
            WHEN resident_update_count = 0 OR deallocate_count = 0 THEN 'no_pair'
            WHEN first_update_lsn < first_deallocate_lsn
                THEN 'update_before_deallocate'
            WHEN first_deallocate_lsn < first_update_lsn
                THEN 'deallocate_before_update'
            ELSE 'no_pair'
        END AS log_order
    FROM log_files
),
joined AS (
    SELECT
        c.*,
        COALESCE(
            NULLIF(u.latest_filename, ''),
            NULLIF(m.filename, ''),
            'UNKNOWN_ENTRY_' || c.entry_number::VARCHAR
                || '_SEQ_' || c.sequence_number::VARCHAR
        ) AS filename,
        CASE
            WHEN NULLIF(u.latest_filename, '') IS NOT NULL THEN 'usn_latest'
            WHEN NULLIF(m.filename, '') IS NOT NULL THEN 'mft_exact'
            ELSE 'placeholder'
        END AS filename_source,
        CASE
            WHEN current_mft.entry_number IS NULL THEN 'missing'
            WHEN current_mft.current_sequence = c.sequence_number
             AND COALESCE(current_mft.current_in_use, FALSE) THEN 'active'
            ELSE 'reused'
        END AS mft_state,
        m.unnamed_data_present,
        m.data_resident,
        m.resident_zero_ratio,
        m.resident_pattern_score,
        m.resident_entropy,
        m.si_fn_created_delta_seconds,
        m.allocated_to_real_ratio,
        m.data_run_count,
        u.target_record_count AS usn_target_count,
        u.overwrite_count,
        u.delete_count,
        u.overwrite_close_count,
        u.rename_pair_count,
        u.named_data_count,
        u.usn_order,
        u.target_record_rate,
        l.target_record_count AS log_target_count,
        l.resident_update_count,
        l.deallocate_count,
        l.delete_attribute_count,
        l.resident_redo_zero_ratio,
        l.resident_redo_pattern_score,
        l.log_order
    FROM candidate_sources AS c
    LEFT JOIN mft_features AS m USING (
        analysis_id, entry_number, sequence_number
    )
    LEFT JOIN mft_current_state AS current_mft USING (
        analysis_id, entry_number
    )
    LEFT JOIN usn_features AS u USING (analysis_id, entry_number, sequence_number)
    LEFT JOIN log_features AS l USING (analysis_id, entry_number, sequence_number)
)
SELECT
    analysis_id,
    entry_number,
    sequence_number,
    filename,
    unnamed_data_present::FLOAT AS mft_unnamed_data_present,
    data_resident::FLOAT AS mft_data_resident,
    resident_zero_ratio::FLOAT AS mft_resident_zero_ratio,
    resident_pattern_score::FLOAT AS mft_resident_nonzero_pattern_score,
    resident_entropy::FLOAT AS mft_resident_entropy,
    si_fn_created_delta_seconds::FLOAT
        AS mft_si_fn_created_max_abs_delta_seconds,
    allocated_to_real_ratio::FLOAT
        AS mft_unnamed_data_allocated_to_real_ratio,
    data_run_count::FLOAT AS mft_unnamed_data_run_count,
    overwrite_count::FLOAT AS usn_data_overwrite_record_count,
    delete_count::FLOAT AS usn_file_delete_record_count,
    overwrite_close_count::FLOAT AS usn_overwrite_close_record_count,
    rename_pair_count::FLOAT AS usn_rename_pair_count,
    CASE
        WHEN usn_target_count IS NULL THEN NULL
        WHEN overwrite_count > 0 AND delete_count = 0 THEN 1.0 ELSE 0.0
    END::FLOAT AS usn_overwrite_without_delete,
    usn_target_count::FLOAT AS usn_target_record_count,
    target_record_rate::FLOAT AS usn_target_record_rate_per_second,
    named_data_count::FLOAT AS usn_named_data_reason_record_count,
    resident_update_count::FLOAT
        AS logfile_target_resident_data_update_record_count,
    deallocate_count::FLOAT AS logfile_target_base_frs_deallocate_count,
    delete_attribute_count::FLOAT
        AS logfile_target_unnamed_data_delete_attribute_count,
    resident_redo_zero_ratio::FLOAT AS logfile_resident_redo_zero_ratio,
    resident_redo_pattern_score::FLOAT
        AS logfile_resident_redo_nonzero_pattern_score,
    (
        COALESCE(resident_zero_ratio, 0)
        * CAST(COALESCE(overwrite_count, 0) > 0 AS INTEGER)
    )::FLOAT AS cross_mft_usn_zero_overwrite_score,
    (
        COALESCE(resident_pattern_score, 0)
        * CAST(COALESCE(overwrite_count, 0) > 0 AS INTEGER)
    )::FLOAT AS cross_mft_usn_pattern_overwrite_score,
    CAST(
        COALESCE(overwrite_count, 0) > 0
        AND COALESCE(resident_update_count, 0) > 0 AS INTEGER
    )::FLOAT AS cross_usn_log_resident_update_both,
    CAST(
        COALESCE(delete_count, 0) > 0
        AND COALESCE(deallocate_count, 0) > 0 AS INTEGER
    )::FLOAT AS cross_usn_log_delete_both,
    CAST(
        COALESCE(
            (usn_order = 'overwrite_before_delete'
                AND log_order = 'update_before_deallocate')
            OR (usn_order = 'delete_before_overwrite'
                AND log_order = 'deallocate_before_update'),
            FALSE
        )
        AS INTEGER
    )::FLOAT AS cross_usn_log_resident_sequence_both,
    (
        COALESCE(resident_pattern_score, 0)
        * CAST(COALESCE(overwrite_count, 0) > 0 AS INTEGER)
        * CAST(COALESCE(resident_update_count, 0) > 0 AS INTEGER)
    )::FLOAT AS cross_all_resident_pattern_support_score,
    CAST(
        COALESCE(overwrite_count, 0) > 0
        AND COALESCE(delete_count, 0) > 0 AS INTEGER
    )::FLOAT AS usn_overwrite_delete_both,
    CAST(
        COALESCE(resident_update_count, 0) > 0
        AND COALESCE(deallocate_count, 0) > 0 AS INTEGER
    )::FLOAT AS log_update_deallocate_both,
    (
        CAST(
            COALESCE(resident_zero_ratio, 0) >= 0.95
            OR COALESCE(resident_pattern_score, 0) >= 0.95 AS INTEGER
        )
        + CAST(
            COALESCE(overwrite_count, 0) > 0
            AND COALESCE(delete_count, 0) > 0 AS INTEGER
        )
        + CAST(
            COALESCE(resident_update_count, 0) > 0
            AND (
                COALESCE(deallocate_count, 0) > 0
                OR COALESCE(delete_attribute_count, 0) > 0
            ) AS INTEGER
        )
    )::FLOAT AS cross_strong_destructive_support_count,
    CAST(
        COALESCE(overwrite_count, 0) > 0
        AND COALESCE(delete_count, 0) = 0
        AND COALESCE(deallocate_count, 0) = 0
        AND COALESCE(delete_attribute_count, 0) = 0 AS INTEGER
    )::FLOAT AS cross_weak_overwrite_only,
    CAST(mft_state = 'active' AS INTEGER)::FLOAT AS mft_state_active,
    CAST(mft_state = 'reused' AS INTEGER)::FLOAT AS mft_state_reused,
    CAST(
        COALESCE(overwrite_count, 0) = 0
        OR COALESCE(delete_count, 0) = 0 AS INTEGER
    )::FLOAT AS usn_order_no_pair,
    CAST(COALESCE(usn_order = 'overwrite_before_delete', FALSE) AS INTEGER)
        ::FLOAT AS usn_order_overwrite_before_delete,
    CAST(usn_order IS NULL AS INTEGER)::FLOAT AS usn_order_missing_or_unknown,
    CAST(
        COALESCE(resident_update_count, 0) = 0
        OR COALESCE(deallocate_count, 0) = 0 AS INTEGER
    )::FLOAT AS log_order_no_pair,
    CAST(COALESCE(log_order = 'update_before_deallocate', FALSE) AS INTEGER)
        ::FLOAT AS log_order_update_before_deallocate,
    CAST(COALESCE(log_order = 'deallocate_before_update', FALSE) AS INTEGER)
        ::FLOAT AS log_order_deallocate_before_update,
    CAST(log_order IS NULL AS INTEGER)::FLOAT AS log_order_missing_or_unknown,
    LN(1 + GREATEST(COALESCE(
        usn_target_count / NULLIF(target_record_rate, 0), 0
    ), 0))::FLOAT AS wiping_usn_event_span_log_seconds,
    LN(1 + GREATEST(COALESCE(overwrite_count, 0), 0))::FLOAT
        AS wiping_usn_overwrite_count_log,
    LN(1 + GREATEST(COALESCE(target_record_rate, 0), 0))::FLOAT
        AS wiping_usn_rate_log,
    CASE
        WHEN COALESCE(overwrite_count, 0) > 0
        THEN overwrite_close_count::DOUBLE / overwrite_count
        ELSE 0
    END::FLOAT AS wiping_usn_close_per_overwrite,
    CASE
        WHEN COALESCE(overwrite_count, 0) > 0
        THEN delete_count::DOUBLE / overwrite_count
        ELSE 0
    END::FLOAT AS wiping_usn_delete_per_overwrite,
    LN(1 + GREATEST(COALESCE(resident_update_count, 0), 0))::FLOAT
        AS wiping_log_update_count_log,
    CASE
        WHEN COALESCE(resident_update_count, 0) > 0
        THEN deallocate_count::DOUBLE / resident_update_count
        ELSE 0
    END::FLOAT AS wiping_log_deallocate_per_update,
    filename_source,
    filename_source <> 'placeholder' AS filename_resolved,
    observed_in_mft,
    observed_in_usn,
    observed_in_logfile,
    mft_state
FROM joined
"""


FEATURE_QUERIES: Final = {
    "hiding": HIDING_QUERY,
    "wiping": WIPING_QUERY,
    "timestomping": TIMESTOMPING_QUERY,
}
