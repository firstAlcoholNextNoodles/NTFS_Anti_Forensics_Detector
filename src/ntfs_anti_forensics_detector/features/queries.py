"""DuckDB queries that materialize the three model Feature sets."""

from typing import Final


HIDING_QUERY: Final = r"""
WITH requested_analysis AS (
    SELECT ?::VARCHAR AS analysis_id
),
mft_filtered AS (
    SELECT m.*
    FROM parsed.mft AS m
    WHERE m.analysis_id = (SELECT analysis_id FROM requested_analysis)
      AND m.entry_number IS NOT NULL
      AND m.sequence_number IS NOT NULL
      AND (m.run_run_index = 0 OR m.run_run_index IS NULL)
),
mft_enriched AS (
    SELECT
        m.*,
        MAX(si_file_attributes) OVER file_window AS file_si_flags
    FROM mft_filtered AS m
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
        BOOL_OR(COALESCE(is_directory, FALSE)) AS is_directory,
        MAX(attribute_count) AS attribute_count,
        MAX(
            CAST(allocated_size AS BIGINT) - CAST(used_size AS BIGINT)
        ) AS record_slack_size,
        MAX(slack_hex) AS slack_hex,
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
        MAX(attr_resident_data_hex) FILTER (
            WHERE attr_type_code = 128
              AND attr_name IS NOT NULL
              AND attr_name <> ''
              AND COALESCE(attr_non_resident, FALSE) = FALSE
        ) AS resident_ads_hex,
        MAX(COALESCE(attr_real_size, attr_size)) FILTER (
            WHERE attr_type_code = 128
              AND COALESCE(attr_name, '') = ''
        ) AS main_data_size,
        BOOL_OR(attr_type_code = 224) AS has_extended_attribute,
        MAX(attr_size) FILTER (WHERE attr_type_code = 224) AS ea_size
    FROM mft_enriched
    GROUP BY analysis_id, entry_number, sequence_number
),
usn_files AS (
    SELECT
        analysis_id,
        entry_number,
        sequence_number,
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
        m.*,
        COALESCE(u.basic_info_change_count, 0) AS usn_basic_info_change_count,
        COALESCE(u.ea_change_count, 0) AS usn_ea_change_count,
        COALESCE(u.named_data_event_count, 0) AS usn_named_data_event_count,
        epoch(u.first_named_data_event) - epoch(u.first_file_create)
            AS usn_create_to_ads_delay,
        u.observed_record_count IS NOT NULL AS usn_observed,
        COALESCE(l.attribute_add_count, 0) AS log_attribute_add_count,
        l.observed_record_count IS NOT NULL AS logfile_observed
    FROM mft_files AS m
    LEFT JOIN usn_files AS u USING (analysis_id, entry_number, sequence_number)
    LEFT JOIN log_files AS l USING (analysis_id, entry_number, sequence_number)
),
base_features AS (
    SELECT
        *,
        ads_any_nonresident AS hiding_ads_any_nonresident,
        ntfs_af_hex_entropy(resident_ads_hex) AS hiding_ads_content_entropy,
        ads_count AS hiding_ads_count,
        CAST(is_directory AND ads_count > 0 AS INTEGER) AS hiding_ads_on_directory,
        CASE
            WHEN main_data_size > 0
            THEN ads_total_size::DOUBLE / main_data_size
        END AS hiding_ads_to_main_size_ratio,
        ads_total_size AS hiding_ads_total_size,
        CASE WHEN (si_flags::UBIGINT & 2) <> 0 THEN 1 ELSE 0 END
            AS hiding_attr_hidden,
        CASE
            WHEN ((si_flags::UBIGINT & 2) <> 0)
             AND ((si_flags::UBIGINT & 4) <> 0)
            THEN 1 ELSE 0
        END
            AS hiding_attr_hidden_and_system,
        si_fn_mismatch_count AS hiding_attr_si_fn_mismatch_count,
        CASE WHEN (si_flags::UBIGINT & 4) <> 0 THEN 1 ELSE 0 END
            AS hiding_attr_system,
        attribute_count AS hiding_attribute_count,
        CAST(ads_count > 0 AND usn_named_data_event_count = 0 AS INTEGER)
            AS hiding_cross_ads_usn_consistency,
        1 + CAST(usn_observed AS INTEGER) + CAST(logfile_observed AS INTEGER)
            AS hiding_cross_artifact_presence_count,
        CASE
            WHEN ((si_flags::UBIGINT & 2) <> 0)
             AND usn_basic_info_change_count = 0
            THEN 1 ELSE 0
        END
            AS hiding_cross_attr_usn_consistency,
        ea_size AS hiding_ea_size,
        CAST(has_extended_attribute AS INTEGER) AS hiding_has_extended_attribute,
        log_attribute_add_count AS hiding_log_attribute_add_count,
        record_slack_size AS hiding_mft_record_slack_size,
        ntfs_af_hex_entropy(slack_hex) AS hiding_mft_slack_byte_entropy,
        ntfs_af_hex_nonzero_ratio(slack_hex) AS hiding_mft_slack_nonzero_ratio,
        ntfs_af_hex_nonzero_run_max(slack_hex) AS hiding_mft_slack_nonzero_run_max,
        usn_basic_info_change_count AS hiding_usn_basic_info_change_count,
        usn_create_to_ads_delay AS hiding_usn_create_to_ads_delay,
        usn_ea_change_count AS hiding_usn_ea_change_count,
        usn_named_data_event_count AS hiding_usn_named_data_event_count
    FROM joined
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
    hiding_mft_record_slack_size,
    hiding_mft_slack_byte_entropy,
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
        fn_mft_modified
    FROM mft_rows
    WHERE fn_name IS NOT NULL
),
mft_time_features AS (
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
            AS mft_si_fn_created_abs_ns,
        MAX(epoch_ns(f.fn_created) - epoch_ns(s.si_created))::DOUBLE
            AS mft_si_fn_created_delta_ns,
        MAX(ABS(epoch_ns(s.si_modified) - epoch_ns(f.fn_modified)))::DOUBLE
            AS mft_si_fn_modified_abs_ns,
        MAX(epoch_ns(f.fn_modified) - epoch_ns(s.si_modified))::DOUBLE
            AS mft_si_fn_modified_delta_ns,
        MAX(ABS(epoch_ns(s.si_mft_modified) - epoch_ns(f.fn_mft_modified)))::DOUBLE
            AS mft_si_fn_entry_modified_abs_ns,
        MAX(epoch_ns(f.fn_mft_modified) - epoch_ns(s.si_mft_modified))::DOUBLE
            AS mft_si_fn_entry_modified_delta_ns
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
usn_files AS (
    SELECT
        analysis_id,
        entry_number,
        sequence_number,
        MAX(timestamp) FILTER (
            WHERE (COALESCE(reason, 0)::UBIGINT & 32768) <> 0
               OR contains(COALESCE(reason_names, ''), 'BasicInfoChange')
        ) AS last_basic_info_timestamp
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
        ntfs_af_filetime_ticks(redo_data_hex, 0) AS redo_created,
        ntfs_af_filetime_ticks(redo_data_hex, 1) AS redo_modified,
        ntfs_af_filetime_ticks(redo_data_hex, 2) AS redo_mft_modified,
        ntfs_af_filetime_ticks(redo_data_hex, 3) AS redo_accessed,
        ntfs_af_filetime_ticks(undo_data_hex, 0) AS undo_created,
        ntfs_af_filetime_ticks(undo_data_hex, 1) AS undo_modified,
        ntfs_af_filetime_ticks(undo_data_hex, 2) AS undo_mft_modified,
        ntfs_af_filetime_ticks(undo_data_hex, 3) AS undo_accessed
    FROM parsed.logfile
    WHERE analysis_id = (SELECT analysis_id FROM requested_analysis)
      AND target_entry IS NOT NULL
      AND target_sequence IS NOT NULL
      AND redo_op = 7
      AND redo_length = 72
      AND undo_length = 72
),
log_si_candidates AS (
    SELECT
        *,
        redo_created - undo_created AS created_delta,
        redo_modified - undo_modified AS modified_delta,
        redo_mft_modified - undo_mft_modified AS mft_modified_delta,
        redo_accessed - undo_accessed AS accessed_delta
    FROM log_si_payloads
    WHERE redo_created IS NOT NULL
      AND redo_modified IS NOT NULL
      AND redo_mft_modified IS NOT NULL
      AND redo_accessed IS NOT NULL
      AND undo_created IS NOT NULL
      AND undo_modified IS NOT NULL
      AND undo_mft_modified IS NOT NULL
      AND undo_accessed IS NOT NULL
),
log_files AS (
    SELECT
        analysis_id,
        entry_number,
        sequence_number,
        COUNT(DISTINCT record_byte_offset)::DOUBLE AS log_si_candidate_count,
        MAX(GREATEST(
            created_delta,
            modified_delta,
            mft_modified_delta,
            accessed_delta,
            0
        ))::DOUBLE * 100 AS log_si_max_forward_ns,
        MAX(GREATEST(
            -created_delta,
            -modified_delta,
            -mft_modified_delta,
            -accessed_delta,
            0
        ))::DOUBLE * 100 AS log_si_max_backward_ns,
        (
            MAX(CAST(created_delta > 0 AS INTEGER))
            + MAX(CAST(modified_delta > 0 AS INTEGER))
            + MAX(CAST(mft_modified_delta > 0 AS INTEGER))
            + MAX(CAST(accessed_delta > 0 AS INTEGER))
        )::DOUBLE AS log_si_forward_field_count,
        (
            MAX(CAST(created_delta < 0 AS INTEGER))
            + MAX(CAST(modified_delta < 0 AS INTEGER))
            + MAX(CAST(mft_modified_delta < 0 AS INTEGER))
            + MAX(CAST(accessed_delta < 0 AS INTEGER))
        )::DOUBLE AS log_si_backward_field_count
    FROM log_si_candidates
    GROUP BY analysis_id, entry_number, sequence_number
),
joined AS (
    SELECT
        m.*,
        u.last_basic_info_timestamp,
        epoch_ns(u.last_basic_info_timestamp) - epoch_ns(m.si_created)
            AS usn_created_gap,
        epoch_ns(u.last_basic_info_timestamp) - epoch_ns(m.si_modified)
            AS usn_modified_gap,
        epoch_ns(u.last_basic_info_timestamp) - epoch_ns(m.si_mft_modified)
            AS usn_mft_modified_gap,
        epoch_ns(u.last_basic_info_timestamp) - epoch_ns(m.si_accessed)
            AS usn_accessed_gap,
        l.log_si_candidate_count,
        l.log_si_max_forward_ns,
        l.log_si_max_backward_ns,
        l.log_si_forward_field_count,
        l.log_si_backward_field_count
    FROM mft_time_features AS m
    LEFT JOIN usn_files AS u USING (analysis_id, entry_number, sequence_number)
    LEFT JOIN log_files AS l USING (analysis_id, entry_number, sequence_number)
)
SELECT
    analysis_id,
    entry_number,
    sequence_number,
    filename,
    mft_si_fn_created_abs_ns,
    mft_si_fn_created_delta_ns,
    mft_si_fn_modified_abs_ns,
    mft_si_fn_modified_delta_ns,
    mft_si_fn_entry_modified_abs_ns,
    mft_si_fn_entry_modified_delta_ns,
    usn_created_gap::DOUBLE AS usn_basic_created_delta_ns,
    ABS(usn_created_gap)::DOUBLE AS usn_basic_created_abs_ns,
    usn_modified_gap::DOUBLE AS usn_basic_modified_delta_ns,
    ABS(usn_modified_gap)::DOUBLE AS usn_basic_modified_abs_ns,
    usn_mft_modified_gap::DOUBLE AS usn_basic_entry_modified_delta_ns,
    ABS(usn_mft_modified_gap)::DOUBLE AS usn_basic_entry_modified_abs_ns,
    (
        COALESCE(CAST(usn_created_gap < 0 AS INTEGER), 0)
        + COALESCE(CAST(usn_modified_gap < 0 AS INTEGER), 0)
        + COALESCE(CAST(usn_mft_modified_gap < 0 AS INTEGER), 0)
        + COALESCE(CAST(usn_accessed_gap < 0 AS INTEGER), 0)
    )::DOUBLE AS usn_si_future_count,
    (
        COALESCE(CAST(usn_created_gap > 0 AS INTEGER), 0)
        + COALESCE(CAST(usn_modified_gap > 0 AS INTEGER), 0)
        + COALESCE(CAST(usn_mft_modified_gap > 0 AS INTEGER), 0)
        + COALESCE(CAST(usn_accessed_gap > 0 AS INTEGER), 0)
    )::DOUBLE AS usn_si_past_count,
    COALESCE(log_si_candidate_count, 0)::DOUBLE AS log_si_candidate_count,
    COALESCE(log_si_max_forward_ns, 0)::DOUBLE AS log_si_max_forward_ns,
    COALESCE(log_si_max_backward_ns, 0)::DOUBLE AS log_si_max_backward_ns,
    GREATEST(
        COALESCE(log_si_max_forward_ns, 0),
        COALESCE(log_si_max_backward_ns, 0)
    )::DOUBLE AS log_si_max_abs_ns,
    COALESCE(log_si_forward_field_count, 0)::DOUBLE AS log_si_forward_field_count,
    COALESCE(log_si_backward_field_count, 0)::DOUBLE AS log_si_backward_field_count
FROM joined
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
    unnamed_data_present::INTEGER AS mft_unnamed_data_present,
    data_resident::INTEGER AS mft_data_resident,
    resident_zero_ratio AS mft_resident_zero_ratio,
    resident_pattern_score AS mft_resident_nonzero_pattern_score,
    resident_entropy AS mft_resident_entropy,
    si_fn_created_delta_seconds AS mft_si_fn_created_max_abs_delta_seconds,
    allocated_to_real_ratio AS mft_unnamed_data_allocated_to_real_ratio,
    data_run_count AS mft_unnamed_data_run_count,
    overwrite_count AS usn_data_overwrite_record_count,
    delete_count AS usn_file_delete_record_count,
    overwrite_close_count AS usn_overwrite_close_record_count,
    rename_pair_count AS usn_rename_pair_count,
    CASE
        WHEN usn_target_count IS NULL THEN NULL
        WHEN overwrite_count > 0 AND delete_count = 0 THEN 1 ELSE 0
    END AS usn_overwrite_without_delete,
    usn_target_count AS usn_target_record_count,
    target_record_rate AS usn_target_record_rate_per_second,
    named_data_count AS usn_named_data_reason_record_count,
    resident_update_count AS logfile_target_resident_data_update_record_count,
    deallocate_count AS logfile_target_base_frs_deallocate_count,
    delete_attribute_count AS logfile_target_unnamed_data_delete_attribute_count,
    resident_redo_zero_ratio AS logfile_resident_redo_zero_ratio,
    resident_redo_pattern_score AS logfile_resident_redo_nonzero_pattern_score,
    resident_zero_ratio * CAST(overwrite_count > 0 AS INTEGER)
        AS cross_mft_usn_zero_overwrite_score,
    resident_pattern_score * CAST(overwrite_count > 0 AS INTEGER)
        AS cross_mft_usn_pattern_overwrite_score,
    CAST(overwrite_count > 0 AND resident_update_count > 0 AS INTEGER)
        AS cross_usn_log_resident_update_both,
    CAST(delete_count > 0 AND deallocate_count > 0 AS INTEGER)
        AS cross_usn_log_delete_both,
    CAST(
        (usn_order = 'overwrite_before_delete'
            AND log_order = 'update_before_deallocate')
        OR (usn_order = 'delete_before_overwrite'
            AND log_order = 'deallocate_before_update')
        AS INTEGER
    ) AS cross_usn_log_resident_sequence_both,
    resident_pattern_score
        * CAST(overwrite_count > 0 AS INTEGER)
        * CAST(resident_update_count > 0 AS INTEGER)
        AS cross_all_resident_pattern_support_score,
    CAST(mft_state = 'active' AS INTEGER) AS mft_state_active,
    CAST(mft_state = 'reused' AS INTEGER) AS mft_state_reused,
    CAST(mft_state = 'missing' AS INTEGER) AS mft_state_missing_or_unknown,
    CAST(COALESCE(usn_order = 'no_pair', FALSE) AS INTEGER) AS usn_order_no_pair,
    CAST(COALESCE(usn_order = 'overwrite_before_delete', FALSE) AS INTEGER)
        AS usn_order_overwrite_before_delete,
    CAST(COALESCE(usn_order = 'delete_before_overwrite', FALSE) AS INTEGER)
        AS usn_order_delete_before_overwrite,
    CAST(usn_order IS NULL AS INTEGER) AS usn_order_missing_or_unknown,
    CAST(COALESCE(log_order = 'no_pair', FALSE) AS INTEGER) AS log_order_no_pair,
    CAST(COALESCE(log_order = 'update_before_deallocate', FALSE) AS INTEGER)
        AS log_order_update_before_deallocate,
    CAST(COALESCE(log_order = 'deallocate_before_update', FALSE) AS INTEGER)
        AS log_order_deallocate_before_update,
    CAST(log_order IS NULL AS INTEGER) AS log_order_missing_or_unknown,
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
