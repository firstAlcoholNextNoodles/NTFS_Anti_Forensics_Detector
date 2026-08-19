ALTER TABLE metadata.analysis_runs
ADD COLUMN pipeline_status VARCHAR;

ALTER TABLE metadata.analysis_runs
ADD COLUMN pipeline_stage VARCHAR;

ALTER TABLE metadata.analysis_runs
ADD COLUMN pipeline_started_at TIMESTAMPTZ;

ALTER TABLE metadata.analysis_runs
ADD COLUMN pipeline_finished_at TIMESTAMPTZ;

ALTER TABLE metadata.analysis_runs
ADD COLUMN result_csv_path VARCHAR;

ALTER TABLE metadata.analysis_runs
ADD COLUMN model_success_count UINTEGER;

ALTER TABLE metadata.analysis_runs
ADD COLUMN model_failure_count UINTEGER;

ALTER TABLE metadata.analysis_runs
ADD COLUMN pipeline_error_message VARCHAR;
