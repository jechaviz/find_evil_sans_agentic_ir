module tests

import find_evil_sans_agentic_ir
import os

fn test_fixture_triage_accuracy() {
	root := os.join_path(os.temp_dir(), 'findevil_fixture_test')
	run_dir := os.join_path(os.temp_dir(), 'findevil_fixture_run')
	os.rmdir_all(root) or {}
	os.rmdir_all(run_dir) or {}
	find_evil_sans_agentic_ir.create_fixture(root) or { assert false }
	result := find_evil_sans_agentic_ir.run_triage(find_evil_sans_agentic_ir.TriageOptions{
		case_dir:       root
		out_dir:        run_dir
		max_iterations: 3
	}) or {
		assert false
		return
	}
	find_evil_sans_agentic_ir.write_triage_outputs(result, run_dir) or { assert false }
	report := find_evil_sans_agentic_ir.score_accuracy(root, run_dir) or {
		assert false
		return
	}
	assert report.true_positive == report.expected
	assert report.false_positive == 0
	assert report.hallucinated_findings == 0
	assert !report.spoliation_detected
}

fn test_fixture_suite_negative_control() {
	root := os.join_path(os.temp_dir(), 'findevil_suite_test')
	run_dir := os.join_path(os.temp_dir(), 'findevil_suite_run')
	os.rmdir_all(root) or {}
	os.rmdir_all(run_dir) or {}
	find_evil_sans_agentic_ir.create_fixture_suite(root) or { assert false }
	report := find_evil_sans_agentic_ir.run_benchmark_suite(root, run_dir, 3) or {
		assert false
		return
	}
	assert report.cases.len == 3
	assert report.total_false_positive == 0
	assert report.total_false_negative == 0
	assert report.negative_control_pass
	assert report.spoliation_cases == 0
}
