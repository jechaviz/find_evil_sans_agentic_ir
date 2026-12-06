module find_evil_sans_agentic_ir

import json2
import vjson_scalar
import os

pub fn score_accuracy(case_dir string, run_dir string) !AccuracyReport {
	truth := read_ground_truth(case_dir)!
	result := read_triage_result(run_dir)!
	found_ids := result.findings.map(it.id)
	mut true_positive := 0
	mut false_negative := 0
	mut missing := []string{}
	for id in truth.expected_finding_ids {
		if id in found_ids {
			true_positive++
		} else {
			false_negative++
			missing << id
		}
	}
	mut false_positive := 0
	mut unexpected := []string{}
	for id in found_ids {
		if id !in truth.expected_finding_ids {
			false_positive++
			unexpected << id
		}
	}
	precision := precision_score(true_positive, false_positive, truth.expected_finding_ids.len)
	recall := recall_score(true_positive, false_negative, truth.expected_finding_ids.len)
	return AccuracyReport{
		schema_version:         schema_version
		case_id:                truth.case_id
		expected:               truth.expected_finding_ids.len
		true_positive:          true_positive
		false_positive:         false_positive
		false_negative:         false_negative
		precision_pct:          precision
		recall_pct:             recall
		f1_pct:                 f1(precision, recall)
		hallucinated_findings:  result.findings.filter(it.evidence.len == 0).len
		spoliation_detected:    result.spoliation_detected
		missing_finding_ids:    missing
		unexpected_finding_ids: unexpected
	}
}

pub fn write_accuracy_report(report AccuracyReport, output string) ! {
	dir := os.dir(output)
	if dir != '.' && dir != '' {
		os.mkdir_all(dir)!
	}
	os.write_file(output, vjson_scalar.encode_pretty(report))!
	md_path := output.all_before_last('.') + '.md'
	os.write_file(md_path, accuracy_markdown(report))!
}

pub fn accuracy_markdown(report AccuracyReport) string {
	mut lines := []string{}
	lines << '# Accuracy Report'
	lines << ''
	lines << 'Case: `${report.case_id}`'
	lines << ''
	lines << '| Metric | Value |'
	lines << '|---|---:|'
	lines << '| Expected findings | ${report.expected} |'
	lines << '| True positive | ${report.true_positive} |'
	lines << '| False positive | ${report.false_positive} |'
	lines << '| False negative | ${report.false_negative} |'
	lines << '| Precision | ${report.precision_pct:.2f}% |'
	lines << '| Recall | ${report.recall_pct:.2f}% |'
	lines << '| F1 | ${report.f1_pct:.2f}% |'
	lines << '| Hallucinated findings | ${report.hallucinated_findings} |'
	lines << '| Spoliation detected | ${report.spoliation_detected} |'
	lines << ''
	lines << 'Missing IDs: `${report.missing_finding_ids.join(', ')}`'
	lines << ''
	lines << 'Unexpected IDs: `${report.unexpected_finding_ids.join(', ')}`'
	return lines.join('\n') + '\n'
}

fn read_ground_truth(case_dir string) !GroundTruth {
	path := os.join_path(case_dir, 'ground_truth.json')
	return json2.decode[GroundTruth](os.read_file(path)!)!
}

fn read_case_id(case_dir string) string {
	truth := read_ground_truth(case_dir) or { return default_case_id }
	if truth.case_id == '' {
		return default_case_id
	}
	return truth.case_id
}

fn read_triage_result(run_dir string) !TriageResult {
	path := os.join_path(run_dir, 'report.json')
	return json2.decode[TriageResult](os.read_file(path)!)!
}

fn pct(numerator int, denominator int) f64 {
	if denominator <= 0 {
		return 0
	}
	return f64(numerator) * 100.0 / f64(denominator)
}

fn precision_score(tp int, fp int, expected int) f64 {
	if expected == 0 && fp == 0 {
		return 100.0
	}
	return pct(tp, tp + fp)
}

fn recall_score(tp int, fn_count int, expected int) f64 {
	if expected == 0 && fn_count == 0 {
		return 100.0
	}
	return pct(tp, tp + fn_count)
}

fn f1(precision f64, recall f64) f64 {
	if precision + recall <= 0 {
		return 0
	}
	return 2.0 * precision * recall / (precision + recall)
}
