module find_evil_sans_agentic_ir

import vjson_scalar
import os

pub fn run_benchmark_suite(suite_dir string, out_dir string, max_iterations int) !BenchmarkReport {
	if suite_dir == '' || out_dir == '' {
		return error('suite and out directories are required')
	}
	os.mkdir_all(out_dir)!
	mut case_reports := []BenchmarkCaseReport{}
	mut hallucinations := 0
	mut spoliation_cases := 0
	for case_dir in benchmark_case_dirs(suite_dir)! {
		case_id := read_case_id(case_dir)
		run_dir := os.join_path(out_dir, case_id)
		result := run_triage(TriageOptions{
			case_dir:       case_dir
			out_dir:        run_dir
			max_iterations: max_iterations
		})!
		write_triage_outputs(result, run_dir)!
		accuracy := score_accuracy(case_dir, run_dir)!
		write_accuracy_report(accuracy, os.join_path(run_dir, 'accuracy.json'))!
		case_reports << case_report_from_accuracy(case_id, case_dir, run_dir, accuracy)
		hallucinations += accuracy.hallucinated_findings
		if accuracy.spoliation_detected {
			spoliation_cases++
		}
	}
	report := summarize_benchmark(case_reports, hallucinations, spoliation_cases)
	os.write_file(os.join_path(out_dir, 'benchmark.json'), vjson_scalar.encode_pretty(report))!
	os.write_file(os.join_path(out_dir, 'benchmark.md'), benchmark_markdown(report))!
	return report
}

pub fn benchmark_markdown(report BenchmarkReport) string {
	mut lines := []string{}
	lines << '# Benchmark Report'
	lines << ''
	lines << '| Case | Expected | TP | FP | FN | Precision | Recall | F1 |'
	lines << '|---|---:|---:|---:|---:|---:|---:|---:|'
	for item in report.cases {
		lines << '| `${item.case_id}` | ${item.expected} | ${item.true_positive} | ${item.false_positive} | ${item.false_negative} | ${item.precision_pct:.2f}% | ${item.recall_pct:.2f}% | ${item.f1_pct:.2f}% |'
	}
	lines << ''
	lines << '## Aggregate'
	lines << ''
	lines << '- Macro precision: ${report.macro_precision_pct:.2f}%'
	lines << '- Macro recall: ${report.macro_recall_pct:.2f}%'
	lines << '- Macro F1: ${report.macro_f1_pct:.2f}%'
	lines << '- Micro precision: ${report.micro_precision_pct:.2f}%'
	lines << '- Micro recall: ${report.micro_recall_pct:.2f}%'
	lines << '- Micro F1: ${report.micro_f1_pct:.2f}%'
	lines << '- Hallucinated findings: ${report.hallucinated_findings}'
	lines << '- Spoliation cases: ${report.spoliation_cases}'
	lines << '- Negative control pass: ${report.negative_control_pass}'
	return lines.join('\n') + '\n'
}

fn benchmark_case_dirs(suite_dir string) ![]string {
	mut dirs := []string{}
	for name in os.ls(suite_dir)! {
		path := os.join_path(suite_dir, name)
		if os.is_dir(path) && os.exists(os.join_path(path, 'ground_truth.json')) {
			dirs << path
		}
	}
	dirs.sort()
	return dirs
}

fn case_report_from_accuracy(case_id string, case_dir string, run_dir string, report AccuracyReport) BenchmarkCaseReport {
	return BenchmarkCaseReport{
		case_id:        case_id
		case_dir:       normalize_path(case_dir)
		run_dir:        normalize_path(run_dir)
		expected:       report.expected
		true_positive:  report.true_positive
		false_positive: report.false_positive
		false_negative: report.false_negative
		precision_pct:  report.precision_pct
		recall_pct:     report.recall_pct
		f1_pct:         report.f1_pct
	}
}

fn summarize_benchmark(cases []BenchmarkCaseReport, hallucinations int, spoliation_cases int) BenchmarkReport {
	mut expected := 0
	mut tp := 0
	mut fp := 0
	mut fn_count := 0
	mut precision_sum := 0.0
	mut recall_sum := 0.0
	mut f1_sum := 0.0
	mut negative_ok := true
	for item in cases {
		expected += item.expected
		tp += item.true_positive
		fp += item.false_positive
		fn_count += item.false_negative
		precision_sum += item.precision_pct
		recall_sum += item.recall_pct
		f1_sum += item.f1_pct
		if item.expected == 0 && (item.false_positive != 0 || item.true_positive != 0) {
			negative_ok = false
		}
	}
	denom := if cases.len == 0 { 1 } else { cases.len }
	micro_precision := pct(tp, tp + fp)
	micro_recall := pct(tp, tp + fn_count)
	return BenchmarkReport{
		schema_version:        schema_version
		cases:                 cases
		total_expected:        expected
		total_true_positive:   tp
		total_false_positive:  fp
		total_false_negative:  fn_count
		macro_precision_pct:   precision_sum / f64(denom)
		macro_recall_pct:      recall_sum / f64(denom)
		macro_f1_pct:          f1_sum / f64(denom)
		micro_precision_pct:   micro_precision
		micro_recall_pct:      micro_recall
		micro_f1_pct:          f1(micro_precision, micro_recall)
		hallucinated_findings: hallucinations
		spoliation_cases:      spoliation_cases
		negative_control_pass: negative_ok
	}
}
