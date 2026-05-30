module find_evil_sans_agentic_ir

import os

pub fn run_cli(args []string) !int {
	if args.len == 0 || args[0] in ['help', '--help', '-h'] {
		print_help()
		return 0
	}
	match args[0] {
		'fixture' {
			out := option_value(args, '--out', 'out/sift_linux_case')
			kind := option_value(args, '--kind', 'attack')
			manifest := create_fixture_by_kind(kind, out)!
			println('fixture: ${manifest.root}')
			return 0
		}
		'fixture-suite' {
			out := option_value(args, '--out', 'out/fixture_suite')
			manifests := create_fixture_suite(out)!
			println('fixture-suite: ${out} (${manifests.len} cases)')
			return 0
		}
		'triage' {
			case_dir := option_value(args, '--case', '')
			out := option_value(args, '--out', 'out/run')
			max_iterations := option_value(args, '--max-iterations', '3').int()
			result := run_triage(TriageOptions{
				case_dir:       case_dir
				out_dir:        out
				max_iterations: max_iterations
			})!
			write_triage_outputs(result, out)!
			println('triage: ${out}')
			return 0
		}
		'accuracy' {
			case_dir := option_value(args, '--case', '')
			run_dir := option_value(args, '--run', '')
			out := option_value(args, '--out', 'out/accuracy.json')
			report := score_accuracy(case_dir, run_dir)!
			write_accuracy_report(report, out)!
			println('accuracy: ${out}')
			return 0
		}
		'benchmark' {
			suite := option_value(args, '--suite', '')
			out := option_value(args, '--out', 'out/benchmark')
			max_iterations := option_value(args, '--max-iterations', '3').int()
			run_benchmark_suite(suite, out, max_iterations)!
			println('benchmark: ${out}')
			return 0
		}
		'mcp-tools' {
			return write_or_print(option_value(args, '--out', ''), mcp_tool_manifest_json())!
		}
		'mcp-stdio' {
			return run_mcp_stdio()!
		}
		else {
			return error('unknown command: ${args[0]}')
		}
	}
}

fn option_value(args []string, name string, fallback string) string {
	for i, arg in args {
		if arg == name && i + 1 < args.len {
			return args[i + 1]
		}
		prefix := name + '='
		if arg.starts_with(prefix) {
			return arg[prefix.len..]
		}
	}
	return fallback
}

fn write_or_print(path string, text string) !int {
	if path == '' {
		print(text)
		return 0
	}
	dir := os.dir(path)
	if dir != '.' && dir != '' {
		os.mkdir_all(dir)!
	}
	os.write_file(path, text)!
	println(path)
	return 0
}

fn print_help() {
	println('FIND EVIL SANS Agentic IR')
	println('')
	println('Commands:')
	println('  fixture --out <case_dir> [--kind attack|noisy|benign]')
	println('  fixture-suite --out <suite_dir>')
	println('  triage --case <case_dir> --out <run_dir> [--max-iterations 3]')
	println('  accuracy --case <case_dir> --run <run_dir> --out <accuracy.json>')
	println('  benchmark --suite <suite_dir> --out <benchmark_dir> [--max-iterations 3]')
	println('  mcp-tools [--out <mcp_tools.json>]')
	println('  mcp-stdio')
}

fn create_fixture_by_kind(kind string, out string) !FixtureManifest {
	match kind {
		'attack' { return create_fixture(out)! }
		'noisy' { return create_noisy_fixture(out)! }
		'benign' { return create_benign_fixture(out)! }
		else { return error('unknown fixture kind: ${kind}') }
	}
}
