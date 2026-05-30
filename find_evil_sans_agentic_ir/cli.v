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
			manifest := create_fixture(out)!
			println('fixture: ${manifest.root}')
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
		'mcp-tools' {
			return write_or_print(option_value(args, '--out', ''), mcp_tool_manifest_json())!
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
	println('  fixture --out <case_dir>')
	println('  triage --case <case_dir> --out <run_dir> [--max-iterations 3]')
	println('  accuracy --case <case_dir> --run <run_dir> --out <accuracy.json>')
	println('  mcp-tools [--out <mcp_tools.json>]')
}
