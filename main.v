module main

import find_evil_sans_agentic_ir
import os

fn main() {
	args := normalized_args()
	exit_code := find_evil_sans_agentic_ir.run_cli(args) or {
		eprintln(err.msg())
		1
	}
	if exit_code != 0 {
		exit(exit_code)
	}
}

fn normalized_args() []string {
	mut args := os.args[1..].clone()
	if args.len > 0 && args[0] == '--' {
		args.delete(0)
	}
	return args
}
