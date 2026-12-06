module find_evil_sans_agentic_ir

import vjson_scalar

pub struct McpToolSpec {
pub:
	name        string
	description string
	inputs      []string
	read_only   bool
}

pub fn mcp_tool_manifest_json() string {
	tools := [
		McpToolSpec{
			name:        'inventory_case'
			description: 'Hash and enumerate evidence files without modifying the case directory.'
			inputs:      ['case_dir']
			read_only:   true
		},
		McpToolSpec{
			name:        'parse_auth_log'
			description: 'Extract SSH authentication and sudo activity from Linux auth.log.'
			inputs:      ['case_dir', 'relative_path']
			read_only:   true
		},
		McpToolSpec{
			name:        'parse_web_and_shell'
			description: 'Correlate Apache access logs, shell history, cron entries, and TCP snapshots.'
			inputs:      ['case_dir']
			read_only:   true
		},
		McpToolSpec{
			name:        'triage_case'
			description: 'Run the self-correcting read-only forensic triage loop and write reports.'
			inputs:      ['case_dir', 'out_dir', 'max_iterations']
			read_only:   true
		},
		McpToolSpec{
			name:        'score_accuracy'
			description: 'Compare findings to fixture ground truth and emit precision/recall/F1.'
			inputs:      ['case_dir', 'run_dir']
			read_only:   true
		},
	]
	return vjson_scalar.encode_pretty(tools)
}
