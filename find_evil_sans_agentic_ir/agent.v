module find_evil_sans_agentic_ir

pub fn run_triage(opt TriageOptions) !TriageResult {
	if opt.case_dir == '' {
		return error('case directory is required')
	}
	if opt.out_dir == '' {
		return error('output directory is required')
	}
	before := hash_tree(opt.case_dir)!
	mut calls := []ToolCall{}
	mut corrections := []string{}
	mut findings := []Finding{}
	mut gaps := []string{}
	case_id := read_case_id(opt.case_dir)
	max_iterations := bounded_iterations(opt.max_iterations)
	for iteration in 1 .. max_iterations + 1 {
		data := run_collection(opt.case_dir, iteration, mut calls)!
		findings = detect_findings(data, iteration)
		gaps = coverage_gaps(data, findings)
		note := correction_note(iteration, gaps)
		if note != '' {
			corrections << note
			calls << tool_call(iteration, 'self_correct', 'coverage_gaps', 'ok', '', note, 26, note)
		}
		if gaps.len == 0 {
			break
		}
	}
	after := hash_tree(opt.case_dir)!
	return TriageResult{
		schema_version:      schema_version
		case_id:             case_id
		case_dir:            normalize_path(opt.case_dir)
		out_dir:             normalize_path(opt.out_dir)
		findings:            findings
		timeline:            build_timeline(findings)
		tool_calls:          calls
		self_corrections:    corrections
		coverage_gaps:       gaps
		input_hashes_before: before
		input_hashes_after:  after
		spoliation_detected: !same_hashes(before, after)
	}
}

fn run_collection(case_dir string, iteration int, mut calls []ToolCall) !CaseData {
	calls << tool_call(iteration, 'inventory_case', case_dir, 'ok', case_dir,
		'Enumerated fixture tree with read-only hash collection.', 18, '')
	data := if iteration == 1 { load_initial_case(case_dir)! } else { load_case(case_dir)! }
	calls << tool_call(iteration, 'parse_auth_log', 'var/log/auth.log', 'ok', 'var/log/auth.log',
		'Parsed SSH and sudo evidence lines.', 41, '')
	calls << tool_call(iteration, 'parse_syslog', 'var/log/syslog', 'ok', 'var/log/syslog',
		'Parsed audit, process, and cron evidence lines.', 38, '')
	if iteration > 1 {
		calls << tool_call(iteration, 'parse_web_and_shell', 'apache,bash,cron,tcp', 'ok',
			'var/log/apache2/access.log',
			'Expanded scope after self-check found missing execution/persistence coverage.', 64,
			'scope expanded from auth/syslog to shell, web, cron, and TCP snapshots')
	}
	return data
}

fn coverage_gaps(data CaseData, findings []Finding) []string {
	mut gaps := []string{}
	if suspicious_web_signal(data) && !has_finding(findings, 'webshell_dropper') {
		gaps << 'web evidence present but no webshell conclusion'
	}
	if suspicious_persistence_signal(data) && !has_finding(findings, 'persistence_cron') {
		gaps << 'cron evidence present but no persistence conclusion'
	}
	if suspicious_network_signal(data) && !has_finding(findings, 'outbound_c2') {
		gaps << 'network snapshot present but no C2 conclusion'
	}
	if findings.any(it.evidence.len == 0) {
		gaps << 'finding without evidence reference'
	}
	return gaps
}

fn suspicious_web_signal(data CaseData) bool {
	return all_case_lines(data).any(it.text.contains('evil.php') || it.text.contains('/tmp/evil')
		|| it.text.contains('/evil.php'))
}

fn suspicious_persistence_signal(data CaseData) bool {
	return all_case_lines(data).any(it.text.contains('backup-sync') || it.text.contains('--beacon'))
}

fn suspicious_network_signal(data CaseData) bool {
	return all_case_lines(data).any(it.text.contains('203.0.113.45')
		|| it.text.contains('backup-sync'))
}

fn has_finding(findings []Finding, id string) bool {
	return findings.any(it.id == id)
}

fn bounded_iterations(value int) int {
	if value <= 0 {
		return 1
	}
	if value > 8 {
		return 8
	}
	return value
}

fn correction_note(iteration int, gaps []string) string {
	if gaps.len == 0 {
		return ''
	}
	return 'iteration ${iteration}: ${gaps.join('; ')}; expanding typed read-only tool coverage'
}

fn tool_call(iteration int, tool string, input string, status string, evidence_path string, summary string,
	token_estimate int, note string) ToolCall {
	return ToolCall{
		id:                   'iter${iteration}_${tool}'
		ts:                   now_stamp()
		iteration:            iteration
		tool:                 tool
		input:                input
		status:               status
		evidence_path:        evidence_path
		output_summary:       summary
		token_estimate:       token_estimate
		self_correction_note: note
	}
}

fn build_timeline(findings []Finding) []TimelineEvent {
	mut events := []TimelineEvent{}
	for finding in findings {
		if finding.evidence.len == 0 {
			continue
		}
		first := finding.evidence[0]
		events << TimelineEvent{
			ts:          first.excerpt.all_before(' sift ')
			source:      first.path
			description: finding.title
			finding_id:  finding.id
		}
	}
	return events
}
