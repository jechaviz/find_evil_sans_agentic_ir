module find_evil_sans_agentic_ir

import vjson_scalar
import os

pub fn write_triage_outputs(result TriageResult, out_dir string) ! {
	os.mkdir_all(out_dir)!
	os.write_file(os.join_path(out_dir, 'report.json'), vjson_scalar.encode_pretty(result))!
	os.write_file(os.join_path(out_dir, 'report.md'), triage_markdown(result))!
	os.write_file(os.join_path(out_dir, 'execution_log.jsonl'),
		execution_log_jsonl(result.tool_calls))!
	manifest := EvidenceManifest{
		schema_version:      schema_version
		case_id:             result.case_id
		case_dir:            result.case_dir
		out_dir:             normalize_path(out_dir)
		input_hashes_before: result.input_hashes_before
		input_hashes_after:  result.input_hashes_after
		spoliation_detected: result.spoliation_detected
		output_hashes:       []ArtifactHash{}
	}
	os.write_file(os.join_path(out_dir, 'evidence_manifest.json'), vjson_scalar.encode_pretty(manifest))!
	output_hashes := hash_tree(out_dir)!.filter(!it.path.ends_with('evidence_manifest.json'))
	final_manifest := EvidenceManifest{
		...manifest
		output_hashes: output_hashes
	}
	os.write_file(os.join_path(out_dir, 'evidence_manifest.json'),
		vjson_scalar.encode_pretty(final_manifest))!
}

pub fn triage_markdown(result TriageResult) string {
	mut lines := []string{}
	lines << '# FIND EVIL Agentic IR Report'
	lines << ''
	lines << 'Case: `${result.case_id}`'
	lines << 'Schema: `${result.schema_version}`'
	lines << 'Spoliation detected: `${result.spoliation_detected}`'
	lines << ''
	lines << '## Findings'
	for finding in result.findings {
		lines << ''
		lines << '### ${finding.title}'
		lines << ''
		lines << '- ID: `${finding.id}`'
		lines << '- Category: `${finding.category}`'
		lines << '- Severity: `${finding.severity}`'
		lines << '- Confidence: `${finding.confidence}%`'
		lines << '- MITRE tactic: `${finding.mitre_tactic}`'
		lines << '- Evidence tier: `${finding.evidence_tier}`'
		lines << '- Summary: ${finding.summary}'
		lines << '- Confidence rationale: ${finding.confidence_rationale}'
		lines << '- IOCs: `${finding.iocs.map(it.value).join(', ')}`'
		lines << '- Evidence refs: `${finding.evidence.len}`'
		for ref in finding.evidence {
			lines << '  - `${ref.id}` from `${ref.tool_call_id}` at `${ref.path}:${ref.line}` sha256 `${ref.sha256}`'
		}
	}
	lines << ''
	lines << '## Self-Correction'
	if result.self_corrections.len == 0 {
		lines << '- No unresolved gaps after typed tool coverage.'
	} else {
		for item in result.self_corrections {
			lines << '- ${item}'
		}
	}
	lines << ''
	lines << '## Timeline'
	for event in result.timeline {
		lines << '- `${event.ts}` ${event.description} (`${event.source}`, `${event.finding_id}`)'
	}
	return lines.join('\n') + '\n'
}

fn execution_log_jsonl(calls []ToolCall) string {
	mut lines := []string{}
	for call in calls {
		lines << vjson_scalar.encode_compact(call)
	}
	return lines.join('\n') + '\n'
}
