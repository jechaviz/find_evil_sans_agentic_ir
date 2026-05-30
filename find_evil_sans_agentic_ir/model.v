module find_evil_sans_agentic_ir

pub const schema_version = 'findevil.agentic_ir.v1.1'
pub const default_case_id = 'sift-linux-ssh-webshell-001'
pub const benign_case_id = 'sift-linux-benign-admin-001'
pub const noisy_case_id = 'sift-linux-ssh-webshell-noisy-001'

pub struct EvidenceRef {
pub:
	id           string
	path         string
	line         int
	excerpt      string
	sha256       string
	tool_call_id string
}

pub struct Finding {
pub:
	id                   string
	title                string
	category             string
	severity             string
	confidence           int
	mitre_tactic         string
	evidence_tier        string
	summary              string
	confidence_rationale string
	iocs                 []IOC
	evidence             []EvidenceRef
	remediation          []string
}

pub struct IOC {
pub:
	value string
	kind  string
	role  string
}

pub struct TimelineEvent {
pub:
	ts          string
	source      string
	description string
	finding_id  string
}

pub struct ToolCall {
pub:
	id                   string
	ts                   string
	iteration            int
	tool                 string
	input                string
	status               string
	evidence_path        string
	output_summary       string
	token_estimate       int
	self_correction_note string
}

pub struct ArtifactHash {
pub:
	path   string
	sha256 string
	bytes  int
}

pub struct EvidenceManifest {
pub:
	schema_version      string
	case_id             string
	case_dir            string
	out_dir             string
	input_hashes_before []ArtifactHash
	input_hashes_after  []ArtifactHash
	spoliation_detected bool
	output_hashes       []ArtifactHash
}

pub struct TriageResult {
pub:
	schema_version      string
	case_id             string
	case_dir            string
	out_dir             string
	findings            []Finding
	timeline            []TimelineEvent
	tool_calls          []ToolCall
	self_corrections    []string
	coverage_gaps       []string
	input_hashes_before []ArtifactHash
	input_hashes_after  []ArtifactHash
	spoliation_detected bool
}

pub struct TriageOptions {
pub:
	case_dir       string
	out_dir        string
	max_iterations int = 3
}

pub struct FixtureManifest {
pub:
	schema_version string
	case_id        string
	title          string
	root           string
	files          []ArtifactHash
	ground_truth   GroundTruth
}

pub struct GroundTruth {
pub:
	case_id              string
	expected_finding_ids []string
	expected_iocs        []string
	notes                []string
}

pub struct AccuracyReport {
pub:
	schema_version         string
	case_id                string
	expected               int
	true_positive          int
	false_positive         int
	false_negative         int
	precision_pct          f64
	recall_pct             f64
	f1_pct                 f64
	hallucinated_findings  int
	spoliation_detected    bool
	missing_finding_ids    []string
	unexpected_finding_ids []string
}

pub struct BenchmarkCaseReport {
pub:
	case_id        string
	case_dir       string
	run_dir        string
	expected       int
	true_positive  int
	false_positive int
	false_negative int
	precision_pct  f64
	recall_pct     f64
	f1_pct         f64
}

pub struct BenchmarkReport {
pub:
	schema_version        string
	cases                 []BenchmarkCaseReport
	total_expected        int
	total_true_positive   int
	total_false_positive  int
	total_false_negative  int
	macro_precision_pct   f64
	macro_recall_pct      f64
	macro_f1_pct          f64
	micro_precision_pct   f64
	micro_recall_pct      f64
	micro_f1_pct          f64
	hallucinated_findings int
	spoliation_cases      int
	negative_control_pass bool
}
