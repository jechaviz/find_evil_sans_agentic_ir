module find_evil_sans_agentic_ir

import os

struct CaseData {
	case_dir     string
	auth_log     []LogLine
	syslog       []LogLine
	access_log   []LogLine
	bash_history []LogLine
	cron         []LogLine
	tcp_snapshot []LogLine
}

struct LogLine {
	path string
	line int
	text string
	hash string
}

fn load_case(case_dir string) !CaseData {
	return CaseData{
		case_dir:     case_dir
		auth_log:     read_lines(case_dir, 'var/log/auth.log')!
		syslog:       read_lines(case_dir, 'var/log/syslog')!
		access_log:   read_lines(case_dir, 'var/log/apache2/access.log')!
		bash_history: read_lines(case_dir, 'home/analyst/.bash_history')!
		cron:         read_lines(case_dir, 'etc/cron.d/backup-sync')!
		tcp_snapshot: read_lines(case_dir, 'proc/net/tcp_snapshot.txt')!
	}
}

fn load_initial_case(case_dir string) !CaseData {
	return CaseData{
		case_dir: case_dir
		auth_log: read_lines(case_dir, 'var/log/auth.log')!
		syslog:   read_lines(case_dir, 'var/log/syslog')!
	}
}

fn read_lines(root string, rel string) ![]LogLine {
	path := os.join_path(root, rel)
	if !os.exists(path) {
		return []LogLine{}
	}
	hash := hash_file(path)!
	raw := os.read_file(path)!
	mut lines := []LogLine{}
	for idx, line in raw.split_into_lines() {
		if line.trim_space() == '' {
			continue
		}
		lines << LogLine{
			path: rel
			line: idx + 1
			text: line
			hash: hash.sha256
		}
	}
	return lines
}

fn all_case_lines(data CaseData) []LogLine {
	mut lines := []LogLine{}
	lines << data.auth_log
	lines << data.syslog
	lines << data.access_log
	lines << data.bash_history
	lines << data.cron
	lines << data.tcp_snapshot
	return lines
}

fn evidence_from(line LogLine, iteration int) EvidenceRef {
	return EvidenceRef{
		id:           evidence_id(line)
		path:         line.path
		line:         line.line
		excerpt:      line.text
		sha256:       line.hash
		tool_call_id: producer_tool_call_id(line.path, iteration)
	}
}

fn evidence_id(line LogLine) string {
	return '${line.path.replace('/', '_').replace('.', '_')}_${line.line}'
}

fn producer_tool_call_id(path string, iteration int) string {
	if path == 'var/log/auth.log' {
		return 'iter${iteration}_parse_auth_log'
	}
	if path == 'var/log/syslog' {
		return 'iter${iteration}_parse_syslog'
	}
	return 'iter${iteration}_parse_web_and_shell'
}
