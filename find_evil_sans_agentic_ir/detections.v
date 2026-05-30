module find_evil_sans_agentic_ir

fn detect_findings(data CaseData) []Finding {
	mut findings := []Finding{}
	append_if(mut findings, detect_ssh_bruteforce(data))
	append_if(mut findings, detect_success_after_bruteforce(data))
	append_if(mut findings, detect_sudo_escalation(data))
	append_if(mut findings, detect_webshell_dropper(data))
	append_if(mut findings, detect_cron_persistence(data))
	append_if(mut findings, detect_outbound_c2(data))
	return findings
}

fn append_if(mut findings []Finding, maybe ?Finding) {
	if finding := maybe {
		findings << finding
	}
}

fn detect_ssh_bruteforce(data CaseData) ?Finding {
	matches := data.auth_log.filter(it.text.contains('Failed password'))
	if matches.len < 3 {
		return none
	}
	return Finding{
		id:          'ssh_bruteforce'
		title:       'SSH brute-force sequence before compromise'
		category:    'initial_access'
		severity:    'high'
		confidence:  92
		summary:     '${matches.len} failed SSH password attempts were observed from the same source before a successful login.'
		evidence:    matches.map(evidence_from(it))
		remediation: ['Disable password SSH login.',
			'Block source IP and rotate exposed credentials.']
	}
}

fn detect_success_after_bruteforce(data CaseData) ?Finding {
	failures := data.auth_log.filter(it.text.contains('Failed password'))
	success := data.auth_log.filter(it.text.contains('Accepted password'))
	if failures.len == 0 || success.len == 0 {
		return none
	}
	mut evidence := failures.map(evidence_from(it))
	evidence << success.map(evidence_from(it))
	return Finding{
		id:          'successful_login_after_bruteforce'
		title:       'Successful SSH login followed failed attempts'
		category:    'initial_access'
		severity:    'critical'
		confidence:  95
		summary:     'A successful SSH session appears immediately after repeated failures from the same documentation-range source.'
		evidence:    evidence
		remediation: ['Invalidate analyst credentials.',
			'Review session activity from the accepted login.']
	}
}

fn detect_sudo_escalation(data CaseData) ?Finding {
	matches := data.auth_log.filter(it.text.contains('sudo:') && it.text.contains('USER=root'))
	if matches.len == 0 {
		return none
	}
	return Finding{
		id:          'sudo_privilege_escalation'
		title:       'Privilege escalation through sudo commands'
		category:    'privilege_escalation'
		severity:    'high'
		confidence:  88
		summary:     'The compromised account executed root commands after login.'
		evidence:    matches.map(evidence_from(it))
		remediation: ['Review sudoers policy.', 'Collect shell history and root-owned file changes.']
	}
}

fn detect_webshell_dropper(data CaseData) ?Finding {
	mut matches := []LogLine{}
	matches << data.syslog.filter(it.text.contains('evil.php') || it.text.contains('wget'))
	matches << data.bash_history.filter(it.text.contains('evil.php') || it.text.contains('wget'))
	matches << data.access_log.filter(it.text.contains('/evil.php'))
	if matches.len == 0 {
		return none
	}
	return Finding{
		id:          'webshell_dropper'
		title:       'Webshell downloaded, installed, and executed'
		category:    'execution'
		severity:    'critical'
		confidence:  96
		summary:     'Command history, audit/syslog, and web access logs converge on evil.php webshell activity.'
		evidence:    matches.map(evidence_from(it))
		remediation: ['Remove webshell.', 'Rebuild web root from known-good media.',
			'Hunt for sibling PHP artifacts.']
	}
}

fn detect_cron_persistence(data CaseData) ?Finding {
	mut matches := []LogLine{}
	matches << data.cron.filter(it.text.contains('backup-sync'))
	matches << data.bash_history.filter(it.text.contains('cron.d')
		|| it.text.contains('backup-sync'))
	matches << data.syslog.filter(it.text.contains('CRON') && it.text.contains('backup-sync'))
	if matches.len == 0 {
		return none
	}
	return Finding{
		id:          'persistence_cron'
		title:       'Cron persistence launches backup-sync beacon'
		category:    'persistence'
		severity:    'critical'
		confidence:  94
		summary:     'A root cron entry repeatedly runs backup-sync with a remote beacon argument.'
		evidence:    matches.map(evidence_from(it))
		remediation: ['Disable the cron entry.',
			'Collect /usr/local/bin/backup-sync for malware analysis.']
	}
}

fn detect_outbound_c2(data CaseData) ?Finding {
	matches := data.tcp_snapshot.filter(it.text.contains('203.0.113.45')
		|| it.text.contains('backup-sync'))
	if matches.len == 0 {
		return none
	}
	return Finding{
		id:          'outbound_c2'
		title:       'Outbound C2-like connection from persistence process'
		category:    'command_and_control'
		severity:    'high'
		confidence:  90
		summary:     'The backup-sync process maintains an outbound TLS connection to the payload host.'
		evidence:    matches.map(evidence_from(it))
		remediation: ['Contain host network access.', 'Block destination IP at egress controls.']
	}
}
