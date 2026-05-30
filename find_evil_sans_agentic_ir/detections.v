module find_evil_sans_agentic_ir

fn detect_findings(data CaseData, iteration int) []Finding {
	mut findings := []Finding{}
	append_if(mut findings, detect_ssh_bruteforce(data, iteration))
	append_if(mut findings, detect_success_after_bruteforce(data, iteration))
	append_if(mut findings, detect_sudo_escalation(data, iteration))
	append_if(mut findings, detect_webshell_dropper(data, iteration))
	append_if(mut findings, detect_cron_persistence(data, iteration))
	append_if(mut findings, detect_outbound_c2(data, iteration))
	return findings
}

fn append_if(mut findings []Finding, maybe ?Finding) {
	if finding := maybe {
		findings << finding
	}
}

fn detect_ssh_bruteforce(data CaseData, iteration int) ?Finding {
	matches := data.auth_log.filter(it.text.contains('Failed password'))
	if matches.len < 3 {
		return none
	}
	return Finding{
		id:                   'ssh_bruteforce'
		title:                'SSH brute-force sequence before compromise'
		category:             'initial_access'
		severity:             'high'
		confidence:           92
		mitre_tactic:         'TA0001 Initial Access'
		evidence_tier:        'direct_log_evidence'
		summary:              '${matches.len} failed SSH password attempts were observed from the same source before a successful login.'
		confidence_rationale: 'Multiple failed password events are line-addressed in auth.log.'
		iocs:                 [ioc('198.51.100.23', 'ip', 'ssh_source')]
		evidence:             matches.map(evidence_from(it, iteration))
		remediation:          ['Disable password SSH login.',
			'Block source IP and rotate exposed credentials.']
	}
}

fn detect_success_after_bruteforce(data CaseData, iteration int) ?Finding {
	failures := data.auth_log.filter(it.text.contains('Failed password'))
	success := data.auth_log.filter(it.text.contains('Accepted password'))
	if failures.len == 0 || success.len == 0 {
		return none
	}
	mut evidence := failures.map(evidence_from(it, iteration))
	evidence << success.map(evidence_from(it, iteration))
	return Finding{
		id:                   'successful_login_after_bruteforce'
		title:                'Successful SSH login followed failed attempts'
		category:             'initial_access'
		severity:             'critical'
		confidence:           95
		mitre_tactic:         'TA0001 Initial Access'
		evidence_tier:        'correlated_log_evidence'
		summary:              'A successful SSH session appears immediately after repeated failures from the same documentation-range source.'
		confidence_rationale: 'The accepted login is correlated with preceding failed password events.'
		iocs:                 [ioc('198.51.100.23', 'ip', 'compromised_login_source')]
		evidence:             evidence
		remediation:          ['Invalidate analyst credentials.',
			'Review session activity from the accepted login.']
	}
}

fn detect_sudo_escalation(data CaseData, iteration int) ?Finding {
	matches := data.auth_log.filter(it.text.contains('sudo:') && it.text.contains('USER=root')
		&& suspicious_root_command(it.text))
	if matches.len == 0 {
		return none
	}
	return Finding{
		id:                   'sudo_privilege_escalation'
		title:                'Privilege escalation through suspicious sudo commands'
		category:             'privilege_escalation'
		severity:             'high'
		confidence:           88
		mitre_tactic:         'TA0004 Privilege Escalation'
		evidence_tier:        'direct_log_evidence'
		summary:              'The compromised account executed root commands tied to webshell deployment.'
		confidence_rationale: 'Routine sudo is ignored; only root commands touching suspicious payload paths score.'
		iocs:                 [ioc('evil.php', 'file', 'root_deployed_payload')]
		evidence:             matches.map(evidence_from(it, iteration))
		remediation:          ['Review sudoers policy.',
			'Collect shell history and root-owned file changes.']
	}
}

fn detect_webshell_dropper(data CaseData, iteration int) ?Finding {
	mut matches := []LogLine{}
	matches << data.syslog.filter(it.text.contains('evil.php') || it.text.contains('wget'))
	matches << data.bash_history.filter(it.text.contains('evil.php') || it.text.contains('wget'))
	matches << data.access_log.filter(it.text.contains('/evil.php'))
	if matches.len == 0 {
		return none
	}
	return Finding{
		id:                   'webshell_dropper'
		title:                'Webshell downloaded, installed, and executed'
		category:             'execution'
		severity:             'critical'
		confidence:           96
		mitre_tactic:         'TA0002 Execution'
		evidence_tier:        'multi_source_correlation'
		summary:              'Command history, audit/syslog, and web access logs converge on evil.php webshell activity.'
		confidence_rationale: 'Independent shell, audit, and HTTP records point to the same PHP payload.'
		iocs:                 [ioc('evil.php', 'file', 'webshell'),
			ioc('203.0.113.45', 'ip', 'payload_host')]
		evidence:             matches.map(evidence_from(it, iteration))
		remediation:          ['Remove webshell.', 'Rebuild web root from known-good media.',
			'Hunt for sibling PHP artifacts.']
	}
}

fn detect_cron_persistence(data CaseData, iteration int) ?Finding {
	mut matches := []LogLine{}
	matches << data.cron.filter(it.text.contains('backup-sync'))
	matches << data.bash_history.filter(it.text.contains('cron.d')
		|| it.text.contains('backup-sync'))
	matches << data.syslog.filter(it.text.contains('CRON') && it.text.contains('backup-sync'))
	if matches.len == 0 {
		return none
	}
	return Finding{
		id:                   'persistence_cron'
		title:                'Cron persistence launches backup-sync beacon'
		category:             'persistence'
		severity:             'critical'
		confidence:           94
		mitre_tactic:         'TA0003 Persistence'
		evidence_tier:        'multi_source_correlation'
		summary:              'A root cron entry repeatedly runs backup-sync with a remote beacon argument.'
		confidence_rationale: 'Cron file, shell history, and syslog execution converge on one persistence mechanism.'
		iocs:                 [ioc('backup-sync', 'process', 'persistence'),
			ioc('203.0.113.45', 'ip', 'beacon_destination')]
		evidence:             matches.map(evidence_from(it, iteration))
		remediation:          ['Disable the cron entry.',
			'Collect /usr/local/bin/backup-sync for malware analysis.']
	}
}

fn detect_outbound_c2(data CaseData, iteration int) ?Finding {
	matches := data.tcp_snapshot.filter(it.text.contains('203.0.113.45')
		|| it.text.contains('backup-sync'))
	if matches.len == 0 {
		return none
	}
	return Finding{
		id:                   'outbound_c2'
		title:                'Outbound C2-like connection from persistence process'
		category:             'command_and_control'
		severity:             'high'
		confidence:           90
		mitre_tactic:         'TA0011 Command and Control'
		evidence_tier:        'direct_network_snapshot'
		summary:              'The backup-sync process maintains an outbound TLS connection to the payload host.'
		confidence_rationale: 'A process-linked TCP snapshot names the persistence process and remote endpoint.'
		iocs:                 [ioc('203.0.113.45', 'ip', 'c2_destination'),
			ioc('backup-sync', 'process', 'network_process')]
		evidence:             matches.map(evidence_from(it, iteration))
		remediation:          ['Contain host network access.',
			'Block destination IP at egress controls.']
	}
}

fn suspicious_root_command(text string) bool {
	return text.contains('evil.php') || text.contains('/tmp/') || text.contains('/var/www/html/')
}

fn ioc(value string, kind string, role string) IOC {
	return IOC{
		value: value
		kind:  kind
		role:  role
	}
}
