module find_evil_sans_agentic_ir

import os

fn write_benign_fixture_files(root string) ! {
	paths := fixture_paths(root)
	for path in paths {
		os.mkdir_all(os.dir(path))!
	}
	os.write_file(os.join_path(root, 'var/log/auth.log'), benign_auth_log_fixture())!
	os.write_file(os.join_path(root, 'var/log/syslog'), benign_syslog_fixture())!
	os.write_file(os.join_path(root, 'var/log/apache2/access.log'), benign_access_log_fixture())!
	os.write_file(os.join_path(root, 'home/analyst/.bash_history'), benign_bash_history_fixture())!
	os.write_file(os.join_path(root, 'etc/cron.d/backup-sync'), '# no production cron entry\n')!
	os.write_file(os.join_path(root, 'proc/net/tcp_snapshot.txt'), benign_tcp_snapshot_fixture())!
	os.write_file(os.join_path(root, 'README_SIFT_LINUX_FIXTURE.md'), fixture_readme())!
}

fn benign_auth_log_fixture() string {
	return
		['May 30 03:01:01 sift sshd[2101]: Failed password for analyst from 192.0.2.10 port 60222 ssh2', 'May 30 03:01:12 sift sshd[2102]: Accepted publickey for analyst from 192.0.2.10 port 60223 ssh2', 'May 30 03:04:44 sift sudo: analyst : TTY=pts/1 ; PWD=/home/analyst ; USER=root ; COMMAND=/usr/bin/apt update'].join('\n') +
		'\n'
}

fn benign_syslog_fixture() string {
	return
		['May 30 03:05:11 sift systemd[1]: Started Daily apt download activities.', 'May 30 03:06:00 sift CRON[2199]: (root) CMD (/usr/local/bin/backup-health --check)'].join('\n') +
		'\n'
}

fn benign_access_log_fixture() string {
	return '192.0.2.10 - - [30/May/2026:03:10:00 +0000] "GET /index.html HTTP/1.1" 200 232 "-" "Mozilla/5.0"\n'
}

fn benign_bash_history_fixture() string {
	return
		['sudo apt update', 'systemctl status apache2', 'tail -n 20 /var/log/auth.log'].join('\n') +
		'\n'
}

fn benign_tcp_snapshot_fixture() string {
	return
		['local_address remote_address state process', '10.0.2.15:22 192.0.2.10:60223 ESTABLISHED sshd'].join('\n') +
		'\n'
}
