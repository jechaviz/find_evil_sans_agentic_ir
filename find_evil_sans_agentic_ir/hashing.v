module find_evil_sans_agentic_ir

import crypto.sha256
import os

pub fn hash_file(path string) !ArtifactHash {
	raw := os.read_bytes(path)!
	return ArtifactHash{
		path:   normalize_path(path)
		sha256: sha256.hexhash(raw.bytestr())
		bytes:  raw.len
	}
}

pub fn hash_tree(root string) ![]ArtifactHash {
	mut hashes := []ArtifactHash{}
	for path in list_files(root)! {
		hashes << hash_file(path)!
	}
	hashes.sort(a.path < b.path)
	return hashes
}

pub fn list_files(root string) ![]string {
	mut files := []string{}
	collect_files(root, mut files)!
	files.sort()
	return files
}

pub fn same_hashes(left []ArtifactHash, right []ArtifactHash) bool {
	if left.len != right.len {
		return false
	}
	for i, item in left {
		if item.path != right[i].path || item.sha256 != right[i].sha256
			|| item.bytes != right[i].bytes {
			return false
		}
	}
	return true
}

fn collect_files(root string, mut files []string) ! {
	for name in os.ls(root)! {
		path := os.join_path(root, name)
		if os.is_dir(path) {
			collect_files(path, mut files)!
		} else {
			files << path
		}
	}
}

fn normalize_path(path string) string {
	return path.replace('\\', '/')
}
