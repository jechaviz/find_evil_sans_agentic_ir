module find_evil_sans_agentic_ir

import json2
import vjson_scalar
import os

struct RpcRequest {
	jsonrpc string
	id      int
	method  string
	params  map[string]string
}

struct RpcError {
	code    int
	message string
}

pub fn run_mcp_stdio() !int {
	for {
		line := os.get_line()
		if line == '' {
			break
		}
		request := json2.decode[RpcRequest](line) or {
			println(rpc_error(0, -32700, 'parse error'))
			continue
		}
		println(handle_rpc_request(request))
		if request.method == 'shutdown' {
			break
		}
	}
	return 0
}

fn handle_rpc_request(request RpcRequest) string {
	match request.method {
		'initialize' {
			return rpc_result(request.id,
				'{"name":"find_evil_sans_agentic_ir","version":"1.1.0","protocol":"jsonrpc-line"}')
		}
		'tools/list' {
			return rpc_result(request.id, mcp_tool_manifest_json())
		}
		'tools/call' {
			return rpc_result(request.id, handle_tool_call(request.params) or {
				return rpc_error(request.id, -32000, err.msg())
			})
		}
		'shutdown' {
			return rpc_result(request.id, '{"ok":true}')
		}
		else {
			return rpc_error(request.id, -32601, 'unknown method: ${request.method}')
		}
	}
}

fn handle_tool_call(params map[string]string) !string {
	name := params['name'] or { return error('name param is required') }
	match name {
		'inventory_case' {
			case_dir := params['case_dir'] or { return error('case_dir is required') }
			return vjson_scalar.encode_pretty(hash_tree(case_dir)!)
		}
		'triage_case' {
			case_dir := params['case_dir'] or { return error('case_dir is required') }
			out_dir := params['out_dir'] or { return error('out_dir is required') }
			result := run_triage(TriageOptions{
				case_dir:       case_dir
				out_dir:        out_dir
				max_iterations: (params['max_iterations'] or { '3' }).int()
			})!
			write_triage_outputs(result, out_dir)!
			return vjson_scalar.encode_pretty(result)
		}
		'score_accuracy' {
			case_dir := params['case_dir'] or { return error('case_dir is required') }
			run_dir := params['run_dir'] or { return error('run_dir is required') }
			return vjson_scalar.encode_pretty(score_accuracy(case_dir, run_dir)!)
		}
		else {
			return error('unknown tool: ${name}')
		}
	}
}

fn rpc_result(id int, result string) string {
	return '{"jsonrpc":"2.0","id":${id},"result":${result}}'
}

fn rpc_error(id int, code int, message string) string {
	return '{"jsonrpc":"2.0","id":${id},"error":{"code":${code},"message":"${escape_rpc(message)}"}}'
}

fn escape_rpc(value string) string {
	return value.replace('\\', '\\\\').replace('"', '\\"')
}
