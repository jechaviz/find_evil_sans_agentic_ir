# FIND EVIL SANS Agentic IR

Read-only forensic triage agent for the FIND EVIL Devpost challenge.

The CLI builds a SIFT/Linux-style fixture, runs a self-correcting incident
response loop, writes hash-bound evidence, and scores findings against ground
truth.

```powershell
v run . -- fixture --out out\sift_linux_case
v run . -- triage --case out\sift_linux_case --out out\run --max-iterations 3
v run . -- accuracy --case out\sift_linux_case --run out\run --out out\accuracy.json
v run . -- mcp-tools --out out\mcp_tools.json
```

The agent never writes into the case directory. It hashes input evidence before
and after each run and reports spoliation status in `evidence_manifest.json`.

Contest evidence packet:

```text
https://github.com/jechaviz/find_evil_sans_agentic_ir_contest
```
