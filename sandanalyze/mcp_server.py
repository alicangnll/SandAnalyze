"""SandAnalyze MCP (Model Context Protocol) JSON-RPC 2.0 Server.

Exposes binary inspection, CFG analysis, sandbox emulation, and interactive QDB
debugging as standard MCP tools. Can be served both:
  - Over HTTP via Flask (`POST /mcp`)
  - Over stdio (`python3 -m sandanalyze.mcp_server`)
"""

from __future__ import annotations

import json
import os
import sys
import time
from typing import Any

from sandanalyze import __version__
from sandanalyze.cfg import analyze_cfg
from sandanalyze.engine import SandboxManager
from sandanalyze.inspector import disassemble_bytes, inspect_binary
from sandanalyze.qdb_manager import QdbManager
from sandanalyze.yara_engine import YaraManager


MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "list_binaries",
        "description": "List all uploaded binary files available for analysis in SandAnalyze.",
        "inputSchema": {"type": "object", "properties": {}, "required": []},
    },
    {
        "name": "inspect_binary",
        "description": "Perform static analysis on an uploaded binary (PE/ELF/Mach-O headers, hashes, entropy, sections, imports, entry disassembly, and top strings).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded binary filename"},
                "include_strings": {"type": "boolean", "description": "Include extracted strings (default true)"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "get_cfg",
        "description": "Extract functions and Control Flow Graph (basic blocks & edges) for a binary or specific function address.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded binary filename"},
                "address": {"type": "string", "description": "Optional hex function address (e.g. 0x401180)"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "disassemble_shellcode",
        "description": "Disassemble raw hex shellcode bytes using Capstone.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "hex": {"type": "string", "description": "Hex-encoded machine code bytes"},
                "arch": {"type": "string", "enum": ["x86", "x86_64", "arm", "arm64"], "description": "Target architecture"},
            },
            "required": ["hex"],
        },
    },
    {
        "name": "run_sandbox",
        "description": "Run a binary in ReverseEasy (behavioral Qiling+ mode) or standard Qiling sandbox and return results.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded binary filename"},
                "mode": {
                    "type": "string",
                    "description": "Profile id: reverseeasy_pe, windows_sandbox, windows_disk, linux_x86_64, linux_x86, linux_arm, android_arm64, android_arm, ios_arm64, macos_x86_64, freebsd_x86_64",
                },
                "timeout": {"type": "integer", "description": "Timeout in ms (default 5000)"},
            },
            "required": ["filename", "mode"],
        },
    },
    {
        "name": "get_job_report",
        "description": "Get console output and structured behavioral report (API calls, file/registry/network activity, memory maps) for a sandbox job.",
        "inputSchema": {
            "type": "object",
            "properties": {"job_id": {"type": "string", "description": "Sandbox job ID"}},
            "required": ["job_id"],
        },
    },
    {
        "name": "list_jobs",
        "description": "List recent sandbox emulation jobs and their status.",
        "inputSchema": {"type": "object", "properties": {}, "required": []},
    },
    {
        "name": "qdb_start_session",
        "description": "Start an interactive QDB debugger session (recorded to .cast and .log) for an uploaded binary.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded binary filename"},
                "mode": {"type": "string", "description": "Qiling profile (e.g. windows_sandbox, linux_x86_64, android_arm64)"},
                "arch": {"type": "string", "description": "auto, x86_64, x86, arm64, arm"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "qdb_send_command",
        "description": "Send an interactive command to a running QDB session (e.g. 'r' for registers, 's' step, 'n' next, 'c' continue, 'm' memory map, 'd' disasm, 'b 0x401000' breakpoint) and return the latest terminal output.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_id": {"type": "string", "description": "Active QDB session ID"},
                "command": {"type": "string", "description": "QDB command string"},
                "wait_ms": {"type": "integer", "description": "Milliseconds to wait for output (default 600)"},
            },
            "required": ["session_id", "command"],
        },
    },
    {
        "name": "qdb_get_output",
        "description": "Read the current status and terminal output of a QDB session.",
        "inputSchema": {
            "type": "object",
            "properties": {"session_id": {"type": "string", "description": "QDB session ID"}},
            "required": ["session_id"],
        },
    },
    {
        "name": "qdb_list_sessions",
        "description": "List all active and historical QDB sessions.",
        "inputSchema": {"type": "object", "properties": {}, "required": []},
    },
    {
        "name": "qdb_stop_session",
        "description": "Stop an active QDB debugger session.",
        "inputSchema": {
            "type": "object",
            "properties": {"session_id": {"type": "string", "description": "QDB session ID"}},
            "required": ["session_id"],
        },
    },
    {
        "name": "yara_scan",
        "description": "Scan an uploaded binary against all YARA rules in the yara/ directory.",
        "inputSchema": {
            "type": "object",
            "properties": {"filename": {"type": "string", "description": "Uploaded binary filename"}},
            "required": ["filename"],
        },
    },
]


class SandAnalyzeMCP:
    """In-process & JSON-RPC 2.0 MCP server bound to SandboxManager, QdbManager, and YaraManager."""

    def __init__(
        self,
        sandbox_manager: SandboxManager,
        qdb_manager: QdbManager,
        yara_manager: YaraManager | None = None,
    ) -> None:
        self.sandbox = sandbox_manager
        self.qdb = qdb_manager
        self.yara = yara_manager or YaraManager(sandbox_manager.project_root)

    def list_tools(self) -> list[dict[str, Any]]:
        return MCP_TOOLS

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        args = arguments or {}
        try:
            result = self._dispatch(name, args)
            return {
                "content": [{"type": "text", "text": json.dumps(result, indent=2, default=str)}],
                "isError": False,
                "data": result,
            }
        except Exception as exc:
            err = {"error": f"{type(exc).__name__}: {exc}"}
            return {
                "content": [{"type": "text", "text": json.dumps(err)}],
                "isError": True,
                "data": err,
            }

    def _dispatch(self, name: str, args: dict[str, Any]) -> Any:
        if name == "list_binaries":
            return {"binaries": self.sandbox.list_samples()}

        if name == "inspect_binary":
            path = self.sandbox.resolve_sample_path(args["filename"])
            rep = inspect_binary(path)
            # Compact payload for LLM context efficiency
            compact = {
                "filename": rep["filename"],
                "size": rep["size"],
                "format": rep["format"],
                "arch": rep["arch"],
                "bits": rep["bits"],
                "entry_point": rep.get("entry_point"),
                "entropy": rep["entropy"],
                "platform_hint": rep["platform_hint"],
                "hashes": rep["hashes"],
                "sections": rep.get("sections", []),
                "imports": rep.get("imports", [])[:20],
                "disassembly": rep.get("disassembly", [])[:35],
            }
            if args.get("include_strings", True):
                compact["strings"] = rep.get("strings", [])[:80]
            return compact

        if name == "get_cfg":
            path = self.sandbox.resolve_sample_path(args["filename"])
            addr = int(args["address"], 0) if args.get("address") else None
            cfg = analyze_cfg(path, target_addr=addr)
            return {
                "filename": cfg["filename"],
                "arch": cfg.get("arch"),
                "active_function": cfg.get("active_function"),
                "functions": cfg.get("functions", [])[:40],
                "block_count": cfg.get("block_count", 0),
                "edge_count": cfg.get("edge_count", 0),
                "blocks": [
                    {
                        "id": b["id"],
                        "address": b["address"],
                        "is_entry": b["is_entry"],
                        "instructions": [f"{i['address']}: {i['mnemonic']} {i['op_str']}" for i in b["instructions"]],
                    }
                    for b in cfg.get("blocks", [])[:25]
                ],
                "edges": cfg.get("edges", [])[:60],
            }

        if name == "disassemble_shellcode":
            hex_str = str(args.get("hex", "")).replace(" ", "").replace("\\x", "").replace("0x", "").strip()
            raw = bytes.fromhex(hex_str)
            arch = args.get("arch", "x86")
            return {"size": len(raw), "arch": arch, "instructions": disassemble_bytes(raw, arch=arch)}

        if name == "run_sandbox":
            job = self.sandbox.start_job(
                {
                    "filename": args["filename"],
                    "mode": args.get("mode", "windows_sandbox"),
                    "timeout": int(args.get("timeout", 5000)),
                    "capture_telemetry": True,
                }
            )
            # Wait briefly (up to 4s) for quick jobs to complete
            for _ in range(16):
                cur = self.sandbox.get_job(job.id)
                if cur and cur.status != "running":
                    break
                time.sleep(0.25)
            cur = self.sandbox.get_job(job.id)
            out = cur.to_dict(include_logs=True) if cur else job.to_dict()
            out["logs"] = out.get("logs", [])[-80:]
            rep = self.sandbox.get_job_report(job.id)
            if rep:
                out["report_summary"] = rep.get("summary")
                out["apis_sample"] = rep.get("apis", [])[:40]
            return out

        if name == "get_job_report":
            jid = args["job_id"]
            job = self.sandbox.get_job(jid)
            rep = self.sandbox.get_job_report(jid)
            if not job and not rep:
                raise FileNotFoundError(f"Job not found: {jid}")
            return {
                "job": job.to_dict(include_logs=True) if job else None,
                "report": rep,
            }

        if name == "list_jobs":
            return {"jobs": self.sandbox.list_jobs()[:20]}

        if name == "qdb_start_session":
            sess = self.qdb.start_session(
                {
                    "filename": args["filename"],
                    "mode": args.get("mode", "windows_sandbox"),
                    "arch": args.get("arch", "auto"),
                }
            )
            time.sleep(0.7)
            return self.qdb.get_session_state(sess.id)

        if name == "qdb_send_command":
            sid = args["session_id"]
            cmd = str(args.get("command", ""))
            wait_ms = min(3000, max(100, int(args.get("wait_ms", 600))))
            self.qdb.send_input(sid, data=cmd, newline=True)
            time.sleep(wait_ms / 1000.0)
            st = self.qdb.get_session_state(sid)
            if st and isinstance(st.get("output"), str) and len(st["output"]) > 4000:
                st["output"] = st["output"][-4000:]
            return st

        if name == "qdb_get_output":
            st = self.qdb.get_session_state(args["session_id"])
            if not st:
                raise FileNotFoundError(f"QDB session not found: {args['session_id']}")
            if isinstance(st.get("output"), str) and len(st["output"]) > 5000:
                st["output"] = st["output"][-5000:]
            return st

        if name == "qdb_list_sessions":
            return {"sessions": self.qdb.list_sessions()[:20]}

        if name == "qdb_stop_session":
            meta = self.qdb.stop_session(args["session_id"])
            if not meta:
                raise FileNotFoundError(f"Active QDB session not found: {args['session_id']}")
            return meta

        if name == "yara_scan":
            path = self.sandbox.resolve_sample_path(args["filename"])
            return self.yara.scan_binary(path)

        raise ValueError(f"Unknown MCP tool: {name}")

    def handle_jsonrpc(self, request_obj: dict[str, Any]) -> dict[str, Any]:
        req_id = request_obj.get("id")
        method = request_obj.get("method", "")
        params = request_obj.get("params") or {}

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {"name": "sandanalyze-mcp", "version": __version__},
                    "capabilities": {"tools": {}},
                },
            }

        if method == "notifications/initialized":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": self.list_tools()}}

        if method == "tools/call":
            tool_name = params.get("name", "")
            tool_args = params.get("arguments") or {}
            res = self.call_tool(tool_name, tool_args)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": res["content"], "isError": res["isError"]},
            }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def _serve_stdio() -> None:
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    sb = SandboxManager(root)
    qdb = QdbManager(root, sb.uploads_dir, sb.rootfs_dir)
    server = SandAnalyzeMCP(sb, qdb)

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            resp = server.handle_jsonrpc(req)
            if req.get("id") is not None:
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()
        except Exception as exc:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    _serve_stdio()
