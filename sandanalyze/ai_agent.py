"""MCP-connected AI Assistant for SandAnalyze.

Supports ChatGPT (OpenAI), Claude (Anthropic), GLM (ZhipuAI), DeepSeek,
Google Gemini, and local Ollama. All API keys and base URLs are read
exclusively from environment variables / `.env` and are never exposed to the UI.
"""

from __future__ import annotations

import json
import os
from typing import Any

import requests

from sandanalyze.mcp_server import SandAnalyzeMCP

SYSTEM_PROMPT = (
    "You are SandAnalyze AI, a reverse-engineering and malware analysis assistant connected to "
    "the SandAnalyze MCP server. You have direct access to MCP tools to inspect binaries, "
    "analyze Control Flow Graphs (CFG), disassemble shellcode, run Qiling/Speakeasy sandboxes, "
    "read behavioral reports, and control interactive QDB debugger sessions (starting QDB, "
    "sending commands like r/s/n/c/m/d/b, and reading terminal output). "
    "Always use the MCP tools to gather real facts before answering. Be concise, technical, and precise."
)


_DOTENV_ROOT: str | None = None


def load_dotenv(project_root: str | None = None, override: bool = True) -> None:
    """Load key=value pairs from `<project_root>/.env` into `os.environ`."""
    global _DOTENV_ROOT
    if project_root:
        _DOTENV_ROOT = os.path.abspath(project_root)
    root = _DOTENV_ROOT or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env_path = os.path.join(root, ".env")
    if not os.path.isfile(env_path):
        return
    with open(env_path, "r", encoding="utf-8-sig", errors="replace") as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            if line.startswith("export "):
                line = line[7:].strip()
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if not key:
                continue
            if override or not os.environ.get(key):
                os.environ[key] = val


PROVIDERS: dict[str, dict[str, str]] = {
    "openai": {
        "label": "ChatGPT (OpenAI)",
        "key_env": "OPENAI_API_KEY",
        "model_env": "OPENAI_MODEL",
        "default_model": "gpt-4o-mini",
        "base_url_env": "OPENAI_BASE_URL",
        "default_base_url": "https://api.openai.com/v1",
        "protocol": "openai",
    },
    "claude": {
        "label": "Claude (Anthropic)",
        "key_env": "ANTHROPIC_API_KEY",
        "model_env": "ANTHROPIC_MODEL",
        "default_model": "claude-sonnet-4-20250514",
        "base_url_env": "ANTHROPIC_BASE_URL",
        "default_base_url": "https://api.anthropic.com/v1",
        "protocol": "anthropic",
    },
    "glm": {
        "label": "GLM (Z.AI)",
        "key_env": "ZAI_API_KEY",
        "alt_key_env": "GLM_API_KEY",
        "model_env": "ZAI_MODEL",
        "alt_model_env": "GLM_MODEL",
        "default_model": "glm-4.7",
        "base_url_env": "ZAI_BASE_URL",
        "alt_base_url_env": "GLM_BASE_URL",
        "default_base_url": "https://api.z.ai/api/paas/v4",
        "protocol": "openai",
    },
    "deepseek": {
        "label": "DeepSeek",
        "key_env": "DEEPSEEK_API_KEY",
        "model_env": "DEEPSEEK_MODEL",
        "default_model": "deepseek-chat",
        "base_url_env": "DEEPSEEK_BASE_URL",
        "default_base_url": "https://api.deepseek.com/v1",
        "protocol": "openai",
    },
    "gemini": {
        "label": "Gemini (Google)",
        "key_env": "GEMINI_API_KEY",
        "model_env": "GEMINI_MODEL",
        "default_model": "gemini-2.5-flash",
        "base_url_env": "GEMINI_BASE_URL",
        "default_base_url": "https://generativelanguage.googleapis.com/v1beta",
        "protocol_env": "GEMINI_PROTOCOL",
        "protocol": "gemini",
    },
    "openrouter": {
        "label": "OpenRouter",
        "key_env": "OPENROUTER_API_KEY",
        "model_env": "OPENROUTER_MODEL",
        "default_model": "openai/gpt-4o-mini",
        "base_url_env": "OPENROUTER_BASE_URL",
        "default_base_url": "https://openrouter.ai/api/v1",
        "protocol_env": "OPENROUTER_PROTOCOL",
        "protocol": "openai",
    },
    "ollama": {
        "label": "Ollama (Local)",
        "key_env": "",
        "model_env": "OLLAMA_MODEL",
        "default_model": "llama3.1",
        "base_url_env": "OLLAMA_BASE_URL",
        "default_base_url": "http://127.0.0.1:11434/v1",
        "protocol_env": "OLLAMA_PROTOCOL",
        "protocol": "openai",
    },
}


def _discover_custom_providers() -> dict[str, dict[str, str]]:
    """Auto-discover arbitrary providers defined in `.env` via `AI_PROVIDER_<ID>_*`."""
    prefix = "AI_PROVIDER_"
    ids: set[str] = set()
    for key in os.environ:
        if not key.startswith(prefix):
            continue
        rest = key[len(prefix) :]
        for suffix in ("_BASE_URL", "_API_KEY", "_MODEL", "_LABEL", "_PROTOCOL"):
            if rest.endswith(suffix):
                pid = rest[: -len(suffix)].strip().lower()
                if pid:
                    ids.add(pid)
                break

    custom: dict[str, dict[str, str]] = {}
    for pid in sorted(ids):
        up = pid.upper()
        base_env = f"{prefix}{up}_BASE_URL"
        key_env = f"{prefix}{up}_API_KEY"
        model_env = f"{prefix}{up}_MODEL"
        label_env = f"{prefix}{up}_LABEL"
        proto_env = f"{prefix}{up}_PROTOCOL"
        custom[f"custom_{pid}"] = {
            "label": os.environ.get(label_env, "").strip() or pid.upper(),
            "key_env": key_env,
            "model_env": model_env,
            "default_model": os.environ.get(model_env, "").strip() or "default",
            "base_url_env": base_env,
            "default_base_url": os.environ.get(base_env, "").strip(),
            "protocol_env": proto_env,
            "protocol": (os.environ.get(proto_env, "").strip() or "openai").lower(),
            "optional_key": "1",
        }
    return custom


def _all_providers() -> dict[str, dict[str, str]]:
    merged = dict(PROVIDERS)
    merged.update(_discover_custom_providers())
    return merged


def _get_env_val(meta: dict[str, str], primary: str, alt: str = "") -> str:
    p_name = meta.get(primary, "")
    a_name = meta.get(alt, "") if alt else ""
    if p_name and os.environ.get(p_name, "").strip():
        return os.environ.get(p_name, "").strip()
    if a_name and os.environ.get(a_name, "").strip():
        return os.environ.get(a_name, "").strip()
    return ""


def get_providers_status() -> list[dict[str, Any]]:
    """Return provider metadata and whether `.env` has a key configured (never returns keys)."""
    load_dotenv()
    result = []
    for pid, meta in _all_providers().items():
        key_env = meta["key_env"]
        has_key = bool(_get_env_val(meta, "key_env", "alt_key_env")) if key_env else True
        has_url = bool(_get_env_val(meta, "base_url_env", "alt_base_url_env") or meta.get("default_base_url"))
        configured = has_url if meta.get("optional_key") else has_key
        default_model = _get_env_val(meta, "model_env", "alt_model_env") or meta["default_model"]
        result.append(
            {
                "id": pid,
                "label": meta["label"],
                "configured": configured,
                "key_env": key_env or None,
                "default_model": default_model,
            }
        )
    return result


def _mcp_tools_to_openai(mcp_tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t.get("description", ""),
                "parameters": t.get("inputSchema", {"type": "object", "properties": {}}),
            },
        }
        for t in mcp_tools
    ]


def _mcp_tools_to_anthropic(mcp_tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "name": t["name"],
            "description": t.get("description", ""),
            "input_schema": t.get("inputSchema", {"type": "object", "properties": {}}),
        }
        for t in mcp_tools
    ]


def _mcp_tools_to_gemini(mcp_tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    decls = [
        {
            "name": t["name"],
            "description": t.get("description", ""),
            "parameters": dict(t.get("inputSchema") or {"type": "object", "properties": {}}),
        }
        for t in mcp_tools
    ]
    return [{"functionDeclarations": decls}]


def _exec_mcp_tool(mcp: SandAnalyzeMCP, name: str, args: dict[str, Any]) -> tuple[str, bool]:
    rpc_resp = mcp.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": args},
        }
    )
    res = rpc_resp.get("result", {})
    content = res.get("content", [])
    text = content[0].get("text", "") if content else json.dumps(rpc_resp.get("error", {}))
    return text, bool(res.get("isError", False))


def _chat_openai_compatible(
    mcp: SandAnalyzeMCP,
    messages: list[dict[str, Any]],
    base_url: str,
    model: str,
    api_key: str,
    max_steps: int = 8,
) -> dict[str, Any]:
    tools_rpc = mcp.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    openai_tools = _mcp_tools_to_openai(tools_rpc["result"]["tools"])

    url = base_url.rstrip("/") + "/chat/completions"
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    convo = [{"role": "system", "content": SYSTEM_PROMPT}, *messages]
    tool_trace: list[dict[str, Any]] = []

    for _ in range(max_steps):
        payload: dict[str, Any] = {
            "model": model,
            "messages": convo,
            "tools": openai_tools,
            "tool_choice": "auto",
        }
        resp = requests.post(url, headers=headers, json=payload, timeout=90)
        if resp.status_code >= 400:
            raise RuntimeError(f"LLM HTTP {resp.status_code}: {resp.text[:400]}")
        data = resp.json()
        msg = data["choices"][0]["message"]
        convo.append(msg)

        tool_calls = msg.get("tool_calls") or []
        if not tool_calls:
            return {"reply": msg.get("content") or "", "tool_calls": tool_trace}

        for tc in tool_calls:
            fn = tc.get("function") or {}
            name = fn.get("name", "")
            raw_args = fn.get("arguments", "{}")
            try:
                parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else (raw_args or {})
            except json.JSONDecodeError:
                parsed_args = {}

            result_text, is_err = _exec_mcp_tool(mcp, name, parsed_args)
            tool_trace.append(
                {
                    "tool": name,
                    "arguments": parsed_args,
                    "is_error": is_err,
                    "output": result_text[:4000],
                }
            )
            convo.append(
                {
                    "role": "tool",
                    "tool_call_id": tc.get("id", name),
                    "content": result_text[:12000],
                }
            )

    return {"reply": "Reached maximum MCP tool call steps.", "tool_calls": tool_trace}


def _chat_anthropic(
    mcp: SandAnalyzeMCP,
    messages: list[dict[str, Any]],
    base_url: str,
    model: str,
    api_key: str,
    max_steps: int = 8,
) -> dict[str, Any]:
    tools_rpc = mcp.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    claude_tools = _mcp_tools_to_anthropic(tools_rpc["result"]["tools"])

    url = base_url.rstrip("/") + "/messages"
    headers = {
        "Content-Type": "application/json",
        "x-api-key": api_key,
        "anthropic-version": "2023-06-01",
    }

    convo: list[dict[str, Any]] = [
        {"role": "assistant" if m.get("role") == "assistant" else "user", "content": str(m.get("content", ""))}
        for m in messages
    ]
    tool_trace: list[dict[str, Any]] = []

    for _ in range(max_steps):
        payload = {
            "model": model,
            "max_tokens": 2048,
            "system": SYSTEM_PROMPT,
            "tools": claude_tools,
            "messages": convo,
        }
        resp = requests.post(url, headers=headers, json=payload, timeout=90)
        if resp.status_code >= 400:
            raise RuntimeError(f"Claude HTTP {resp.status_code}: {resp.text[:400]}")
        data = resp.json()
        blocks = data.get("content") or []
        convo.append({"role": "assistant", "content": blocks})

        tool_uses = [b for b in blocks if b.get("type") == "tool_use"]
        if not tool_uses:
            text_parts = [b.get("text", "") for b in blocks if b.get("type") == "text"]
            return {"reply": "\n".join(text_parts).strip(), "tool_calls": tool_trace}

        tool_results = []
        for tu in tool_uses:
            name = tu.get("name", "")
            args = tu.get("input") or {}
            result_text, is_err = _exec_mcp_tool(mcp, name, args)
            tool_trace.append(
                {
                    "tool": name,
                    "arguments": args,
                    "is_error": is_err,
                    "output": result_text[:4000],
                }
            )
            tool_results.append(
                {
                    "type": "tool_result",
                    "tool_use_id": tu.get("id", ""),
                    "content": result_text[:12000],
                    "is_error": is_err,
                }
            )
        convo.append({"role": "user", "content": tool_results})

    return {"reply": "Reached maximum MCP tool call steps.", "tool_calls": tool_trace}


def _chat_gemini(
    mcp: SandAnalyzeMCP,
    messages: list[dict[str, Any]],
    base_url: str,
    model: str,
    api_key: str,
    max_steps: int = 8,
) -> dict[str, Any]:
    tools_rpc = mcp.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    gemini_tools = _mcp_tools_to_gemini(tools_rpc["result"]["tools"])

    url = f"{base_url.rstrip('/')}/models/{model}:generateContent?key={api_key}"
    contents: list[dict[str, Any]] = [
        {"role": "model" if m.get("role") == "assistant" else "user", "parts": [{"text": str(m.get("content", ""))}]}
        for m in messages
    ]
    tool_trace: list[dict[str, Any]] = []

    for _ in range(max_steps):
        payload = {
            "systemInstruction": {"parts": [{"text": SYSTEM_PROMPT}]},
            "contents": contents,
            "tools": gemini_tools,
        }
        resp = requests.post(url, json=payload, timeout=90)
        if resp.status_code >= 400:
            raise RuntimeError(f"Gemini HTTP {resp.status_code}: {resp.text[:400]}")
        data = resp.json()
        cand = (data.get("candidates") or [{}])[0]
        content = cand.get("content") or {"role": "model", "parts": []}
        parts = content.get("parts") or []
        contents.append(content)

        fn_calls = [p["functionCall"] for p in parts if "functionCall" in p]
        if not fn_calls:
            text_parts = [p.get("text", "") for p in parts if "text" in p]
            return {"reply": "\n".join(text_parts).strip(), "tool_calls": tool_trace}

        fn_responses = []
        for fc in fn_calls:
            name = fc.get("name", "")
            args = fc.get("args") or {}
            result_text, is_err = _exec_mcp_tool(mcp, name, args)
            tool_trace.append(
                {
                    "tool": name,
                    "arguments": args,
                    "is_error": is_err,
                    "output": result_text[:4000],
                }
            )
            try:
                parsed_res = json.loads(result_text)
            except Exception:
                parsed_res = {"output": result_text[:12000]}
            fn_responses.append({"functionResponse": {"name": name, "response": {"result": parsed_res}}})

        contents.append({"role": "user", "parts": fn_responses})

    return {"reply": "Reached maximum MCP tool call steps.", "tool_calls": tool_trace}


def run_ai_chat(mcp: SandAnalyzeMCP, payload: dict[str, Any]) -> dict[str, Any]:
    load_dotenv()
    provider_id = (payload.get("provider") or "openai").lower()
    meta = _all_providers().get(provider_id)
    if not meta:
        raise ValueError(f"Unsupported provider: {provider_id}")

    # Always read credentials strictly from environment / .env
    key_env = meta["key_env"]
    api_key = _get_env_val(meta, "key_env", "alt_key_env") if key_env else "ollama"
    if key_env and not api_key and not meta.get("optional_key"):
        raise ValueError(f"{meta['label']} is not configured. Add {key_env}=... to your .env file and restart.")

    model = (payload.get("model") or _get_env_val(meta, "model_env", "alt_model_env") or meta["default_model"]).strip()
    base_url = _get_env_val(meta, "base_url_env", "alt_base_url_env") or meta["default_base_url"]
    if not base_url:
        raise ValueError(f"{meta['label']} has no Base URL configured in .env.")

    messages = payload.get("messages") or []
    selected_binary = payload.get("selected_binary")
    active_qdb_session = payload.get("active_qdb_session")

    enriched_messages = list(messages)
    ctx_bits = []
    if selected_binary:
        ctx_bits.append(f"Selected binary: {selected_binary}")
    if active_qdb_session:
        ctx_bits.append(f"Active QDB session: {active_qdb_session}")
    if ctx_bits and enriched_messages:
        enriched_messages[-1] = {
            **enriched_messages[-1],
            "content": f"[Workspace Context: {' | '.join(ctx_bits)}]\n{enriched_messages[-1].get('content', '')}",
        }

    proto_env = meta.get("protocol_env", "")
    proto = (os.environ.get(proto_env, "").strip().lower() if proto_env else "") or meta["protocol"]
    if proto == "anthropic":
        return _chat_anthropic(mcp, enriched_messages, base_url=base_url, model=model, api_key=api_key)
    if proto == "gemini":
        return _chat_gemini(mcp, enriched_messages, base_url=base_url, model=model, api_key=api_key)
    return _chat_openai_compatible(mcp, enriched_messages, base_url=base_url, model=model, api_key=api_key)
