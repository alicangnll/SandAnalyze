"""MCP-connected AI Assistant for SandAnalyze.

Supports ChatGPT (OpenAI), Claude (Anthropic), GLM (ZhipuAI), DeepSeek,
Google Gemini, and local Ollama. All API keys and base URLs are read
exclusively from environment variables / `.env` and are never exposed to the UI.
"""

from __future__ import annotations

import json
import os
import re
import time
from typing import Any

import requests

from sandanalyze.mcp_server import SandAnalyzeMCP

THINK_TAG_RE = re.compile(r"<think>(.*?)</think>", re.DOTALL | re.IGNORECASE)


def _extract_think_tags(text: str) -> tuple[str, list[str]]:
    thoughts = [m.strip() for m in THINK_TAG_RE.findall(text or "") if m.strip()]
    cleaned = THINK_TAG_RE.sub("", text or "").strip()
    return cleaned, thoughts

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


def list_provider_models(provider_id: str) -> dict[str, Any]:
    """Fetch available model IDs live from the provider's API using `.env` credentials."""
    load_dotenv()
    pid = (provider_id or "openai").lower()
    meta = _all_providers().get(pid)
    if not meta:
        raise ValueError(f"Unsupported provider: {pid}")

    key_env = meta["key_env"]
    api_key = _get_env_val(meta, "key_env", "alt_key_env") if key_env else ""
    base_url = (_get_env_val(meta, "base_url_env", "alt_base_url_env") or meta["default_base_url"]).rstrip("/")
    proto_env = meta.get("protocol_env", "")
    proto = (os.environ.get(proto_env, "").strip().lower() if proto_env else "") or meta["protocol"]
    default_model = _get_env_val(meta, "model_env", "alt_model_env") or meta["default_model"]

    if key_env and not api_key and not meta.get("optional_key"):
        return {
            "provider": pid,
            "models": [],
            "default_model": default_model,
            "error": f"Missing {key_env} in .env",
        }
    if not base_url:
        return {"provider": pid, "models": [], "default_model": default_model, "error": "Missing Base URL in .env"}

    models: list[str] = []
    try:
        if proto == "anthropic":
            headers = {"x-api-key": api_key, "anthropic-version": "2023-06-01"}
            resp = requests.get(f"{base_url}/models", headers=headers, timeout=6)
            resp.raise_for_status()
            for item in resp.json().get("data", []):
                if isinstance(item, dict) and item.get("id"):
                    models.append(str(item["id"]))
        elif proto == "gemini":
            resp = requests.get(f"{base_url}/models", headers={"x-goog-api-key": api_key}, timeout=6)
            resp.raise_for_status()
            for item in resp.json().get("models", []):
                if not isinstance(item, dict):
                    continue
                methods = item.get("supportedGenerationMethods") or []
                if methods and "generateContent" not in methods:
                    continue
                name = str(item.get("name", ""))
                if name.startswith("models/"):
                    name = name[len("models/") :]
                if name:
                    models.append(name)
        else:
            # OpenAI-compatible (/models) with Ollama /api/tags fallback
            headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
            resp = requests.get(f"{base_url}/models", headers=headers, timeout=6)
            if resp.status_code == 200:
                payload = resp.json()
                items = payload.get("data", []) if isinstance(payload, dict) else (payload if isinstance(payload, list) else [])
                for item in items:
                    if isinstance(item, dict) and (item.get("id") or item.get("name")):
                        models.append(str(item.get("id") or item.get("name")))
                    elif isinstance(item, str):
                        models.append(item)
            elif pid == "ollama":
                ollama_root = base_url[:-3] if base_url.endswith("/v1") else base_url
                r2 = requests.get(f"{ollama_root}/api/tags", timeout=5)
                r2.raise_for_status()
                for item in r2.json().get("models", []):
                    if isinstance(item, dict) and item.get("name"):
                        models.append(str(item["name"]))
            else:
                resp.raise_for_status()
    except Exception as exc:
        return {
            "provider": pid,
            "models": [default_model] if default_model else [],
            "default_model": default_model,
            "error": _redact(exc),
        }

    unique_models = sorted(dict.fromkeys(models))
    return {
        "provider": pid,
        "models": unique_models,
        "default_model": unique_models[0] if (unique_models and default_model not in unique_models) else default_model,
        "error": None,
    }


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


_MAX_TOOL_STEPS = 12  # model <-> tool round trips per chat turn
_MAX_TOOL_CALLS_PER_STEP = 8
_MAX_CHAT_SECONDS = 300
_MODEL_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,120}$")
_STEP_LIMIT_NOTE = (
    "\n\n*[Stopped at the tool-call limit (12 steps / 5 min) to bound cost. "
    "Reply 'continue' / 'devam' to carry on.]*"
)

# Tools that change state beyond the chat itself: remote endpoints, jobs, debugger sessions, the
# active case, annotations and evidence files. The model may only call them when the analyst
# allowed effectful tools for that request, so an instruction hidden inside a sample (prompt
# injection) cannot trigger them on its own.
EFFECTFUL_TOOLS = frozenset({
    "manage_cases", "patch_binary", "peer_acquire", "run_sandbox",
    "qdb_start_session", "qdb_send_command", "qdb_stop_session", "set_annotations",
    "generate_structural_yara", "unpack_or_carve", "extract_artifact", "extract_carved_file",
    "extract_disk_file", "extract_docker_file", "extract_firmware_section", "extract_memory_module",
    "dump_memory_process_pe",
})


class _ChatBudget:
    """Bounds one chat turn: number of model/tool round trips and total wall-clock time."""

    def __init__(self) -> None:
        self.steps = 0
        self.deadline = time.monotonic() + _MAX_CHAT_SECONDS

    def exhausted(self) -> bool:
        self.steps += 1
        return self.steps > _MAX_TOOL_STEPS or time.monotonic() > self.deadline


def _check_model(model: str) -> str:
    if not _MODEL_ID_RE.fullmatch(model):
        raise ValueError("Invalid model id (letters, digits, '.', '_', ':', '-' only)")
    return model


def _redact(text: Any) -> str:
    """Strip provider API keys from text before it reaches the client."""
    out = str(text)
    secrets: set[str] = set()
    for meta in _all_providers().values():
        for env_name in (meta.get("key_env"), meta.get("alt_key_env")):
            value = (os.environ.get(env_name or "") or "").strip()
            if len(value) >= 8:
                secrets.add(value)
    for value in sorted(secrets, key=len, reverse=True):
        out = out.replace(value, "***redacted***")
    out = re.sub(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{8,}", r"\1***redacted***", out)
    out = re.sub(r"(?i)([?&](?:key|api_key|access_token)=)[^&\s\"']+", r"\1***redacted***", out)
    return out


def _exec_mcp_tool(mcp: SandAnalyzeMCP, name: str, args: dict[str, Any], allow_effects: bool = False) -> tuple[str, bool]:
    if name in EFFECTFUL_TOOLS and not allow_effects:
        return (
            f"Tool '{name}' was blocked: it changes state outside this chat. The analyst must enable "
            "effectful tools (AI settings) or ask for the action explicitly.",
            True,
        )
    if not isinstance(args, dict):
        args = {}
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
    allow_effects: bool = False,
) -> dict[str, Any]:
    tools_rpc = mcp.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    openai_tools = _mcp_tools_to_openai(tools_rpc["result"]["tools"])

    url = base_url.rstrip("/") + "/chat/completions"
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    convo = [{"role": "system", "content": SYSTEM_PROMPT}, *messages]
    tool_trace: list[dict[str, Any]] = []
    thinking_steps: list[str] = []
    budget = _ChatBudget()

    while True:
        if budget.exhausted():
            return {"reply": _STEP_LIMIT_NOTE, "thinking": thinking_steps, "tool_calls": tool_trace}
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

        for rkey in ("reasoning_content", "reasoning"):
            rval = msg.get(rkey)
            if isinstance(rval, str) and rval.strip():
                thinking_steps.append(rval.strip())

        raw_content = msg.get("content") or ""
        cleaned_content, tag_thoughts = _extract_think_tags(raw_content)
        thinking_steps.extend(tag_thoughts)

        tool_calls = (msg.get("tool_calls") or [])[:_MAX_TOOL_CALLS_PER_STEP]
        if not tool_calls:
            return {"reply": cleaned_content, "thinking": thinking_steps, "tool_calls": tool_trace}

        for tc in tool_calls:
            fn = tc.get("function") or {}
            name = fn.get("name", "")
            raw_args = fn.get("arguments", "{}")
            try:
                parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else (raw_args or {})
            except json.JSONDecodeError:
                parsed_args = {}

            result_text, is_err = _exec_mcp_tool(mcp, name, parsed_args, allow_effects)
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

    return {"reply": "Reached maximum MCP tool call steps.", "thinking": thinking_steps, "tool_calls": tool_trace}


def _chat_anthropic(
    mcp: SandAnalyzeMCP,
    messages: list[dict[str, Any]],
    base_url: str,
    model: str,
    api_key: str,
    allow_effects: bool = False,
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
    thinking_steps: list[str] = []
    budget = _ChatBudget()

    while True:
        if budget.exhausted():
            return {"reply": _STEP_LIMIT_NOTE, "thinking": thinking_steps, "tool_calls": tool_trace}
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

        for b in blocks:
            if b.get("type") == "thinking" and b.get("thinking"):
                thinking_steps.append(str(b["thinking"]).strip())

        tool_uses = [b for b in blocks if b.get("type") == "tool_use"][:_MAX_TOOL_CALLS_PER_STEP]
        if not tool_uses:
            raw_text = "\n".join(b.get("text", "") for b in blocks if b.get("type") == "text")
            cleaned, tag_thoughts = _extract_think_tags(raw_text)
            thinking_steps.extend(tag_thoughts)
            return {"reply": cleaned, "thinking": thinking_steps, "tool_calls": tool_trace}

        tool_results = []
        for tu in tool_uses:
            name = tu.get("name", "")
            args = tu.get("input") or {}
            result_text, is_err = _exec_mcp_tool(mcp, name, args, allow_effects)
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

    return {"reply": "Reached maximum MCP tool call steps.", "thinking": thinking_steps, "tool_calls": tool_trace}


def _chat_gemini(
    mcp: SandAnalyzeMCP,
    messages: list[dict[str, Any]],
    base_url: str,
    model: str,
    api_key: str,
    allow_effects: bool = False,
) -> dict[str, Any]:
    tools_rpc = mcp.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    gemini_tools = _mcp_tools_to_gemini(tools_rpc["result"]["tools"])

    url = f"{base_url.rstrip('/')}/models/{model}:generateContent"
    contents: list[dict[str, Any]] = [
        {"role": "model" if m.get("role") == "assistant" else "user", "parts": [{"text": str(m.get("content", ""))}]}
        for m in messages
    ]
    tool_trace: list[dict[str, Any]] = []
    thinking_steps: list[str] = []
    budget = _ChatBudget()

    while True:
        if budget.exhausted():
            return {"reply": _STEP_LIMIT_NOTE, "thinking": thinking_steps, "tool_calls": tool_trace}
        payload = {
            "systemInstruction": {"parts": [{"text": SYSTEM_PROMPT}]},
            "contents": contents,
            "tools": gemini_tools,
        }
        resp = requests.post(url, json=payload, headers={"x-goog-api-key": api_key}, timeout=90)
        if resp.status_code >= 400:
            raise RuntimeError(f"Gemini HTTP {resp.status_code}: {resp.text[:400]}")
        data = resp.json()
        cand = (data.get("candidates") or [{}])[0]
        content = cand.get("content") or {"role": "model", "parts": []}
        parts = content.get("parts") or []
        contents.append(content)

        for p in parts:
            if p.get("thought") and p.get("text"):
                thinking_steps.append(str(p["text"]).strip())

        fn_calls = [p["functionCall"] for p in parts if "functionCall" in p][:_MAX_TOOL_CALLS_PER_STEP]
        if not fn_calls:
            raw_text = "\n".join(p.get("text", "") for p in parts if "text" in p and not p.get("thought"))
            cleaned, tag_thoughts = _extract_think_tags(raw_text)
            thinking_steps.extend(tag_thoughts)
            return {"reply": cleaned, "thinking": thinking_steps, "tool_calls": tool_trace}

        fn_responses = []
        for fc in fn_calls:
            name = fc.get("name", "")
            args = fc.get("args") or {}
            result_text, is_err = _exec_mcp_tool(mcp, name, args, allow_effects)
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

    return {"reply": "Reached maximum MCP tool call steps.", "thinking": thinking_steps, "tool_calls": tool_trace}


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
    _check_model(model)

    messages = payload.get("messages") or []
    selected_binary = payload.get("selected_binary")
    active_qdb_session = payload.get("active_qdb_session")
    allow_effects = payload.get("allow_effects") is True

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
    try:
        if proto == "anthropic":
            return _chat_anthropic(mcp, enriched_messages, base_url=base_url, model=model, api_key=api_key, allow_effects=allow_effects)
        if proto == "gemini":
            return _chat_gemini(mcp, enriched_messages, base_url=base_url, model=model, api_key=api_key, allow_effects=allow_effects)
        return _chat_openai_compatible(mcp, enriched_messages, base_url=base_url, model=model, api_key=api_key, allow_effects=allow_effects)
    except Exception as exc:
        raise RuntimeError(_redact(exc)) from None


def _stream_openai_compatible(
    mcp: SandAnalyzeMCP,
    messages: list[dict[str, Any]],
    base_url: str,
    model: str,
    api_key: str,
    allow_effects: bool = False,
):
    """Stream thinking (`reasoning_content`/`reasoning`/`<think>`), MCP tool calls, and reply tokens live."""
    tools_rpc = mcp.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    openai_tools = _mcp_tools_to_openai(tools_rpc["result"]["tools"])

    url = base_url.rstrip("/") + "/chat/completions"
    headers = {"Content-Type": "application/json", "Accept": "text/event-stream"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    convo = [{"role": "system", "content": SYSTEM_PROMPT}, *messages]

    budget = _ChatBudget()
    while True:
        if budget.exhausted():
            break
        yield {"type": "status", "text": f"Thinking (step {budget.steps + 1})..." if budget.steps > 0 else "Thinking..."}
        payload: dict[str, Any] = {
            "model": model,
            "messages": convo,
            "tools": openai_tools,
            "tool_choice": "auto",
            "stream": True,
        }
        with requests.post(url, headers=headers, json=payload, timeout=120, stream=True) as resp:
            if resp.status_code >= 400:
                raise RuntimeError(f"LLM HTTP {resp.status_code}: {resp.text[:400]}")

            content_buf = ""
            reasoning_buf = ""
            in_think_tag = False
            tc_acc: dict[int, dict[str, Any]] = {}

            for raw_line in resp.iter_lines(decode_unicode=True):
                if not raw_line:
                    continue
                line = raw_line.strip()
                if not line.startswith("data:"):
                    continue
                data_str = line[5:].strip()
                if data_str == "[DONE]":
                    break
                try:
                    chunk = json.loads(data_str)
                except json.JSONDecodeError:
                    continue
                choices = chunk.get("choices") or []
                if not choices:
                    continue
                delta = choices[0].get("delta") or {}

                # 1. Explicit reasoning fields (GLM-4.7, DeepSeek-R1, OpenAI o-series, etc.)
                r_delta = delta.get("reasoning_content") or delta.get("reasoning") or ""
                if isinstance(r_delta, str) and r_delta:
                    reasoning_buf += r_delta
                    yield {"type": "thinking", "delta": r_delta}

                # 2. Content delta (also handle inline <think>...</think> streaming)
                c_delta = delta.get("content") or ""
                if isinstance(c_delta, str) and c_delta:
                    content_buf += c_delta
                    rem = c_delta
                    while rem:
                        if not in_think_tag:
                            idx = rem.find("<think>")
                            if idx == -1:
                                yield {"type": "content", "delta": rem}
                                rem = ""
                            else:
                                if idx > 0:
                                    yield {"type": "content", "delta": rem[:idx]}
                                in_think_tag = True
                                rem = rem[idx + 7 :]
                        else:
                            idx = rem.find("</think>")
                            if idx == -1:
                                yield {"type": "thinking", "delta": rem}
                                rem = ""
                            else:
                                if idx > 0:
                                    yield {"type": "thinking", "delta": rem[:idx]}
                                in_think_tag = False
                                rem = rem[idx + 8 :]

                # 3. Incremental tool_calls deltas
                for tc_d in delta.get("tool_calls") or []:
                    idx = int(tc_d.get("index", 0))
                    cur = tc_acc.setdefault(
                        idx,
                        {"id": "", "type": "function", "function": {"name": "", "arguments": ""}},
                    )
                    if tc_d.get("id"):
                        cur["id"] = tc_d["id"]
                    fn_d = tc_d.get("function") or {}
                    if fn_d.get("name"):
                        cur["function"]["name"] += fn_d["name"]
                    if fn_d.get("arguments"):
                        cur["function"]["arguments"] += fn_d["arguments"]

        tool_calls = [tc_acc[k] for k in sorted(tc_acc)][:_MAX_TOOL_CALLS_PER_STEP]
        cleaned_content, _ = _extract_think_tags(content_buf)
        assistant_msg: dict[str, Any] = {"role": "assistant", "content": cleaned_content or None}
        if tool_calls:
            assistant_msg["tool_calls"] = tool_calls
        convo.append(assistant_msg)

        if not tool_calls:
            yield {"type": "done", "reply": cleaned_content}
            return

        for tc in tool_calls:
            fn = tc.get("function") or {}
            name = fn.get("name", "")
            raw_args = fn.get("arguments", "{}")
            try:
                parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else (raw_args or {})
            except json.JSONDecodeError:
                parsed_args = {}

            yield {"type": "tool_start", "tool": name, "arguments": parsed_args}
            result_text, is_err = _exec_mcp_tool(mcp, name, parsed_args, allow_effects)
            yield {
                "type": "tool_result",
                "tool": name,
                "arguments": parsed_args,
                "is_error": is_err,
                "output": result_text[:4000],
            }
            convo.append(
                {
                    "role": "tool",
                    "tool_call_id": tc.get("id", name),
                    "content": result_text[:12000],
                }
            )

    yield {"type": "content", "delta": _STEP_LIMIT_NOTE}
    yield {"type": "done", "reply": _STEP_LIMIT_NOTE}


def stream_ai_chat(mcp: SandAnalyzeMCP, payload: dict[str, Any]):
    """Generator yielding real-time SSE event dicts (`status`, `thinking`, `tool_start`, `tool_result`, `content`, `done`, `error`)."""
    load_dotenv()
    provider_id = (payload.get("provider") or "openai").lower()
    meta = _all_providers().get(provider_id)
    if not meta:
        yield {"type": "error", "error": f"Unsupported provider: {provider_id}"}
        return

    key_env = meta["key_env"]
    api_key = _get_env_val(meta, "key_env", "alt_key_env") if key_env else "ollama"
    if key_env and not api_key and not meta.get("optional_key"):
        yield {"type": "error", "error": f"{meta['label']} is not configured. Add {key_env}=... to your .env file."}
        return

    model = (payload.get("model") or _get_env_val(meta, "model_env", "alt_model_env") or meta["default_model"]).strip()
    base_url = _get_env_val(meta, "base_url_env", "alt_base_url_env") or meta["default_base_url"]
    if not base_url:
        yield {"type": "error", "error": f"{meta['label']} has no Base URL configured in .env."}
        return
    try:
        _check_model(model)
    except ValueError as exc:
        yield {"type": "error", "error": str(exc)}
        return

    messages = payload.get("messages") or []
    selected_binary = payload.get("selected_binary")
    active_qdb_session = payload.get("active_qdb_session")
    allow_effects = payload.get("allow_effects") is True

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

    try:
        if proto in ("anthropic", "gemini"):
            yield {"type": "status", "text": f"Thinking ({meta['label']})..."}
            res = (
                _chat_anthropic(mcp, enriched_messages, base_url=base_url, model=model, api_key=api_key, allow_effects=allow_effects)
                if proto == "anthropic"
                else _chat_gemini(mcp, enriched_messages, base_url=base_url, model=model, api_key=api_key, allow_effects=allow_effects)
            )
            for th in res.get("thinking") or []:
                yield {"type": "thinking", "delta": th + "\n"}
            for tc in res.get("tool_calls") or []:
                yield {"type": "tool_result", **tc}
            if res.get("reply"):
                yield {"type": "content", "delta": res["reply"]}
            yield {"type": "done", "reply": res.get("reply", "")}
        else:
            yield from _stream_openai_compatible(
                mcp, enriched_messages, base_url=base_url, model=model, api_key=api_key, allow_effects=allow_effects
            )
    except Exception as exc:
        yield {"type": "error", "error": _redact(exc)}
