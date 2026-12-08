"""Smoke test of the Docker deployment, as a fresh machine sees it.

Runs on the Docker host against a stack that is already up (``docker compose up -d --build --wait``
with ``.github/compose.ci.yml``) and uses only the standard library:

* the service answers its health check and refuses an API request without a sign-in;
* both Windows profiles report the DLLs bundled with the image as installed;
* a harmless PE and a Linux program from the repository are emulated to completion;
* a job that is stopped and a debugger session that is closed lose their private rootfs copy;
* the shared rootfs in the volume is exactly as the image and the first start left it.

The admin password is read from the container log and never printed.

    python3 -B tests/docker_smoke.py [--url http://127.0.0.1:5099] [--compose "docker compose -f ..."]
"""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import os
import re
import shlex
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid

TESTS = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(TESTS)
sys.path.insert(0, TESTS)
from pe_fixture import build_pe  # noqa: E402

ROOTFS = "/app/examples/rootfs"
COPIES = f"{ROOTFS}/.sandanalyze-jobs"
MARKER = "/tmp/sandanalyze-smoke-started"
PASSWORD_LINE = re.compile(r"^\s*password : (\S+)", re.MULTILINE)
FINAL = ("completed", "failed", "stopped")

# Run inside the container: files of the shared rootfs changed since the marker, and the copies.
INSPECT = """import json, os, sys
root, marker, copies = sys.argv[1:4]
since = os.stat(marker).st_mtime
files, written = 0, []
for base, _, names in os.walk(root):
    for name in names:
        path = os.path.join(base, name)
        files += 1
        if os.lstat(path).st_mtime > since:
            written.append(os.path.relpath(path, root))
print(json.dumps({"files": files, "written": written[:10], "copies": sorted(os.listdir(copies)) if os.path.isdir(copies) else []}))
"""
LIST_COPIES = "import os, sys; print(' '.join(sorted(os.listdir(sys.argv[1]))) if os.path.isdir(sys.argv[1]) else '')"


class SmokeFailure(Exception):
    """A check failed. The message never contains the admin password."""


def password_in(container_log: str) -> str:
    """The admin password of the latest start (the banner is printed again whenever the app restarts)."""
    found = PASSWORD_LINE.findall(container_log)
    if not found:
        raise SmokeFailure("the bootstrap admin password is not in the container log")
    return found[-1]


class Stack:
    def __init__(self, url: str, compose: list[str]) -> None:
        self.url = url.rstrip("/")
        self.compose = compose
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def container(self, *command: str) -> str:
        run = subprocess.run([*self.compose, "exec", "-T", "sandanalyze", *command], cwd=ROOT, capture_output=True, text=True, timeout=180)
        if run.returncode != 0:
            raise SmokeFailure(f"'{' '.join(command[:2])} ...' failed inside the container: {run.stderr.strip()[:300]}")
        return run.stdout.strip()

    def copies(self) -> list[str]:
        return self.container("python3", "-c", LIST_COPIES, COPIES).split()

    def has_file(self, path: str) -> bool:
        return self.container("python3", "-c", "import os, sys; print(os.path.isfile(sys.argv[1]))", path) == "True"

    def inspect(self) -> dict:
        return json.loads(self.container("python3", "-c", INSPECT, ROOTFS, MARKER, COPIES))

    def admin_password(self) -> str:
        run = subprocess.run([*self.compose, "logs", "--no-color", "--no-log-prefix", "sandanalyze"], cwd=ROOT, capture_output=True, text=True, timeout=180)
        expect(run.returncode == 0, f"reading the container log: {run.stderr.strip()[:300]}")
        return password_in(run.stdout + run.stderr)

    def call(self, method: str, path: str, payload: dict | None = None, body: bytes | None = None, content_type: str = "application/json"):
        data = body if body is not None else (json.dumps(payload).encode() if payload is not None else None)
        request = urllib.request.Request(self.url + path, data=data, method=method, headers={"Content-Type": content_type} if data else {})
        try:
            with self.opener.open(request, timeout=120) as response:
                raw = response.read()
                status = response.status
        except urllib.error.HTTPError as exc:
            raw, status = exc.read(), exc.code
        return status, json.loads(raw) if raw[:1] in (b"{", b"[") else raw.decode("utf-8", errors="replace")

    def upload(self, name: str, content: bytes) -> None:
        boundary = "----sandanalyze" + uuid.uuid4().hex
        head = f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n".encode()
        status, answer = self.call("POST", "/api/samples/upload", body=head + content + f"\r\n--{boundary}--\r\n".encode(), content_type=f"multipart/form-data; boundary={boundary}")
        expect(status == 201, f"upload of {name}: HTTP {status} {answer}")

    def start_job(self, label: str, settings: dict) -> str:
        status, answer = self.call("POST", "/api/jobs", settings)
        expect(status == 201, f"starting the {label} job: HTTP {status} {answer}")
        return answer["id"]

    def job(self, job_id: str) -> dict:
        return self.call("GET", f"/api/jobs/{job_id}")[1]

    def finished_job(self, label: str, settings: dict) -> dict:
        job_id = self.start_job(label, settings)
        for _ in range(360):
            job = self.job(job_id)
            if job.get("status") in FINAL:
                return job
            time.sleep(0.5)
        self.call("POST", f"/api/jobs/{job_id}/stop")
        raise SmokeFailure(f"the {label} job did not end within 3 minutes")


def expect(condition: object, message: str) -> None:
    if not condition:
        raise SmokeFailure(message)


def completed(job: dict, label: str) -> None:
    tail = " | ".join(line[:120] for line in (job.get("logs") or [])[-4:])
    expect(job.get("status") == "completed" and job.get("return_code") == 0, f"the {label} job ended as {job.get('status')} (exit code {job.get('return_code')}): {tail}")


def wait_for(description: str, probe, limit: float = 60.0):
    """Return the first truthy value of `probe()`; give up after `limit` seconds."""
    deadline = time.monotonic() + limit
    while True:
        value = probe()
        if value:
            return value
        expect(time.monotonic() < deadline, f"gave up waiting for {description}")
        time.sleep(0.5)


def read(path: str) -> bytes:
    with open(path, "rb") as handle:
        return handle.read()


def smoke(stack: Stack) -> int:
    checks = 0

    def passed(name: str, detail: str = "") -> None:
        nonlocal checks
        checks += 1
        print(f"ok    {name}" + (f" ({detail})" if detail else ""), flush=True)

    expect(stack.call("GET", "/api/health") == (200, {"status": "ok"}), "the health check does not answer")
    passed("health check")
    expect(stack.call("GET", "/api/status")[0] == 401, "an API request without a sign-in was not refused")
    passed("API refused without a sign-in")
    status, _ = stack.call("POST", "/api/auth/login", {"username": "admin", "password": stack.admin_password()})
    expect(status == 200, f"sign-in failed: HTTP {status}")
    passed("sign-in with the per-boot admin password")

    env = stack.call("GET", "/api/status")[1]
    for arch, state in env["windows_rootfs"].items():
        expect(state["dlls_present"] and state["ready"], f"Windows profile {arch} is not ready: {state}")
    expect(env["windows_rootfs_bundled"] is True, "the Windows DLLs are not bundled with this image")
    expect(env["dependencies"]["qiling"] is True, "qiling is missing from the image")
    passed("Windows DLLs bundled with the image are installed in the rootfs volume", ", ".join(sorted(env["windows_rootfs"])))
    expect(not any(item["name"].startswith(".") for item in env["rootfs"]), "a hidden directory is listed as a rootfs profile")
    expect(not stack.copies(), "a private rootfs copy exists before any job ran")
    stack.container("touch", MARKER)

    stack.upload("exit_process.exe", build_pe())
    job = stack.finished_job("ReverseEasy", {"filename": "exit_process.exe", "mode": "reverseeasy_pe", "timeout": 60000})
    completed(job, "ReverseEasy")
    report = stack.call("GET", f"/api/jobs/{job['id']}/report")[1]
    expect(any(api.get("api") == "ExitProcess" for api in report.get("apis", [])), f"the report does not show ExitProcess: {json.dumps(report.get('summary'))}")
    passed("ReverseEasy emulates a PE with the bundled Windows DLLs", f"{len(report['apis'])} API call(s), report written")

    stack.upload("x8664_hello_static", read(os.path.join(ROOT, "examples", "rootfs", "x8664_linux", "bin", "x8664_hello_static")))
    completed(stack.finished_job("Linux", {"filename": "x8664_hello_static", "mode": "linux_x86_64", "timeout": 60000}), "Linux")
    passed("Qiling emulates a Linux program")

    stack.upload("example_android_arm64", read(os.path.join(ROOT, "exefiles", "example_android_arm64")))
    job_id = stack.start_job("Android", {"filename": "example_android_arm64", "mode": "android_arm64", "timeout": 600000})
    copy = f"{COPIES}/sandanalyze-rootfs-{job_id}"
    wait_for("the running job's private rootfs copy", lambda: stack.copies() == [os.path.basename(copy)])

    def sample_copied() -> bool:
        expect(stack.job(job_id).get("status") == "running", "the Android job ended before it could be stopped")
        return stack.has_file(f"{copy}/arm64_android6/bin/example_android_arm64")

    # The copy starts out empty: the job fills it with the profile and the sample just before emulating.
    wait_for("the job to copy the sample into its private rootfs", sample_copied)
    expect(stack.has_file(f"{copy}/arm64_android6/system/bin/linker64"), f"the Android profile was not copied into {copy}")
    stack.call("POST", f"/api/jobs/{job_id}/stop")
    wait_for("the stopped job to end", lambda: stack.job(job_id).get("status") in FINAL)
    wait_for("the stopped job's copy to be deleted", lambda: not stack.copies())
    expect(stack.job(job_id)["status"] == "stopped", "the Android job was not stopped")
    passed("a job that is stopped loses its private rootfs copy", os.path.basename(copy))

    status, session = stack.call("POST", "/api/qdb/sessions", {"filename": "exit_process.exe", "mode": "windows_sandbox", "arch": "x86_64", "argv": ""})
    expect(status == 201, f"starting a debugger session: HTTP {status} {session}")
    session_id = session["id"]
    output = lambda: stack.call("GET", f"/api/qdb/sessions/{session_id}")[1].get("output") or ""
    wait_for("the debugger prompt", lambda: "Qdb>" in output(), limit=120)
    stack.call("POST", f"/api/qdb/sessions/{session_id}/input", {"data": "c", "newline": True})
    wait_for("the program to run in the debugger", lambda: "ExitProcess(uExitCode = 0)" in output())
    expect(stack.copies() == [f"sandanalyze-rootfs-{session_id}"], f"the debugger session does not use its own copy: {stack.copies()}")
    stack.call("POST", f"/api/qdb/sessions/{session_id}/stop")
    wait_for("the closed debugger session's copy to be deleted", lambda: not stack.copies())
    passed("a debugger session runs on its own copy and loses it when closed")

    state = stack.inspect()
    expect(state["files"] > 100, f"only {state['files']} files found in the shared rootfs")
    expect(not state["written"], "jobs wrote into the shared rootfs: " + ", ".join(state["written"]))
    expect(not state["copies"], "private rootfs copies were left behind: " + ", ".join(state["copies"]))
    passed("the shared rootfs is exactly as the image and the first start left it", f"{state['files']} files checked")

    for name in ("exit_process.exe", "x8664_hello_static", "example_android_arm64"):
        stack.call("DELETE", f"/api/samples/{name}")
    return checks


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Smoke test of a running SandAnalyze Docker stack.")
    parser.add_argument("--url", default="http://127.0.0.1:5099", help="where the stack publishes the application")
    parser.add_argument("--compose", default="docker compose -f docker-compose.yml -f .github/compose.ci.yml", help="command that addresses the stack")
    args = parser.parse_args(argv)
    try:
        checks = smoke(Stack(args.url, shlex.split(args.compose)))
    except SmokeFailure as failure:
        print(f"FAILED: {failure}", file=sys.stderr)
        return 1
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, IndexError) as exc:
        print(f"FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    print(f"Smoke test passed: {checks} checks.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
