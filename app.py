"""SandAnalyze WebUI — Flask server and REST API."""

from __future__ import annotations

import argparse
import os
from flask import Flask, jsonify, render_template, request
from werkzeug.utils import secure_filename

from sandanalyze import __version__
from sandanalyze.engine import SandboxManager
from sandanalyze.inspector import disassemble_bytes, inspect_binary

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "templates"),
    static_folder=os.path.join(BASE_DIR, "static"),
)
app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024  # 100 MB upload limit

manager = SandboxManager(BASE_DIR)


@app.route("/")
def index():
    return render_template("index.html", version=__version__)


@app.route("/api/status", methods=["GET"])
def api_status():
    return jsonify({"version": __version__, **manager.get_environment_status()})


@app.route("/api/samples", methods=["GET"])
def api_list_samples():
    return jsonify({"samples": manager.list_samples()})


@app.route("/api/samples/upload", methods=["POST"])
def api_upload_sample():
    if "file" not in request.files:
        return jsonify({"error": "No file part in request"}), 400
    f = request.files["file"]
    if not f.filename:
        return jsonify({"error": "Empty filename"}), 400
    filename = secure_filename(f.filename)
    if not filename:
        return jsonify({"error": "Invalid filename"}), 400
    dst = os.path.join(manager.exefiles_dir, filename)
    f.save(dst)
    return jsonify({"message": "Uploaded successfully", "filename": filename}), 201


@app.route("/api/samples/<path:filename>", methods=["DELETE"])
def api_delete_sample(filename: str):
    try:
        path = manager.resolve_sample_path(filename)
        os.remove(path)
        return jsonify({"message": f"Deleted {os.path.basename(path)}"})
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/inspect/<path:filename>", methods=["GET"])
def api_inspect_sample(filename: str):
    try:
        path = manager.resolve_sample_path(filename)
        report = inspect_binary(path)
        return jsonify(report)
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except Exception as exc:
        return jsonify({"error": f"Inspection failed: {exc}"}), 500


@app.route("/api/disasm/shellcode", methods=["POST"])
def api_disasm_shellcode():
    data = request.get_json(silent=True) or {}
    hex_str = (data.get("hex") or "").replace(" ", "").replace("\\x", "").replace("0x", "").strip()
    arch = data.get("arch", "x86")
    if not hex_str:
        return jsonify({"error": "Shellcode hex is empty"}), 400
    try:
        raw = bytes.fromhex(hex_str)
    except ValueError as exc:
        return jsonify({"error": f"Invalid hex string: {exc}"}), 400
    insns = disassemble_bytes(raw, arch=arch, base_addr=0x10000, max_instructions=100)
    return jsonify({"size": len(raw), "arch": arch, "instructions": insns})


@app.route("/api/jobs", methods=["GET"])
def api_list_jobs():
    return jsonify({"jobs": manager.list_jobs()})


@app.route("/api/jobs", methods=["POST"])
def api_create_job():
    payload = request.get_json(silent=True) or {}
    mode = payload.get("mode")
    if not mode:
        return jsonify({"error": "Missing 'mode'"}), 400
    try:
        job = manager.start_job(payload)
        return jsonify(job.to_dict()), 201
    except (FileNotFoundError, ValueError) as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Failed to start job: {exc}"}), 500


@app.route("/api/jobs/<job_id>", methods=["GET"])
def api_get_job(job_id: str):
    job = manager.get_job(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404
    return jsonify(job.to_dict(include_logs=True))


@app.route("/api/jobs/<job_id>/stop", methods=["POST"])
def api_stop_job(job_id: str):
    job = manager.stop_job(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404
    return jsonify(job.to_dict(include_logs=True))


def main() -> None:
    parser = argparse.ArgumentParser(description="SandAnalyze WebUI Server")
    parser.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "5050")))
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args()

    print(f"🚀 SandAnalyze WebUI v{__version__} running at http://{args.host}:{args.port}")
    app.run(host=args.host, port=args.port, debug=args.debug, threaded=True)


if __name__ == "__main__":
    main()
