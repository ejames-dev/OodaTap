# /// script
# requires-python = ">=3.13,<3.14"
# dependencies = [
#   "build==1.3.0", "wheel==0.45.1", "setuptools==80.9.0", "pip==25.3",
#   "onnxruntime==1.23.2", "tokenizers==0.22.1", "numpy==2.5.5",
# ]
# ///
"""Run disposable loopback-only jobs. Not a listener for workstation or LAN traffic."""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import secrets
import ssl
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory

if __package__:
    from .model import TASKS, edit_and_test, load_model, query
else:
    from model import TASKS, edit_and_test, load_model, query

LOCAL = "127.0.0.1"
WORKLOADS = ("coding-agent", "build-install", "administration", "ci-cd", "workstation")


class Handler(BaseHTTPRequestHandler):
    """Only expose inert lab data under a per-run random prefix; no filesystem routes."""

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.transfer()

    def do_POST(self):
        self.transfer()

    def transfer(self):
        lab = self.server
        if not self.path.startswith(lab.prefix):
            self.send_error(404)
            return
        start = time.monotonic()
        key = self.path[len(lab.prefix) :].split("?", 1)[0]
        size = int(self.headers.get("Content-Length", 0))
        if not 0 <= size <= 1_000_000:
            self.send_error(413)
            return
        body = self.rfile.read(size)
        if lab.infer:
            reply = lab.infer(body)
        elif self.command == "POST" and key in {"check", "artifact", "backup"}:
            lab.files[key] = body
            reply = hashlib.sha256(body).hexdigest().encode()
        else:
            reply = lab.files.get(key)
        if reply is None:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(reply)))
        self.send_header(
            "Content-Type", "text/html" if key.endswith(".html") else "application/octet-stream"
        )
        self.end_headers()
        self.wfile.write(reply)
        if not lab.infer:
            lab.records.append(
                dict(
                    kind="action",
                    timestamp=start,
                    end_ts=time.monotonic(),
                    timing_quality="observed",
                    dst_port=lab.server_port,
                    protocol="http",
                    bytes_out=len(body),
                    bytes_in=len(reply),
                )
            )


@contextmanager
def serving(files, records, infer=None, cert=None, key=None):
    with HTTPServer((LOCAL, 0), Handler) as server:
        server.prefix = f"/{secrets.token_hex(16)}/"
        server.files, server.records, server.infer = files, records, infer
        if infer:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.num_tickets = 0
            ctx.load_cert_chain(cert, key)
            server.socket = ctx.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def request(server, path, data=None):
    conn = http.client.HTTPConnection(LOCAL, server.server_port, timeout=10)
    try:
        conn.request("GET" if data is None else "POST", server.prefix + path, data)
        res = conn.getresponse()
        content = res.read()
        if res.status != 200 or (
            data is not None and content != hashlib.sha256(data).hexdigest().encode()
        ):
            raise RuntimeError("Lab transfer failed")
        return content
    finally:
        conn.close()


def command(folder, *args):
    # No inherited proxy, cloud, Git credentials, user pip config, or user home.
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(folder),
        "PIP_CONFIG_FILE": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "PYTHONNOUSERSITE": "1",
    }
    subprocess.run(args, cwd=folder, env=env, check=True, timeout=60, stdout=subprocess.DEVNULL)


def build(folder: Path) -> Path:
    command(folder, sys.executable, "-m", "build", "--wheel", "--no-isolation")
    return next((folder / "dist").glob("*.whl"))


def setup(root: Path):
    """Create a small Python application with a dependency and a read-only Git mirror."""
    files = {}
    for name, body, dependencies in [
        ("labbase", "def double(x): return x * 2", "[]"),
        (
            "labapp",
            "from labbase import double\ndef total(x): return double(x)+1",
            "['labbase==1.0']",
        ),
    ]:
        project = root / name
        project.mkdir()
        (project / f"{name}.py").write_text(body + "\n")
        (project / "pyproject.toml").write_text(
            '[build-system]\nrequires=["setuptools", "wheel"]\n'
            'build-backend="setuptools.build_meta"\n'
            f'[project]\nname="{name}"\nversion="1.0"\ndependencies={dependencies}\n'
            f'[tool.setuptools]\npy-modules=["{name}"]\n'
        )
    wheel = build(root / "labbase")
    files[wheel.name] = wheel.read_bytes()
    files["packages.html"] = f'<a href="{wheel.name}">{wheel.name}</a>'.encode()
    files["health"] = b'{"ready":true}'
    for name in ("README.md", "guide.md", "api.md", "changes.md"):
        (project / name).write_text(f"# {name}\nUse total(3) to compute 2 * 3 + 1.\n")
        files[name] = (project / name).read_bytes()
    command(project, "git", "init", "-q", "-b", "main")
    command(project, "git", "add", ".")
    command(
        project,
        "git",
        "-c",
        "user.name=Lab",
        "-c",
        "user.email=lab@example.invalid",
        "commit",
        "-qm",
        "Build fixture",
    )
    command(project, "git", "update-server-info")
    git = project / ".git"
    for entry in [git / "HEAD", git / "info/refs", *(git / "objects").rglob("*")]:
        if entry.is_file():
            files["repo/" + entry.relative_to(git).as_posix()] = entry.read_bytes()
    return files


def run_job(category, root, server, model, cert, key):
    url = f"http://{LOCAL}:{server.server_port}{server.prefix}"
    if category == "coding-agent":
        with serving({}, server.records, model, cert, key) as llm:
            source = edit_and_test(
                lambda task, keys: query(llm, cert, task, keys, server.records),
                lambda patch: request(server, "check", patch),
            )
        # Source is composed only of trusted template strings from model.py.
        tests = "".join(f"assert {name}(17, 5) == {value}\n" for name, value in TASKS.items())
        (root / "solution.py").write_text(source + tests)
        command(root, sys.executable, "-I", "solution.py")
        return
    if category == "administration":
        # Check this fixture's health, back up its docs, and verify the restore.
        if not json.loads(request(server, "health"))["ready"]:
            raise RuntimeError("Lab service unavailable")
        for name in ("README.md", "api.md", "guide.md", "changes.md"):
            original = request(server, name)
            request(server, "backup", original)
            if request(server, "backup") != original:
                raise RuntimeError("Invalid backup")
        return
    checkout = root / "checkout"
    command(root, "git", "clone", "-q", url + "repo", str(checkout))
    if category == "workstation":
        for name in ("README.md", "guide.md", "api.md", "changes.md"):
            if request(server, name) != (checkout / name).read_bytes():
                raise RuntimeError("Stale documentation")
        (checkout / "README.md").write_text("Edited locally.\n")
        command(checkout, "git", "diff", "--check")
        command(checkout, "git", "fetch", "origin")
        return
    if category not in ("build-install", "ci-cd"):
        raise ValueError("Unknown workload")
    wheel = build(checkout)
    target = root / "installed"
    command(
        root,
        sys.executable,
        "-m",
        "pip",
        "--isolated",
        "--disable-pip-version-check",
        "install",
        "--no-index",
        "--no-cache-dir",
        "--only-binary=:all:",
        "--find-links",
        url + "packages.html",
        "--target",
        str(target),
        str(wheel),
    )
    command(target, sys.executable, "-c", "from labapp import total; assert total(3) == 7")
    if category == "ci-cd":
        command(target, sys.executable, "-c", "from labapp import total; assert total(-1) == -1")
        request(server, "check", b"tests passed")
        request(server, "artifact", wheel.read_bytes())
        if request(server, "artifact") != wheel.read_bytes():
            raise RuntimeError("Artifact verification failed")


def save_session(output, category, trial, records):
    if not records:
        raise RuntimeError("No observations")
    ordered = sorted(records, key=lambda row: row["timestamp"])
    shift = 1_600_000_000 - ordered[0]["timestamp"]
    name = f"{category}-{trial}.jsonl"
    with (output / name).open("x", encoding="utf-8") as stream:
        for record in ordered:
            row = dict(record, src_ip=LOCAL, dst_ip=LOCAL)
            for k in (
                "timestamp",
                "end_ts",
                "uplink_end_ts",
                "downlink_start_ts",
                "downlink_end_ts",
            ):
                if k in row:
                    row[k] += shift
            stream.write(json.dumps(row, allow_nan=False) + "\n")
    return {
        "group": "loopback-pilot",
        "split": "development",
        "workload": category,
        "sources": {"jsonl": name},
        "hosts": {LOCAL: {"expected_alert": False}},
    }


def run(model_dir: Path, output: Path, repeats: int):
    if output.exists():
        raise FileExistsError("Choose a new output directory")
    model = load_model(model_dir)
    sessions = []
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory() as scratch, TemporaryDirectory(dir=output.parent) as staging:
        root = Path(scratch)
        prepared = Path(staging) / "enterprise-v1"
        prepared.mkdir(mode=0o700)
        cert, key = root / "cert.pem", root / "key.pem"
        command(
            root,
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=loopback",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
            "-keyout",
            str(key),
            "-out",
            str(cert),
        )
        fixture = setup(root)
        for trial in range(1, repeats + 1):
            for category in WORKLOADS:
                work = root / f"{category}-{trial}"
                work.mkdir()
                records = []
                with serving(fixture.copy(), records) as server:
                    run_job(category, work, server, model, cert, key)
                sessions.append(save_session(prepared, category, trial, records))
                print(category, trial, len(records), "events", flush=True)
        manifest = {"schema_version": 1, "origin": "controlled-lab", "sessions": sessions}
        (prepared / "manifest.json").write_text(
            json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
        )
        prepared.rename(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path, default=Path("validation-data/enterprise-v1"))
    parser.add_argument("--repeats", type=int, default=3, choices=range(1, 11))
    args = parser.parse_args()
    run(args.model_dir, args.out, args.repeats)
