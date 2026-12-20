#!/usr/bin/env python3
"""Run Chromium tests against a temporary router database on Linux."""

import argparse
import errno
import json
import os
from pathlib import Path
import pty
import re
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.request
import zipfile


ROOT = Path(__file__).resolve().parents[1]


def initialize(binary, env):
    child, terminal = pty.fork()
    if child == 0:
        os.execve(binary, [binary, "admin-init"], env)
    output = bytearray()
    with os.fdopen(terminal, "rb", buffering=0) as tty:
        while True:
            try:
                data = tty.read(4096)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                break
            if not data:
                break
            output.extend(data)
    _, status = os.waitpid(child, 0)
    match = re.search(rb"Initial password for admin: ([^\r\n]+)", output)
    if status or not match:
        raise RuntimeError("Could not initialize the disposable administrator")
    return match[1]


def wait_https(api, cert):
    for _ in range(100):
        if api.poll() is not None:
            raise RuntimeError("Disposable router API exited")
        try:
            context = ssl.create_default_context(cafile=str(cert))
            with urllib.request.urlopen("https://127.0.0.1:8081/healthz", context=context, timeout=1) as response:
                if response.status == 200 and json.load(response)["status"] == "ok":
                    return
        except (OSError, ValueError):
            time.sleep(0.1)
    raise RuntimeError("The test API did not become ready with its own trusted certificate")


def run_browser(secret, cert, verify_failure, scratch):
    browser_env = dict(os.environ)
    browser_env.pop("B5_E2E_INITIAL", None)
    browser_env.pop("B5_E2E_PROVE_FAILURE", None)
    browser_env["B5_E2E_SPKI"] = subprocess.check_output(
        ["node", "--input-type=module", "-e",
         "import {X509Certificate,createHash} from 'node:crypto';"
         "import {readFileSync} from 'node:fs';"
         "const c=new X509Certificate(readFileSync(process.argv[1]));"
         "console.log(createHash('sha256').update(c.publicKey.export({type:'spki',format:'der'})).digest('base64'));",
         str(cert)], text=True,
    ).strip()
    base = ["node", "node_modules/@playwright/test/cli.js", "test"]
    frontend = ROOT / "frontend"
    if verify_failure:
        output = scratch / "negative"
        result = subprocess.run(
            [*base, "--project=mock", "--output", str(output)], cwd=frontend,
            env=dict(browser_env, B5_E2E_PROVE_FAILURE="1"), capture_output=True, timeout=90,
        )
        traces = list(output.rglob("trace.zip"))
        if result.returncode != 1 or b"Error: intentional diagnostic probe" not in result.stdout or not traces:
            raise RuntimeError("The deliberate failing browser assertion did not fail and retain a trace")
        for path in traces:
            with zipfile.ZipFile(path) as trace:
                if any(secret in trace.read(name) for name in trace.namelist()):
                    raise RuntimeError("A diagnostic unexpectedly contained the fixture password")
        print("PASS failing assertion returns exit 1 and retains a credential-free trace", flush=True)

    subprocess.run([*base, "--project=mock"], cwd=frontend, env=browser_env, check=True, timeout=90)
    subprocess.run([*base, "--project=real"], cwd=frontend,
                   env=dict(browser_env, B5_E2E_INITIAL=secret.decode()), check=True, timeout=180)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("ui", type=Path)
    parser.add_argument("--verify-failure", action="store_true")
    args = parser.parse_args()
    with socket.socket() as test_port:
        if test_port.connect_ex(("127.0.0.1", 8081)) == 0:
            parser.error("port 8081 is occupied; use an isolated runner or disposable VM")
    binary = str(args.binary.resolve(strict=True))
    ui = args.ui.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="b5-browser-") as directory:
        scratch = Path(directory)
        env = dict(os.environ, STATE_DIRECTORY=directory, ROUTER_UI_DIR=str(ui),
                   ROUTER_AGENT_SOCKET=str(scratch / "agent.sock"), ROUTER_LAN_HTTPS="no")
        for key in ("ROUTER_TLS_CERT_FILE", "ROUTER_TLS_KEY_FILE"):
            env.pop(key, None)
        secret = initialize(binary, env)
        env.update(RUNTIME_DIRECTORY=directory, ROUTER_METRICS_RUNTIME=directory)
        with subprocess.Popen([binary, "collect-metrics"], env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as collector, \
             subprocess.Popen([binary], env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as api:
            try:
                cert = scratch / "tls" / "server.crt"
                wait_https(api, cert)
                run_browser(secret, cert, args.verify_failure, scratch)
            finally:
                collector.terminate()
                api.terminate()
                try:
                    collector.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    collector.kill()
                    collector.wait(timeout=5)
                try:
                    api.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    api.kill()
                    api.wait(timeout=5)


if __name__ == "__main__":
    main()
