"""Embedded in router-agent. Accept only the fixed local update protocol."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

BASE = Path("/var/lib/debian-router-agent")
STATE = BASE / "web-update.json"
CACHE = BASE / "web-update-cache"
PENDING = Path("/var/lib/debian-router-upgrade/pending")
PREFIX = Path("/opt/debian-router-b5-2840")
UNIT = "debian-router-web-update.service"
REPO = "ASSever/debian-router-b5-2840"
ORIGIN = "https://github.com/" + REPO
ARCHIVE = "router-api-linux-amd64.tar.gz"
ROOTS = "sigstore-public.jsonl"
CLI = "gh_2.108.0_linux_amd64"
LEGACY = re.compile(r"0\.1\.0-step([1-9][0-9]{2})-[0-9]{8}-[0-9]{4}-r([1-9][0-9]{0,8})")
RELEASE = re.compile(r"([1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(?:-rc\.([1-9][0-9]{0,8}))?")
BUSY = ("checking", "downloading", "verifying", "activating")
PINS = {
    ROOTS: "3c2cc7f357dc064ec527fdcd78da6e9245c21a381e1abaa0f2b62b186bcac1a1",
    CLI + ".tar.gz": "09e70fd99387e52be0194131aafbac111d3404970ccc0a936f77654bba5f691e",
    "dep75-nfqws.tar.gz": "25c74e6c5f48963fa244c2955e76694a07c39447245a0457e2efdc74b3317e68",
    "dep75-alt11.tar.gz": "bbf6b3fbaa4bfd392db48631230a236bc70912b9836ca94024ce7fa2725eddc2",
}
VENDOR = {
    CLI + ".tar.gz": "https://github.com/cli/cli/releases/download/v2.108.0/" + CLI + ".tar.gz",
    "dep75-nfqws.tar.gz": "https://github.com/bol-van/zapret/releases/download/v72.13/zapret-v72.13.tar.gz",
    "dep75-alt11.tar.gz": "https://codeload.github.com/Flowseal/zapret-discord-youtube/tar.gz/cf018db758623ed1813b9d93a6d7f3bdf01cc2b4",
}


def require(ok):
    if not ok:
        raise ValueError("update rejected")


def run(*args, timeout=30):
    return subprocess.run(args, check=True, timeout=timeout, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/nonexistent",
                               "GH_PROMPT_DISABLED": "1", "GH_NO_UPDATE_NOTIFIER": "1"}).stdout


def current():
    version = (PREFIX / "current/VERSION").read_text().strip()
    require((LEGACY.fullmatch(version) or RELEASE.fullmatch(version)) and (PREFIX / "agent-current/VERSION").read_text().strip() == version)
    return version


def newer(old, new):
    before, after = LEGACY.fullmatch(old), LEGACY.fullmatch(new)
    if after:
        return bool(before and int(after[1]) >= int(before[1]) and int(after[2]) > int(before[2]))
    candidate = RELEASE.fullmatch(new)
    if not candidate or candidate[4]:  # The web channel never installs an RC.
        return False
    if before:
        return True
    previous = RELEASE.fullmatch(old)
    if not previous:
        return False
    target = tuple(map(int, candidate.groups()[:3]))
    base = tuple(map(int, previous.groups()[:3]))
    return target > base or (target == base and previous[4] is not None)


def save(state, phase, **fields):
    state.update(phase=phase, changed=int(time.time()), **fields)
    with tempfile.NamedTemporaryFile(dir=BASE, delete=False) as out:
        try:
            out.write(json.dumps(state).encode())
            out.flush()
            os.fsync(out.fileno())
            os.replace(out.name, STATE)
        finally:
            Path(out.name).unlink(missing_ok=True)
    fd = os.open(BASE, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def load():
    if not STATE.exists():
        return dict(phase="idle", revision="0" * 32, changed=0)
    require(STATE.stat().st_size <= 8192 and STATE.stat().st_uid == 0 and not STATE.is_symlink())
    return json.loads(STATE.read_bytes())


def view():
    state = load()
    version = current()
    if state["phase"] in BUSY and abs(time.time() - state["changed"]) > 15:
        status = run("systemctl", "show", "-P", "ActiveState", UNIT).strip()
        if status in (b"inactive", b"failed"):
            state["phase"] = "installed" if version == state.get("available") and not PENDING.exists() else "interrupted"
    if state["phase"] in ("installed", "current") and state.get("available") != version:
        state["phase"] = "expired"
    if PENDING.exists() and state["phase"] not in BUSY:
        state["phase"] = "recovery"
    if state["phase"] == "ready" and (version != state["base"] or not 0 <= time.time()-state["changed"] <= 3600):
        state["phase"] = "expired"
    state["current"] = version
    return state


def enqueue(action, revision):
    require(action in ("check", "install") and re.fullmatch("[0-9a-f]{32}", revision))
    with (BASE / "web-update.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        state = view()
        if state["revision"] != revision or state["phase"] in BUSY or PENDING.exists():
            return {"error": "update_conflict"}
        if action == "install":
            if state["phase"] != "ready" or not newer(state["current"], state["available"]):
                return {"error": "update_conflict"}
            phase = "activating"
        else:
            if 0 <= time.time() - state["changed"] < 30:
                return {"error": "update_rate"}
            state = dict(base=state["current"], current=state["current"])
            phase = "checking"
        save(state, phase, revision=secrets.token_hex(16))
        try:
            run("systemd-run", "--quiet", "--collect", "--unit=" + UNIT, "-p", "RuntimeMaxSec=15min",
                "-p", "TimeoutStopSec=15s", "-p", "LimitCORE=0", "-p", "UMask=0077",
                PREFIX / "agent-current/router-agent", "update-worker", state["revision"], timeout=8)
        except Exception:
            save(state, "failed")
            raise
        return state


def digest(path):
    require(stat.S_ISREG(path.lstat().st_mode) and path.stat().st_uid == 0)
    with path.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


def download(url, name, limit):
    dest = CACHE / name
    require(not dest.exists() and not dest.is_symlink())
    # Cap writes in the downloader only. No shell, browser URL or client-supplied path.
    def cap():
        resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
    subprocess.run(["/usr/lib/apt/apt-helper", "download-file", url, dest], check=True,
                   timeout=120, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, preexec_fn=cap)
    require(0 < dest.stat().st_size <= limit and not dest.is_symlink())
    if name in PINS:
        require(digest(dest) == PINS[name])
    return dest

def verify(state):
    version = state["available"]
    require(current() == state["base"] and newer(state["base"], version) and not PENDING.exists())
    require(shutil.disk_usage(BASE).free > 512 * 1024**2)
    for name, sha in PINS.items():
        require(digest(CACHE / name) == sha)
    commit = (CACHE / (ARCHIVE + ".commit")).read_text().strip()
    require(re.fullmatch("[0-9a-f]{40}", commit) and state["commit"] == commit)
    cli = CACHE / "gh"
    cli.unlink(missing_ok=True)
    with tarfile.open(CACHE / (CLI + ".tar.gz")) as archive, cli.open("xb") as out:
        shutil.copyfileobj(archive.extractfile(CLI + "/bin/gh"), out)
    cli.chmod(0o700)
    for name in (ARCHIVE, "install.sh", "upgrade_guard.py"):
        result = run(cli, "attestation", "verify", CACHE / name,
                     "--bundle", CACHE / (ARCHIVE + ".bundle.json"), "--custom-trusted-root", CACHE / ROOTS,
                     "--repo", REPO, "--source-ref", "refs/heads/main", "--source-digest", commit,
                     "--signer-digest", commit, "--cert-identity", ORIGIN + "/.github/workflows/release.yml@refs/heads/main",
                     "--cert-oidc-issuer", "https://token.actions.githubusercontent.com",
                     "--predicate-type", "https://slsa.dev/provenance/v1", "--deny-self-hosted-runners",
                     "--format", "json", "--jq",
                     ".[0].verificationResult.signature.certificate | [.sourceRepositoryIdentifier,.sourceRepositoryOwnerIdentifier,.buildTrigger] | join(\" \")",
                     timeout=45)
        require(result.strip() == b"1455815882 29997082 workflow_dispatch")
    cli.unlink()
    # Only after independent verification may candidate code run.
    bootstrap = CACHE / "install.sh"
    run("/bin/sh", bootstrap, "--check")
    run("/bin/sh", bootstrap, "--offline", CACHE, "--fetch-version", version, timeout=160)
    sha = digest(CACHE / ARCHIVE)
    require(sha == state.get("sha256", sha))
    return sha


def check(state):
    require(shutil.disk_usage(BASE).free > 1024**3)
    if CACHE.exists():
        require(CACHE.is_dir() and not CACHE.is_symlink())
        shutil.rmtree(CACHE)
    CACHE.mkdir(mode=0o700)
    meta = json.loads(download("https://api.github.com/repos/" + REPO + "/releases/latest",
                               "release.json", 524288).read_bytes())
    tag = meta["tag_name"]
    require(meta["draft"] is False and meta["prerelease"] is False and tag.startswith("v"))
    version = tag[1:]
    release = RELEASE.fullmatch(version)
    require(LEGACY.fullmatch(version) or (release and not release[4]))
    if RELEASE.fullmatch(state["base"]) and LEGACY.fullmatch(version):
        save(state, "current", available=state["base"])
        return
    if version == state["base"]:
        save(state, "current", available=version)
        return
    require(newer(state["base"], version))
    commit = meta["target_commitish"]
    require(re.fullmatch("[a-f0-9]{40}", commit))
    save(state, "downloading", available=version, commit=commit)
    for name, mib in ((ARCHIVE, 128), (ARCHIVE + ".sha256", 1), (ARCHIVE + ".commit", 1),
                      (ARCHIVE + ".bundle.json", 2), ("install.sh", 1), ("upgrade_guard.py", 1), (ROOTS, 1)):
        download(ORIGIN + "/releases/download/" + tag + "/" + name, name, mib * 1024**2)
    for name, url in VENDOR.items():
        download(url, name, 96 * 1024**2)
    save(state, "verifying")
    sha = verify(state)
    notes = next((line[17:] for line in (CACHE / "install.sh").read_text().splitlines()
                  if line.startswith("# Update notes:  ")), "")
    save(state, "ready", sha256=sha, notes=notes[:400])


def worker(revision):
    require(re.fullmatch("[0-9a-f]{32}", revision))
    state = load()
    require(state["revision"] == revision and state["phase"] in ("checking", "activating"))
    try:
        if state["phase"] == "checking":
            check(state)
        else:
            require(verify(state) == state["sha256"])
            os.umask(0o022)
            try:
                run("/bin/sh", CACHE / "install.sh", "--offline", CACHE, "--install-version",
                    state["available"], timeout=480)
            finally:
                os.umask(0o077)
            require(current() == state["available"] and not PENDING.exists())
            save(state, "installed")
    except Exception:
        phase = {"checking": "source_error", "downloading": "download_error",
                 "verifying": "verification_error"}.get(state["phase"], "failed")
        if state["phase"] == "activating" and PENDING.exists():
            phase = "interrupted"
        save(state, phase)
    print("Application update", state["phase"], flush=True)


def main(args):
    os.umask(0o077)
    require(os.geteuid() == 0 and BASE.lstat().st_uid == 0 and
            stat.S_ISDIR(BASE.lstat().st_mode) and stat.S_IMODE(BASE.stat().st_mode) == 0o700)
    if args[0] == "worker":
        worker(args[1])
    else:
        status = view() if args[0] == "status" else enqueue(*args)
        print(json.dumps(status))


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Exception:
        sys.exit(1)
