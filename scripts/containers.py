#!/usr/bin/env python3
"""Stage trusted Docker inputs and recover interrupted local Portainer setup."""
import fcntl
import grp
import hashlib
import http.client
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import ssl
import stat
import subprocess as sp
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request as web

ROOT = Path("/var/lib/debian-router-containers")
PENDING = ROOT / "pending.json"
LAST = ROOT / "last.json"
RETAINED = ROOT / "retained.json"
LOCK = Path("/run/lock/debian-router-install.lock")
UNITS = Path("/etc/systemd/system")
WATCH = "debian-router-containers-recovery"
ENGINE = ("docker.socket", "docker.service", "containerd.service")
PROFILE = Path("/etc/docker/daemon.json")
CONFIG = b"""{
  "bridge": "none",
  "iptables": false,
  "ip6tables": false,
  "ip-forward": false,
  "ip-masq": false,
  "userland-proxy": false
}
"""
NAME = "debian-router-portainer"
VOLUME = NAME + "-data"
OWNER = "io.github.assever.debian-router"
GENERATION = OWNER + ".generation"
INDEX = "18616fff2998f8ca0e8ebe7f028658ae1682859cf43f212f81a849c1093ad639"
IMAGE = "sha256:61c85c01de8f04200a01a42dadf9a23ff9961ee37bb12fdb6d6634034e4cb902"
FLAGS = ["--http-disabled", "--bind-https", "127.0.0.1:9443", "--tunnel-addr", "127.0.0.1"]
ENV = dict(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C", HOME="/nonexistent",
           DEBIAN_FRONTEND="noninteractive", NEEDRESTART_MODE="l")
REPOS = (("debian", "trixie"), ("debian-security", "trixie-security"))


class Stop(Exception):
    pass


def require(ok, message):
    if not ok:
        raise Stop(message)


def run(*cmd, env=ENV, timeout=40):
    result = sp.run(cmd, stdin=sp.DEVNULL, capture_output=True, env=env, timeout=timeout)
    require(result.returncode == 0, f"{Path(cmd[0]).name} {cmd[1]} failed")
    return result.stdout.decode().strip()


def ctl(*args):
    return run("/usr/bin/systemctl", *args)


def prop(unit, key):
    return ctl("show", "-P", key, unit)


def exists(path):
    return os.path.lexists(path)


def sync(path):
    fd = os.open(path, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic(path, content, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        out.write(content)
        os.fchmod(out.fileno(), mode)
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, path)
    sync(path.parent)


def save(path, obj):
    atomic(path, json.dumps(obj).encode())


def read(path):
    return json.loads(path.read_bytes())


def trusted(path):
    info = path.lstat()
    return (stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022
            and info.st_nlink == 1)


def digest(path):
    with path.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


class HTTPSRedirect(web.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        require(newurl.startswith("https://"), "Insecure redirect")
        target = super().redirect_request(req, fp, code, msg, headers, newurl)
        if target:
            target.remove_header("Authorization")
        return target


def fetch(url, dest, limit, headers=None):
    opener = web.build_opener(web.ProxyHandler({}), HTTPSRedirect())
    with opener.open(web.Request(url, headers=headers or {}), timeout=40) as src, dest.open("xb") as out:
        copy(src, out, limit)


def copy(src, out, limit):
    while chunk := src.read(256 * 1024):
        limit -= len(chunk)
        require(limit >= 0, "Container input too large")
        out.write(chunk)


def stage_image(work, offline):
    """Build a tagless docker-load archive from the exact digest chain."""
    directory = work / "image"
    directory.mkdir()
    headers = {"Accept": ", ".join(["application/vnd.oci.image.index.v1+json",
                                    "application/vnd.oci.image.manifest.v1+json",
                                    "application/vnd.docker.distribution.manifest.list.v2+json",
                                    "application/vnd.docker.distribution.manifest.v2+json"])}
    if not offline:
        auth = work / "auth"
        fetch("https://auth.docker.io/token?service=registry.docker.io&scope=repository:portainer/portainer-ce:pull",
              auth, 65536)
        headers["Authorization"] = "Bearer " + read(auth)["token"]
        auth.unlink()

    def get(ref, kind, limit):
        require(re.fullmatch(r"sha256:[0-9a-f]{64}", ref), "Invalid image digest")
        key = ref[7:]
        target = directory / key
        if offline:
            src = offline / "portainer" / key
            require(src.is_file() and not src.is_symlink(), "Missing offline Portainer blob")
            with src.open("rb") as source, target.open("xb") as out:
                copy(source, out, limit)
        else:
            fetch(f"https://registry-1.docker.io/v2/portainer/portainer-ce/{kind}/{ref}", target, limit, headers)
        require(digest(target) == key, "Portainer digest mismatch")
        return target

    index = read(get("sha256:" + INDEX, "manifests", 1048576))
    entry, = [e for e in index["manifests"] if e["platform"]["os"] == "linux"
              and e["platform"]["architecture"] == "amd64"]
    spec = read(get(entry["digest"], "manifests", 1048576))
    require(spec["config"]["digest"] == IMAGE, "Portainer image identity mismatch")
    conf = get(IMAGE, "blobs", 1048576)
    require(read(conf)["architecture"] == "amd64" and read(conf)["os"] == "linux", "Unexpected architecture")
    manifest = {"Config": conf.name + ".json", "RepoTags": [], "Layers": []}
    with tarfile.open(work / "image.tar", "w") as archive:
        archive.add(conf, manifest["Config"])
        for layer in spec["layers"]:
            blob = get(layer["digest"], "blobs", layer["size"])
            name = blob.name + "/layer.tar"
            archive.add(blob, name)
            manifest["Layers"].append(name)
        save(directory / "manifest.json", [manifest])
        archive.add(directory / "manifest.json", "manifest.json")


def apt_env(work, offline):
    # Use only the Debian keyring, fresh private lists and no host sources or hooks.
    base = work / "apt"
    for sub in ("lists/partial", "archives/partial", "empty"):
        (base / sub).mkdir(parents=True, exist_ok=True)
    sources = base / "sources.list"
    lines = []
    for repo, suite in REPOS:
        url = (offline / repo).as_uri() if offline else "https://deb.debian.org/" + repo
        lines.append("deb [arch=amd64 signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] "
                     f"{url} {suite} main\n")
    sources.write_text("".join(lines))
    conf = base / "apt.conf"
    conf.write_text(f'''Dir::Etc::parts "{base}/empty";
Dir::Etc::main "/dev/null";
Dir::Etc::sourceparts "{base}/empty";
Dir::Etc::sourcelist "{sources}";
Dir::Etc::preferencesparts "{base}/empty";
Dir::Etc::preferences "/dev/null";
Dir::State::lists "{base}/lists";
Dir::Cache::archives "{base}/archives";
Dir::Cache::pkgcache "";
Dir::Cache::srcpkgcache "";
Acquire::Languages "none";
Acquire::Retries "1";
Acquire::By-Hash "{"no" if offline else "yes"}";
APT::Update::Error-Mode "any";
''')
    return dict(ENV, APT_CONFIG=str(conf))


def packages(work, offline):
    env = apt_env(work, offline)
    run("apt-get", "update", env=env, timeout=120)
    output = run("apt-get", "-s", "--no-install-recommends", "--no-remove", "install",
                 "docker.io", "docker-cli", env=env)
    names = re.findall(r"^Inst ([a-z0-9.+-]+) \(", output, re.M)
    require({"docker.io", "docker-cli", "containerd"} <= set(names)
            and len(names) == output.count("Inst ") and not re.search(r"^Remv ", output, re.M),
            "Docker requires a package upgrade or removal. Review manually.")
    files = []
    records = run("apt-cache", "--no-all-versions", "show", *names, env=env).split("\n\n")
    for name in names:
        metadata, = [rec for rec in records if rec.startswith("Package: " + name + "\n")]
        fields = dict(line.split(": ", 1) for line in metadata.splitlines() if ": " in line and not line.startswith(" "))
        path = fields["Filename"]
        require(re.fullmatch(r"pool/(?:updates/)?main/[\w./+~-]+\.deb", path) and ".." not in path, "Unexpected Debian path")
        item = work / (name + ".deb")
        repo = "debian-security" if path.startswith("pool/updates/") else "debian"
        try:
            if offline:
                source = offline / repo / path
                require(source.is_file() and not source.is_symlink(), f"Missing Docker dependency {name}")
                with source.open("rb") as src, item.open("xb") as out:
                    copy(src, out, int(fields["Size"]))
            else:
                fetch("https://deb.debian.org/" + repo + "/" + path, item, int(fields["Size"]))
        except urllib.error.HTTPError as error:
            raise Stop(f"Cannot download Docker dependency {name}") from error
        require(item.is_file() and digest(item) == fields["SHA256"], f"Missing or invalid Docker dependency {name}")
        files.append(str(item))
    verify_plan(env, files, names)
    return {name: digest(Path(path)) for name, path in zip(names, files)}


def verify_plan(env, files, names):
    # The origin was verified above. With a matching HTTPS candidate in its
    # index APT can reject a local .deb even in --simulate --no-download mode.
    # Give the second solver only the installed state and the verified files.
    output = run("apt-get", "-s", "--no-download", "--no-install-recommends", "--no-remove",
                 "-o", "Dir::Etc::sourcelist=/dev/null", "install", *files, env=env)
    require(set(re.findall(r"^Inst ([a-z0-9.+-]+) \(", output, re.M)) == set(names)
            and output.count("Inst ") == len(names), "Docker package plan changed")

def docker(*args):
    return run("/usr/bin/docker", "--host", "unix:///run/docker.sock", *args, timeout=70)


def services():
    for unit in ENGINE:
        for directory in (UNITS, Path("/run/systemd/system")):
            for path in (directory / unit, directory / (unit + ".d")):
                require(not exists(path), f"Unexpected override for {unit}")
        require(not prop(unit, "DropInPaths") and prop(unit, "NeedDaemonReload") == "no",
                f"Check the effective configuration of {unit}")
    require(not exists("/sys/class/net/docker0"), "Review the existing Docker bridge")


def inspect_engine():
    services()
    require(trusted(PROFILE) and PROFILE.read_bytes() == CONFIG, "Incompatible Docker profile")
    for unit in ENGINE:
        require(prop(unit, "ActiveState") == "active" and prop(unit, "UnitFileState") == "enabled"
                and prop(unit, "FragmentPath") == "/usr/lib/systemd/system/" + unit,
                f"Expected active stock {unit}")
    for unit, argv in (("docker.service", ["/usr/sbin/dockerd", "-H", "fd://",
                                         "--containerd=/run/containerd/containerd.sock"]),
                       ("containerd.service", ["/usr/bin/containerd"])):
        pid = int(prop(unit, "MainPID"))
        proc = Path("/proc") / str(pid)
        require((proc / "exe").resolve() == Path(argv[0])
                and (proc / "cmdline").read_bytes().decode().rstrip("\0").split("\0") == argv,
                "Unexpected Docker runtime flags")
    require(prop("docker.socket", "Listen") == "/run/docker.sock (Stream)", "Unexpected socket activation")
    sock = Path("/run/docker.sock").lstat()
    require(stat.S_ISSOCK(sock.st_mode) and sock.st_uid == 0 and not sock.st_mode & 0o007
            and sock.st_gid == grp.getgrnam("docker").gr_gid, "Unexpected Docker socket permissions")
    require(docker("info", "--format", "{{.DockerRootDir}}") == "/var/lib/docker", "Custom Docker root")


def ports():
    result = run("ss", "-H", "-ltn", "( sport = :8000 or sport = :9000 or sport = :9443"
                 " or sport = :2375 or sport = :2376 )")
    return sorted(line.split()[3] for line in result.splitlines())


def inspect_container():
    record, = json.loads(docker("container", "inspect", NAME))
    host, conf = record["HostConfig"], record["Config"]
    mounts = {(m["Type"], m.get("Name") or m["Source"], m["Destination"], m["RW"])
              for m in record["Mounts"]}
    require(record["Image"] == IMAGE and conf["Entrypoint"] == ["/portainer"] and conf["Cmd"] == FLAGS
            and conf["Labels"].get(OWNER) == "portainer"
            and host["NetworkMode"] == "host" and not host["Privileged"] and not host["PortBindings"]
            and host["RestartPolicy"]["Name"] == "unless-stopped" and len(record["Mounts"]) == 2
            and mounts == {("bind", "/run/docker.sock", "/var/run/docker.sock", True),
                           ("volume", VOLUME, "/data", True)}, "Portainer identity or mounts conflict")
    return record


def volume_owner():
    vol, = json.loads(docker("volume", "inspect", VOLUME))
    require(vol["Driver"] == "local" and not vol.get("Options")
            and vol["Mountpoint"] == "/var/lib/docker/volumes/" + VOLUME + "/_data",
            "Incompatible Portainer volume")
    return (vol.get("Labels") or {}).get(GENERATION)


def ready():
    for _ in range(30):
        if ports() in (["127.0.0.1:9443"], ["127.0.0.1:8000", "127.0.0.1:9443"]):
            # This is a local liveness check only. No account data is sent.
            client = http.client.HTTPSConnection("127.0.0.1", 9443, timeout=2,
                                                 context=ssl._create_unverified_context())
            try:
                client.request("GET", "/api/status")
                response = client.getresponse()
                if response.status == 200 and json.loads(response.read(8192)).get("Version") == "2.45.4":
                    return
            except (OSError, ValueError, http.client.HTTPException):
                pass
            finally:
                client.close()
        time.sleep(0.5)
    raise Stop("Portainer HTTPS unavailable or unsafe listeners. Check local setup and ports.")


def inspect_portainer():
    record = inspect_container()
    require(record["State"]["Running"], "Existing Portainer is stopped. Review it before installation.")
    generation = record["Config"]["Labels"].get(GENERATION)
    require(volume_owner() == generation, "Portainer volume owner differs")
    pid = record["State"]["Pid"]
    require(f"docker-{record['Id']}.scope" in Path(f"/proc/{pid}/cgroup").read_text(),
            "Unexpected Portainer scope")
    ready()
    listeners = run("ss", "-H", "-ltn", "--cgroup", "( sport = :9443 or sport = :8000 )")
    require(listeners and all(line.endswith(f"/docker-{record['Id']}.scope")
                              for line in listeners.splitlines()), "Listener belongs to another process")
    return record["Id"]


def baseline():
    services()
    require(not PROFILE.parent.is_symlink() and not Path("/var/lib/docker").is_symlink()
            and not Path("/var/lib/containerd").is_symlink(), "Unexpected Docker data path")
    if prop("docker.service", "LoadState") == "loaded":
        inspect_engine()
        if NAME in docker("ps", "-a", "--format", "{{.Names}}").splitlines():
            return {"new": False, "existing": inspect_portainer()}
        require(VOLUME not in docker("volume", "ls", "-q").splitlines(), "Existing Portainer volume")
        require(not ports(), "Portainer or Docker TCP port conflict")
        return {"new": False, "existing": ""}
    require(not ports(), "Portainer or Docker TCP port conflict")
    for unit in ENGINE:
        require(prop(unit, "LoadState") == "not-found", f"Partial Docker installation at {unit}")
    require(not any(shutil.which(exe) for exe in ("docker", "dockerd", "containerd"))
            and not any(exists(p) for p in (PROFILE, "/run/docker.sock", "/run/containerd/containerd.sock")),
            "Existing container runtime requires review")
    for group in grp.getgrall():
        if group.gr_name == "docker":
            require(not group.gr_mem and all(p.pw_gid != group.gr_gid for p in pwd.getpwall()),
                    "Review members of the docker group")
    retained = read(RETAINED) if exists(RETAINED) else None
    if retained:
        require(not list(Path("/var/lib/docker/containers").glob("*")), "Unexpected retained containers")
        for config in (Path("/etc/default/docker"), Path("/etc/containerd/config.toml")):
            if exists(config):
                require(trusted(config) and retained.get(str(config)) == digest(config),
                        "Retained runtime configuration changed")
    else:
        require(not any(exists(p) for p in ("/var/lib/docker", "/var/lib/containerd",
                                            "/etc/default/docker", "/etc/containerd", "/etc/docker")),
                "Existing Docker data or configuration requires review")
    return {"new": True, "existing": "", "retained": retained}


def network():
    # Ignore counters, lifetimes and transient neighbour state.
    data = {}
    for family in ("-4", "-6"):
        routes = json.loads(run("ip", "-j", family, "route", "show", "table", "all"))
        for route in routes:
            for field in ("expires", "used", "age", "cache"):
                route.pop(field, None)
        data[family] = routes
    for path in ("ipv4/ip_forward", "ipv6/conf/all/forwarding"):
        data[path] = (Path("/proc/sys/net") / path).read_text()
    data["nft"] = run("nft", "-s", "list", "ruleset")
    return data


def prepare(work, offline, engine_only=False):
    require(shutil.disk_usage("/var/lib").free > 2 * 1024**3
            and shutil.disk_usage(work).free > 384 * 1024**2, "Insufficient Docker staging space")
    require(not exists(PENDING), "Container recovery pending")
    plan = baseline()
    plan["engine_only"] = engine_only
    if not engine_only and not plan["existing"]:
        print("Checking Portainer CE image", flush=True)
        stage_image(work, offline)
        plan["image"] = digest(work / "image.tar")
    if plan["new"]:
        print("Checking Docker Engine packages", flush=True)
        plan["packages"] = packages(work, offline)
    save(work / "plan.json", plan)


def install_engine(work, plan):
    files = []
    for name, sha in plan["packages"].items():
        item = work / (name + ".deb")
        require(digest(item) == sha, "Docker dependency changed")
        files.append(str(item))
    env = dict(ENV, APT_CONFIG=str(work / "apt/apt.conf"))
    verify_plan(env, files, plan["packages"])
    PROFILE.parent.mkdir(mode=0o755, exist_ok=True)
    if not plan.get("retained"):
        PROFILE.parent.chmod(0o755)
    atomic(PROFILE, CONFIG, 0o644)
    # Mask all activation paths, including the socket, while dpkg runs.
    ctl("mask", "--runtime", *ENGINE)
    require(all(prop(unit, "LoadState") == "masked" for unit in ENGINE), "Docker masks not effective")
    # Install exactly the files verified above. Do not let apt reselect a mirror.
    run("dpkg", "--install", *files, timeout=180)
    require(all(prop(unit, "ActiveState") == "inactive" for unit in ENGINE), "Unexpected Docker activation")
    ctl("unmask", "--runtime", *ENGINE)
    ctl("daemon-reload")
    services()
    require(not any(line.strip() and not line.lstrip().startswith("#")
                    for line in Path("/etc/default/docker").read_text().splitlines()),
            "Unexpected Docker defaults")
    run("/usr/sbin/dockerd", "--validate", "--config-file", str(PROFILE))
    ctl("enable", "--now", "containerd.service", "docker.socket", "docker.service")
    inspect_engine()


def install_portainer(work, plan):
    require(not ports(), "Portainer or Docker TCP port conflict")
    require(digest(work / "image.tar") == plan["image"], "Portainer staging changed")
    docker("image", "load", "--input", str(work / "image.tar"))
    require(docker("image", "inspect", "--format", "{{.Id}}", IMAGE) == IMAGE, "Portainer image mismatch")
    generation = plan["generation"]
    if VOLUME not in docker("volume", "ls", "-q").splitlines():
        docker("volume", "create", "--label", GENERATION + "=" + generation, VOLUME)
    require(volume_owner() == generation, "Unrelated Portainer volume")
    docker("create", "--pull", "never", "--name", NAME, "--label", OWNER + "=portainer",
           "--label", GENERATION + "=" + generation, "--network", "host", "--restart", "unless-stopped",
           "--mount", "type=bind,source=/run/docker.sock,target=/var/run/docker.sock",
           "--mount", "type=volume,source=" + VOLUME + ",target=/data", IMAGE, *FLAGS)
    record = inspect_container()
    require(record["Config"]["Labels"][GENERATION] == generation, "Unexpected Portainer generation")
    docker("start", record["Id"])
    require(inspect_portainer() == record["Id"], "Portainer changed during startup")


def recover(plan):
    if (not plan["existing"] and prop("docker.service", "ActiveState") == "active"
            and (not plan["new"] or plan.get("started"))):
        inspect_engine()
        if NAME in docker("ps", "-a", "--format", "{{.Names}}").splitlines():
            record = inspect_container()
            require(record["Config"]["Labels"].get(GENERATION) == plan["generation"],
                    "Portainer ownership changed")
            docker("rm", "--force", record["Id"])
        if plan["new"]:
            require(not docker("ps", "-aq") and set(docker("volume", "ls", "-q").splitlines()) <= {VOLUME},
                    "Other Docker resources appeared. Stop and review.")
    if not plan["new"]:
        return
    require(not exists(PROFILE) or (trusted(PROFILE) and PROFILE.read_bytes() == CONFIG),
            "Docker profile changed during installation")
    # Keep data, images and volume labels. Never purge Docker or recursively delete its root.
    retained = {"generation": plan["generation"]}
    for config in (Path("/etc/default/docker"), Path("/etc/containerd/config.toml")):
        if exists(config):
            require(trusted(config), "Unexpected runtime configuration")
            retained[str(config)] = digest(config)
    save(RETAINED, retained)
    sock = Path("/run/docker.sock")
    before = sock.lstat() if exists(sock) else None
    for unit in ENGINE:
        mask = Path("/run/systemd/system") / unit
        if mask.is_symlink() and mask.readlink() == Path("/dev/null"):
            ctl("unmask", "--runtime", unit)
    for unit in ENGINE:
        if prop(unit, "LoadState") == "loaded":
            ctl("disable", "--now", unit)
    require(all(prop(u, "ActiveState") != "active" for u in ENGINE), "Docker rollback incomplete")
    installed = run("dpkg-query", "-W", "-f=" + r"${Package} ${db:Status-Status}\n")
    remove = [line.split()[0] for line in installed.splitlines()
              if line.split()[0] in plan["packages"] and line.split()[1] not in ("not-installed", "config-files")]
    if remove:
        run("dpkg", "--remove", *remove, timeout=160)
    if exists(sock):
        # Debian's socket unit can leave the Unix inode after stop.
        require(before and stat.S_ISSOCK(before.st_mode) and before.st_uid == 0
                and os.path.samestat(before, sock.lstat()) and str(sock) not in run("ss", "-H", "-xl"),
                "Docker socket in use or replaced")
        sock.unlink()
    if exists(PROFILE):
        PROFILE.unlink()
        sync(PROFILE.parent)
    require(not any(exists(p) for p in (PROFILE, "/run/docker.sock")), "Docker socket or profile remains")


def arm(plan):
    ROOT.mkdir(mode=0o700, exist_ok=True)
    info = ROOT.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o700,
            "Unsafe container recovery directory")
    timer = UNITS / (WATCH + ".timer")
    service = UNITS / (WATCH + ".service")
    for path, body in (
        (timer, "[Timer]\nOnActiveSec=20s\nOnUnitInactiveSec=20s\nAccuracySec=1s\n"
                "[Install]\nWantedBy=timers.target\n"),
        (service, f"[Service]\nType=oneshot\nUMask=0077\nTimeoutStartSec=240\n"
                  f"ExecStart=/usr/bin/python3 -BI {ROOT}/worker.py watch\n"),
    ):
        require(not exists(path) or (trusted(path) and path.read_text() == body),
                "Container recovery unit conflict")
        atomic(path, body.encode(), 0o644)
    atomic(ROOT / "worker.py", Path(__file__).read_bytes())
    ctl("daemon-reload")
    ctl("enable", "--now", timer.name)
    require(prop(timer.name, "ActiveState") == "active" and prop(timer.name, "UnitFileState") == "enabled",
            "Independent container recovery unavailable")
    save(PENDING, plan)


def disarm():
    ctl("disable", "--now", WATCH + ".timer")


def decided(plan):
    previous = Path("/var/lib/debian-router-upgrade/previous")
    stamp = previous / "containers"
    return (plan.get("decision") and stamp.is_file()
            and stamp.read_text() == plan["decision"] and (previous / "result").read_text() == "committed")


def rollback(force=False):
    if exists(PENDING):
        plan = read(PENDING)
        if not force and decided(plan):
            # The upgrade already crossed its atomic rename. Keep the matching engine.
            commit()
            return
        recover(plan)
        PENDING.unlink()
        sync(ROOT)
        disarm()


def apply(work, version):
    plan = read(work / "plan.json")
    require(not exists(PENDING) and all(plan[k] == v for k, v in baseline().items()),
            "Docker state changed during preparation")
    gate = Path("/var/lib/debian-router-upgrade/pending")
    if gate.is_dir():
        plan["decision"] = secrets.token_hex(16)
        atomic(gate / "containers", plan["decision"].encode())
    plan.update(version=version, generation=(plan.get("retained") or {}).get("generation") or secrets.token_hex(16))
    net = network()
    arm(plan)
    if plan["new"]:
        print("Installing Docker Engine", flush=True)
        install_engine(work, plan)
        plan["started"] = True
        save(PENDING, plan)
    if not plan["engine_only"]:
        print("Checking Portainer CE local HTTPS", flush=True)
        if not plan["existing"]:
            install_portainer(work, plan)
        else:
            require(inspect_portainer() == plan["existing"], "Portainer changed")
    require(net == network(), "Network changed during Docker installation")


def validate():
    plan = read(PENDING)
    inspect_engine()
    if not plan["engine_only"]:
        plan["identity"] = inspect_portainer()
        save(PENDING, plan)


def commit():
    plan = read(PENDING)
    old = read(LAST) if exists(LAST) else {}
    if (plan["existing"] and old.get("identity") == plan["existing"]
            and old.get("version") == plan["version"]):
        # A repeat must preserve the initial return point and volume ownership.
        PENDING.unlink()
    else:
        os.replace(PENDING, LAST)
    sync(ROOT)
    disarm()


def main():
    os.umask(0o077)
    require(os.geteuid() == 0 and run("dpkg", "--print-architecture") == "amd64"
            and 'VERSION_ID="13"' in Path("/etc/os-release").read_text().splitlines()
            and "ID=debian" in Path("/etc/os-release").read_text().splitlines(), "Debian 13 amd64 and root required")
    action, *args = sys.argv[1:]
    if action in ("watch", "return", "--install-docker", "--install-portainer"):
        fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if action == "watch":
                return
            raise
    else:
        require(os.path.samestat(os.fstat(9), LOCK.stat()), "Installer lock required")
        fcntl.flock(9, fcntl.LOCK_EX | fcntl.LOCK_NB)
    if action == "stage":
        prepare(Path(args[0]), Path(args[1]) if args[1] else None)
    elif action == "apply":
        apply(Path(args[0]), args[1])
    elif action == "validate":
        validate()
    elif action == "commit":
        commit()
    elif action in ("watch", "abort"):
        rollback()
        if action == "watch" and not exists(PENDING) and prop(WATCH + ".timer", "ActiveState") == "active":
            disarm()
    elif action in ("return", "return-locked") and len(args) == 1:
        # External recovery may inherit the same exclusive installer lock on fd 9.
        if exists(PENDING):
            require(read(PENDING)["version"] == args[0], "Different pending container generation")
            rollback(force=True)
        if exists(LAST):
            require(read(LAST)["version"] == args[0], "Different container generation")
            plan = read(LAST)
            plan.pop("decision", None)
            ctl("enable", "--now", WATCH + ".timer")
            save(PENDING, plan)
            LAST.unlink()
            sync(ROOT)
            rollback(force=True)
    elif action in ("--install-docker", "--install-portainer") and not args:
        require(not exists(PENDING), "Container recovery pending")
        if action == "--install-portainer":
            inspect_engine()
        if prop("docker.service", "LoadState") == "loaded":
            inspect_engine()
            if action == "--install-docker":
                return
            if NAME in docker("ps", "-a", "--format", "{{.Names}}").splitlines():
                inspect_portainer()
                return
        with tempfile.TemporaryDirectory() as work:
            prepare(Path(work), None, action == "--install-docker")
            try:
                apply(Path(work), "manual")
                validate()
                commit()
            finally:
                rollback()
    else:
        raise Stop("Invalid container operation")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Docker, apt and registry exceptions can contain account or host details.
        print("Container setup failed:", str(error) if isinstance(error, Stop) else type(error).__name__,
              file=sys.stderr)
        sys.exit(7)
