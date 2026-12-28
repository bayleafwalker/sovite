"""Read-only independent evidence for a ready llama-swap Docker/GGUF lane.

This observer is a host-owner component. Never install it, its signing key,
Docker access or process-inspection permissions in the model relay or worker.
"""
from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass
import hashlib
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import socket
import stat
import subprocess
import time
import urllib.request
from urllib.parse import urlsplit

import yaml

from .model_peer_witness import WitnessUnavailable, checksum, require, valid_binding

MAX_CONFIG = 1024 * 1024
MAX_INSPECT = 4 * 1024 * 1024
MAX_PROC = 4 * 1024 * 1024
SHA = re.compile(r"sha256:[a-f0-9]{64}")
HEX = re.compile(r"[a-f0-9]{64}")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}")
SPLIT = re.compile(r"(.+)-([0-9]{5})-of-([0-9]{5})\.gguf")
MAX_ARTIFACT_BYTES = 100 * 1024**3
MAX_SPLITS = 16


def _absolute(value):
    require(type(value) is str and value.startswith("/") and "\0" not in value
            and str(PurePosixPath(value)) == value and ".." not in PurePosixPath(value).parts)
    return value


def open_regular(path):
    """Walk every directory using openat and refuse symlinks, FIFOs or devices."""
    _absolute(path)
    parts = PurePosixPath(path).parts
    require(len(parts) > 1)
    parent = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            os.close(parent)
            parent = child
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
        try:
            require(stat.S_ISREG(os.fstat(fd).st_mode))
        except BaseException:
            os.close(fd)
            raise
        return fd
    finally:
        os.close(parent)


def file_identity(fd, *, single_link=True):
    info = os.fstat(fd)
    require(stat.S_ISREG(info.st_mode) and (not single_link or info.st_nlink == 1))
    return (info.st_dev, info.st_ino, info.st_size, info.st_mode, info.st_mtime_ns, info.st_ctime_ns)


def _small_file(path, maximum):
    fd = open_regular(path)
    with os.fdopen(fd, "rb") as source:
        before = file_identity(source.fileno(), single_link=False)
        raw = source.read(maximum + 1)
        require(0 < len(raw) <= maximum and file_identity(source.fileno(), single_link=False) == before)
    second = open_regular(path)
    try:
        require(file_identity(second, single_link=False) == before)
    finally:
        os.close(second)
    return raw


def _bytes_digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def _invalid_constant(value):
    raise WitnessUnavailable("operator peer witness unavailable")


def _json(raw):
    return json.loads(raw, object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant)


class UniqueYaml(yaml.SafeLoader):
    pass


def _unique_mapping(loader, node):
    return _unique_pairs(loader.construct_pairs(node, deep=True))


UniqueYaml.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _unique_mapping)


def _tokens(command):
    require(type(command) is str and 0 < len(command) <= 32768 and "\0" not in command)
    return shlex.split(command, posix=True)


def _one_flag(args, names):
    positions = [n for n, arg in enumerate(args) if arg in names or any(arg.startswith(name + "=") for name in names)]
    require(len(positions) == 1)
    number = positions[0]
    if "=" in args[number]:
        return args[number].split("=", 1)[1]
    require(number + 1 < len(args))
    return args[number + 1]


def _model_arguments(args, model_path, alias):
    require(_one_flag(args, {"-m", "--model"}) == model_path and _one_flag(args, {"--alias"}) == alias)


def _loopback_origin(value):
    parsed = urlsplit(value)
    require(parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1"}
            and parsed.port is not None and 1 <= parsed.port <= 65535
            and value == f"http://{parsed.hostname}:{parsed.port}")
    return parsed.port


@dataclass(frozen=True)
class HostProfile:
    alias: str
    container_name: str
    image_ref: str
    image_digest: str
    engine_executable: str
    engine_executable_sha256: str
    model_root: str
    model_filename: str
    artifact_size: int
    artifact_sha256: str
    peer_endpoint: str
    peer_tls_anchor_sha256: str
    router_unit: str
    router_executable: str
    router_config: str
    router_config_sha256: str
    router_origin: str
    relay_unit: str
    relay_executable: str
    relay_script: str
    relay_script_sha256: str
    relay_listen_host: str
    relay_certificate: str
    max_observation_seconds: int = 100
    relay_kernel_executable: str | None = None
    companion_artifacts: list[dict] | None = None

    def __post_init__(self):
        require(all(type(value) is str and NAME.fullmatch(value) for value in (self.alias, self.container_name, self.model_filename)))
        require(self.model_filename.endswith(".gguf") and type(self.artifact_size) is int and 0 < self.artifact_size <= MAX_ARTIFACT_BYTES)
        require(type(self.artifact_sha256) is str and HEX.fullmatch(self.artifact_sha256))
        require(all(type(value) is str and SHA.fullmatch(value) for value in (self.image_digest, self.peer_tls_anchor_sha256,
                    self.router_config_sha256, self.relay_script_sha256, self.engine_executable_sha256)))
        require(type(self.image_ref) is str and "@sha256:" in self.image_ref and SHA.fullmatch(self.image_ref.split("@", 1)[1]))
        for path in (self.engine_executable, self.model_root, self.router_executable, self.router_config,
                     self.relay_executable, self.relay_script, self.relay_certificate):
            _absolute(path)
        if self.relay_kernel_executable is not None:
            _absolute(self.relay_kernel_executable)
        require(self.router_unit == "llama-swap.service" and self.relay_unit == "llama-swap-model-peer.service")
        require(_loopback_origin(self.router_origin) > 0 and urlsplit(self.router_origin).hostname == "127.0.0.1")
        parsed = urlsplit(self.peer_endpoint)
        require(parsed.scheme == "https" and parsed.hostname and parsed.port and parsed.path == "/v1"
                and self.peer_endpoint == f"https://{parsed.hostname}:{parsed.port}/v1")
        require(self.relay_listen_host in {"0.0.0.0", parsed.hostname})
        require(type(self.max_observation_seconds) is int and 1 <= self.max_observation_seconds <= 110)
        # A split primary's companion is implicitly opened by llama.cpp even
        # though the launch command names only the primary. Do not let a legacy
        # single-file profile qualify a partial split artifact.
        companions = self.companion_artifacts
        require(companions is None or type(companions) is list)
        rows = [] if companions is None else companions
        split = SPLIT.fullmatch(self.model_filename)
        if split is None:
            require(not rows)
        else:
            stem, first, total = split.groups()
            count = int(total)
            require(first == "00001" and 2 <= count <= MAX_SPLITS and len(rows) == count - 1)
            for index, row in enumerate(rows, 2):
                require(type(row) is dict and set(row) == {"filename", "size", "sha256"})
                require(row["filename"] == f"{stem}-{index:05d}-of-{count:05d}.gguf"
                        and NAME.fullmatch(row["filename"]) and type(row["size"]) is int
                        and 0 < row["size"] <= MAX_ARTIFACT_BYTES and type(row["sha256"]) is str and HEX.fullmatch(row["sha256"]))
        require(self.artifact_size + sum(row["size"] for row in rows) <= MAX_ARTIFACT_BYTES)
        # Normalize the checked input into immutable values; subsequently
        # mutating a caller's configuration list cannot change admission.
        primary = (self.model_filename, self.artifact_size, self.artifact_sha256)
        companion_roster = tuple((row["filename"], row["size"], row["sha256"]) for row in rows)
        object.__setattr__(self, "_artifact_roster", (primary,) + companion_roster)

    @property
    def artifact_roster(self):
        return self._artifact_roster

    @property
    def host_file(self):
        return self.model_root + "/" + self.model_filename

    @property
    def container_file(self):
        return "/models/" + self.model_filename


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class LocalHostProbe:
    """Fixed read-only Docker, systemd, procfs and loopback reads."""
    def __init__(self, *, docker="/run/current-system/sw/bin/docker", systemctl="/run/current-system/sw/bin/systemctl"):
        self.docker, self.systemctl = _absolute(docker), _absolute(systemctl)

    @staticmethod
    def _command(args):
        # argv is constructed only from the host's approved profile and observed
        # opaque container/image IDs. Never execute router-provided command text.
        output = subprocess.run(args, check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=6, env={"PATH": "/run/current-system/sw/bin", "LANG": "C"}).stdout
        require(len(output) <= MAX_INSPECT)
        return output

    @staticmethod
    def process(pid):
        require(type(pid) is int and pid > 0)
        root = Path("/proc") / str(pid)
        with (root / "cmdline").open("rb") as source:
            raw = source.read(MAX_PROC + 1)
        require(0 < len(raw) <= MAX_PROC and raw.endswith(b"\0"))
        argv = [value.decode("utf-8") for value in raw[:-1].split(b"\0")]
        # proc stat field 22 is the kernel start-time tick, independent of PID
        # reuse and wall-clock changes. The executable link is kernel-owned.
        fields = (root / "stat").read_text().rsplit(")", 1)[1].split()
        require(len(fields) > 19 and fields[19].isdigit())
        return {"pid": pid, "start_ticks": fields[19], "argv": argv, "exe": os.readlink(root / "exe")}

    def service(self, name):
        require(name in {"llama-swap.service", "llama-swap-model-peer.service"})
        raw = self._command([self.systemctl, "show", name, "--no-pager", "-p", "ActiveState", "-p", "MainPID", "-p", "InvocationID"])
        fields = dict(line.split("=", 1) for line in raw.decode().splitlines())
        require(fields.get("ActiveState") == "active" and re.fullmatch(r"[a-f0-9]{32}", fields.get("InvocationID", "")))
        return {"invocation": fields["InvocationID"], **self.process(int(fields["MainPID"]))}

    @staticmethod
    def relay_environment(pid):
        keys = {b"MODEL_PEER_UPSTREAM_HOST", b"MODEL_PEER_UPSTREAM_PORT", b"MODEL_PEER_HOST",
                b"MODEL_PEER_PORT", b"MODEL_PEER_MODELS", b"CREDENTIALS_DIRECTORY"}
        with (Path("/proc") / str(pid) / "environ").open("rb") as source:
            raw = source.read(MAX_PROC + 1)
        require(len(raw) <= MAX_PROC)
        selected = {}
        for entry in raw.split(b"\0"):
            key, _, value = entry.partition(b"=")
            if key in keys:
                require(key not in selected)
                selected[key] = value.decode("utf-8")
        require(set(selected) == keys)
        return {key.decode("ascii"): value for key, value in selected.items()}

    @staticmethod
    def running(router_origin):
        _loopback_origin(router_origin)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        with opener.open(router_origin + "/running", timeout=3) as reply:
            require(reply.status == 200 and reply.headers.get_content_type() == "application/json")
            raw = reply.read(MAX_CONFIG + 1)
        require(len(raw) <= MAX_CONFIG)
        return _json(raw)

    def container(self, name):
        require(NAME.fullmatch(name) is not None)
        # Select only identity/placement fields from Docker at the source. In
        # particular, Config.Env and unrelated container credentials never
        # enter the observer's process or evidence document.
        template = ('{"Id":{{json .Id}},"Image":{{json .Image}},"Name":{{json .Name}},'
                    '"State":{"Status":{{json .State.Status}},"Running":{{json .State.Running}},"Paused":{{json .State.Paused}},'
                    '"Restarting":{{json .State.Restarting}},"StartedAt":{{json .State.StartedAt}},"Pid":{{json .State.Pid}}},'
                    '"Config":{"Image":{{json .Config.Image}},"Cmd":{{json .Config.Cmd}}},'
                    '"Path":{{json .Path}},"Args":{{json .Args}},"Mounts":{{json .Mounts}},'
                    '"NetworkSettings":{"Ports":{{json .NetworkSettings.Ports}}}}')
        row = _json(self._command([self.docker, "inspect", "--type", "container", "--format", template, name]))
        require(type(row) is dict)
        return row

    def image(self, image_id):
        require(SHA.fullmatch(image_id) is not None)
        template = '{"Id":{{json .Id}},"RepoDigests":{{json .RepoDigests}}}'
        row = _json(self._command([self.docker, "image", "inspect", "--format", template, image_id]))
        require(type(row) is dict)
        return row

    @staticmethod
    def executable_digest(pid):
        # /proc/<pid>/exe is a kernel-owned process reference, not a model-path
        # symlink. Open the running binary and bracket the process separately.
        with (Path("/proc") / str(pid) / "exe").open("rb") as source:
            digest = hashlib.sha256()
            count = 0
            while chunk := source.read(1024 * 1024):
                count += len(chunk)
                require(count <= 512 * 1024 * 1024)
                digest.update(chunk)
        require(count > 0)
        return "sha256:" + digest.hexdigest()

    @staticmethod
    def mapped_model(pid, identity):
        dev, inode = identity[:2]
        with (Path("/proc") / str(pid) / "maps").open("rb") as source:
            raw = source.read(MAX_PROC + 1)
        require(len(raw) <= MAX_PROC)
        mappings = []
        for line in raw.decode("utf-8").splitlines():
            fields = line.split(maxsplit=5)
            if len(fields) >= 5 and fields[4] == str(inode):
                major, minor = (int(value, 16) for value in fields[3].split(":"))
                mapped_device = os.makedev(major, minor)
                if mapped_device != dev:
                    # Btrfs maps reports the superblock device while stat reports
                    # the subvolume device. Follow only the kernel-owned mapping
                    # handle and compare its actual filesystem object, never the
                    # displayed mapping pathname. This can require a privileged
                    # host observer and must otherwise fail closed.
                    require(re.fullmatch(r"[a-f0-9]+-[a-f0-9]+", fields[0]) is not None)
                    try:
                        mapped = (Path("/proc") / str(pid) / "map_files" / fields[0]).stat()
                    except OSError as exc:
                        raise WitnessUnavailable("runtime witness unavailable") from exc
                    if (mapped.st_dev, mapped.st_ino) != (dev, inode):
                        continue
                require(len(fields) == 6 and not fields[5].endswith(" (deleted)")
                        and fields[1][0] == "r" and fields[1][1] == "-")
                mappings.append((fields[1], fields[2]))
        require(bool(mappings))
        # Address ranges may vary but the evidence must continue to refer to
        # this inode through read-only mappings of the current engine process.
        return True

    @staticmethod
    def boot_id():
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


class HostModelObserver:
    def __init__(self, profile: HostProfile, probe=None):
        self.profile = profile
        self.probe = probe or LocalHostProbe()

    def _router(self, raw, row, port):
        p = self.profile
        config = yaml.load(raw, Loader=UniqueYaml)
        models, macros = config["models"], config["macros"]
        require(type(models) is dict and type(macros) is dict and p.alias in models)
        require(not config.get("profiles") and not config.get("selectors") and not config.get("peers"))
        require(all(p.alias not in spec.get("aliases", []) for name, spec in models.items() if name != p.alias))
        selected = models[p.alias]
        require(selected.get("useModelName", p.alias) in ("", p.alias))
        cmd = selected["cmd"]
        require(type(cmd) is str)
        # The approved local lane uses only static source macros and the
        # router's live loopback proxy port. Unknown or nested substitutions
        # are refused until separately reviewed.
        substitutions = {**{key: val for key, val in macros.items() if type(key) is str and type(val) is str}, "PORT": str(port)}
        def replace(match):
            key = match.group(1)
            require(key in substitutions and "${" not in substitutions[key])
            return substitutions[key]
        expanded = re.sub(r"\$\{([^}]+)\}", replace, cmd)
        require("${" not in expanded and _tokens(expanded) == _tokens(row["cmd"]))
        proxy = selected.get("proxy", "http://localhost:${PORT}")
        require(re.sub(r"\$\{([^}]+)\}", replace, proxy) == row["proxy"])
        args = _tokens(row["cmd"])
        require(args[:2] == ["docker", "run"] and args.count(p.image_ref) == 1)
        require(_one_flag(args, {"--name"}) == p.container_name
                and _one_flag(args, {"-p", "--publish"}) == f"127.0.0.1:{port}:8080"
                and _one_flag(args, {"-v", "--volume"}) == f"{p.model_root}:/models:ro")
        engine_args = args[args.index(p.image_ref) + 1:]
        _model_arguments(engine_args, p.container_file, p.alias)
        return engine_args

    def _snapshot(self, identities, deadline):
        p, probe = self.profile, self.probe
        require(time.monotonic() < deadline)
        router = probe.service(p.router_unit)
        relay = probe.service(p.relay_unit)
        require(router["exe"] == p.router_executable and router["argv"] == [p.router_executable, "--config", p.router_config, "--listen", urlsplit(p.router_origin).netloc])
        # A pinned distribution interpreter can have a different immutable
        # invocation path and kernel executable path (for example python3).
        require(relay["exe"] == (p.relay_kernel_executable or p.relay_executable)
                and relay["argv"] == [p.relay_executable, "-I", p.relay_script])
        env = probe.relay_environment(relay["pid"])
        require(env["MODEL_PEER_UPSTREAM_HOST"] == "127.0.0.1" and env["MODEL_PEER_UPSTREAM_PORT"] == str(_loopback_origin(p.router_origin))
                and env["MODEL_PEER_HOST"] == p.relay_listen_host and env["MODEL_PEER_PORT"] == str(urlsplit(p.peer_endpoint).port)
                and [item.strip() for item in env["MODEL_PEER_MODELS"].split(",") if item.strip()] == [p.alias]
                and env["CREDENTIALS_DIRECTORY"] + "/tls.crt" == p.relay_certificate)
        raw_config = _small_file(p.router_config, MAX_CONFIG)
        require(_bytes_digest(raw_config) == p.router_config_sha256)
        require(_bytes_digest(_small_file(p.relay_script, MAX_CONFIG)) == p.relay_script_sha256)
        require(_bytes_digest(_small_file(p.relay_certificate, 256 * 1024)) == p.peer_tls_anchor_sha256)
        running = probe.running(p.router_origin)
        require(type(running) is dict and type(running.get("running")) is list and len(running["running"]) <= 100)
        matching = [row for row in running["running"] if type(row) is dict and row.get("model") == p.alias]
        require(len(matching) == 1 and matching[0].get("state") == "ready")
        row = matching[0]
        port = _loopback_origin(row["proxy"])
        if urlsplit(row["proxy"]).hostname == "localhost":
            addresses = socket.getaddrinfo("localhost", port, type=socket.SOCK_STREAM)
            require(bool(addresses) and all(ipaddress.ip_address(result[4][0]).is_loopback for result in addresses))
        engine_args = self._router(raw_config, row, port)
        container = probe.container(p.container_name)
        container_id, image_id = container["Id"], container["Image"]
        state = container["State"]
        require(type(container_id) is str and HEX.fullmatch(container_id) and image_id == p.image_digest
                and container["Name"] == "/" + p.container_name and state["Status"] == "running" and state["Running"] is True
                and not state.get("Paused") and not state.get("Restarting") and type(state["StartedAt"]) is str and state["StartedAt"])
        require(container["Config"]["Image"] == p.image_ref and container["Config"]["Cmd"] == engine_args
                and container["Path"] == p.engine_executable and container["Args"] == engine_args)
        image = probe.image(image_id)
        require(image["Id"] == image_id and p.image_ref in image["RepoDigests"])
        mounts = container["Mounts"]
        require(type(mounts) is list and len(mounts) <= 64)
        model_mounts = [mount for mount in mounts if mount["Destination"] == "/models" or mount["Destination"].startswith("/models/")]
        require(len(model_mounts) == 1 and model_mounts[0]["Type"] == "bind" and model_mounts[0]["Destination"] == "/models"
                and model_mounts[0]["Source"] == p.model_root and model_mounts[0]["RW"] is False)
        require(container["NetworkSettings"]["Ports"]["8080/tcp"] == [{"HostIp": "127.0.0.1", "HostPort": str(port)}])
        process = probe.process(state["Pid"])
        # Host /proc/exe may show the Docker overlay path; the process argument
        # vector must match the pinned image's entrypoint and exact engine args.
        require(process["argv"] == [p.engine_executable, *engine_args] and process["exe"].endswith(p.engine_executable))
        require(probe.executable_digest(state["Pid"]) == p.engine_executable_sha256)
        for identity in identities:
            require(probe.mapped_model(state["Pid"], identity) is True)
        require(time.monotonic() < deadline)
        configuration = {"router_config": p.router_config_sha256, "relay_script": p.relay_script_sha256,
                         "tls_anchor": p.peer_tls_anchor_sha256, "image_ref": p.image_ref, "engine_executable_sha256": p.engine_executable_sha256,
                         "model_path": p.container_file,
                         "mount": model_mounts[0], "alias": p.alias, "engine_args": engine_args, "proxy": row["proxy"]}
        if len(p.artifact_roster) > 1:
            configuration["model_artifacts"] = [{"filename": name, "size": size, "sha256": sha}
                                                    for name, size, sha in p.artifact_roster]
        epoch = {"boot_id": probe.boot_id(), "router": router, "relay": relay, "container_id": container_id,
                 "image": image_id, "started": state["StartedAt"], "process": process, "configuration": checksum(configuration),
                 "file_identity": list(identities[0])}
        if len(identities) > 1:
            epoch["companion_file_identities"] = [list(identity) for identity in identities[1:]]
        return epoch

    def observe(self, binding):
        p = self.profile
        try:
            valid_binding(binding)
            require(binding["model"] == p.alias and binding["endpoint"] == p.peer_endpoint
                    and binding["artifact_sha256"] == p.artifact_sha256 and binding["tls_anchor_sha256"] == p.peer_tls_anchor_sha256)
            deadline = time.monotonic() + p.max_observation_seconds
            with ExitStack() as stack:
                paths = [p.model_root + "/" + name for name, _, _ in p.artifact_roster]
                sources = [stack.enter_context(os.fdopen(open_regular(path), "rb")) for path in paths]
                identities = [file_identity(source.fileno()) for source in sources]
                require(len({identity[:2] for identity in identities}) == len(identities))
                require(all(identity[2] == artifact[1] for identity, artifact in zip(identities, p.artifact_roster)))
                before = self._snapshot(identities, deadline)
                for source, identity, (_, size, expected_sha) in zip(sources, identities, p.artifact_roster):
                    sha = hashlib.sha256()
                    count = 0
                    while chunk := source.read(4 * 1024 * 1024):
                        count += len(chunk)
                        require(count <= size and time.monotonic() < deadline)
                        sha.update(chunk)
                    require(count == size and sha.hexdigest() == expected_sha and file_identity(source.fileno()) == identity)
                after = self._snapshot(identities, deadline)
                require(before == after)
                for path, source, identity in zip(paths, sources, identities):
                    require(file_identity(source.fileno()) == identity)
                    final_fd = open_regular(path)
                    try:
                        require(file_identity(final_fd) == identity and time.monotonic() < deadline)
                    finally:
                        os.close(final_fd)
            now = time.time()
            # The existing wire protocol keeps the primary artifact digest.
            # The signed configuration and epoch digests now also commit to
            # the full reviewed split roster and each observed file identity.
            return {"runtime_id": after["container_id"], "runtime_epoch": checksum(after),
                    "runtime_image_digest": after["image"], "runtime_config_digest": after["configuration"],
                    "artifact_sha256": p.artifact_sha256, "read_only_model_mount": True, "observed_at": now,
                    "evidence_sha256": checksum({"epoch": after, "artifact_sha256": p.artifact_sha256, "observed_at": now})}
        except Exception:
            # Docker inspect, router commands and process state may contain
            # private host configuration. Return only a fixed denial.
            raise WitnessUnavailable("operator peer witness unavailable") from None
