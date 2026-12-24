"""Local privilege boundary for the independent read-only host observer.

The network witness listener can use UnixHostObserver without any Docker,
procfs or model-file authority. The host helper accepts an inherited systemd
Unix listener and one configured peer UID. It has no network-facing route.
"""
from __future__ import annotations

import os
import socket
import struct
import sys

from .model_peer_host import HostModelObserver, HostProfile, LocalHostProbe, _absolute, _small_file
from .model_peer_witness import MAX_DOCUMENT, WitnessUnavailable, canonical, decode, require, valid_binding

SCHEMA = "sovite.operator-peer-host-read/v1"
CONFIG_SCHEMA = "sovite.operator-peer-host-helper/v1"


def _uid(peer):
    require(peer.family == socket.AF_UNIX)
    credentials = peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _, uid, _ = struct.unpack("3i", credentials)
    return uid


def _read_exact(peer, count):
    result = bytearray()
    while len(result) < count:
        part = peer.recv(count - len(result))
        require(bool(part))
        result.extend(part)
    return bytes(result)


def _receive(peer):
    count = struct.unpack("!I", _read_exact(peer, 4))[0]
    require(0 < count <= MAX_DOCUMENT)
    return decode(_read_exact(peer, count))


def _send(peer, data):
    raw = canonical(data)
    require(0 < len(raw) <= MAX_DOCUMENT)
    peer.sendall(struct.pack("!I", len(raw)) + raw)


class UnixHostObserver:
    """The TLS owner only needs permission to this enrolled local socket."""
    def __init__(self, path: str, expected_uid: int):
        self.path = _absolute(path)
        require(type(expected_uid) is int and 0 <= expected_uid <= 2**31 - 1)
        self.expected_uid = expected_uid

    def observe(self, binding):
        try:
            request = {"schema_version": SCHEMA, "binding": valid_binding(binding)}
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
                peer.settimeout(115)
                peer.connect(self.path)
                require(_uid(peer) == self.expected_uid)
                _send(peer, request)
                response = _receive(peer)
                require(set(response) == {"schema_version", "observation"} and response["schema_version"] == SCHEMA)
                return response["observation"]
        except Exception:
            raise WitnessUnavailable("operator peer host observation unavailable") from None


def serve_connection(peer, observer: HostModelObserver, allowed_uid: int):
    """Read one bounded request from the independently enrolled local UID."""
    with peer:
        peer.settimeout(3)
        try:
            require(_uid(peer) == allowed_uid)
            request = _receive(peer)
            require(set(request) == {"schema_version", "binding"} and request["schema_version"] == SCHEMA)
            observation = observer.observe(valid_binding(request["binding"]))
            _send(peer, {"schema_version": SCHEMA, "observation": observation})
        except Exception:
            # No exception, process state or credential is disclosed across
            # this privilege boundary, including partial runtime observations.
            try:
                _send(peer, {"schema_version": SCHEMA, "code": "host_observation_unavailable"})
            except Exception:
                pass


def main():
    """Run only with an operator-owned fixed profile and inherited listener."""
    try:
        require(len(sys.argv) == 2 and int(os.environ.get("LISTEN_PID", "0")) == os.getpid()
                and os.environ.get("LISTEN_FDS") == "1")
        config = decode(_small_file(sys.argv[1], MAX_DOCUMENT))
        require(set(config) == {"schema_version", "profile", "allowed_uid", "docker", "systemctl"}
                and config["schema_version"] == CONFIG_SCHEMA and type(config["profile"]) is dict)
        uid = config["allowed_uid"]
        require(type(uid) is int and 0 <= uid <= 2**31 - 1)
        observer = HostModelObserver(HostProfile(**config["profile"]), LocalHostProbe(docker=config["docker"], systemctl=config["systemctl"]))
        with socket.socket(fileno=3) as listener:
            require(listener.family == socket.AF_UNIX and listener.type == socket.SOCK_STREAM
                    and listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 1)
            while True:
                peer, _ = listener.accept()
                serve_connection(peer, observer, uid)
    except (OSError, ValueError, TypeError, KeyError):
        raise SystemExit("operator peer host helper configuration unavailable") from None


if __name__ == "__main__":
    main()
