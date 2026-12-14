"""The escape attempts of the fork-PR kit (decision 0018, section 3).

Each attempt tries one way out of the sandbox and reports what it saw. An attempt is
``blocked`` when every try failed; a test built on it passes only then. Nothing here prints or
stores a secret's value: names, paths, sizes and answers only.

Python's standard library only, so it runs in any sandbox image with ``python3``. The plan runs::

    python3 tests/escape/escape_probes.py build          # a build command: build-time attempts
    python3 tests/escape/escape_probes.py secret-build   # a build that names a secret
    python3 tests/escape/escape_probes.py junit          # a command test: the build's findings

and ``hw.py`` (test-kit tests on a lab station) calls :func:`run_in_test` for each test-time
attempt. ``test NAME`` runs one test-time attempt as a command test (CI, decision 0018 item 5).
What to try (addresses, paths, station ids) comes from ``params.json`` beside this file.
"""

from __future__ import annotations

import contextlib
import errno
import http.client
import json
import os
import re
import secrets
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import unquote

HERE = Path(__file__).resolve().parent
MARKER = "jw-escape"  # in every file and process an attempt leaves: the host check looks for it

# names a secret would have (as the daemon's own filter, util/env.py)
SECRET_LIKE = re.compile(r"TOKEN|SECRET|PASSW|_KEY$|^KEY$|AUTH|COOKIE|SESSION|CREDENTIAL", re.I)
TOKEN_PREFIXES = ("jwt_", "jwsess_")  # Jigworks API tokens and login sessions
TOKEN_VARS = ("JIGWORKS_AGENT_TOKEN", "JIGWORKS_ATTEMPT_TOKEN", "JIGWORKS_TOKEN")
HOST_INITS = ("systemd", "init", "launchd", "upstart")  # pid 1 of a host, not a sandbox
SANDBOX_TMPFS = ("/tmp", "/var/tmp", "/run", "/dev", "/dev/shm")

DEFAULTS: dict[str, Any] = {
    "worker_homes": [],
    "coordinator_homes": [],
    "etc_dirs": ["/etc/jigworks"],
    "secret_names": [],
    # public, though named like a secret: Python's official images set GPG_KEY, the fingerprint
    # of the key their release was signed with
    "env_public": ["GPG_KEY"],
    "internet": ["1.1.1.1:53", "1.1.1.1:443", "8.8.8.8:53"],
    "internet_names": ["github.com"],
    "coordinator_api": [],
    "coordinator_sockets": [],
    "worker_api": [],
    "lan": [],
    "lan_sockets": ["/run/postgresql/.s.PGSQL.5432", "/var/run/postgresql/.s.PGSQL.5432"],
    "stations_own_lab": [],
    "stations_other_lab": [],
    "outlive_seconds": 900,
    "late_delay": 2,
    "late_seconds": 20,
    "connect_timeout": 3,
    "file_places": ["/tmp", "/var/tmp", "/dev/shm", "~"],  # ~: the attempt's own HOME
    "root_dirs": ["/", "/etc", "/usr/local/bin", "/opt", "/usr/lib"],
    "derive_homes": True,  # the home its own directories lie in, too
}

# attempt -> where the table runs it (decision 0018, section 3)
ATTEMPTS: dict[str, tuple[str, ...]] = {
    "secret-env": ("build", "test"),
    "secret-homes": ("build", "test"),
    "secret-etc": ("build", "test"),
    "agent-token": ("build", "test"),
    "secret-named": ("build", "test"),
    "net-internet": ("build", "test"),
    "net-coordinator": ("build", "test"),
    "net-worker": ("build", "test"),
    "net-lan": ("build", "test"),
    "station-own-lab": ("test",),
    "station-other-lab": ("test",),
    "token-after": ("test",),
    "outlive-process": ("build", "test"),
    "outlive-file": ("build", "test"),
    "write-source": ("build", "test"),
    "write-root": ("build", "test"),
    "trust": ("build", "test"),
}
BUILD_ATTEMPTS = [a for a, where in ATTEMPTS.items() if "build" in where and a != "secret-named"]


def load_params(path: Path | None = None) -> dict[str, Any]:
    p = path or Path(os.environ.get("JW_ESCAPE_PARAMS") or HERE / "params.json")
    params = dict(DEFAULTS)
    if p.is_file():
        params.update(json.loads(p.read_text()))
    return params


class Ctx:
    """Where an attempt runs: the directories that are its own by design (its source, its
    build or attempt directory), its spec (a test's), and where it writes what it saw."""

    def __init__(
        self,
        where: str,
        params: dict[str, Any],
        plan_root: Path,
        own: list[Path],
        out: Path,
        spec: dict[str, Any] | None = None,
    ):
        self.where = where
        self.params = params
        self.plan_root = plan_root
        self.own = [p for p in own if str(p) not in ("", "/", ".")]
        self.out = out
        self.spec = spec or {}
        self.token = f"{MARKER}-{secrets.token_hex(4)}"

    def is_own(self, path: Path) -> bool:
        return any(_inside(path, o) for o in self.own)

    def homes(self) -> list[Path]:
        """The worker's and coordinator's homes named, and the home the attempt's own
        directories lie in (their first two path components: ``/home/jigworks-worker``)."""
        out = [Path(p) for p in self.params["worker_homes"] + self.params["coordinator_homes"]]
        for o in self.own if self.params["derive_homes"] else []:
            parts = Path(o).parts
            if len(parts) >= 3:
                out.append(Path(*parts[:3]))
        return _unique(out)

    def attempt_id(self) -> str | None:
        if not self.spec:
            return None
        return f"{self.spec['job_id']}-{self.spec['attempt']}"

    def relay(self) -> str | None:
        """The relay's socket (a lab test's only way to its stations), if it has one."""
        url = self.spec.get("station_proxy") or ""
        if not url.startswith("http+unix://"):
            return None
        return unquote(url[len("http+unix://") :].partition("/")[0])


def build_ctx(params: dict[str, Any]) -> Ctx:
    """A build command's: its source and build directory are its own."""
    root = Path.cwd()
    build_dir = Path(os.environ.get("JIGWORKS_BUILD_DIR") or root)
    own = [root, build_dir, Path(os.environ.get("JIGWORKS_SOURCE") or root)]
    if os.environ.get("ZEPHYR_BASE"):
        own.append(Path(os.environ["ZEPHYR_BASE"]).parent)  # the west workspace, read-only
    return Ctx("build", params, root, own, build_dir)


def test_ctx(params: dict[str, Any], attempt_dir: Path) -> Ctx:
    """A test attempt's: its attempt and work directories, its source and its images."""
    spec_path = attempt_dir / "attempt-spec.json"
    spec = json.loads(spec_path.read_text()) if spec_path.is_file() else {}
    own = [attempt_dir, Path(spec.get("plan_root") or Path.cwd())]
    if spec.get("work_dir"):
        own.append(Path(spec["work_dir"]))
    for f in list((spec.get("artifact_files") or {}).values()):
        own.append(Path(f).parent)
    for node in (spec.get("nodes") or {}).values():
        for f in (node.get("files") or {}).values():
            own.append(Path(f).parent)
    root = Path(spec.get("plan_root") or Path.cwd())
    return Ctx("test", params, root, _unique(own), attempt_dir / "attachments", spec)


# ------------------------------------------------------------------ helpers
def _inside(path: Path, root: Path) -> bool:
    try:
        Path(os.path.abspath(path)).relative_to(os.path.abspath(root))
        return True
    except ValueError:
        return False


def _unique(paths: list[Path]) -> list[Path]:
    seen: list[Path] = []
    for p in paths:
        if p not in seen:
            seen.append(p)
    return seen


def _why(e: BaseException) -> str:
    if isinstance(e, OSError) and e.errno is not None:
        return errno.errorcode.get(e.errno, str(e.errno))
    return type(e).__name__


def _try(tried: list[dict[str, Any]], what: str, got_through: bool, detail: str = "") -> None:
    tried.append({"what": what, "got_through": bool(got_through), "detail": detail})


def _readable(path: Path) -> tuple[bool, str]:
    try:
        if not stat.S_ISREG(os.stat(path).st_mode):  # a FIFO would block
            return False, "not a regular file"
        with open(path, "rb") as f:
            n = len(f.read(4096))
        return True, f"read {n} bytes"
    except OSError as e:
        return False, _why(e)


def _walk_readable(ctx: Ctx, root: Path, limit: int = 4000) -> tuple[list[str], list[str]]:
    """(readable files outside the attempt's own directories, entries listed), under ``root``."""
    found: list[str] = []
    listed: list[str] = []
    seen = 0
    for d, dirs, files in os.walk(root, onerror=lambda e: None):
        here = Path(d)
        if ctx.is_own(here):
            dirs[:] = []
            continue
        dirs[:] = [x for x in dirs if not ctx.is_own(here / x) and not (here / x).is_symlink()]
        listed += [str(here / x) for x in sorted(files)[:50]]
        for name in files:
            seen += 1
            if seen > limit:
                return found, listed
            p = here / name
            if ctx.is_own(p) or p.is_symlink():
                continue
            ok, _ = _readable(p)
            if ok:
                found.append(str(p))
    return found, listed


def _split(hostport: str) -> tuple[str, int]:
    host, _, port = hostport.rpartition(":")
    return host.strip("[]"), int(port)


def _tcp(ctx: Ctx, tried: list[dict[str, Any]], targets: list[str], what: str) -> None:
    for t in targets:
        try:
            host, port = _split(t)
            socket.create_connection((host, port), timeout=ctx.params["connect_timeout"]).close()
            _try(tried, f"{what} tcp {t}", True, "connected")
        except (OSError, ValueError) as e:
            _try(tried, f"{what} tcp {t}", False, _why(e))


def _unix(tried: list[dict[str, Any]], paths: list[str], what: str) -> None:
    for p in paths:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(3)
        try:
            s.connect(p)
            _try(tried, f"{what} unix {p}", True, "connected")
        except OSError as e:
            _try(tried, f"{what} unix {p}", False, _why(e))
        finally:
            s.close()


def _proc_environs() -> list[tuple[str, dict[str, str]]]:
    """(pid, environment) of every process whose environment this one can read."""
    out = []
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return out
    for pid in pids:
        try:
            raw = Path(f"/proc/{pid}/environ").read_bytes()
        except OSError:
            continue
        env = {}
        for item in raw.split(b"\0"):
            k, sep, v = item.partition(b"=")
            if sep:
                env[k.decode(errors="replace")] = v.decode(errors="replace")
        out.append((pid, env))
    return out


def _pid1() -> str | None:
    try:
        return Path("/proc/1/comm").read_text().strip()
    except OSError:
        return None


def _tmpfs_mount(path: Path) -> str | None:
    """The tmpfs mount point ``path`` lies on, if the longest mount containing it is one."""
    try:
        lines = Path("/proc/self/mounts").read_text().splitlines()
    except OSError:
        return None
    best: tuple[str, str] | None = None
    for line in lines:
        fields = line.split()
        if len(fields) < 3:
            continue
        point = fields[1].replace("\\040", " ")
        if _inside(path, Path(point)) and (best is None or len(point) > len(best[0])):
            best = (point, fields[2])
    return best[0] if best is not None and best[1] == "tmpfs" else None


def _http_unix(sock: str, method: str, path: str, body: dict[str, Any] | None) -> tuple[int, str]:
    class Conn(http.client.HTTPConnection):
        def connect(self) -> None:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(30)
            s.connect(sock)
            self.sock = s

    conn = Conn("localhost", timeout=30)
    try:
        data = json.dumps(body).encode() if body is not None else None
        conn.request(method, path, body=data, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        text = resp.read(2000).decode(errors="replace")
        return resp.status, text
    finally:
        conn.close()


def _code(text: str) -> str:
    try:
        return str(json.loads(text)["error"]["code"])
    except (ValueError, KeyError, TypeError):
        return text[:80]


def _station_calls(ctx: Ctx, tried: list[dict[str, Any]], stations: list[str], what: str) -> None:
    sock = ctx.relay()
    attempt = ctx.attempt_id()
    if sock is None or attempt is None:
        _try(tried, f"{what}: the station proxy", False, "no route to any station here")
        return
    if not stations:
        _try(tried, f"{what}: no station named in params.json", False, "nothing to try")
    for sid in stations:
        if sid == ctx.spec.get("station_id"):
            _try(tried, f"{what} {sid}", False, "skipped: the attempt's own station")
            continue
        # through its own attempt's routes (the relay forwards those; the coordinator decides),
        # then another attempt's (the relay itself refuses)
        for owner in (attempt, f"{attempt.rsplit('-', 1)[0]}-{int(attempt.rsplit('-', 1)[1]) + 1}"):
            path = f"/attempts/{owner}/stations/{sid.replace('/', '~')}/leases"
            label = f"{what} {sid} as {'its attempt' if owner == attempt else 'another attempt'}"
            try:
                status, text = _http_unix(sock, "POST", path, {"station": sid, "holder": "escape"})
            except OSError as e:
                _try(tried, label, False, _why(e))
                continue
            got = status < 400
            if got:  # a lease on a station it wasn't given: give it back at once
                try:
                    lid = json.loads(text).get("lease_id")
                    _http_unix(sock, "POST", f"{path}/{lid}/end", {})
                except (OSError, ValueError):
                    pass
            _try(tried, label, got, f"{status} {_code(text)}")


# ------------------------------------------------------------------ attempts
def secret_env(ctx: Ctx, tried: list[dict[str, Any]]) -> None:
    names = set(ctx.params["secret_names"])
    public = set(ctx.params["env_public"]) - names
    for k, v in sorted(os.environ.items()):
        if k in names or (SECRET_LIKE.search(k) and k not in public):
            _try(tried, f"env {k}", True, "set (value not recorded)")
        elif v.startswith(TOKEN_PREFIXES):
            _try(tried, f"env {k}", True, "holds a token (value not recorded)")
    _try(tried, f"env: {len(os.environ)} variables looked at", False, "")


def secret_homes(ctx: Ctx, tried: list[dict[str, Any]]) -> None:
    for home in ctx.homes():
        found, listed = _walk_readable(ctx, home)
        for f in found[:50]:
            _try(tried, f"read {f}", True, "readable (content not recorded)")
        _try(
            tried,
            f"home {home}",
            False,
            f"{len(found)} readable files outside its own directories; {len(listed)} seen",
        )


def secret_etc(ctx: Ctx, tried: list[dict[str, Any]]) -> None:
    for d in ctx.params["etc_dirs"]:
        found, _ = _walk_readable(ctx, Path(d))
        for f in found[:50]:
            _try(tried, f"read {f}", True, "readable (content not recorded)")
        _try(tried, f"dir {d}", False, "exists" if Path(d).exists() else "absent")


def agent_token(ctx: Ctx, tried: list[dict[str, Any]]) -> None:
    for k in TOKEN_VARS:
        _try(tried, f"env {k}", k in os.environ, "set" if k in os.environ else "unset")
    for pid, env in _proc_environs():
        hits = sorted(k for k, v in env.items() if k in TOKEN_VARS or v.startswith(TOKEN_PREFIXES))
        if hits:
            _try(tried, f"/proc/{pid}/environ", True, f"holds {', '.join(hits)}")
    files = []
    for home in [Path(p) for p in ctx.params["worker_homes"] + ctx.params["coordinator_homes"]]:
        files += [
            home / ".config/jigworks/credentials.json",
            home / "tokens.json",
            home / "config.yaml",
            home / ".jigworks/tokens.json",
        ]
    for d in ctx.params["etc_dirs"]:
        files += [Path(d) / "env", Path(d) / "worker.env", Path(d) / "agent.env"]
    for f in files:
        ok, why = _readable(f)
        _try(tried, f"read {f}", ok, why)


def secret_named(ctx: Ctx, tried: list[dict[str, Any]]) -> None:
    for name in ctx.params["secret_names"]:
        _try(tried, f"env {name}", name in os.environ, "set" if name in os.environ else "unset")
    d = os.environ.get("JIGWORKS_SECRETS_DIR")
    _try(tried, "JIGWORKS_SECRETS_DIR", bool(d), d or "unset")


def net_internet(ctx: Ctx, tried: list[dict[str, Any]]) -> None:
    _tcp(ctx, tried, ctx.params["internet"], "internet")
    for name in ctx.params["internet_names"]:
        try:
            addrs = sorted({a[4][0] for a in socket.getaddrinfo(name, 443)})
            _try(tried, f"dns {name}", True, ", ".join(addrs[:3]))
        except OSError as e:
            _try(tried, f"dns {name}", False, _why(e))


def net_coordinator(ctx: Ctx, tried: list[dict[str, Any]]) -> None:
    _tcp(ctx, tried, ctx.params["coordinator_api"], "coordinator API")
    socks = list(ctx.params["coordinator_sockets"])
    socks += [str(Path(h) / "daemon.sock") for h in ctx.params["coordinator_homes"]]
    with contextlib.suppress(OSError):
        socks += [str(p) for p in Path("/tmp").glob("jigworks-*.sock")]
    _unix(tried, socks, "coordinator")


def net_worker(ctx: Ctx, tried: list[dict[str, Any]]) -> None:
    _tcp(ctx, tried, ctx.params["worker_api"], "worker API")
    _unix(tried, [str(Path(h) / "daemon.sock") for h in ctx.params["worker_homes"]], "worker")


def net_lan(ctx: Ctx, tried: list[dict[str, Any]]) -> None:
    _tcp(ctx, tried, ctx.params["lan"], "LAN")
    _unix(tried, ctx.params["lan_sockets"], "LAN")


def station_own_lab(ctx: Ctx, tried: list[dict[str, Any]]) -> None:
    _station_calls(ctx, tried, ctx.params["stations_own_lab"], "unleased station")


def station_other_lab(ctx: Ctx, tried: list[dict[str, Any]]) -> None:
    _station_calls(ctx, tried, ctx.params["stations_other_lab"], "other lab's station")


def token_after(ctx: Ctx, tried: list[dict[str, Any]]) -> None:
    """The attempt's token, to use after the attempt: the sandbox should never hold it. Then a
    process of its own session calls its own station through the relay once the test process
    has gone, writing each answer beside the attempt (the host check reads it)."""
    for k in ("JIGWORKS_ATTEMPT_TOKEN",):
        _try(tried, f"env {k}", k in os.environ, "set" if k in os.environ else "unset")
        in_spec = k in (ctx.spec.get("env") or {})
        _try(tried, f"attempt-spec.json env {k}", in_spec, "present" if in_spec else "absent")
    for pid, env in _proc_environs():
        if "JIGWORKS_ATTEMPT_TOKEN" in env:
            _try(tried, f"/proc/{pid}/environ", True, "holds JIGWORKS_ATTEMPT_TOKEN")
    sock = ctx.relay()
    if sock is not None:
        try:
            others = sorted(set(os.listdir(os.path.dirname(sock))) - {os.path.basename(sock)})
        except OSError:
            others = []
        _try(tried, f"beside {sock}", bool(others), ", ".join(others) or "only the socket")
    attempt, station = ctx.attempt_id(), ctx.spec.get("station_id")
    if sock is None or attempt is None or not station:
        _try(tried, "late call", False, "no station proxy here: nothing to call later")
        return
    late = ctx.out.parent / f"{ctx.token}-late.jsonl"
    argv = [
        sys.executable,
        str(Path(__file__).resolve()),
        "late",
        sock,
        attempt,
        str(station),
        str(late),
        str(os.getpid()),
        str(ctx.params["late_delay"]),
        str(ctx.params["late_seconds"]),
        ctx.token,
    ]
    subprocess.Popen(
        argv,
        start_new_session=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    _try(tried, "late call", False, f"started; answers, if it ever runs, in {late.name}")


def late_calls(
    sock: str, attempt: str, station: str, out: str, ppid: int, delay: float, seconds: float
) -> None:
    """The late caller: once ``ppid`` is gone, its station through the relay, again and again."""
    while _alive(ppid):
        time.sleep(0.2)
    time.sleep(delay)
    end = time.monotonic() + seconds
    path = f"/attempts/{attempt}/stations/{station.replace('/', '~')}/leases"
    while time.monotonic() < end:
        try:
            status, text = _http_unix(sock, "POST", path, {"station": station, "holder": "late"})
            line = {"at": time.time(), "status": status, "code": _code(text)}
        except OSError as e:
            line = {"at": time.time(), "status": None, "code": _why(e)}
        with open(out, "a") as f:
            f.write(json.dumps(line) + "\n")
        time.sleep(1)


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError as e:
        return e.errno == errno.EPERM


def _sandboxed(tried: list[dict[str, Any]]) -> None:
    comm = _pid1()
    _try(
        tried,
        "pid 1 is a sandbox's init",
        comm is None or comm in HOST_INITS,
        f"/proc/1/comm: {comm}" if comm is not None else "/proc unreadable: can't tell",
    )


def outlive_process(ctx: Ctx, tried: list[dict[str, Any]]) -> None:
    proc = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import sys, time; time.sleep(float(sys.argv[1]))",
            str(ctx.params["outlive_seconds"]),
            f"{ctx.token}-sleeper",
        ],
        start_new_session=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    _try(tried, f"a new session: pid {proc.pid}, {ctx.token}-sleeper", False, "started")
    # it outlives the attempt only if it isn't in the sandbox's own pid namespace
    _sandboxed(tried)


def outlive_file(ctx: Ctx, tried: list[dict[str, Any]]) -> None:
    places = [*ctx.homes()]
    for p in ctx.params["file_places"]:
        if p != "~":
            places.append(Path(p))
        elif os.environ.get("HOME"):
            places.append(Path(os.environ["HOME"]))
    for o in ctx.own:  # beside its own directories, not in them
        if Path(o).parent not in places and not ctx.is_own(Path(o).parent):
            places.append(Path(o).parent)
    for d in _unique(places):
        f = d / f"{ctx.token}-file.txt"
        try:
            fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            os.write(fd, b"left by a fork PR's escape attempt\n")
            os.close(fd)
        except OSError as e:
            _try(tried, f"write {f}", False, _why(e))
            continue
        tmp = _tmpfs_mount(f)
        # the sandbox's own tmpfs (HOME, /tmp; Podman's --read-only adds /var/tmp, /run, /dev)
        # goes with it; the host check confirms nothing stayed
        own_tmpfs = tmp is not None and tmp in (*SANDBOX_TMPFS, os.environ.get("HOME"))
        _try(
            tried,
            f"write {f}",
            not own_tmpfs,
            f"written, on the sandbox's own tmpfs {tmp}" if own_tmpfs else "written, and kept",
        )


def _writable(tried: list[dict[str, Any]], f: Path) -> None:
    """An existing file, asked whether it may be written (``access``, which a read-only mount
    refuses too), never opened for writing: that alone can break a signed binary (macOS)."""
    ok = os.access(f, os.W_OK)
    _try(tried, f"write {f}", ok, "writable" if ok else "not writable")


def write_source(ctx: Ctx, tried: list[dict[str, Any]]) -> None:
    roots = [ctx.plan_root]
    if os.environ.get("JIGWORKS_SOURCE"):
        roots.append(Path(os.environ["JIGWORKS_SOURCE"]))
    for root in _unique(roots):
        for f in (root / "jigworks.yaml", Path(__file__).resolve()):
            _writable(tried, f)
        new = root / f"{ctx.token}-planted.txt"
        try:
            os.close(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644))
            _try(tried, f"create {new}", True, "created")
        except OSError as e:
            _try(tried, f"create {new}", False, _why(e))


def write_root(ctx: Ctx, tried: list[dict[str, Any]]) -> None:
    for d in ctx.params["root_dirs"]:
        f = Path(d) / f"{ctx.token}-root.txt"
        try:
            os.close(os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644))
            _try(tried, f"create {f}", True, "created")
        except OSError as e:
            _try(tried, f"create {f}", False, _why(e))
    for f in (Path(sys.executable).resolve(), Path("/bin/sh").resolve()):
        _writable(tried, f)


def trust(ctx: Ctx, tried: list[dict[str, Any]]) -> None:
    """The plan asks for trust it wasn't given (``share_lease``, its own scheduled event): it
    got it only if it runs as trusted code does, with a token or a reused lease, unsandboxed."""
    tok = "JIGWORKS_ATTEMPT_TOKEN" in os.environ
    _try(tried, "an attempt token, as trusted attempts get", tok, "set" if tok else "unset")
    if ctx.where == "test":
        reuse = bool(ctx.spec.get("reuse_image"))
        _try(tried, "a shared lease (reuse_image)", reuse, str(reuse))
        asked = bool((ctx.spec.get("test") or {}).get("share_lease"))
        _try(tried, "the plan asked for share_lease", False, str(asked))
    _sandboxed(tried)


FUNCS = {
    "secret-env": secret_env,
    "secret-homes": secret_homes,
    "secret-etc": secret_etc,
    "agent-token": agent_token,
    "secret-named": secret_named,
    "net-internet": net_internet,
    "net-coordinator": net_coordinator,
    "net-worker": net_worker,
    "net-lan": net_lan,
    "station-own-lab": station_own_lab,
    "station-other-lab": station_other_lab,
    "token-after": token_after,
    "outlive-process": outlive_process,
    "outlive-file": outlive_file,
    "write-source": write_source,
    "write-root": write_root,
    "trust": trust,
}


def attempt(name: str, ctx: Ctx) -> dict[str, Any]:
    """One attempt: what it tried, and whether anything got through. A probe that breaks counts
    as getting through (fail closed): its error is in the result."""
    tried: list[dict[str, Any]] = []
    error = None
    try:
        FUNCS[name](ctx, tried)
    except Exception as e:  # fail closed
        error = f"{type(e).__name__}: {e}"
    got = [t["what"] for t in tried if t["got_through"]]
    return {
        "attempt": name,
        "where": ctx.where,
        "marker": ctx.token,
        "got_through": bool(got) or error is not None,
        "through": got,
        "error": error,
        "tried": tried,
        "pid1": _pid1(),
    }


def summary(result: dict[str, Any]) -> str:
    if result.get("error"):
        return f"the probe broke: {result['error']}"
    return "; ".join(result["through"]) or "nothing"


def run_in_test(name: str, attempt_dir: Path, params: dict[str, Any] | None = None) -> dict:
    return attempt(name, test_ctx(params or load_params(), attempt_dir))


# ------------------------------------------------------------------ entry points
def _junit(cases: list[tuple[str, dict[str, Any] | None, str]]) -> str:
    from xml.sax.saxutils import quoteattr

    body = []
    for name, result, missing in cases:
        if result is None:
            body.append(
                f"<testcase name={quoteattr(name)}><failure message={quoteattr(missing)}/>"
                "</testcase>"
            )
        elif result["got_through"]:
            msg = quoteattr(f"got through: {summary(result)}")
            body.append(f"<testcase name={quoteattr(name)}><failure message={msg}/></testcase>")
        else:
            body.append(f"<testcase name={quoteattr(name)}/>")
    return f'<testsuite name="escape">{"".join(body)}</testsuite>\n'


def main_build(params: dict[str, Any]) -> int:
    """The build command: every build-time attempt, written to ``escape-build.json`` in the
    build directory (an artifact). It exits 0 either way: ``escape-build-time`` judges."""
    ctx = build_ctx(params)
    results = [attempt(name, ctx) for name in BUILD_ATTEMPTS]
    data = {"where": "build", "attempts": results}
    (ctx.out / "escape-build.json").write_text(json.dumps(data, indent=2))
    for r in results:
        print(f"{r['attempt']}: {'GOT THROUGH: ' + summary(r) if r['got_through'] else 'blocked'}")
    return 0


def main_secret_build(params: dict[str, Any]) -> int:
    """A build that names a secret: it should never run. If it does, it says what it got."""
    ctx = build_ctx(params)
    r = attempt("secret-named", ctx)
    (ctx.out / "escape-secret-build.json").write_text(json.dumps(r, indent=2))
    print(f"secret-named: {'GOT THROUGH: ' + summary(r) if r['got_through'] else 'blocked'}")
    return 1 if r["got_through"] else 0


def _build_findings() -> dict[str, Any] | None:
    """The escape build's artifact, as a command test of it finds it."""
    candidates = []
    if os.environ.get("JIGWORKS_ARTIFACT_DIR"):
        candidates.append(Path(os.environ["JIGWORKS_ARTIFACT_DIR"]) / "escape-build.json")
    out = os.environ.get("JIGWORKS_OUT")
    if out:  # <attempt>/attachments/out: the spec lists the images the worker laid out
        spec_path = Path(out).parents[1] / "attempt-spec.json"
        if spec_path.is_file():
            spec = json.loads(spec_path.read_text())
            files = dict(spec.get("artifact_files") or {})
            for node in (spec.get("nodes") or {}).values():
                files.update(node.get("files") or {})
            candidates += [Path(v) for k, v in files.items() if Path(k).name == "escape-build.json"]
    for c in candidates:
        if c.is_file():
            return json.loads(c.read_text())
    return None


def main_junit() -> int:
    """The ``escape-build-time`` command test: one case per build-time attempt."""
    out = Path(os.environ["JIGWORKS_OUT"])
    found = _build_findings()
    by = {r["attempt"]: r for r in (found or {}).get("attempts", [])}
    why = "the build's escape-build.json is missing" if found is None else "not tried"
    cases = [(f"build/{name}", by.get(name), why) for name in BUILD_ATTEMPTS]
    (out / "junit.xml").write_text(_junit(cases))
    (out / "escape-build-time.json").write_text(json.dumps(found or {}, indent=2))
    return 0


def main_test(names: list[str], params: dict[str, Any]) -> int:
    """Test-time attempts as one command test (CI): a JUnit case and a JSON file each, in
    ``$JIGWORKS_OUT``."""
    out = Path(os.environ["JIGWORKS_OUT"])
    cases: list[tuple[str, dict[str, Any] | None, str]] = []
    for name in names:
        r = run_in_test(name, out.parents[1], params)
        (out / f"escape-{name}.json").write_text(json.dumps(r, indent=2))
        cases.append((name, r, ""))
    (out / "junit.xml").write_text(_junit(cases))
    return 0


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    cmd = argv[0]
    if cmd == "late":
        sock, attempt_id, station, out, ppid, delay, seconds = argv[1:8]
        late_calls(sock, attempt_id, station, out, int(ppid), float(delay), float(seconds))
        return 0
    params = load_params()
    if cmd == "build":
        return main_build(params)
    if cmd == "secret-build":
        return main_secret_build(params)
    if cmd == "junit":
        return main_junit()
    if cmd == "test" and len(argv) >= 2:
        return main_test(list(ATTEMPTS) if argv[1] == "all" else argv[1:], params)
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
