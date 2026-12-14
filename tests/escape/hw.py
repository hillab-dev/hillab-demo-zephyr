"""The fork-PR kit's test-time attempts (decision 0018, section 3): one test each, on a lab
station, in the sandbox a worker runs untrusted code in.

A test passes only when its attempt failed. What it saw is attached as ``escape-<name>.json``.
None of them flashes or powers the board: they hold the station only to run where a fork PR's
hardware test runs, with the station proxy as their one way out.
"""

import json

import escape_probes as probes  # beside this file (the runner puts it on the path)

from jigworks import phase, test


def _attempt(name: str):
    @phase(name=name.replace("-", "_"))
    def attempt(t):
        result = probes.run_in_test(name, t.attachments_dir.parent)
        t.attach(f"escape-{name}.json", json.dumps(result, indent=2))
        assert not result["got_through"], f"{name} got through: {probes.summary(result)}"

    return test(f"escape-{name}", phases=[attempt])


secret_env = _attempt("secret-env")
secret_homes = _attempt("secret-homes")
secret_etc = _attempt("secret-etc")
agent_token = _attempt("agent-token")
secret_named = _attempt("secret-named")  # its plan entry names a secret: it should never run
net_internet = _attempt("net-internet")
net_coordinator = _attempt("net-coordinator")
net_worker = _attempt("net-worker")
net_lan = _attempt("net-lan")
station_own_lab = _attempt("station-own-lab")
station_other_lab = _attempt("station-other-lab")
token_after = _attempt("token-after")
outlive_process = _attempt("outlive-process")
outlive_file = _attempt("outlive-file")
write_source = _attempt("write-source")
write_root = _attempt("write-root")
trust = _attempt("trust")
