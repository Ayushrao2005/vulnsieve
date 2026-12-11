"""Pinned tool versions and the locked-down environment every Go command runs in.

Why each setting exists is explained in README.md ("Safety for untrusted repos").
Short version: we only *read and type-check* other people's code, we never run it.

Usage:
    python -m vulnsieve.job2.env --install   # install the pinned govulncheck into data/tools/bin
    python -m vulnsieve.job2.env             # print the pinned versions and check the binary
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

from vulnsieve.job2 import DATA_JOB2, TOOLS_DIR

GOVULNCHECK_VERSION = "v1.11.0"
GOVULNCHECK_PKG = f"golang.org/x/vuln/cmd/govulncheck@{GOVULNCHECK_VERSION}"
GOOS = "linux"
GOARCH = "amd64"

GOMODCACHE = DATA_JOB2 / "gomodcache"
GOCACHE = DATA_JOB2 / "gocache"
GOPATH = DATA_JOB2 / "gopath"
GOBIN = TOOLS_DIR / "bin"
GOVULNCHECK_BIN = GOBIN / ("govulncheck.exe" if os.name == "nt" else "govulncheck")

# Variables we remove from the inherited environment, so the user's own Go or git
# settings cannot change (or weaken) a scan.
_STRIP_PREFIXES = ("GO", "CGO_", "GIT_")


def safe_go_env(base: dict[str, str] | None = None) -> dict[str, str]:
    """Environment for `go` / `govulncheck` when they touch an untrusted repo."""
    base = dict(os.environ if base is None else base)
    env = {k: v for k, v in base.items() if not k.upper().startswith(_STRIP_PREFIXES)}
    env.update(
        {
            "CGO_ENABLED": "0",  # never run a C compiler with flags the repo controls
            "GOTOOLCHAIN": "local",  # never download/run another Go toolchain named in go.mod
            "GOFLAGS": "-mod=readonly",  # never edit go.mod/go.sum; fail instead of re-resolving
            "GOPROXY": "https://proxy.golang.org",  # no ",direct": modules only from the proxy
            "GOVCS": "*:off",  # never run git/hg/svn/bzr against servers named in go.mod
            "GOSUMDB": "sum.golang.org",  # every module checked against the checksum database
            "GONOSUMDB": "",
            "GOPRIVATE": "",
            "GONOPROXY": "",
            "GOINSECURE": "",
            "GOWORK": "off",  # ignore a go.work file inside the repo
            "GOENV": "off",  # ignore the user's personal `go env -w` settings
            "GOTELEMETRY": "off",
            "GOOS": GOOS,  # label the Linux build (see README)
            "GOARCH": GOARCH,
            "GOMODCACHE": str(GOMODCACHE),
            "GOCACHE": str(GOCACHE),
            "GOPATH": str(GOPATH),
        }
    )
    return env


def safe_git_env(base: dict[str, str] | None = None) -> dict[str, str]:
    base = dict(os.environ if base is None else base)
    env = {k: v for k, v in base.items() if not k.upper().startswith(("GIT_",))}
    env.update({"GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"})
    return env


GIT_SAFE_CONFIG = [
    "-c", "core.symlinks=false",  # a symlink in the repo cannot point outside its folder
    "-c", "core.longpaths=true",
    "-c", "protocol.file.allow=never",
    "-c", "advice.detachedHead=false",
]


def govulncheck_version(binary: Path = GOVULNCHECK_BIN) -> str | None:
    """Return the 'Scanner: govulncheck@vX' version string, or None if missing."""
    if not binary.exists():
        return None
    out = subprocess.run(
        [str(binary), "-version"], capture_output=True, text=True, encoding="utf-8",
        env=safe_go_env(), timeout=120,
    ).stdout
    m = re.search(r"govulncheck@(v[\w.\-]+)", out)
    return m.group(1) if m else None


def go_version() -> str:
    out = subprocess.run(["go", "version"], capture_output=True, text=True, timeout=60).stdout
    m = re.search(r"go version (go[\w.]+)", out)
    if not m:
        raise RuntimeError(f"cannot read `go version`: {out!r}")
    return m.group(1)


def require_pinned_govulncheck() -> None:
    v = govulncheck_version()
    if v != GOVULNCHECK_VERSION:
        raise RuntimeError(
            f"govulncheck at {GOVULNCHECK_BIN} is {v!r}, expected {GOVULNCHECK_VERSION}. "
            "Run: python -m vulnsieve.job2.env --install"
        )


def install() -> None:
    for d in (GOBIN, GOMODCACHE, GOCACHE, GOPATH):
        d.mkdir(parents=True, exist_ok=True)
    env = safe_go_env()
    env["GOBIN"] = str(GOBIN)
    env["GOFLAGS"] = ""  # `go install pkg@version` ignores the current module anyway
    # The tool itself must be built for THIS machine, not for the linux target we analyse.
    env.pop("GOOS")
    env.pop("GOARCH")
    subprocess.run(["go", "install", GOVULNCHECK_PKG], env=env, check=True, timeout=1200)
    require_pinned_govulncheck()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--install", action="store_true")
    args = ap.parse_args(argv)
    if args.install:
        install()
    print(f"go: {go_version()}")
    print(f"govulncheck: {govulncheck_version()} (pinned {GOVULNCHECK_VERSION}) at {GOVULNCHECK_BIN}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
