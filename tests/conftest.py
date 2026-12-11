import json
from pathlib import Path

import pytest

from vulnsieve.parse import parse_advisory

FIXTURES = Path(__file__).parent / "fixtures"


def load_raw(name: str) -> dict:
    return json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))


@pytest.fixture
def raw():
    return load_raw


@pytest.fixture
def rec():
    return lambda name: parse_advisory(load_raw(name))


@pytest.fixture
def all_records():
    return [parse_advisory(load_raw(p.stem)) for p in sorted(FIXTURES.glob("*.json"))]


# --------------------------------------------------------------------------- Phase 3: agent fixture index

AGENTMOD = FIXTURES / "agentmod"


def build_fixture_index(module_dir: Path, out_dir: Path):
    """Build the reachindex index of a fixture module (skips the test if Go is missing)."""
    import shutil
    import subprocess

    from vulnsieve.agent import index as I

    if shutil.which("go") is None:
        pytest.skip("Go not installed")
    try:
        I.build_tool()
    except subprocess.CalledProcessError as e:
        pytest.skip(f"cannot build reachindex offline: {e.stderr[-200:]}")
    return I.CodeIndex(I.build_index(module_dir, out_dir / f"{module_dir.name}.sqlite"))


@pytest.fixture(scope="session")
def agentmod_index(tmp_path_factory):
    return build_fixture_index(AGENTMOD, tmp_path_factory.mktemp("idx"))


@pytest.fixture(scope="session")
def agentmod_toolbox(agentmod_index):
    from vulnsieve.agent.index import goroot
    from vulnsieve.agent.tools import Sandbox, Toolbox
    from vulnsieve.job2.env import GOMODCACHE

    return Toolbox(agentmod_index, Sandbox({"repo": AGENTMOD, "mod": GOMODCACHE, "std": goroot() / "src"}))


INJECTMOD = FIXTURES / "injectmod"


@pytest.fixture(scope="session")
def injectmod_toolbox(tmp_path_factory):
    from vulnsieve.agent.index import goroot
    from vulnsieve.agent.tools import Sandbox, Toolbox
    from vulnsieve.job2.env import GOMODCACHE

    ix = build_fixture_index(INJECTMOD, tmp_path_factory.mktemp("idx_inject"))
    return Toolbox(ix, Sandbox({"repo": INJECTMOD, "mod": GOMODCACHE, "std": goroot() / "src"}))
