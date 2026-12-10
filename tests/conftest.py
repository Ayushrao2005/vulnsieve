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
