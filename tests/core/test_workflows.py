# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""core.workflows: the workflow file is parsed once per version, and stays the truth."""
from __future__ import annotations

import os

import pytest

from core import workflows
from core.config import Config


@pytest.fixture
def flows(tmp_path, monkeypatch):
    reads = []
    real = workflows.yaml.safe_load
    monkeypatch.setattr(workflows.yaml, "safe_load", lambda text: reads.append(1) or real(text))
    cfg = Config(root=tmp_path)
    path = tmp_path / "workflows" / "workflows.yaml"
    path.parent.mkdir()

    def write(text):
        path.write_text(text, encoding="utf-8")
        write.n += 1
        os.utime(path, ns=(write.n, write.n))            # two writes within one clock tick
    write.n = 0
    return cfg, path, write, reads


def test_the_file_is_read_once_until_it_changes(flows):
    cfg, path, write, reads = flows
    write("a: {steps: [red.x]}\n")
    for _ in range(5):
        assert workflows.steps_for(cfg, "a") == ["red.x"]
    assert len(reads) == 1
    write("a: {steps: [red.y]}\n")                       # same length
    assert workflows.steps_for(cfg, "a") == ["red.y"] and len(reads) == 2
    path.unlink()
    assert workflows.load_workflows(cfg) == {}


def test_a_caller_cannot_change_what_the_next_one_gets(flows):
    cfg, _path, write, _reads = flows
    write("a: {profile: deep, steps: [red.x]}\n")
    for _ in range(3):                                   # the first answer and the kept ones
        wfs = workflows.load_workflows(cfg)
        assert wfs == {"a": {"profile": "deep", "steps": ["red.x"]}}
        wfs["a"]["steps"].append("red.z")
        wfs["b"] = {}


def test_a_broken_file_is_not_remembered(flows, caplog):
    cfg, _path, write, _reads = flows
    write("a: {steps: [red.x]}\n")
    assert workflows.load_workflows(cfg)
    for text in ("a: [", "- just\n- a list\n"):
        write(text)
        caplog.clear()
        assert workflows.load_workflows(cfg) == {} == workflows.load_workflows(cfg)
        assert len(caplog.records) == 2                  # said each time it is asked for
    write("")
    assert workflows.load_workflows(cfg) == {}
    write("a: {steps: [red.x]}\n")
    assert workflows.steps_for(cfg, "a") == ["red.x"]
