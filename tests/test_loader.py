import pytest
import yaml

from gha_lint.rules import get_triggers
from gha_lint.yamlmarks import MDict, MList, MStr, load, locate


def test_on_key_stays_a_string():
    doc = load("on: push\njobs: {}\n")
    assert "on" in doc and True not in doc
    assert get_triggers(doc) == {"push"}


def test_quoted_on_key_and_list_triggers():
    doc = load('"on": [push, pull_request]\njobs: {}\n')
    assert get_triggers(doc) == {"push", "pull_request"}


def test_marks_are_one_based():
    doc = load("a: 1\nb:\n  c: hello\n  d: [x, y]\n")
    assert isinstance(doc, MDict) and doc.keypos["b"] == (2, 1)
    c = doc["b"]["c"]
    assert isinstance(c, MStr) and (c.line, c.col) == (3, 6)
    assert isinstance(doc["b"]["d"], MList)
    assert doc["a"] == 1


def test_locate_in_block_scalar():
    text = "run: |\n  echo one\n  echo ${{ x }}\n"
    run = load(text)["run"]
    assert locate(run, run.index("${{")) == (3, 8)


def test_locate_in_folded_scalar():
    text = "run: >\n  echo\n  \"${{ github.event.issue.title }}\"\n"
    run = load(text)["run"]
    assert locate(run, run.index("${{"))[0] == 3


def test_anchors_and_merge_keys():
    doc = load("base: &b {x: 1}\nother:\n  <<: *b\n  y: 2\n")
    assert doc["other"] == {"x": 1, "y": 2}


def test_unsafe_tags_rejected():
    with pytest.raises(yaml.YAMLError):
        load("x: !!python/object/apply:os.system ['echo hi']\n")


def test_empty_document():
    assert load("") is None
