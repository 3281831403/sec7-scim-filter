"""Public smoke tests for SCIM filter parsing and evaluation."""

from __future__ import annotations

import pytest

from scimfilter import dotted_get, evaluate, matches, parse_filter, parse_value_path, tokenize

USER = {
    "userName": "Ada",
    "active": True,
    "age": 36,
    "hired": "2021-05-01",
    "roles": ["Admin", "Auditor"],
    "nickName": "",
    "tags": [],
    "emails": [
        {"type": "work", "value": "ada@example.com"},
        {"type": "home", "value": "ada@home.example"},
    ],
}


def test_tokens_and_precedence_build_the_expected_tree():
    kinds = [kind for kind, _ in tokenize('userName eq "ada" and active eq true')]
    assert kinds == ["word", "word", "string", "word", "word", "word", "word"]

    tree = parse_filter('userName eq "ada" or age gt 30 and active eq true')
    assert tree["op"] == "or"
    assert tree["children"][0]["op"] == "eq"
    assert tree["children"][1]["op"] == "and"
    assert tree["children"][1]["children"][0]["attribute"] == "age"

    with pytest.raises(ValueError):
        parse_filter('userName eq "ada" and')

    assert matches("not (active eq true)", {"active": True}) is False


def test_comparisons_are_case_insensitive_and_presence_ignores_empties():
    assert matches('userName eq "ada"', USER) is True
    assert matches('userName co "DA"', USER) is True
    assert matches('userName sw "ad"', USER) is True
    assert matches('userName ew "DA"', USER) is True
    assert matches('roles co "min"', USER) is True
    assert matches('emails co "example"', USER) is False
    assert matches("nickName pr", USER) is False
    assert matches("tags pr", USER) is False
    assert matches("userName pr", USER) is True
    assert matches("active eq true", USER) is True
    assert matches("missing pr", USER) is False


def test_not_binds_tighter_than_and_and_and_binds_tighter_than_or():
    resource = {"a": False, "b": True, "c": True}

    assert matches("a eq true and b eq true or c eq true", resource) is True
    assert matches("c eq true or a eq true and b eq true", resource) is True
    assert matches("not (a eq true)", resource) is True
    assert matches("not a eq true and b eq true", resource) is True
    assert matches("not (a eq true and c eq true)", resource) is True
    assert matches("not (b eq true)", resource) is False


def test_value_paths_apply_their_filter_to_each_element():
    path = parse_value_path('emails[type eq "work"]')
    assert path["attribute"] == "emails"

    assert matches('emails[type eq "work"]', USER) is True
    assert matches('emails[type eq "other"]', USER) is False
    assert matches('emails[value ew ".example"]', USER) is True
    assert dotted_get(USER, "EMAILS") == USER["emails"]
    assert dotted_get(USER, "emails.type") is None

    upper = {"UserName": "Ada", "Active": True}
    assert matches('username eq "ada"', upper) is True
    assert matches("ACTIVE eq true", upper) is True


def test_ordering_is_numeric_and_quotes_can_be_escaped():
    assert matches("age gt 9", {"age": 10}) is True
    assert matches("age lt 10", {"age": 9}) is True
    assert matches("age ge 36", USER) is True
    assert matches("age le 35", USER) is False
    assert matches("hired gt 2020-01-01", USER) is True
    assert matches('displayName eq "a\\"b"', {"displayName": 'a"b'}) is True
    assert matches('displayName eq "a\\"b"', {"displayName": "ab"}) is False