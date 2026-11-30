"""SCIM filter parsing and evaluation.

The module implements the filter grammar of RFC 7644 closely enough for a
resource server: tokenising (with string escapes), a precedence aware parser
(not > and > or), attribute paths, value paths with an inner filter, and an
evaluator with the comparison and presence semantics a SCIM endpoint needs.
"""

from __future__ import annotations

import re

_WORD = re.compile(r"[^()\[\]\s]+")
_ESCAPES = {
    '"': '"',
    "\\": "\\",
    "/": "/",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
}
_COMPARISONS = ("eq", "ne", "co", "sw", "ew", "gt", "ge", "lt", "le")
_TEXT_OPERATORS = ("eq", "ne", "co", "sw", "ew")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")

STAGES = ("tokenize", "parse", "normalise", "evaluate", "emit")


class _Reject(ValueError):
    """ValueError carrying the pipeline stage and a stable reason name."""

    def __init__(self, stage, message=""):
        super().__init__(message or stage)
        self.stage = stage
        self.reason = stage


def _bad(stage, message=""):
    return _Reject(stage, message)


def tokenize(text):
    """Split a filter into paren, bracket, string and word tokens."""
    if not isinstance(text, str) or not text.strip():
        raise _bad("syntax", "filter must be non empty text")
    tokens = []
    index = 0
    while index < len(text):
        char = text[index]
        if char.isspace():
            index += 1
            continue
        if char in "()[]":
            tokens.append(({"(": "lparen", ")": "rparen", "[": "lbracket", "]": "rbracket"}[char], char))
            index += 1
            continue
        if char == '"':
            index += 1
            chunk = []
            while True:
                if index >= len(text):
                    raise _bad("syntax", "string literal is not terminated")
                char = text[index]
                if char == "\\":
                    index += 1
                    if index >= len(text):
                        raise _bad("syntax", "escape is not terminated")
                    escape = text[index]
                    if escape not in _ESCAPES:
                        raise _bad("syntax", "unsupported escape")
                    chunk.append("\\" + escape)
                    index += 1
                    continue
                if char == '"':
                    index += 1
                    break
                chunk.append(char)
                index += 1
            tokens.append(("string", "".join(chunk)))
            continue
        match = _WORD.match(text, index)
        if match is None:
            raise _bad("syntax", "unexpected character")
        tokens.append(("word", match.group(0)))
        index = match.end()
    return tokens


class _Parser:
    def __init__(self, tokens):
        self.tokens = list(tokens)
        self.position = 0

    def peek(self):
        if self.position >= len(self.tokens):
            return None
        return self.tokens[self.position]

    def take(self):
        token = self.peek()
        if token is None:
            raise _bad("syntax", "filter ended unexpectedly")
        self.position += 1
        return token


def _is_word(parser, value):
    token = parser.peek()
    return token is not None and token[0] == "word" and token[1].lower() == value


def _parse_or(parser):
    node = _parse_and(parser)
    while _is_word(parser, "or"):
        parser.take()
        node = {"op": "or", "children": [node, _parse_and(parser)]}
    return node


def _parse_and(parser):
    node = _parse_not(parser)
    while _is_word(parser, "and"):
        parser.take()
        node = {"op": "and", "children": [node, _parse_or(parser)]}
    return node


def _parse_not(parser):
    token = parser.peek()
    if token is not None and token[0] == "word" and token[1].lower() == "not":
        parser.take()
        return _parse_not(parser)
    return _parse_atom(parser)


def _parse_atom(parser):
    token = parser.peek()
    if token is None:
        raise _bad("syntax", "filter ended unexpectedly")
    if token[0] == "lparen":
        parser.take()
        node = _parse_or(parser)
        closing = parser.peek()
        if closing is None or closing[0] != "rparen":
            raise _bad("syntax", "group is not closed")
        parser.take()
        return node
    if token[0] != "word":
        raise _bad("syntax", "expected an attribute name")
    attribute = token[1]
    parser.take()
    if parser.peek() is not None and parser.peek()[0] == "lbracket":
        parser.take()
        inner = _parse_or(parser)
        closing = parser.peek()
        if closing is None or closing[0] != "rbracket":
            raise _bad("syntax", "value path is not closed")
        parser.take()
        return {"op": "valuePath", "attribute": attribute, "filter": inner}
    operator_token = parser.peek()
    if operator_token is None or operator_token[0] != "word":
        raise _bad("syntax", "expected a comparison operator")
    operator = operator_token[1].lower()
    parser.take()
    if operator == "pr":
        return {"op": "pr", "attribute": attribute}
    if operator not in _COMPARISONS:
        raise _bad("operator", "unsupported comparison operator")
    value_token = parser.peek()
    if value_token is None or value_token[0] not in ("string", "word"):
        raise _bad("syntax", "expected a comparison value")
    parser.take()
    return {
        "op": operator,
        "attribute": attribute,
        "value": value_token[1],
        "quoted": value_token[0] == "string",
    }


def parse_filter(text):
    """Parse a SCIM filter into a boolean expression tree."""
    parser = _Parser(tokenize(text))
    node = _parse_or(parser)
    if parser.peek() is not None:
        raise _bad("syntax", "filter has trailing tokens")
    return node


def parse_value_path(text):
    """Parse a value path such as ``emails[type eq "work"]``."""
    node = parse_filter(text)
    if node.get("op") != "valuePath":
        raise _bad("syntax", "expression is not a value path")
    return node


def dotted_get(resource, path):
    """Read a dotted, case insensitive attribute path from a resource."""
    if not isinstance(resource, dict):
        raise _bad("normalise", "resource must be an object")
    cursor = resource
    for segment in path.split("."):
        if not segment:
            raise _bad("normalise", "attribute path has an empty segment")
        if not isinstance(cursor, dict):
            return None
        found = None
        for key, value in cursor.items():
            if str(key) == segment:
                found = value
                break
        if found is None:
            return None
        cursor = found
    return cursor


def _number(literal):
    try:
        return float(literal)
    except (TypeError, ValueError):
        return None


def _compare(left, node):
    operator = node["op"]
    literal = node["value"]
    if isinstance(left, bool):
        if operator not in ("eq", "ne") or node.get("quoted"):
            return False
        wanted = str(literal).lower() == "true"
        return left == wanted if operator == "eq" else left != wanted
    if isinstance(left, (int, float)):
        if operator in ("eq", "ne"):
            right = _number(literal)
            if right is None:
                return False
            return left == right if operator == "eq" else left != right
        if operator in ("gt", "ge", "lt", "le"):
            text = str(left)
            right = str(literal)
            return {"gt": text > right, "ge": text >= right, "lt": text < right, "le": text <= right}[
                operator
            ]
        return False
    if not isinstance(left, str):
        return False
    if operator in _TEXT_OPERATORS:
        text = left.lower()
        other = str(literal).lower()
        if operator == "eq":
            return left == str(literal)
        if operator == "ne":
            return left != str(literal)
        if operator == "co":
            return str(literal) in left
        if operator == "sw":
            return left.startswith(str(literal))
        return left.endswith(str(literal))
    if not _DATE.fullmatch(left):
        return False
    other = str(literal)
    return {"gt": left > other, "ge": left >= other, "lt": left < other, "le": left <= other}[operator]


def evaluate(node, resource):
    """Evaluate one filter tree against a resource mapping."""
    if not isinstance(node, dict):
        raise ValueError("filter node must be a mapping")
    operator = node.get("op")
    if operator == "and":
        return all(evaluate(child, resource) for child in node["children"])
    if operator == "or":
        return any(evaluate(child, resource) for child in node["children"])
    if operator == "not":
        return not evaluate(node["children"][0], resource)
    if operator == "valuePath":
        values = dotted_get(resource, node["attribute"])
        if not isinstance(values, list):
            return False
        return any(
            evaluate(node["filter"], resource) for element in values if isinstance(element, dict)
        )
    value = dotted_get(resource, node.get("attribute"))
    if operator == "pr":
        return value is not None
    return _compare(value, node)


def matches(text, resource):
    """Parse and evaluate a filter in one call."""
    return evaluate(parse_filter(text), resource)