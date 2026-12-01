"""SCIM filter parsing and evaluation.

The module implements the filter grammar of RFC 7644 closely enough for a
resource server: tokenising (with string escapes), a precedence aware parser
(not > and > or), attribute paths, value paths with an inner filter, and an
evaluator with the comparison and presence semantics a SCIM endpoint needs.
"""

from __future__ import annotations

import re

_WORD = re.compile(r'[^()\[\]\s"]+')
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
                    chunk.append(_ESCAPES[escape])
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
        node = {"op": "and", "children": [node, _parse_not(parser)]}
    return node


def _parse_not(parser):
    token = parser.peek()
    if token is not None and token[0] == "word" and token[1].lower() == "not":
        parser.take()
        return {"op": "not", "children": [_parse_not(parser)]}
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
    """Read a dotted, case insensitive attribute path from a resource.

    A path that cannot be read -- a non mapping resource, a non mapping in the
    middle of the path, or a missing key -- is simply absent, never an error.
    """
    if not isinstance(resource, dict) or not isinstance(path, str) or not path:
        return None
    cursor = resource
    for segment in path.split("."):
        if not segment or not isinstance(cursor, dict):
            return None
        needle = segment.casefold()
        for key, value in cursor.items():
            if str(key).casefold() == needle:
                cursor = value
                break
        else:
            return None
    return cursor


def _number(literal):
    try:
        return float(literal)
    except (TypeError, ValueError):
        return None


def _is_complex(value):
    """Complex values (objects and arrays) cannot take part in scalar comparison."""
    return isinstance(value, (dict, list, tuple))


def _is_empty(value):
    if value is None:
        return True
    if isinstance(value, str):
        return value == ""
    if isinstance(value, (dict, list, tuple)):
        return len(value) == 0
    return False


def _ordered(left, right, operator):
    return {
        "gt": left > right,
        "ge": left >= right,
        "lt": left < right,
        "le": left <= right,
    }[operator]


def _compare(left, node):
    operator = node["op"]
    literal = node["value"]
    if _is_complex(left):
        return False
    if isinstance(left, bool):
        if operator not in ("eq", "ne") or node.get("quoted"):
            return False
        wanted = str(literal).casefold()
        if wanted not in ("true", "false"):
            return False
        target = wanted == "true"
        return left == target if operator == "eq" else left != target
    if isinstance(left, (int, float)):
        right = _number(literal)
        if right is None:
            return False
        if operator == "eq":
            return left == right
        if operator == "ne":
            return left != right
        if operator in ("gt", "ge", "lt", "le"):
            return _ordered(left, right, operator)
        return False
    if not isinstance(left, str):
        return False
    if operator in _TEXT_OPERATORS:
        text = left.casefold()
        other = str(literal).casefold()
        if operator == "eq":
            return text == other
        if operator == "ne":
            return text != other
        if operator == "co":
            return other in text
        if operator == "sw":
            return text.startswith(other)
        return text.endswith(other)
    if operator in ("gt", "ge", "lt", "le"):
        other = str(literal)
        if not _DATE.fullmatch(left) or not _DATE.fullmatch(other):
            return False
        return _ordered(left, other, operator)
    return False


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
            evaluate(node["filter"], element)
            for element in values
            if isinstance(element, dict)
        )
    value = dotted_get(resource, node.get("attribute"))
    if operator == "pr":
        return not _is_empty(value)
    if isinstance(value, list):
        return any(_compare(element, node) for element in value)
    return _compare(value, node)


def matches(text, resource):
    """Parse and evaluate a filter in one call."""
    return evaluate(parse_filter(text), resource)