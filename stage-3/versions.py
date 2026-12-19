"""Per-ecosystem version parsing and ordering.

`parse_version(ecosystem, text)` returns a value whose natural ordering is the
ecosystem's version order; two texts are "the same version" exactly when their
keys are equal. It raises ValueError for text that is not a version of that
ecosystem (or is longer than 64 characters).
"""
import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
MAX_LEN = 64

_NUM = r"(?:0|[1-9][0-9]{0,8})"
_PLAIN = re.compile(r"(%s)\.(%s)\.(%s)" % (_NUM, _NUM, _NUM))
_WREN = re.compile(r"(%s)\.(%s)\.(%s)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
                   r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?" % (_NUM, _NUM, _NUM))
_HERON = re.compile(r"(?:(%s)!)?(%s(?:\.%s){0,4})(?:(a|b|rc)(%s)|\.(post|dev)(%s))?"
                    % (_NUM, _NUM, _NUM, _NUM, _NUM))
_CRANE_PART = re.compile(r"[0-9A-Za-z.+~]+")
_NUM_FULL = re.compile("%s" % _NUM)
_RUN = re.compile(r"(\D*)(\d*)")
_HERON_SUFFIX = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}


def _wren(text):
    m = _WREN.fullmatch(text)
    if not m:
        raise ValueError("not a wren version")
    major, minor, patch, pre = m.groups()
    core = (int(major), int(minor), int(patch))
    if pre is None:
        return core + (1, ())
    ids = []
    for ident in pre.split("."):
        if ident.isdigit():
            if not _NUM_FULL.fullmatch(ident):
                raise ValueError("numeric pre-release identifier must be a number")
            ids.append((1, int(ident), ""))  # numeric is newer than alphanumeric
        else:
            ids.append((0, 0, ident))
    return core + (0, tuple(ids))


def _heron(text):
    m = _HERON.fullmatch(text)
    if not m:
        raise ValueError("not a heron version")
    epoch, release, pre_kind, pre_num, dot_kind, dot_num = m.groups()
    parts = [int(p) for p in release.split(".")]
    parts += [0] * (5 - len(parts))
    kind, num = (pre_kind, pre_num) if pre_kind else (dot_kind, dot_num)
    return (int(epoch or 0), tuple(parts), _HERON_SUFFIX[kind], int(num or 0))


def _crane_char(c):
    if c == "~":
        return -1
    if c == ".":
        return 200
    if c == "+":
        return 201
    return ord(c)  # letters compare as strings


def _crane_part(part):
    pairs = []
    for text, digits in _RUN.findall(part):
        if not text and not digits:
            continue
        if len(digits) > 9:
            raise ValueError("digit run too long")
        pairs.append((tuple(_crane_char(c) for c in text) + (0,), int(digits or 0)))
    pairs.append(((0,), 0))  # end of part: older than '.', '+' and letters, newer than '~'
    return tuple(pairs)


def _crane(text):
    epoch = "0"
    if ":" in text:
        epoch, text = text.split(":", 1)
    if not _NUM_FULL.fullmatch(epoch):
        raise ValueError("bad epoch")
    upstream, _, revision = text.partition("-")
    if "-" in revision or not _CRANE_PART.fullmatch(upstream) or not upstream[0].isdigit():
        raise ValueError("bad upstream part")
    if "-" in text and not _CRANE_PART.fullmatch(revision):
        raise ValueError("bad revision")
    return (int(epoch), _crane_part(upstream), _crane_part(revision or "0"))


def _plain(text):
    m = _PLAIN.fullmatch(text)
    if not m:
        raise ValueError("not a plain version")
    return tuple(int(g) for g in m.groups())


_PARSERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


def parse_version(ecosystem, text):
    if not isinstance(text, str) or len(text) > MAX_LEN or ecosystem not in _PARSERS:
        raise ValueError("not a version")
    return _PARSERS[ecosystem](text)
