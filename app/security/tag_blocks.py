"""Bound repeated delimiter searches while preserving existing block semantics."""
from bisect import bisect_left
import re


_TAGS = r'information|important_instructions|tool_instructions|system_message'
BLOCK_PATTERN = re.compile(
    r'(?is)<(?P<tag>' + _TAGS + r')\b[^>]*>(?P<body>.*?)</(?P=tag)\s*>'
)
_OPEN = re.compile(r'(?is)<(?P<tag>' + _TAGS + r')\b')
_CLOSE = re.compile(r'(?is)</(?P<tag>' + _TAGS + r')\s*>')


def _tag_key(name):
    # CPython's Unicode IGNORECASE backreference uses simple lowercasing.
    # U+0130 lowers to one 'i' there, rather than str.lower's two-codepoint
    # expansion. Dotless i and long s remain distinct in a backreference.
    return name.replace('\u0130', 'i').lower()


def sub_untrusted_blocks(replace, value):
    """Apply the original callback to nonoverlapping block matches.

    Index closing delimiters once. An unmatched opening never launches an
    unbounded suffix search. Successful matches still come from BLOCK_PATTERN,
    so callers receive the same tag/body groups and spans as before.
    """
    # Use a plain string as the regex engine does, without dispatching to
    # attacker-controlled str-subclass slicing/find/containment methods.
    value = str.__str__(value)
    if '<' not in value:
        return value
    starts, ends = {}, {}
    for closing in _CLOSE.finditer(value):
        key = _tag_key(closing.group('tag'))
        starts.setdefault(key, []).append(closing.start())
        ends.setdefault(key, []).append(closing.end())
    if not starts:
        return value
    output = []
    cursor = copied = 0
    next_gt = -1
    while opening := _OPEN.search(value, cursor):
        cursor = opening.end()
        if next_gt < cursor:
            next_gt = value.find('>', cursor)
        if next_gt < 0:
            break
        key = _tag_key(opening.group('tag'))
        positions = starts.get(key, ())
        index = bisect_left(positions, next_gt + 1)
        if index == len(positions):
            continue
        match = BLOCK_PATTERN.match(value, opening.start(), ends[key][index])
        if match is None:
            # Both patterns and key equivalence are fixed above. Never silently
            # skip a block if a future runtime changes their matching behavior.
            raise ValueError('Inconsistent untrusted-tag matching semantics')
        output.append(value[copied:match.start()])
        replacement = replace(match)
        output.append('' if replacement is None else replacement)
        copied = cursor = match.end()
    if not output:
        return value
    output.append(value[copied:])
    return ''.join(output)
