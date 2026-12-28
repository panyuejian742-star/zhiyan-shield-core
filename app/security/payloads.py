"""Bounded independent snapshots for the gateway's JSON-like call boundary."""
from __future__ import annotations

import math
from typing import Any


class PayloadSnapshotError(ValueError):
    """Input is not safely snapshotable within the protocol budget."""


def snapshot_payload(
    value: Any, *, max_nodes: int = 10_000, max_depth: int = 32,
    max_text_chars: int = 100_000,
) -> Any:
    """Copy built-in protocol values without invoking user-defined copy hooks.

    Budgets include mapping keys. They apply to each snapshot, not the complete
    HTTP body. This is an input boundary, not process or tool-code isolation.
    """
    remaining_nodes = max_nodes
    remaining_text = max_text_chars
    active: set[int] = set()

    def clone(item, depth):
        nonlocal remaining_nodes, remaining_text
        remaining_nodes -= 1
        if remaining_nodes < 0:
            raise PayloadSnapshotError('node_budget_exhausted')
        if depth > max_depth:
            raise PayloadSnapshotError('depth_budget_exhausted')
        if item is None or type(item) is bool:
            return item
        if type(item) is int:
            if item.bit_length() > 4096:
                raise PayloadSnapshotError('integer_budget_exhausted')
            return item
        if type(item) is float:
            if not math.isfinite(item):
                raise PayloadSnapshotError('non_finite_number')
            return item
        if type(item) is str:
            remaining_text -= len(item)
            if remaining_text < 0:
                raise PayloadSnapshotError('text_budget_exhausted')
            try:
                item.encode('utf-8')
            except UnicodeEncodeError as exc:
                raise PayloadSnapshotError('invalid_unicode') from exc
            return item
        if type(item) not in (dict, list, tuple):
            raise PayloadSnapshotError('unsupported_type')
        identity = id(item)
        if identity in active:
            raise PayloadSnapshotError('cyclic_payload')
        active.add(identity)
        try:
            if type(item) is dict:
                result = {}
                for key, child in item.items():
                    if type(key) is not str:
                        raise PayloadSnapshotError('non_string_key')
                    result[clone(key, depth + 1)] = clone(child, depth + 1)
                return result
            children = [clone(child, depth + 1) for child in item]
            return tuple(children) if type(item) is tuple else children
        except RuntimeError as exc:
            raise PayloadSnapshotError('concurrent_mapping_mutation') from exc
        finally:
            active.remove(identity)

    try:
        return clone(value, 0)
    finally:
        # Release the recursive closure cell after success or rejection.
        del clone
