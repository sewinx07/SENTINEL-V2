"""Build parent/child process trees from flat process snapshots."""

from __future__ import annotations

from typing import Iterable

from engine.models import ProcessInfo


def build_tree(processes: Iterable[ProcessInfo]) -> list[ProcessInfo]:
    items = list(processes)
    by_pid = {p.pid: p for p in items}
    for process in items:
        process.children = []
    roots: list[ProcessInfo] = []
    for process in items:
        parent = by_pid.get(process.ppid)
        if parent is not None and parent.pid != process.pid:
            parent.children.append(process)
        else:
            roots.append(process)
    # Sort deterministically and guard against cycles created by PID reuse.
    seen: set[int] = set()

    def sort_children(node: ProcessInfo, depth: int = 0) -> None:
        if node.pid in seen or depth > 64:
            node.children = []
            return
        seen.add(node.pid)
        node.children.sort(key=lambda p: (p.name.lower(), p.pid))
        for child in node.children:
            sort_children(child, depth + 1)

    roots.sort(key=lambda p: (p.name.lower(), p.pid))
    for root in roots:
        sort_children(root)
    return roots


def flatten(tree: Iterable[ProcessInfo]) -> list[tuple[ProcessInfo, int]]:
    """Depth-first (process, depth) pairs for tree tables."""
    result: list[tuple[ProcessInfo, int]] = []

    def walk(nodes: Iterable[ProcessInfo], depth: int) -> None:
        for node in nodes:
            result.append((node, depth))
            walk(node.children, depth + 1)

    walk(tree, 0)
    return result


def find_process(tree: Iterable[ProcessInfo], pid: int) -> ProcessInfo | None:
    stack = list(tree)
    while stack:
        node = stack.pop()
        if node.pid == pid:
            return node
        stack.extend(node.children)
    return None


def descendants(process: ProcessInfo) -> list[ProcessInfo]:
    result: list[ProcessInfo] = []
    stack = list(process.children)
    while stack:
        node = stack.pop()
        result.append(node)
        stack.extend(node.children)
    return result
