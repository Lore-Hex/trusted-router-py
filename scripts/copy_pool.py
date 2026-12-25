"""Copies of the tree for mutation proofs that run at once; stdlib only."""
from __future__ import annotations

from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from queue import SimpleQueue
from typing import TypeVar

T = TypeVar("T")
R = TypeVar("R")


class CopyPool:
    """Runs work on as many items at once as there are copies, each in one alone.

    The first failure ends the run. The copy it happened in may still hold a
    mutation, so no later work gets it, and work not yet started is dropped.
    """

    def __init__(self, copies: Iterable[Path]) -> None:
        self.size = 0
        self.free: SimpleQueue[Path | None] = SimpleQueue()
        for copy in copies:
            self.free.put(copy)
            self.size += 1

    def _with_copy(self, work: Callable[[Path, T], R], item: T) -> R:
        copy = self.free.get()
        if copy is None:
            self.free.put(None)  # for the next one that waits
            raise RuntimeError("Not run: an earlier proof failed")
        try:
            result = work(copy, item)
        except BaseException:
            self.free.put(None)
            raise
        self.free.put(copy)
        return result

    def map(self, work: Callable[[Path, T], R], items: Iterable[T]) -> list[R]:
        with ThreadPoolExecutor(self.size) as pool:
            try:
                return list(pool.map(lambda item: self._with_copy(work, item), items))
            except BaseException:
                pool.shutdown(wait=True, cancel_futures=True)
                raise
