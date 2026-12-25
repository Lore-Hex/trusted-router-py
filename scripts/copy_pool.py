"""Copies of the tree for mutation proofs that run at once; stdlib only."""
from __future__ import annotations

import threading
from collections.abc import Callable, Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import TypeVar

T = TypeVar("T")
R = TypeVar("R")


def map_in_copies(copies: Sequence[Path], work: Callable[[Path, T], R],
                  items: Iterable[T]) -> list[R]:
    """work(copy, item) for every item, as many at once as there are copies.

    Each copy belongs to one thread, which ends at its first failure: the copy
    may still hold a mutation, so nothing else runs in it. The other threads
    finish what they have begun and take nothing more. The failure of the
    earliest item is raised.
    """
    todo = list(items)
    numbers = iter(range(len(todo)))
    lock = threading.Lock()
    stop = threading.Event()
    results: dict[int, R] = {}
    failures: dict[int, BaseException] = {}

    def worker(copy: Path) -> None:
        while not stop.is_set():
            with lock:
                number = next(numbers, None)
            if number is None:
                return
            try:
                results[number] = work(copy, todo[number])
            except BaseException as error:  # noqa: BLE001 -- raised by the caller's thread below.
                failures[number] = error
                stop.set()

    with ThreadPoolExecutor(len(copies)) as pool:
        try:
            for thread in [pool.submit(worker, copy) for copy in copies]:
                thread.result()
        finally:
            stop.set()  # an interruption of the caller ends the run too
    if failures:
        raise failures[min(failures)]
    return [results[number] for number in range(len(todo))]
