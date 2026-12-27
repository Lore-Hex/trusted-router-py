"""How long a call waits, and how it notices that nobody is there any more.

An answer that is not streamed is silent until it is complete, and the gateway
allows it an hour. So `messages` and `responses` wait that long. Every other
call, and every stream, keeps the ordinary limit on silence.
"""

from __future__ import annotations

import socket
from collections.abc import Mapping
from contextlib import suppress
from typing import Any

import httpx

from trustedrouter._constants import (
    DEFAULT_ANSWER_TIMEOUT_SECONDS,
    DEFAULT_REQUEST_TIMEOUT_SECONDS,
)


class _Unset(float):
    """A default that can be told from the same number given by the caller."""


UNSET_TIMEOUT = _Unset(DEFAULT_REQUEST_TIMEOUT_SECONDS)

ANSWER_TIMEOUT = httpx.Timeout(DEFAULT_REQUEST_TIMEOUT_SECONDS, read=DEFAULT_ANSWER_TIMEOUT_SECONDS)


def _socket_options() -> list[tuple[int, int, int]]:
    """Let the system ask after a minute of silence whether the other end is there.

    It gives up about a minute later. Without this, a connection that died
    without a word (a laptop that slept, another network) would be waited for
    as long as the answer may take. Not every system has all of the settings.
    """
    options = [(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)]
    for names, value in (
        (("TCP_KEEPIDLE", "TCP_KEEPALIVE"), 60),  # the second is macOS's name
        (("TCP_KEEPINTVL",), 15),
        (("TCP_KEEPCNT",), 4),
    ):
        known = [getattr(socket, name) for name in names if hasattr(socket, name)]
        if known:
            options.append((socket.IPPROTO_TCP, known[0], value))
    return options


SOCKET_OPTIONS = _socket_options()


def watch(connection: Any) -> None:
    """Set `SOCKET_OPTIONS`. The connection works without them, too."""
    for option in SOCKET_OPTIONS:
        with suppress(OSError):
            connection.setsockopt(*option)


def _on_event(name: str, info: Mapping[str, Any]) -> None:
    # "connection." for a direct one and one to an HTTP proxy, "socks." for a SOCKS proxy.
    if name.endswith(".connect_tcp.complete"):
        connection = info["return_value"].get_extra_info("socket")
        if connection is not None:
            watch(connection)


async def _on_event_async(name: str, info: Mapping[str, Any]) -> None:
    _on_event(name, info)


def watch_connections(client: httpx.Client | httpx.AsyncClient) -> None:
    """Watch every connection that this client opens.

    By httpx's `trace` extension, not by a transport of our own: httpx ignores
    the environment's proxies when it is given a transport.
    """
    if isinstance(client, httpx.AsyncClient):

        async def ahook(request: httpx.Request) -> None:
            request.extensions.setdefault("trace", _on_event_async)

        client.event_hooks["request"].append(ahook)
    else:

        def hook(request: httpx.Request) -> None:
            request.extensions.setdefault("trace", _on_event)

        client.event_hooks["request"].append(hook)
