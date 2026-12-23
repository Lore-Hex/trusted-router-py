"""What every test shares: no telemetry leaves the process.

A client with telemetry on starts a reporter, whose background thread sends
its reports to the control host with a client of its own. A test that does
not give the reporter a client gets one that answers in process, so that no
test, and no thread a test leaves behind, reaches the network to report.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from trustedrouter._telemetry import TelemetryReporter


def offline_telemetry_client() -> httpx.Client:
    """Accepts every report in process, with no policy, and reads nothing
    from the environment."""
    return httpx.Client(
        transport=httpx.MockTransport(lambda request: httpx.Response(202, json={"policy": {}})),
        trust_env=False,
    )


@pytest.fixture(autouse=True)
def telemetry_stays_in_process(monkeypatch: pytest.MonkeyPatch) -> None:
    original = TelemetryReporter.__init__

    def init(self: TelemetryReporter, *args: Any, **kwargs: Any) -> None:
        if kwargs.get("http_client_factory") is None:
            kwargs["http_client_factory"] = offline_telemetry_client
        original(self, *args, **kwargs)

    monkeypatch.setattr(TelemetryReporter, "__init__", init)
