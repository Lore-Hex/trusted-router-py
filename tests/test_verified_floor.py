from trustedrouter import ProviderPreferences
from trustedrouter._verified_transport import private_requested


def test_verified_always_requests_private_transport() -> None:
    base = "https://api.trustedrouter.com/v1"
    prefs = ProviderPreferences.verified()
    assert prefs == {"min_privacy": "verified", "data_collection": "deny"}
    assert private_requested(base, {"provider": prefs})
    assert private_requested(base, {"model": "trustedrouter/verified"})
    assert private_requested(base, {"models": ["nyte/verified:fast"]})
    assert private_requested("https://api.verified.trustedrouter.com/v1", {})
    assert not private_requested(base, {"model": "other/verified"})


def test_trusted_floor_is_accepted_and_requests_private_transport() -> None:
    prefs = ProviderPreferences(min_privacy=" Trusted ", data_collection="deny")
    assert prefs == {"min_privacy": "trusted", "data_collection": "deny"}
    assert private_requested("https://api.trustedrouter.com/v1", {"provider": prefs})


def test_open_floor_is_accepted_and_asks_for_no_private_transport() -> None:
    prefs = ProviderPreferences(min_privacy="open")
    assert prefs == {"min_privacy": "open"}
    assert not private_requested("https://api.trustedrouter.com/v1", {"provider": prefs})
