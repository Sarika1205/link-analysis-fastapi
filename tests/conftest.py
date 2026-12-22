import ipaddress

import pytest

from app import security

PUBLIC_IP = ipaddress.ip_address("93.184.216.34")


@pytest.fixture
def fake_dns(monkeypatch):
    """Replace DNS resolution with a static table (default: a public address).

    Returns the dict so tests can map specific hostnames to other addresses.
    """
    table: dict[str, list[str]] = {}

    async def resolve(host: str, port: int):
        try:
            return [ipaddress.ip_address(host)]
        except ValueError:
            pass
        return [ipaddress.ip_address(a) for a in table.get(host, [str(PUBLIC_IP)])]

    monkeypatch.setattr(security, "resolve_host", resolve)
    return table
