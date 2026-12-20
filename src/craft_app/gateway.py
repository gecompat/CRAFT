"""One portal listener, with either local access or a single HTTPS intermediary."""

import json
from contextlib import closing
from http.client import HTTPConnection
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import urlsplit

from craft_shared.network import NetworkError, validate


def _unique(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise NetworkError("Duplicate configuration key.")
    return data


def load_config(path):
    with Path(path).open("rb") as stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise NetworkError("Portal configuration exceeds 64 KiB.")
    return validate(json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique))


def endpoint(plan):
    service = next(item for item in plan["services"] if item["name"] == "portal")
    if service.get("network", "host") != "host":
        raise NetworkError("Run the portal within its network using a host binding.")
    if "archive" in plan.get("modules", ()):
        raise NetworkError("Archive is unavailable. Disable this module.")
    return service["bind"], service["port"]


class Gateway:
    """Derive the authority and routes from configuration, never client input."""

    def __init__(self, address, port, plan=None):
        self.address = ip_address(address)
        name = f"[{address}]" if self.address.version == 6 else address
        self.local = name if port == 80 else f"{name}:{port}"
        self.configured = plan is not None
        self.external = urlsplit((plan or {}).get("external_url", ""))
        self.proxy = (plan or {}).get("trusted_proxy")
        self.prefix = self.external.path

    def permits(self, peer, method, headers, *, health=False):
        origins = headers.get_all("Origin", [])
        local = peer == str(self.address) or (
            self.address.is_loopback and ip_address(peer).is_loopback)
        fields = {k.lower() for k in headers if k.lower().startswith("x-forwarded-")
                  or k.lower() == "forwarded"}
        if health:
            return (self.configured and local and not fields and not origins
                    and headers.get_all("Host") == [self.local])
        if self.proxy:
            if peer != self.proxy:
                return False
            host = self.external.netloc
            origin = "https://" + host
            expected = {
                "x-forwarded-host": host, "x-forwarded-proto": "https",
                "x-forwarded-port": str(self.external.port or 443),
                "x-forwarded-prefix": self.prefix,
            }
            if (fields - expected.keys()
                    or not {"x-forwarded-host", "x-forwarded-proto"} <= fields
                    or any(headers.get_all(key) != [expected[key]] for key in fields)):
                return False
        else:
            if not local or not self.address.is_loopback:
                return False
            host = self.local
            origin = "http://" + host
        return (headers.get_all("Host") == [host]
                and (origins == [origin] or (method == "GET" and not origins)))


def check_access(server):
    """Check the live session and exact search before announcing this listener."""
    service = server.service
    query = "portal readiness"
    result = service.search(server.token, query, "exact")
    if not isinstance(result.get("hits"), list) or result.get("partial") is not False:
        raise RuntimeError("Search unavailable")
    try:
        service.search("", query, "exact")
    except PermissionError:
        pass
    else:
        raise RuntimeError("Access check failed")
    if "/knowledge_search" in server.paths:
        service.knowledge_request(server.token, "knowledge_search", query)


def check_listener(server):
    # This request never sends credentials, reads a document or follows a redirect.
    address, port = server.server_address[:2]
    with closing(HTTPConnection(address, port, timeout=5, source_address=(address, 0))) as client:
        client.request("GET", "/health", headers={"Host": server.gateway.local})
        with client.getresponse() as reply:
            if reply.status != 200 or json.load(reply) != {"ready": True}:
                raise RuntimeError("Portal unavailable")
