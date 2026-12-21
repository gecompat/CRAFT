"""Use disposable loopback listeners and in-memory sessions only."""

import io
import json
import os
import socket
import ssl
import sys
import unittest
from contextlib import closing, contextmanager, redirect_stderr, redirect_stdout
from email.message import Message
from http.client import HTTPConnection, HTTPSConnection
from importlib.util import find_spec
from ipaddress import IPv4Address
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
from uuid import uuid4

from craft_shared.network import NetworkError, preflight, validate
from craft_app import __main__ as app, gateway, portal


def plan(address="127.0.0.1", **settings):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family) as candidate:
        candidate.bind((address, 0))
        port = candidate.getsockname()[1]
    return dict(schema=1, services=[dict(name="portal", bind=address, port=port)], **settings)


@contextmanager
def serving(config):
    service, token = app._probe("knowledge" in config.get("modules", ()))
    with portal.serve(service, token, config=config) as server:
        worker = Thread(target=server.serve_forever, args=(0.02,))
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def request(server, path, headers=None, *, search=False, context=None):
    address, port = server.server_address[:2]
    if context:
        connection = HTTPSConnection(address, port, context=context, timeout=3)
    else:
        connection = HTTPConnection(address, port, timeout=5)
    with closing(connection) as http:
        if search:
            fields = {"Authorization": "Bearer " + server.token,
                      "Content-Type": "application/json", **(headers or {})}
            http.request("POST", path, b'{"query":"sample","mode":"exact"}', fields)
        else:
            http.request("GET", path, headers=headers or {})
        with http.getresponse() as response:
            return response.status, response.read()


class GatewayTests(unittest.TestCase):
    def test_lan_http_rejects_public_peer(self):
        config = plan(lan_http_acknowledged=True)
        endpoint = config["services"][0]
        config["external_url"] = "http://localhost:" + str(endpoint["port"])
        policy = gateway.Gateway(endpoint["bind"], endpoint["port"], validate(config))
        headers = Message()
        headers["Host"] = policy.external.netloc
        headers["Origin"] = config["external_url"]
        # Only exercise the policy, without opening a connection to either peer.
        self.assertTrue(policy.permits(str(IPv4Address((10 << 24) + 1)), "POST", headers))
        self.assertFalse(policy.permits(str(IPv4Address((11 << 24) + 1)), "POST", headers))

    def test_direct_authority_and_supervised_start(self):
        from craft_app import local_tls

        with TemporaryDirectory(prefix=f"gateway-{uuid4().hex}-") as tmp:
            for scheme in ("http", "https"):
                config = plan()
                address = config["services"][0]["bind"]
                settings = ({"tls": local_tls.create(Path(tmp) / "tls", address)}
                            if scheme == "https" else {"lan_http_acknowledged": True})
                config.update(settings)
                host = address + ":" + str(config["services"][0]["port"])
                origin = scheme + "://" + host
                config["external_url"] = origin
                headers = {"Host": host, "Origin": origin}
                context = None
                if scheme == "https":
                    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    context.load_verify_locations(cafile=settings["tls"]["certfile"])
                with self.subTest(scheme=scheme), serving(config) as server:
                    gateway.check_listener(server)
                    if context:
                        self.assertEqual(server.tls_context.minimum_version, ssl.TLSVersion.TLSv1_2)
                        # A stalled handshake must not delay the next client.
                        with socket.create_connection(server.server_address, timeout=3):
                            self.assertEqual(request(server, "/", headers, context=context)[0], 200)
                        with self.assertRaises(ssl.SSLCertVerificationError):
                            request(server, "/", context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
                    for changes, expected in (({}, 200), ({"Authorization": ""}, 401),
                                              ({"Origin": "https://invalid.example"}, 403),
                                              ({"Origin": ""}, 403), ({"Host": "invalid.example"}, 403),
                                              ({"Forwarded": "proto=https"}, 403),
                                              ({"X-Forwarded-Host": host}, 403)):
                        self.assertEqual(request(server, "/search", {**headers, **changes},
                                                 search=True, context=context)[0], expected)
                # Allocate another port for the independent CLI run on Windows.
                cli = plan(**settings)
                cli["external_url"] = f"{scheme}://{address}:" + str(cli["services"][0]["port"])
                self.assertEqual(self.run_cli(cli, "--probe"), '{"ready":true}\n')

    def test_tls_failure_never_announces_readiness(self):
        from craft_app import local_tls

        with TemporaryDirectory(prefix=f"gateway-{uuid4().hex}-") as tmp:
            tls = local_tls.create(Path(tmp) / "tls", "other.example")
            config = plan(tls=tls)
            config["external_url"] = "https://localhost:" + str(config["services"][0]["port"])
            with patch("builtins.print") as announce, self.assertRaises(NetworkError):
                self.run_cli(config, "--probe")
            announce.assert_not_called()
            tls["keyfile"] = str(Path(tmp) / "missing")
            with self.assertRaises(NetworkError) as error:
                self.run_cli(config, "--probe")
            self.assertNotIn(tmp, str(error.exception))

    def test_exact_binding_and_local_origin(self):
        for address in ("127.0.0.1", "::1"):
            config = plan(address)
            with self.subTest(address=address), serving(config) as server:
                self.assertEqual(server.server_address[:2], (address, config["services"][0]["port"]))
                if address == "::1":
                    self.assertTrue(server.socket.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY))
                if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                    self.assertTrue(server.socket.getsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE))
                gateway.check_listener(server)
                self.assertEqual(request(server, "/")[0], 200)
                host = server.gateway.local
                spoof = {"X-Forwarded-Host": "invalid.example", "X-Forwarded-Proto": "https"}
                local = {"Origin": "http://" + host, **spoof}
                self.assertEqual(request(server, "/search", local, search=True)[0], 200)
                for bad in ({"Host": "invalid.example"}, {"Origin": "https://invalid.example"}):
                    self.assertEqual(request(server, "/search", {**local, **bad}, search=True)[0], 403)
                self.assertEqual(request(server, "/health", spoof)[0], 403)

    def test_exact_forwarding_contract(self):
        for address in ("127.0.0.1", "::1"):
            origin = "https://portal.example:8443"
            config = plan(address, trusted_proxy=address, external_url=origin + "/library/")
            headers = {"Host": "portal.example:8443", "Origin": origin,
                       "X-Forwarded-Proto": "https", "X-Forwarded-Host": "portal.example:8443",
                       "X-Forwarded-Port": "8443", "X-Forwarded-Prefix": "/library"}
            with self.subTest(address=address), serving(config) as server:
                gateway.check_listener(server)
                self.assertEqual(request(server, "/")[0], 403)
                self.assertEqual(request(server, "/library/", headers)[0], 200)
                self.assertEqual(request(server, "/library/search", headers, search=True)[0], 200)
                for path in ("/search", "/library2/search", "/library//search", "/library/../search"):
                    self.assertEqual(request(server, path, headers, search=True)[0], 404)
                self.assertEqual(request(server, "/library/search",
                                         {**headers, "Authorization": ""}, search=True)[0], 401)
                for field, invalid in (("Host", "wrong.example"), ("Origin", origin + "/library"),
                                       ("X-Forwarded-Proto", "http"), ("X-Forwarded-Port", "443"),
                                       ("X-Forwarded-Host", "portal.example"),
                                       ("X-Forwarded-Prefix", "/other"),
                                       ("Forwarded", "proto=https"), ("X-Forwarded-For", address)):
                    self.assertEqual(request(server, "/library/search", {**headers, field: invalid},
                                             search=True)[0], 403)
                for key in ("X-Forwarded-Host", "X-Forwarded-Proto", "Origin"):
                    missing = {k: v for k, v in headers.items() if k != key}
                    self.assertEqual(request(server, "/library/search", missing, search=True)[0], 403)

    def test_forwarding_from_wrong_peer_cannot_supply_a_public_origin(self):
        config = plan(external_url="https://portal.example", trusted_proxy="127.0.0.2")
        with serving(config) as server:
            headers = {"Host": "portal.example", "Origin": "https://portal.example",
                       "X-Forwarded-Host": "portal.example", "X-Forwarded-Proto": "https"}
            self.assertEqual(request(server, "/", headers)[0], 403)
            self.assertEqual(request(server, "/search", headers, search=True)[0], 403)

    def test_health_cannot_extend_or_replace_a_session(self):
        with serving(plan()) as server:
            rights = server.service.rights
            with patch.object(rights, "check", wraps=rights.check) as check:
                gateway.check_listener(server)
                check.assert_called_once_with(server.token)
            version, data = rights.store.load()
            next(iter(data["sessions"].values()))["last"] = 0
            rights.store.commit(version, data)
            self.assertEqual(request(server, "/health")[0], 503)
            headers = {"Origin": "http://" + server.gateway.local}
            self.assertEqual(request(server, "/search", headers, search=True)[0], 403)

    def test_race_after_preflight_does_not_replace_listener(self):
        config = plan()
        preflight(config)
        with serving(config) as original:
            with self.assertRaises(NetworkError):
                with serving(config):
                    self.fail("Duplicated listener")
            gateway.check_listener(original)

    def test_network_context_is_explicit(self):
        private = dict(name="portal", bind="10.0.0.2", port=8000, network="isolated",
                       publish=dict(bind="127.0.0.1", port=8080))
        with self.assertRaises(NetworkError):
            gateway.endpoint(validate(dict(schema=1, services=[private])))
        inside = dict(name="portal", bind=private["bind"], port=private["port"], network="host")
        with self.assertRaises(NetworkError):
            validate(dict(schema=1, services=[inside]))
        target = validate(dict(schema=1, services=[inside], trusted_proxy="10.0.0.3",
                               external_url="https://portal.example"))
        self.assertEqual(gateway.endpoint(target), ("10.0.0.2", 8000))
        host = plan()
        host["services"].append({**private, "name": "worker"})
        with serving(host) as server:
            self.assertEqual(server.server_address[0], "127.0.0.1")

    def test_unavailable_module_or_session_cannot_start(self):
        service, token = app._probe(False)
        for modules in (["archive"], ["knowledge"]):
            with self.assertRaises(ValueError):
                with portal.serve(service, token, config=plan(modules=modules)):
                    self.fail("Unexpected module")
        config = plan()
        with self.assertRaises(PermissionError):
            with portal.serve(service, "expired", config=config):
                self.fail("Invalid session")
        preflight(config)

    def run_cli(self, config, *flags):
        stream = io.StringIO()
        with TemporaryDirectory(prefix=f"gateway-{uuid4().hex}-") as tmp:
            path = Path(tmp) / "network.json"
            path.write_text(json.dumps(config), encoding="utf-8-sig")
            argv = ["craft_app", "portal", "--config", str(path), "--supervised", *flags]
            with patch.object(sys, "argv", argv), redirect_stdout(stream), redirect_stderr(stream), \
                    patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO())):
                app.main()
        return stream.getvalue()

    def test_supervised_probe_never_opens_operator_data(self):
        with patch.object(app, "_session", side_effect=AssertionError), patch.dict(os.environ, {}, clear=True):
            self.assertEqual(self.run_cli(plan(), "--probe"), '{"ready":true}\n')

    @unittest.skipUnless(find_spec("craft_knowledge"), "Optional module not installed")
    def test_supervised_knowledge_probe(self):
        with patch.object(app, "knowledge_service", side_effect=AssertionError):
            self.assertEqual(self.run_cli(plan(modules=["knowledge"]), "--probe"), '{"ready":true}\n')

    def test_configured_start_requires_live_session_and_listener(self):
        with patch.object(app, "_session", return_value=app._probe(False)) as session:
            with patch.object(gateway, "check_listener", side_effect=RuntimeError), \
                    patch("builtins.print") as announce, self.assertRaises(RuntimeError):
                self.run_cli(plan())
            session.assert_called_once_with(False)
            announce.assert_not_called()

    def test_config_rejects_duplicate_fields_and_excess_bytes(self):
        with TemporaryDirectory(prefix=f"gateway-{uuid4().hex}-") as tmp:
            path = Path(tmp) / "network.json"
            for content in ('{"schema":1,' + json.dumps(plan())[1:], json.dumps(plan()) + " " * 65537):
                path.write_text(content, encoding="utf-8")
                with self.assertRaises(NetworkError):
                    gateway.load_config(path)
