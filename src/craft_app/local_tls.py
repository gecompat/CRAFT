"""Create an independent portal configuration without changing system trust."""

import argparse
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
import json
from pathlib import Path
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from craft_shared.network import validate


def _write(path, data, created):
    with path.open("xb") as stream:
        created.append(path)
        stream.write(data)


def _generate(directory, hostname, created):
    try:
        identity = x509.IPAddress(ip_address(hostname))
    except ValueError:
        identity = x509.DNSName(hostname.encode("idna").decode("ascii"))
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "CRAFT local portal")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName([identity]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH]),
                           critical=False)
            .sign(key, hashes.SHA256()))
    private = directory / "portal.key"
    public = directory / "portal.pem"
    _write(private, key.private_bytes(serialization.Encoding.PEM,
                                     serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()), created)
    private.chmod(0o600)
    _write(public, cert.public_bytes(serialization.Encoding.PEM), created)
    return {"certfile": str(public), "keyfile": str(private)}


def create(directory: Path, hostname: str, *, plan=None):
    """Exclusively create the destination. Never replace an existing key."""
    directory = directory.absolute()
    directory.mkdir(mode=0o700)
    created = []
    try:
        tls = _generate(directory, hostname, created)
        if plan is not None:
            config = dict(plan, tls=tls)
            validate(config)
            _write(directory / "network.json", json.dumps(config, indent=2).encode(), created)
        return tls
    except BaseException:
        for path in reversed(created):
            path.unlink(missing_ok=True)
        directory.rmdir()
        raise


def setup(directory, bind, port, host=None):
    address = ip_address(bind)
    host = host or str(address)
    authority = f"[{host}]" if ":" in host else host
    url = f"https://{authority}:{port}"
    if urlsplit(url).hostname != host.lower():
        raise ValueError("Invalid host")
    plan = {"schema": 1, "services": [{"name": "portal", "bind": str(address), "port": port}],
            "external_url": url}
    return create(directory, host, plan=plan)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="New folder under a private parent")
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--host", help="DNS name or IP used by clients")
    parser.add_argument("--port", type=int, default=8181)
    args = parser.parse_args()
    try:
        tls = setup(args.directory, args.bind, args.port, args.host)
    except (ValueError, OSError):
        parser.error("Cannot create configuration. Check address, port and new private folder.")
    cert = x509.load_pem_x509_certificate(Path(tls["certfile"]).read_bytes())
    print("Created network.json. Verify portal.pem on each client before use.")
    print("SHA-256", cert.fingerprint(hashes.SHA256()).hex(":"))


if __name__ == "__main__":
    main()
