"""Yerel sertifika kurulumu ve doğrulanmış TLS taşıması."""
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
import os
from pathlib import Path
import socket
import ssl

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def paths():
    root = Path(__file__).resolve().parent
    return (Path(os.getenv("SMS_TLS_CERT", root / "server.crt")),
            Path(os.getenv("SMS_TLS_KEY", root / "server.key")))


def provision(*addresses):
    cert_file, key_file = paths()
    if cert_file.exists() or key_file.exists():
        raise FileExistsError("Mevcut sertifika veya anahtarın üzerine yazılamaz.")
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Halka")])
    now = datetime.now(timezone.utc)
    names = [x509.DNSName("localhost"), x509.IPAddress(ip_address("127.0.0.1"))]
    names.extend(x509.IPAddress(ip_address(addr)) for addr in addresses)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName(names), critical=False)
            .sign(key, hashes.SHA256()))
    with os.fdopen(os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    with cert_file.open("xb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


def server_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.num_tickets = 0
    ctx.load_cert_chain(*paths())
    return ctx


def connect(host, port, timeout=8):
    ctx = ssl.create_default_context(cafile=str(paths()[0]))
    with socket.create_connection((host, port), timeout=timeout) as sock:
        return ctx.wrap_socket(sock, server_hostname=host)


if __name__ == "__main__":
    import sys
    provision(*sys.argv[1:])
