"""TLS with per-SNI certificates.

The box's browser runs with --ignore-certificate-errors, so a throwaway CA it has
never seen is accepted. One self-signed CA is generated per install and cached;
each SNI name gets a leaf signed by it.
"""
import datetime
import ipaddress
import os
import ssl

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def _write(path, data):
    with open(path, "wb") as fh:
        fh.write(data)


def _newkey():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def ensure_ca(cert_dir):
    """Return (key, cert) for the installer CA, creating it once."""
    os.makedirs(cert_dir, exist_ok=True)
    key_path = os.path.join(cert_dir, "ca.key")
    crt_path = os.path.join(cert_dir, "ca.crt")
    if os.path.exists(key_path) and os.path.exists(crt_path):
        with open(key_path, "rb") as fh:
            key = serialization.load_pem_private_key(fh.read(), None)
        with open(crt_path, "rb") as fh:
            cert = x509.load_pem_x509_certificate(fh.read())
        return key, cert
    key = _newkey()
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(_name("HDFetchRun Install CA"))
            .issuer_name(_name("HDFetchRun Install CA"))
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    _write(key_path, key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    _write(crt_path, cert.public_bytes(serialization.Encoding.PEM))
    os.chmod(key_path, 0o600)
    return key, cert


def leaf_context(name, ca_key, ca_cert, cert_dir):
    """SSLContext carrying a certificate valid for `name`."""
    safe = name.replace("*", "wild").replace("/", "_")[:120] or "default"
    key_path = os.path.join(cert_dir, safe + ".key")
    crt_path = os.path.join(cert_dir, safe + ".crt")
    if os.path.exists(key_path) and os.path.exists(crt_path):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt_path, key_path)
        return ctx
    key = _newkey()
    now = datetime.datetime.now(datetime.timezone.utc)
    san = [x509.DNSName(name)]
    try:
        san.append(x509.IPAddress(ipaddress.ip_address(name)))
    except ValueError:
        pass
    cert = (x509.CertificateBuilder()
            .subject_name(_name(name))
            .issuer_name(ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName(san), critical=False)
            .sign(ca_key, hashes.SHA256()))
    _write(key_path, key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    _write(crt_path, cert.public_bytes(serialization.Encoding.PEM))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt_path, key_path)
    return ctx


def make_context(cert_dir, events, default_name="dummy.invalid"):
    """SSLContext whose certificate is minted on demand from the SNI name."""
    ca_key, ca_cert = ensure_ca(cert_dir)
    ctx = leaf_context(default_name, ca_key, ca_cert, cert_dir)
    cache = {}

    def on_sni(sslsock, server_name, _ctx):
        if not server_name:
            return None
        if server_name not in cache:
            try:
                cache[server_name] = leaf_context(server_name, ca_key, ca_cert, cert_dir)
            except Exception as exc:      # noqa: BLE001 - never kill the listener
                events.log("tls_cert_error", name=server_name, error=str(exc))
                return None
            events.log("tls_cert", name=server_name)
        sslsock.context = cache[server_name]
        sslsock.hdfi_sni = server_name      # server_hostname is client-only
        return None

    ctx.set_servername_callback(on_sni)
    return ctx
