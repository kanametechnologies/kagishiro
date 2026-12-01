"""Short-lived loopback test CA and TLS contexts. No workstation trust-store edits."""
import ipaddress
import secrets
import ssl
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from protocol import new_key


def name(label):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, label)])


def cert_for(subject, public, issuer, signing_key, use=None):
    now = datetime.now(timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer))
               .public_key(public).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
               .add_extension(x509.BasicConstraints(ca=use is None, path_length=0 if use is None else None), True)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signing_key.public_key()), False)
               .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                            key_encipherment=False, data_encipherment=False, key_agreement=False,
                                            key_cert_sign=use is None, crl_sign=use is None,
                                            encipher_only=False, decipher_only=False), True))
    if use:
        builder = builder.add_extension(x509.ExtendedKeyUsage([use]), False)
    if use == ExtendedKeyUsageOID.SERVER_AUTH:
        builder = builder.add_extension(x509.SubjectAlternativeName(
            [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
    return builder.sign(signing_key, hashes.SHA256())


@contextmanager
def credentials(cert, key):
    # Python's stdlib TLS identity loader accepts paths, then owns the loaded keys in memory.
    password = secrets.token_urlsafe(32).encode()
    temporary = NamedTemporaryFile(prefix="kagishiro-device-tls-", suffix=".pem", delete=False)
    try:
        with temporary:
            temporary.write(cert.public_bytes(serialization.Encoding.PEM))
            temporary.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.BestAvailableEncryption(password)))
        yield temporary.name, None, password
    finally:
        Path(temporary.name).unlink(missing_ok=True)


class LocalTLS:
    def __init__(self):
        ca_name = "SP02-06 temporary root"
        ca_key, gateway_key = new_key(), new_key()
        ca = cert_for(ca_name, ca_key.public_key(), ca_name, ca_key)
        self.ca_pem = ca.public_bytes(serialization.Encoding.PEM).decode("ascii")
        server = cert_for("loopback", gateway_key.public_key(), ca_name, ca_key, ExtendedKeyUsageOID.SERVER_AUTH)
        self.server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.server.minimum_version = ssl.TLSVersion.TLSv1_2
        self.server.load_verify_locations(cadata=self.ca_pem)
        # One port serves A and B; a presented certificate is verified by OpenSSL.
        # Candidate B additionally requires getpeercert() to return a real leaf at each operation.
        self.server.verify_mode = ssl.CERT_OPTIONAL
        with credentials(server, gateway_key) as pair:
            self.server.load_cert_chain(*pair)
        self.anonymous = self.client_context()
        self.devices = {}
        for label in ("alpha", "beta"):
            private = new_key()
            cert = cert_for(label, private.public_key(), ca_name, ca_key, ExtendedKeyUsageOID.CLIENT_AUTH)
            context = self.client_context()
            with credentials(cert, private) as pair:
                context.load_cert_chain(*pair)
            self.devices[label] = (context, private.public_key())

    def client_context(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_verify_locations(cadata=self.ca_pem)
        return context
