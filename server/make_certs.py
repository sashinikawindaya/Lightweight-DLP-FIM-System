"""
Create the TLS certificates for the API and dashboard.

    python make_certs.py                         # this machine's names + localhost
    python make_certs.py --host dlp.office.lan --host 192.168.1.10

Writes to server/certs/:
    ca.crt      the private certificate authority. Copy THIS file to every agent
                (client/config/ca.crt) so agents can check they're talking to your server.
    ca.key      the CA's private key. Keep it secret (ideally offline); anyone who has it
                can impersonate your server to the agents.
    server.crt  the server certificate, signed by the CA, valid for the names given.
    server.key  the server's private key. Readable by the server account only.

Run it again to renew or add names: the existing CA is reused, so agents keep
working without a new ca.crt. --new-ca replaces the CA (every agent then needs
the new ca.crt).

Needs the 'cryptography' package (pip install cryptography).
"""
import argparse
import datetime
import ipaddress
import os
import socket
import sys

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
except ImportError:
    sys.exit("This script needs the 'cryptography' package: pip install cryptography")

CERT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "certs")
CA_DAYS = 3650      # 10 years
SERVER_DAYS = 825   # the longest lifetime clients commonly accept

def _now():
    return datetime.datetime.now(datetime.timezone.utc)

def _write(path, data, private=False):
    with open(path, "wb") as f:
        f.write(data)
    if private:
        try:
            os.chmod(path, 0o600)  # effective on Linux/macOS; on Windows restrict the folder's permissions
        except OSError:
            pass
    print(f"  wrote {path}")

def _key_pem(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())

def make_ca():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SMB DLP private CA")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now() - datetime.timedelta(minutes=5))
        .not_valid_after(_now() + datetime.timedelta(days=CA_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                     crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, cert

def make_server_cert(ca_key, ca_cert, hosts):
    key = ec.generate_private_key(ec.SECP256R1())
    sans = []
    for h in hosts:
        try:
            sans.append(x509.IPAddress(ipaddress.ip_address(h)))
        except ValueError:
            sans.append(x509.DNSName(h))
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hosts[0])]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now() - datetime.timedelta(minutes=5))
        .not_valid_after(_now() + datetime.timedelta(days=SERVER_DAYS))
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=True,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                     crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return key, cert

def main():
    parser = argparse.ArgumentParser(description="Create the CA and server certificate for HTTPS.")
    parser.add_argument("--host", action="append", default=[],
                        help="extra DNS name or IP the server is reached at (repeatable)")
    parser.add_argument("--new-ca", action="store_true", help="replace the existing CA (agents need the new ca.crt)")
    parser.add_argument("--out", default=CERT_DIR, help=argparse.SUPPRESS)
    args = parser.parse_args()

    out = args.out
    os.makedirs(out, exist_ok=True)
    ca_crt, ca_key_path = os.path.join(out, "ca.crt"), os.path.join(out, "ca.key")

    if os.path.exists(ca_crt) and os.path.exists(ca_key_path) and not args.new_ca:
        print("Reusing the existing CA.")
        ca_cert = x509.load_pem_x509_certificate(open(ca_crt, "rb").read())
        ca_key = serialization.load_pem_private_key(open(ca_key_path, "rb").read(), password=None)
    else:
        print("Creating a new CA.")
        ca_key, ca_cert = make_ca()
        _write(ca_key_path, _key_pem(ca_key), private=True)
        _write(ca_crt, ca_cert.public_bytes(serialization.Encoding.PEM))

    hosts = []
    for h in ["localhost", "127.0.0.1", "::1", socket.gethostname(), *args.host]:
        if h and h not in hosts:
            hosts.append(h)

    key, cert = make_server_cert(ca_key, ca_cert, hosts)
    _write(os.path.join(out, "server.key"), _key_pem(key), private=True)
    _write(os.path.join(out, "server.crt"), cert.public_bytes(serialization.Encoding.PEM))

    print(f"\nServer certificate valid for: {', '.join(hosts)}")
    print(f"Expires: {cert.not_valid_after_utc:%Y-%m-%d}")
    print("Next: copy certs/ca.crt to each agent as client/config/ca.crt. Never copy ca.key or server.key.")

if __name__ == "__main__":
    main()
