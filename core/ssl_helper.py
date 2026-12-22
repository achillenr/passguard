"""
Générateur de Certificats SSL/TLS auto-signés pour PassGuard.
Permet d'activer le protocole HTTPS local avec Subject Alternative Names (SANs)
pour sécuriser les échanges Wi-Fi et débloquer les APIs biométriques WebAuthn (Face ID / Touch ID).
"""

from datetime import datetime, timedelta, timezone
import ipaddress
import os
import socket
from typing import Tuple, Optional

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def get_default_certs_dir() -> str:
    """Retourne le dossier standard pour stocker les certificats SSL."""
    certs_dir = os.path.join(os.path.expanduser("~"), ".passguard", "certs")
    os.makedirs(certs_dir, exist_ok=True)
    return certs_dir


def generate_self_signed_cert(
    cert_path: str,
    key_path: str,
    local_ips: Optional[list] = None,
    valid_days: int = 365,
) -> None:
    """
    Génère une paire clé privée / certificat X.509 auto-signé avec SANs
    pour localhost, 127.0.0.1 et les adresses IP locales.
    """
    os.makedirs(os.path.dirname(os.path.abspath(cert_path)), exist_ok=True)
    os.makedirs(os.path.dirname(os.path.abspath(key_path)), exist_ok=True)

    # 1. Clé privée ECDSA P-384 (résiste aux dépréciations RSA-2048 / P-256)
    private_key = ec.generate_private_key(ec.SECP384R1())

    # 2. Construction des SANs (Subject Alternative Names)
    san_list = [
        x509.DNSName("localhost"),
        x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
    ]

    # Ajout des IPs réseau fournies
    if local_ips:
        for ip_str in local_ips:
            try:
                san_list.append(x509.IPAddress(ipaddress.ip_address(ip_str)))
            except ValueError:
                pass

    # 3. Métadonnées du certificat
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "FR"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PassGuard Security"),
        x509.NameAttribute(NameOID.COMMON_NAME, "PassGuard Local Server"),
    ])

    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=valid_days))
        .add_extension(
            x509.SubjectAlternativeName(san_list),
            critical=False,
        )
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=False,
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([
                x509.oid.ExtendedKeyUsageOID.SERVER_AUTH,
                x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH,
            ]),
            critical=False,
        )
        .sign(private_key, hashes.SHA384())
    )

    # 4. Écriture de la clé privée PEM
    with open(key_path, "wb") as f:
        f.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    # 5. Écriture du certificat PEM
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


def ensure_ssl_certificates(
    certs_dir: Optional[str] = None,
    extra_ip: Optional[str] = None,
) -> Tuple[str, str]:
    """
    Vérifie l'existence des certificats SSL et les génère si nécessaire.
    Retourne les chemins absolus (cert_path, key_path).
    """
    target_dir = certs_dir or get_default_certs_dir()
    cert_path = os.path.join(target_dir, "cert.pem")
    key_path = os.path.join(target_dir, "key.pem")

    # Si les fichiers existent déjà et ne sont pas vides
    if os.path.exists(cert_path) and os.path.exists(key_path):
        if os.path.getsize(cert_path) > 0 and os.path.getsize(key_path) > 0:
            return cert_path, key_path

    # Détection de l'adresse IP locale Wi-Fi
    ips = ["127.0.0.1"]
    if extra_ip:
        ips.append(extra_ip)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        detected_ip = s.getsockname()[0]
        s.close()
        if detected_ip not in ips:
            ips.append(detected_ip)
    except Exception:
        pass

    generate_self_signed_cert(cert_path, key_path, local_ips=ips)
    return cert_path, key_path
