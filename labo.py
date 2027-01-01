"""Démonstration locale de validation HTTPS. Lancer avec Python 3.13."""
import secrets
import socket
import ssl
from datetime import datetime, timedelta, timezone
from http.client import HTTPResponse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

SITE = "site.test"


def identite(nom):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, nom)])


def emettre(sujet, cle_publique, cle_ca, debut, fin, racine=False):
    certificat = (
        x509.CertificateBuilder()
        .subject_name(sujet)
        .issuer_name(identite("CA-LAB-ROOT"))
        .public_key(cle_publique)
        .serial_number(x509.random_serial_number())
        .not_valid_before(debut)
        .not_valid_after(fin)
        .add_extension(x509.BasicConstraints(racine, 0 if racine else None), True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(cle_publique), False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(cle_ca.public_key()), False)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=not racine,
            data_encipherment=False, key_agreement=False, key_cert_sign=racine,
            crl_sign=racine, encipher_only=False, decipher_only=False), True)
    )
    if not racine:
        certificat = certificat.add_extension(x509.SubjectAlternativeName([x509.DNSName(SITE)]), False)
        certificat = certificat.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
    return certificat.sign(cle_ca, hashes.SHA256())


def preparer(dossier):
    maintenant = datetime.now(timezone.utc)
    jour = timedelta(days=1)
    cle_ca = rsa.generate_private_key(65537, 3072)
    ca = emettre(identite("CA-LAB-ROOT"), cle_ca.public_key(), cle_ca,
                 maintenant - 3*jour, maintenant + 362*jour, True)
    cle = rsa.generate_private_key(65537, 2048)
    csr = x509.CertificateSigningRequestBuilder().subject_name(identite(SITE)).sign(cle, hashes.SHA256())
    if not csr.is_signature_valid or csr.subject != identite(SITE):
        raise ValueError("Demande de signature invalide")
    (dossier / "serveur.csr").write_bytes(csr.public_bytes(ser.Encoding.PEM))
    certificats = {"ca": ca}
    for nom, debut, fin in [("serveur", maintenant - timedelta(minutes=5), maintenant + 89*jour),
                            ("expire", maintenant - 2*jour, maintenant - jour)]:
        certificats[nom] = emettre(csr.subject, csr.public_key(), cle_ca, debut, fin)
    for nom, cert in certificats.items():
        (dossier / f"{nom}.pem").write_bytes(cert.public_bytes(ser.Encoding.PEM))
        print(f"{nom} | {cert.subject.rfc4514_string()} | émetteur {cert.issuer.rfc4514_string()}")
        print(f"  {cert.not_valid_before_utc} au {cert.not_valid_after_utc}")
        print("  SHA-256", cert.fingerprint(hashes.SHA256()).hex(":"))
    # Seule la clé serveur chiffrée passe brièvement sur disque pour ssl.
    contextes = {}
    with TemporaryDirectory() as tmp:
        chemin = Path(tmp) / "serveur.key"
        secret = secrets.token_hex(32).encode()
        chemin.write_bytes(cle.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8,
                                             ser.BestAvailableEncryption(secret)))
        for nom in ("serveur", "expire"):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(dossier / f"{nom}.pem", chemin, secret)
            contextes[nom] = ctx
    return contextes


class Page(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/":
            return self.send_error(404)
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"Bienvenue sur site.test")

    def log_message(self, *args):
        pass


def consulter(adresse, nom, ca):
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if ca:
        client.load_verify_locations(cafile=ca)
    with socket.create_connection(adresse, timeout=5) as tcp:
        with client.wrap_socket(tcp, server_hostname=nom) as tls:
            version = tls.version()
            tls.sendall(f"GET / HTTP/1.0\r\nHost: {nom}\r\n\r\n".encode())
            with HTTPResponse(tls) as reponse:
                reponse.begin()
                if reponse.status != 200 or reponse.read() != b"Bienvenue sur site.test":
                    raise RuntimeError("Réponse HTTPS inattendue")
                return f"HTTP 200 | {version} | {tls.cipher()[0]}"


def demonstration():
    dossier = Path(__file__).resolve().parent / "resultats"
    dossier.mkdir(exist_ok=True)
    contextes = preparer(dossier)
    ca = dossier / "ca.pem"
    tests = [
        ("T1 - certificat valide", SITE, ca, None),
        ("T2 - CA inconnue", SITE, None, 20),
        ("T3 - nom incorrect", "autre.test", ca, 62),
        ("T4 - certificat expiré", SITE, ca, 10),
    ]
    for contexte, scenarios in [(contextes["serveur"], tests[:3]), (contextes["expire"], tests[3:])]:
        with HTTPServer(("127.0.0.1", 0), Page) as serveur:
            serveur.socket = contexte.wrap_socket(serveur.socket, server_side=True)
            thread = Thread(target=serveur.serve_forever, args=(0.05,), daemon=True)
            thread.start()
            try:
                for titre, nom, confiance, attendu in scenarios:
                    try:
                        detail = consulter(serveur.server_address, nom, confiance)
                    except ssl.SSLCertVerificationError as erreur:
                        if erreur.verify_code != attendu:
                            raise
                        detail = f"refus attendu ({erreur.verify_code}) | {erreur.verify_message}"
                    else:
                        if attendu is not None:
                            raise RuntimeError(f"{titre} : connexion acceptée à tort")
                    print(f"[OK] {titre} : {detail}")
            finally:
                serveur.shutdown()
                thread.join()


if __name__ == "__main__":
    demonstration()

