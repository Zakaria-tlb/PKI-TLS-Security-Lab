"""Ubuntu-CA seulement. Produit une CRL de démonstration isolée pour site.test."""
import getpass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization


def creer(dossier, secret):
    ca = x509.load_pem_x509_certificate((dossier / "ca.crt").read_bytes())
    serveur = x509.load_pem_x509_certificate((dossier / "server.crt").read_bytes())
    cle = serialization.load_pem_private_key((dossier / "ca.key").read_bytes(), password=secret)
    if cle.public_key().public_numbers() != ca.public_key().public_numbers():
        raise ValueError("La clé ne correspond pas à ca.crt.")
    if not ca.extensions.get_extension_for_class(x509.KeyUsage).value.crl_sign:
        raise ValueError("La CA ne peut pas signer de CRL.")
    serveur.verify_directly_issued_by(ca)
    noms = serveur.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    if "site.test" not in noms.get_values_for_type(x509.DNSName):
        raise ValueError("Le certificat ne couvre pas site.test.")
    maintenant = datetime.now(timezone.utc)
    entree = (x509.RevokedCertificateBuilder().serial_number(serveur.serial_number)
              .revocation_date(maintenant).build())
    liste = (x509.CertificateRevocationListBuilder().issuer_name(ca.subject)
             .last_update(maintenant).next_update(maintenant + timedelta(days=7))
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()), False)
             .add_extension(x509.CRLNumber(int(maintenant.timestamp())), False)
             .add_revoked_certificate(entree).sign(cle, hashes.SHA256()))
    if not liste.is_signature_valid(ca.public_key()):
        raise ValueError("Signature CRL invalide.")
    sortie = dossier / "labo.crl.pem"
    sortie.write_bytes(liste.public_bytes(serialization.Encoding.PEM))
    print(f"CRL du laboratoire : {sortie}")
    print(f"Numéro de série révoqué : {serveur.serial_number:X}")
    print("Validité de la liste : 7 jours. Ne distribuer que dans le laboratoire.")


if __name__ == "__main__":
    creer(Path(__file__).resolve().parent, getpass.getpass("Phrase secrète de ca.key : ").encode())
