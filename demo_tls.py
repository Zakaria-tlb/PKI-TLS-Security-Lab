"""Tableau local de validation HTTPS. Exécuter sur Ubuntu-Client à côté de ca.crt."""
import argparse
import hashlib
from datetime import datetime, timezone
import json
import socket
import ssl
from http.client import HTTPException, HTTPResponse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

CA = Path(__file__).with_name("ca.crt")
DATE_TEST = datetime(2027, 4, 1, tzinfo=timezone.utc)
HOST, PORT = "site.test", 4443
LOCAL = "127.0.0.1:8765"


class Reception(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/":
            return self.send_error(404)
        page = (CA.parent / "www" / "index.html").read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(page)

    def do_POST(self):
        if self.path != "/message":
            return self.send_error(404)
        try:
            taille = int(self.headers.get("Content-Length", "0"))
            if not 1 <= taille <= 1024:
                return self.send_error(413)
            corps = self.rfile.read(taille)
            if len(corps) != taille:
                return self.send_error(400)
            texte = corps.decode("utf-8")
        except ValueError:
            return self.send_error(400)
        digest = hashlib.sha256(corps).hexdigest()
        print(f"\n{self.client_address[0]} · {self.connection.version()} · {taille} octets"
              f"\nMessage reçu : {texte!r}\nSHA-256 : {digest}", flush=True)
        retour = json.dumps(dict(texte=texte, sha256=digest)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(retour)))
        self.end_headers()
        self.wfile.write(retour)


def generer_crl(dossier, secret):
    """Ubuntu-CA uniquement. Liste de démonstration dédiée au certificat de site.test."""
    from datetime import timedelta
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization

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


def inspecter(der=None):
    """Lecture locale ou certificat obtenu par une connexion TLS vérifiée."""
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    racine = x509.load_pem_x509_certificate(CA.read_bytes())
    cert = (x509.load_der_x509_certificate(der) if der else
            x509.load_pem_x509_certificate(CA.with_name("server.crt").read_bytes()))
    maintenant = datetime.now(timezone.utc)

    def date(t):
        return t.strftime("%d/%m/%Y · %H:%M UTC")

    def fiche(c):
        cle = c.public_key()
        algo = "RSA" if isinstance(cle, rsa.RSAPublicKey) else type(cle).__name__
        try:
            san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            noms = ", ".join(str(v.value) for v in san)
        except x509.ExtensionNotFound:
            noms = "Aucun"
        return {"Sujet": c.subject.rfc4514_string(), "Émetteur": c.issuer.rfc4514_string(),
                "Noms alternatifs (SAN)": noms, "Numéro de série": f"{c.serial_number:X}",
                "Clé publique": f"{algo} · {cle.key_size} bits",
                "Signature": "RSA PKCS#1 v1.5 · SHA-256" if c.signature_algorithm_oid == x509.SignatureAlgorithmOID.RSA_WITH_SHA256 else c.signature_algorithm_oid.dotted_string,
                "Début": date(c.not_valid_before_utc), "Expiration": date(c.not_valid_after_utc),
                "Période actuelle": "En cours" if c.not_valid_before_utc <= maintenant <= c.not_valid_after_utc
                    else ("Expirée" if maintenant > c.not_valid_after_utc else "Pas encore valide"),
                "Empreinte SHA-256": c.fingerprint(hashes.SHA256()).hex(":").upper()}

    try:
        cert.verify_directly_issued_by(racine)
        signe = True
    except (InvalidSignature, ValueError, TypeError):
        signe = False
    info = {"serveur": fiche(cert), "racine": fiche(racine), "signe": signe,
            "pem": cert.public_bytes(serialization.Encoding.PEM).decode(),
            "source": "Connexion TLS à site.test" if der else "Fichier local server.crt",
            "crl": {"État": "Liste absente · révocation indéterminée"}}
    chemin = CA.with_name("labo.crl.pem")
    if chemin.exists():
        try:
            liste = x509.load_pem_x509_crl(chemin.read_bytes())
            usage = racine.extensions.get_extension_for_class(x509.KeyUsage).value
            if (not signe or not usage.crl_sign or liste.issuer != racine.subject
                    or not liste.is_signature_valid(racine.public_key())):
                raise ValueError("Signature ou émetteur incorrect")
            if not liste.next_update_utc or not liste.last_update_utc <= maintenant < liste.next_update_utc:
                raise ValueError("Liste expirée ou hors période")
            entree = liste.get_revoked_certificate_by_serial_number(cert.serial_number)
            info["crl"] = {"État": "Certificat révoqué" if entree is not None else "Numéro absent de cette CRL",
                           "Émetteur": liste.issuer.rfc4514_string(),
                           "Publication": date(liste.last_update_utc), "À renouveler avant": date(liste.next_update_utc)}
            if entree is not None:
                info["crl"]["Révoqué le"] = date(entree.revocation_date_utc)
        except (ValueError, x509.ExtensionNotFound) as exc:
            info["crl"] = {"État": "Liste inutilisable · révocation indéterminée", "Détail": str(exc)}
    return info


def tester(mode, message=b""):
    contexte = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if mode != "inconnue":
        contexte.load_verify_locations(cafile=str(CA))
    if mode == "crl":
        chemin = CA.with_name("labo.crl.pem")
        if not chemin.exists():
            return dict(etat="CRL absente", motif="Copie labo.crl.pem dans le dossier client. Envoi bloqué.", envoye=False)
        try:
            contexte.load_verify_locations(cafile=str(chemin))
        except ssl.SSLError:
            return dict(etat="CRL illisible", motif="Liste de révocation invalide. Envoi bloqué.", envoye=False)
        contexte.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    ip = socket.gethostbyname(HOST)
    nom = ip if mode == "ip" else HOST
    resultat = dict(nom=nom, ip=ip, tcp=False, envoye=False, etat="Erreur de connexion")
    try:
        with socket.create_connection((ip, PORT), timeout=5) as tcp:
            resultat["tcp"] = True
            with contexte.wrap_socket(tcp, server_hostname=nom) as tls:
                if mode == "inspect":
                    der = tls.getpeercert(True)
                    try:
                        tls.settimeout(1)
                        tls.unwrap().close()
                    except OSError:
                        pass
                    return inspecter(der)
                cert = tls.getpeercert()
                issuer = dict(pair for field in cert["issuer"] for pair in field)
                resultat.update(version=tls.version(), suite=tls.cipher()[0],
                                emetteur=issuer.get("commonName", "?"),
                                empreinte=hashlib.sha256(tls.getpeercert(True)).hexdigest(),
                                fin=cert["notAfter"])
                # TLS a validé le serveur à la date réelle. T4 simule ensuite la date
                # sur ce même certificat, avant tout envoi de données HTTP.
                if mode == "expire":
                    fin = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
                    resultat.update(simulation=True, date_test=DATE_TEST.strftime("%d/%m/%Y %H:%M UTC"),
                                    expire=DATE_TEST > fin)
                    if resultat["expire"]:
                        resultat.update(etat="Certificat expiré · simulation",
                                        motif="La date simulée dépasse la fin de validité. Envoi bloqué.")
                        try:
                            tls.settimeout(1)
                            tls.unwrap().close()
                        except OSError:
                            # Le serveur peut fermer le socket sans répondre au close_notify.
                            pass
                        return resultat
                requete = "GET /" if not message else "POST /message"
                entete = (f"{requete} HTTP/1.1\r\nHost: {nom}:{PORT}\r\nConnection: close\r\n"
                          f"Content-Type: text/plain; charset=utf-8\r\nContent-Length: {len(message)}\r\n\r\n")
                resultat.update(envoye=None, etat="Envoi interrompu")
                tls.sendall(entete.encode() + message)
                resultat["requete"] = requete
                resultat.update(envoye=True, etat="Réponse non confirmée")
                with HTTPResponse(tls) as reponse:
                    reponse.begin()
                    contenu = reponse.read(131072)
                    resultat.update(etat=f"HTTP {reponse.status}")
                    if not message:
                        resultat["page"] = contenu.decode("utf-8","replace")
                    elif reponse.status == 200:
                        recu = json.loads(contenu)
                        empreinte = hashlib.sha256(message).hexdigest()
                        ok = recu["sha256"] == empreinte and recu["texte"].encode() == message
                        resultat.update(recu=recu["texte"], depart=empreinte, arrivee=recu["sha256"],
                                        identique=ok, octets=len(message))
                        if not ok:
                            resultat["etat"] = "Réponse différente"
                    else:
                        resultat["motif"] = "Vérifie que demo_tls.py --serveur est lancé sur Ubuntu-Server."
    except ssl.SSLCertVerificationError as exc:
        resultat.update(etat="Refus TLS", code=exc.verify_code, motif=exc.verify_message)
        if mode == "crl":
            resultat["etat"] = {23:"Certificat révoqué", 3:"CRL introuvable", 8:"Signature CRL invalide",
                                11:"CRL à venir", 12:"CRL expirée"}.get(exc.verify_code,"Refus TLS")
    except (OSError, ValueError, HTTPException, KeyError, TypeError, AttributeError) as exc:
        if resultat.get("envoye"):
            resultat["etat"] = "Réponse non confirmée"
        resultat["motif"] = str(exc)
    return resultat


PAGE = r"""<!doctype html><html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Observatoire TLS · Laboratoire PKI</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f3f6fa;color:#152c43;font:15px/1.5 system-ui}
main{max-width:1150px;margin:auto;padding:22px 4%}header,aside,.bar{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
header{border-bottom:1px solid #ccd6dd;padding-bottom:14px}b,small{letter-spacing:1px;font-size:12px}
h1{font-size:clamp(26px,4vw,38px);letter-spacing:-1px;margin:18px 0 4px}p{margin:0 0 13px;color:#465c72}
section{display:grid;grid-template-columns:repeat(5,1fr);gap:10px}
button,article{border:1px solid #cedae4;background:white;padding:14px;border-radius:12px}
button{cursor:pointer;text-align:left;font:inherit;color:inherit}button:hover,button[aria-pressed=true]{border-color:#008478;box-shadow:inset 0 0 0 1px #008478;background:#eefffa}
button:disabled{cursor:wait;opacity:.65}strong{display:block;font-size:16px;margin:4px 0}small{color:#007366}
article{margin-top:16px;padding:20px}aside{background:#132d46;color:white;padding:12px 18px;border-radius:9px}
aside span{font-size:14px}h2{margin:0;font-size:20px}pre{font:14px/1.7 monospace;white-space:pre-wrap;overflow-wrap:anywhere}
iframe{border:0;border-radius:12px;background:#0f172a;width:100%;height:450px}
footer{margin-top:16px;color:#526579;font-size:14px}
input{width:100%;padding:11px;border:1px solid #8295a7;border-radius:8px;font:inherit;margin:5px 0 14px}
#preuve{background:#edf8f4;color:#135948;border-radius:10px;padding:12px;white-space:pre-wrap;overflow-wrap:anywhere}
#preuve:empty{display:none}#preuve[data-ok="false"]{background:#fff1df;color:#833813}
ol{display:grid;grid-template-columns:repeat(3,1fr);gap:9px;padding:0;list-style:none}
li{background:#f3f6fa;padding:10px 13px;border-radius:8px;border-left:4px solid #9aabbc;font-size:13px;color:#475e74}
li strong{font-size:15px;margin:0 0 3px;color:#152c43}
li.ok{border-color:#008270;background:#edf9f6;color:#005e51}
li.non{border-color:#bf4030;background:#fff0ee;color:#96281c}
summary{cursor:pointer;font-weight:600;color:#155f79}details{margin:10px 0}
.bar button{padding:7px 12px;font-size:14px;margin:3px 0}
.scroll{overflow:auto;max-height:360px}table{width:100%;border-collapse:collapse;font-size:14px}
td,th{text-align:left;padding:10px;border-bottom:1px solid #dee6eb;white-space:nowrap}
th{background:#eef3f7;position:sticky;top:0}td.ok{color:#006e59}td.non{color:#a22d1e}
#stockage,#aide{font-size:13px;margin:8px 0}
#t5{background:#f6f3ff;border-color:#bcb4e2}#t5 small{color:#584199}
#t5[aria-pressed=true]{box-shadow:inset 0 0 0 2px #6445b0}
#scene{background:#10283f;color:white;border-radius:14px;padding:18px;margin-top:16px}
#scene small{color:#96e9de}#scene p{color:#deebfa;margin:5px 0}
#scene button{color:white;background:#233f5b;border-color:#57718a}
#scene button:disabled{opacity:.45;cursor:default}#scene #lecture{color:#082839;background:#93ede1}
#schema{display:block;width:100%;max-height:208px;margin:auto}
#schema text{fill:#f3f7ff;font:600 19px system-ui;text-anchor:middle}
#schema .sub{font:15px system-ui;fill:#b7cde3}
.icone{stroke:#b0cce7;stroke-width:3;fill:none;stroke-linecap:round;stroke-linejoin:round}
.halo{fill:#213e57;stroke:#55728b;stroke-width:2}
[data-phase="0"] #client .halo,[data-phase="2"] #client .halo{stroke:#70e2cf}
[data-phase="1"] #tiers .halo{stroke:#ffd087}
[data-phase="3"] #client .halo,[data-phase="4"] #client .halo{stroke:#ff9983;fill:#603b44}
#schema .trajet,#schema #refus{display:none}
[data-phase="0"] #schema #aller,[data-phase="1"] #schema #retour,
[data-phase="3"] #schema #refus,[data-phase="4"] #schema #refus{display:block}
@keyframes traverser{from{transform:translateX(0)}to{transform:translateX(210px)}}
@keyframes verifier{50%{stroke-width:7}}
#aller g,#retour g{animation:traverser 2s ease-in-out both}
#retour g{animation-direction:reverse}
[data-phase="2"] #client .halo{animation:verifier 1s ease-in-out 3}
#scene.pause *{animation-play-state:paused}
#scene .comparaison{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:12px}
.comparaison div{padding:10px 14px;background:#1b3852;border-radius:8px;border-left:3px solid #75dccf}
.comparaison div+div{border-color:#ffd087}
#scene h2{font-size:19px}#scene progress{width:100%;height:9px;accent-color:#72dfcc}
#scene .explication{min-height:108px;padding:10px 0}
#scene[data-phase="4"] h2,#scene[data-phase="3"] h2{color:#ffb59d}
#scene[data-phase="depart"] #schema #texteA,#scene[data-phase="livre"] #schema #texteB{display:block}
#texteA g,#texteB g{animation:traverser 2s ease-in-out both}
#scene[data-phase="modifie"] #tiers .halo{stroke:#ffb288;animation:verifier 1s ease-in-out 3}
#scene[data-phase="livre"] #dest .halo{stroke:#ffb288}
#scene[data-phase="livre"] #lien{stroke:#ffb288;stroke-dasharray:none}
#scene [hidden]{display:none}
#scene .comparaison div{min-width:0;overflow-wrap:anywhere}
#scene .comparaison strong{white-space:pre-wrap}
#scene #chapitre{color:#ffda9b;font-weight:600}
#scene .editeur{margin-top:12px;border-top:1px solid #496174;padding-top:10px}
#scene summary{color:#a9ebdf}
#scene input{background:#f4f7fb;color:#152c43}
#scene #conclusion{border-left:3px solid #91efda;background:#1b3852;padding:12px;margin:12px 0}
#scene #conclusion strong{color:#96e9de}
@media(prefers-reduced-motion:reduce){#scene *{animation:none!important}}
@media(max-width:960px){section,ol{grid-template-columns:repeat(2,1fr)}article{padding:14px}#t5{grid-column:1/-1}}
@media(max-width:600px){#scene .comparaison{grid-template-columns:1fr}#scene{padding:12px}#schema text{font-size:25px}#schema .sub{display:none}}
@media(max-width:480px){section,ol{grid-template-columns:1fr}}
[hidden]{display:none!important}
body{background:#edf2f6;color:#142e46}
main{max-width:1210px;padding:24px 4% 44px}
.haut{background:#0d2338;color:#fff}
header,nav{max-width:1210px;margin:auto;padding:0 4%}
header{border:0;padding-top:21px;padding-bottom:19px}
.logo{display:flex;align-items:center;gap:12px;font-weight:700;font-size:21px;letter-spacing:-.6px}
.logo svg{width:37px;height:40px;color:#65e5cb}
header code{color:#abe9db;font-size:14px;border:1px solid #365568;border-radius:30px;padding:6px 15px}
nav{display:flex;gap:26px;overflow-x:auto}
nav button,nav button:hover{background:none;color:#c2cfde;border:0;box-shadow:none;border-radius:0;padding:10px 0;border-bottom:3px solid transparent;white-space:nowrap}
nav button[aria-selected=true],nav button:hover{border-color:#72e8ce;color:white}
h1{margin-top:4px;font-size:clamp(26px,3vw,34px)}
article,section button{box-shadow:0 3px 12px #122d4806;border-radius:14px}
section{grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;margin-top:16px}
section button{position:relative;padding:15px 18px;color:#465c72;font-size:14px}
section strong{font-size:17px;color:#132f46}
section button:after{content:'↗';position:absolute;right:14px;top:10px;font-size:20px;color:#628095}
section button[aria-pressed=true]:after{color:#007366;content:'●';font-size:16px}
#t5{grid-column:auto}
#crlTest small{color:#a24512}
input{border-color:#aebecf;border-radius:10px}
button:focus-visible,input:focus-visible{outline:3px solid #2680c9;outline-offset:2px}
.inspectActions{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
.principal,.principal:hover{background:#006e62;color:white;border-color:#006e62}
.fiches{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:15px}
.fiches article{min-width:0}
dl{margin-bottom:0}dt{font-size:13px;color:#52667e}dd{margin:2px 0 12px;overflow-wrap:anywhere;font-family:monospace}
#portee{background:#e1eef8;border-radius:10px;padding:14px;color:#163f5e;margin:14px 0 0}
#source{padding:12px 0;overflow-wrap:anywhere}
#lienCA{color:#d4f9ee}#ficheCRL{border-top:4px solid #dc8939}
#ficheCRL dl{display:grid;grid-template-columns:minmax(105px,25%) 1fr;gap:6px}
@media(max-width:780px){section{grid-template-columns:repeat(2,minmax(0,1fr))}.fiches{grid-template-columns:1fr}nav{gap:18px}}
@media(max-width:480px){section{grid-template-columns:1fr}header code{display:none}}
</style></head><body>
<div class="haut"><header><div class="logo"><svg viewBox="0 0 40 44" fill="none" stroke="currentColor" stroke-width="2.6" aria-hidden="true"><path d="M20 2L36 8V21Q36 33 20 42Q4 33 4 21V8Z"/><path d="M12 21L18 27L29 15"/></svg>Observatoire TLS</div><code>site.test:4443</code></header>
<nav aria-label="Outils"><button id="navTests" aria-selected="true">Transmission</button><button id="navCert">Inspecteur X.509</button><button id="navSim">Simulation MITM</button><button id="navLog">Historique</button></nav></div>
<main>
<div id="inspection" hidden>
<small>IDENTITÉ ET CONFIANCE</small><h1>Inspecteur X.509</h1>
<p>Lis les certificats locaux ou demande le certificat du serveur en direct. Aucun message applicatif n’est envoyé.</p>
<div class="inspectActions"><button class="principal" id="direct">Inspecter site.test</button><button id="disque">Lire les fichiers locaux</button><button hidden id="pem">Télécharger le certificat public</button></div>
<p id="portee">L’inspection en direct vérifie le nom et la chaîne TLS avant de lire le certificat. Le mode local vérifie sa signature par la CA. Seul T6 impose la CRL pendant la connexion.</p>
<div id="source" role="status">Choisis une source pour commencer.</div>
<div id="certs" hidden>
<aside><h2>Chaîne du laboratoire</h2><span id="lienCA"></span></aside>
<article id="ficheCRL"><small>RÉVOCATION</small><h2>Liste signée de la CA</h2><dl id="liste"></dl></article>
<div class="fiches"><article><small>01 / SERVEUR</small><h2>Certificat présenté</h2><dl id="leaf"></dl></article>
<article><small>02 / AUTORITÉ</small><h2>Racine locale</h2><dl id="root"></dl></article></div>
</div></div>
<div id="tests">
<small>LABORATOIRE PKI / UBUNTU-CLIENT</small>
<h1>Tester la confiance TLS</h1>
<p>Choisis un scénario. Seul T6 consulte la liste de révocation. T5 est une animation hors réseau.</p>
<label>Message de démonstration · 240 caractères maximum
<input id="message" maxlength="240" autocomplete="off" value="Votre note est de 18/20." placeholder="Champ vide pour GET /"></label>
<section>
<button data-test="valide"><small>T1 / CONFIANCE</small><strong>CA approuvée</strong>Vérifier site.test avec ca.crt</button>
<button data-test="inconnue"><small>T2 / ÉMETTEUR</small><strong>CA inconnue</strong>Liste de confiance vide</button>
<button data-test="ip"><small>T3 / IDENTITÉ</small><strong>Adresse IP</strong>Vérifier l’IP au lieu du nom</button>
<button data-test="expire"><small>T4 / VALIDITÉ</small><strong>Certificat expiré</strong>Simuler le 1er avril 2027</button>
<button id="t5" data-test="mitm"><small>T5 / SIMULATION</small><strong>MITM · message modifié</strong>Comparer sans et avec TLS</button>
<button id="crlTest" data-test="crl"><small>T6 / RÉVOCATION</small><strong>Contrôler la CRL</strong>Vérifier la liste signée avant l’envoi</button>
</section>
<div id="scene" hidden>
<div class="bar"><small>T5 / SIMULATION MITM</small><span>Hors réseau · aucun message envoyé</span></div>
<p id="chapitre"></p>
<svg id="schema" viewBox="0 0 840 182" role="img" aria-label="Simulation du trajet entre un client, un intermédiaire fictif et le serveur.">
<path d="M154 68H370" stroke="#84d4d1" stroke-width="2"/>
<path id="lien" d="M470 68H686" stroke="#7693ae" stroke-width="2" stroke-dasharray="5 8"/>
<g id="client" transform="translate(104 68)"><circle r="45" class="halo"/>
<path class="icone" d="M-23 -17h46v29h-46zM0 12v8M-12 20h24M-12 -7l12 9 12-9"/>
<text y="76">Client</text><text class="sub" y="99">Ubuntu-Client</text></g>
<g id="tiers" transform="translate(420 68)"><circle r="45" class="halo"/>
<path class="icone" d="M-17 -23h25l10 10v35h-35zM8 -23v11h10M-9 -5h18M-9 3h10M-9 11h9"/>
<text y="76">Intermédiaire</text><text class="sub" y="99">Acteur fictif</text></g>
<g id="dest" transform="translate(736 68)"><circle r="45" class="halo"/>
<path class="icone" d="M-22 -19h44v15h-44zM-22 4h44v15h-44zM-14 -11h3M-14 12h3"/>
<text y="76">Serveur</text><text class="sub" y="99">site.test</text></g>
<g class="trajet" id="aller"><text x="262" y="42">Client Hello →</text><g><circle cx="157" cy="68" r="8" fill="#75efce"/></g></g>
<g class="trajet" id="retour"><text x="262" y="42">← Certificat</text><g><rect x="148" y="56" width="18" height="24" rx="3" fill="#ffca77"/></g></g>
<g class="trajet" id="texteA"><text x="262" y="42">Original →</text><g><rect x="145" y="59" width="24" height="18" rx="3" fill="#75efce"/><path d="M146 60l11 9 11-9" stroke="#10283f" fill="none"/></g></g>
<g class="trajet" id="texteB"><text x="578" y="42">Modifié →</text><g><rect x="463" y="59" width="24" height="18" rx="3" fill="#ffb288"/><path d="M464 60l11 9 11-9" stroke="#10283f" fill="none"/></g></g>
<g id="refus"><circle cx="262" cy="68" r="22" fill="#ab382d"/><path d="M254 60l16 16m0-16l-16 16" stroke="white" stroke-width="4"/></g>
</svg>
<div class="comparaison"><div>Texte du client<strong id="original"></strong></div><div><span id="cible"></span><strong id="copie"></strong></div></div>
<div class="comparaison" id="autorites"><div>Racine approuvée<strong>CA-LAB-ROOT</strong></div><div>Émetteur fictif<strong id="emetteurSim">En attente</strong></div></div>
<progress id="avancement" max="8" value="1" aria-label="Progression"></progress>
<div class="explication" aria-live="polite"><h2 id="phase"></h2><p id="explication"></p></div>
<div class="bar"><div><button id="precedent">← Précédent</button> <button id="lecture">Pause</button> <button id="suivant">Suivant →</button></div><button id="rejouer">↻ Rejouer</button></div>
<div id="conclusion" hidden><strong>Deux protections différentes</strong>Le client vérifie le certificat pour authentifier le serveur avant l’envoi. Une fois la connexion établie, TLS vérifie l’intégrité de chaque enregistrement. Si les données chiffrées sont altérées, leur authentification échoue et le destinataire les rejette.</div>
<details class="editeur"><summary>Personnaliser la modification fictive</summary>
<label>Texte de remplacement pour la scène A
<input id="alternative" maxlength="240" autocomplete="off" value="Votre note est de 08/20."></label>
<p>Modifie le message d’origine en haut de la page, puis clique sur Rejouer. Ces textes ne figurent pas dans l’historique.</p></details>
</div>
<article id="reel" aria-live="polite"><aside><h2 id="etat">Prêt pour le premier test</h2><span id="http">Aucune requête envoyée</span></aside>
<ol id="etapes"></ol>
<p id="aide">Bilan après chaque test. OpenSSL peut interrompre la vérification au premier échec. Les contrôles sans résultat distinct restent en gris.</p>
<p id="preuve"></p>
<details hidden id="tech"><summary>Détails TLS et empreintes SHA-256</summary><pre id="details"></pre></details>
<div id="vue"></div></article>
</div><article id="historique"><div class="bar"><h2>Historique des tests <span id="compte"></span></h2>
<div><button id="csv">Exporter en CSV</button> <button id="vider">Effacer</button></div></div>
<p id="stockage"></p>
<div class="scroll"><table><thead><tr><th>Date et heure</th><th>Scénario</th><th>Résultat</th><th>Envoi HTTP</th><th>Protocole</th></tr></thead><tbody id="journal"></tbody></table></div>
</article>
<footer>Utilise des messages fictifs. Le serveur affiche le texte reçu dans son terminal. T4 compare la date simulée à la date d’expiration après validation TLS à la date réelle.</footer></main>
<script>
const el=id=>document.getElementById(id), buttons=document.querySelectorAll('button[data-test]');
const titres=['Connexion TCP','Certificat reçu','Chaîne de confiance','Identité du serveur','Validité à la date réelle','Envoi HTTP'];
const noms={valide:'T1 · CA approuvée',inconnue:'T2 · CA inconnue',ip:'T3 · Adresse IP',expire:'T4 · Date simulée',mitm:'T5 · MITM simulé',crl:'T6 · Révocation'};
const cle='observatoireTLS.historique.v1';
let journal=[], local=true;
try{journal=JSON.parse(localStorage.getItem(cle)||'[]').filter(r=>r&&noms[r.mode]).slice(0,100)}catch{local=false}
function afficherJournal(){
 el('compte').textContent='('+journal.length+')';
 el('stockage').textContent=local?'Les 100 derniers tests sont conservés dans ce navigateur, sans le texte des messages.':'Stockage indisponible. Exporte les résultats avant de quitter cette page.';
 el('csv').disabled=el('vider').disabled=!journal.length;
 const corps=el('journal');corps.replaceChildren();
 for(const r of journal){
  const tr=corps.insertRow();
  [new Date(r.date).toLocaleString('fr-FR'),noms[r.mode],r.etat,r.envoi,r.tls].forEach((v,i)=>{
   const td=tr.insertCell();td.textContent=v;if(i===2)td.className=r.ok?'ok':'non';
  })
 }
 if(!journal.length){const td=corps.insertRow().insertCell();td.colSpan=5;td.textContent='Lance un test pour enregistrer le premier résultat.'}
}
function sauver(){
 try{localStorage.setItem(cle,JSON.stringify(journal));local=true}catch{local=false}
 afficherJournal()
}
el('vider').onclick=()=>{if(confirm('Effacer tout l’historique de ce navigateur ?')){journal=[];sauver()}};
el('csv').onclick=()=>{
 const rows=[['Horodatage UTC','Scénario','Résultat','Envoi HTTP','TLS','Suite','Date simulée'],...journal.map(r=>[r.date,noms[r.mode],r.etat,r.envoi,r.tls,r.suite,r.sim])];
 const csv=rows.map(row=>row.map(v=>'"'+String(v??'').replaceAll('"','""')+'"').join(';')).join('\r\n');
 const a=document.createElement('a');a.href=URL.createObjectURL(new Blob(['\uFEFF'+csv],{type:'text/csv;charset=utf-8'}));
 a.download='tests-tls.csv';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000)
};
function bilan(d={},mode=''){
 const liste=el('etapes');liste.replaceChildren();
 const verifier=!!d.version;
 const code=d.code;
 const manque=d.etat?'Non confirmé':'En attente';
 function ligne(t,etat='',texte=manque){
  const li=document.createElement('li'), titre=document.createElement('strong');
  titre.textContent=(liste.children.length+1)+' · '+t;
  li.className=etat;li.append(titre,(etat==='ok'?'✓ ':etat==='non'?'✕ ':'— ')+texte);liste.append(li)
 }
 if(d.tcp)ligne(titres[0],'ok',d.ip+':4443');
 else if(d.tcp===false)ligne(titres[0],'non','Connexion impossible');
 else ligne(titres[0]);
 if(verifier||[9,10,18,19,20,21,23,62,64].includes(code))ligne(titres[1],'ok','Certificat présenté');
 else ligne(titres[1]);
 if(verifier)ligne(titres[2],'ok',d.emetteur);
 else if([18,19,20,21].includes(code))ligne(titres[2],'non','Autorité non reconnue');
 else ligne(titres[2]);
 if(verifier)ligne(titres[3],'ok',d.nom);
 else if([62,64].includes(code))ligne(titres[3],'non',d.nom+' non couvert');
 else ligne(titres[3]);
 if(verifier)ligne(titres[4],'ok','Dans la période de validité');
 else if([9,10].includes(code))ligne(titres[4],'non',code===10?'Certificat expiré':'Pas encore valide');
 else ligne(titres[4]);
 if(mode==='expire')ligne('Expiration au 01/04/2027',d.simulation?(d.expire?'non':'ok'):'',d.simulation?(d.expire?'Expiré · simulation':'Non expiré · simulation'):'Non évaluée');
 if(mode==='crl'){
  if(verifier)ligne('Révocation','ok','Numéro absent de la CRL');
  else if(code===23)ligne('Révocation','non','Révoqué par la CA');
  else ligne('Révocation','',d.etat?'Statut indéterminé':'En attente');
 }
 if(d.envoye)ligne(titres[5],'ok',d.requete+' envoyé');
 else if(d.envoye===false)ligne(titres[5],'non','Aucune requête envoyée');
 else ligne(titres[5]);
}
afficherJournal();bilan();
const phases=[
 ['Message initial','Imagine une liaison sans chiffrement ni contrôle d’intégrité. Dans cette première scène, le client transmet son texte.'],
 ['Modification fictive','L’animation remplace le texte initial par une autre version. Sans protection de l’intégrité, le serveur ne peut pas vérifier si le texte a changé en chemin.'],
 ['Le serveur reçoit la version modifiée','Dans ce scénario fictif, le serveur accepte le texte modifié. Reprenons maintenant le même exemple avec HTTPS et la vérification du certificat.'],
 ['Demande de connexion','Le client veut joindre site.test. Il commence la négociation TLS. Le message saisi reste dans le navigateur.'],
 ['Présentation du certificat','Dans cette simulation, un intermédiaire présente un certificat qui indique bien site.test, mais qui est signé par une autre autorité.'],
 ['Vérification de la chaîne','Le client cherche une chaîne de signatures valide jusqu’à une racine approuvée. Le nom site.test inscrit dans le certificat ne suffit pas.'],
 ['Échec de l’authentification','Ici, aucune chaîne ne relie le certificat présenté à CA-LAB-ROOT. Le client ne peut pas authentifier le serveur.'],
 ['Message bloqué avant l’envoi','Le client interrompt la négociation. Aucun POST /message ne part. Ce refus indique un défaut de confiance. À lui seul, il ne prouve pas qu’un intermédiaire est présent.']
];
let indice=0, minuterie=null, pause=false, inscrit=false, original='',modification='';
function arreterAnimation(){
 clearTimeout(minuterie);minuterie=null;
}
function rendrePhase(){
 arreterAnimation();
 const fin=indice===phases.length-1;
 const protege=indice>=3;
 el('scene').dataset.phase=protege?String(indice-3):['depart','modifie','livre'][indice];
 el('chapitre').textContent=protege?'B · HTTPS avec vérification du certificat':'A · Liaison sans protection de l’intégrité';
 el('autorites').hidden=!protege;
 el('conclusion').hidden=!fin;
 el('original').textContent=original;
 el('cible').textContent=indice<2?'Chez l’intermédiaire fictif':'Serveur · réception simulée';
 el('copie').textContent=indice===0?'En transit…':!protege?modification:indice>=6?'Aucun message · envoi bloqué':'Aucun message · vérification en cours';
 el('scene').className=pause?'pause':'';
 el('phase').textContent=(indice+1)+' / '+phases.length+' · '+phases[indice][0];
 el('explication').textContent=phases[indice][1];
 el('emetteurSim').textContent=indice>=4?'CA-DEMO-INCONNUE':'En attente';
 el('avancement').value=indice+1;
 el('precedent').disabled=indice===0;
 el('suivant').disabled=el('lecture').disabled=fin;
 el('lecture').textContent=fin?'Terminé':pause?'Lecture':'Pause';
 if(fin&&!inscrit){
  inscrit=true;
  journal.unshift({date:new Date().toISOString(),mode:'mitm',etat:'A · Texte modifié / B · Refus simulé',envoi:'Aucun · simulation',tls:'Hors réseau',suite:'',sim:'',ok:false});
  journal.length=Math.min(100,journal.length);sauver();
 }
 if(!pause&&!fin)minuterie=setTimeout(()=>{indice++;rendrePhase()},4500);
}
function demarrerSimulation(){
 original=el('message').value||'Rendez-vous à 10 h.';
 modification=el('alternative').value||'Rendez-vous à 16 h.';
 if(modification===original)modification=original+' [modifié]';
 el('reel').hidden=true;el('scene').hidden=false;
 for(const b of buttons)b.setAttribute('aria-pressed',String(b.dataset.test==='mitm'));
 indice=0;inscrit=false;pause=window.matchMedia('(prefers-reduced-motion: reduce)').matches;
 rendrePhase();
}
el('lecture').onclick=()=>{pause=!pause;rendrePhase()};
el('precedent').onclick=()=>{pause=true;indice=Math.max(0,indice-1);rendrePhase()};
el('suivant').onclick=()=>{pause=true;indice=Math.min(phases.length-1,indice+1);rendrePhase()};
el('rejouer').onclick=demarrerSimulation;
function panneau(id){
 arreterAnimation();
 for(const nom of ['navTests','navCert','navSim','navLog'])el(nom).setAttribute('aria-selected',String(nom===id));
 el('inspection').hidden=id!=='navCert';
 el('tests').hidden=id==='navCert'||id==='navLog';
 el('historique').hidden=id==='navCert'||id==='navSim';
 el('scene').hidden=id!=='navSim';
 el('reel').hidden=id==='navSim';
 if(id==='navSim')demarrerSimulation();
}
for(const id of ['navTests','navCert','navSim','navLog'])el(id).onclick=()=>panneau(id);
function fiche(id,donnees){
 const dl=el(id);dl.replaceChildren();
 for(const [label,valeur] of Object.entries(donnees)){
  const dt=document.createElement('dt'), dd=document.createElement('dd');
  dt.textContent=label;dd.textContent=valeur;dl.append(dt,dd);
 }
}
let precedentes={};
async function inspecter(url){
 el('direct').disabled=el('disque').disabled=true;
 el('certs').hidden=el('pem').hidden=true;
 el('source').textContent='Lecture en cours…';
 try{
  const reponse=await fetch(url,{method:'POST',headers:{'X-Labo':'1'}});
  if(!reponse.ok)throw Error('Inspection indisponible');
  const d=await reponse.json();
  if(!d.serveur)throw Error(d.etat+' · '+d.motif);
  fiche('leaf',d.serveur);fiche('root',d.racine);fiche('liste',d.crl);
  precedentes[url]=d.serveur['Empreinte SHA-256'];
  const deux=precedentes['/inspect']&&precedentes['/fichiers'];
  el('source').textContent=d.source+(deux?(precedentes['/inspect']===precedentes['/fichiers']?' · Empreintes des deux dernières lectures identiques':' · Attention, les deux dernières lectures diffèrent'):'');
  el('lienCA').textContent=d.signe?'Signature du certificat serveur vérifiée avec ca.crt':'Signature non confirmée par ca.crt';
  el('certs').hidden=el('pem').hidden=false;
  el('pem').onclick=()=>{
   const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([d.pem],{type:'application/x-pem-file'}));
   a.download='certificat-serveur.pem';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);
  };
 }catch(e){el('source').textContent=e.message}
 finally{el('direct').disabled=el('disque').disabled=false}
}
el('direct').onclick=()=>inspecter('/inspect');
el('disque').onclick=()=>inspecter('/fichiers');
for(const button of buttons)button.onclick=async()=>{
 if(button.dataset.test==='mitm'){panneau('navSim');return}
 panneau('navTests');
 arreterAnimation();el('scene').hidden=true;el('reel').hidden=false;
 for(const b of buttons){b.disabled=true;b.setAttribute('aria-pressed',String(b===button))}
 const mode=button.dataset.test; bilan({},mode);el('tech').hidden=true;
 el('vue').replaceChildren();el('details').textContent='';el('etat').textContent='Connexion…';el('http').textContent='';
 try{
 const champ=el('message'), preuve=el('preuve');
 champ.disabled=true;preuve.textContent='';
 const r=await fetch('/test/'+button.dataset.test,{method:'POST',headers:{'X-Labo':'1'},body:champ.value});
 if(!r.ok)throw Error('Interface locale indisponible');
 const d=await r.json();
 bilan(d,mode);
 const envoi=d.envoye?d.requete:d.envoye===false?'Non':'Non confirmé';
 const etat=d.etat+(d.code?' · '+d.code:'');
 journal.unshift({date:new Date().toISOString(),mode,etat,envoi,tls:d.version||'—',suite:d.suite||'',sim:d.date_test||'',ok:d.etat==='HTTP 200'});
 journal.length=Math.min(journal.length,100);sauver();
 el('etat').textContent=etat;
 el('http').textContent=d.envoye===true?d.requete+' envoyé':d.envoye===false?'Aucune requête HTTP envoyée au serveur':'';
 preuve.dataset.ok=String(d.identique===true);
 if(d.identique!==undefined)preuve.textContent=(d.identique?'Réception confirmée · texte et empreintes identiques':'Différence détectée')+' · '+d.octets+' octets\nTexte renvoyé par le serveur : '+d.recu;
 else if(d.code)preuve.textContent='Vérification du certificat refusée avant l’envoi.';
 if(d.code===23)preuve.textContent='Le numéro de série figure sur la CRL signée. Le client a bloqué l’envoi.';
 else if(mode==='crl'&&d.code)preuve.textContent='Échec du contrôle TLS · '+d.motif;
 const lignes=[];
 if(d.simulation){
  preuve.dataset.ok=String(!d.expire);
  preuve.textContent='Date simulée : '+d.date_test+' · Expiration : '+d.fin;
  lignes.push('Certificat reçu et vérifié à la date réelle. Contrôle de date simulé côté client.');
 }
 if(d.code===10)lignes.push('Certificat déjà expiré à la date réelle. TLS a refusé la connexion.');
 if(d.depart)lignes.push('SHA-256 du message au départ',d.depart,'SHA-256 calculé par le serveur',d.arrivee,'');
 if(d.motif&&!d.code&&!d.simulation){preuve.dataset.ok='false';preuve.textContent=d.motif;}
 if(d.ip)lignes.push('Serveur     '+d.ip+':4443','Identité    '+d.nom);
 if(d.version)lignes.push('Protocole   '+d.version,'Suite       '+d.suite,'Émetteur    '+d.emetteur,'Expiration  '+d.fin,'SHA-256 du certificat  '+d.empreinte);
 if(d.motif)lignes.push((d.code?'OpenSSL '+d.code+' · ':'')+d.motif);
 if(d.code===20)lignes.push('Le client ne trouve pas d’autorité approuvée pour ce certificat.');
 if(d.code===64)lignes.push('Le certificat couvre site.test. Il ne couvre pas cette adresse IP.');
 el('tech').hidden=false;el('details').textContent=lignes.join('\n');
 if(d.page){const frame=document.createElement('iframe');frame.setAttribute('sandbox','');frame.title='Page reçue du serveur';frame.srcdoc=d.page;el('vue').append(frame)}
 }catch(e){el('tech').hidden=false;el('tech').open=true;el('etat').textContent='Erreur locale';el('details').textContent=e.message}
 finally{el('message').disabled=false;for(const b of buttons)b.disabled=false}
}
</script></body></html>"""


class Interface(BaseHTTPRequestHandler):
    def repondre(self, contenu, type_mime):
        corps = contenu.encode()
        self.send_response(200)
        self.send_header("Content-Type", type_mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(corps)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(corps)

    def do_GET(self):
        if self.path != "/" or self.headers.get("Host") != LOCAL:
            return self.send_error(404)
        self.repondre(PAGE, "text/html")

    def do_POST(self):
        if (self.headers.get("Host") != LOCAL or self.headers.get("X-Labo") != "1"
                or self.headers.get("Origin") != "http://" + LOCAL):
            return self.send_error(403)
        if self.path not in ("/test/valide", "/test/inconnue", "/test/ip", "/test/expire",
                             "/test/crl", "/inspect", "/fichiers"):
            return self.send_error(404)
        try:
            taille = int(self.headers.get("Content-Length", "0"))
            if not 0 <= taille <= 1024:
                return self.send_error(413)
            data = inspecter() if self.path == "/fichiers" else tester(self.path.split("/")[-1], self.rfile.read(taille))
        except ImportError:
            data = dict(etat="Module manquant", motif="Installe python3-cryptography sur Ubuntu-Client.", envoye=False)
        except Exception as exc:
            data = dict(etat="Erreur de configuration", motif=str(exc), envoye=False)
        self.repondre(json.dumps(data), "application/json")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--serveur", action="store_true", help="Lancer le serveur HTTPS")
    modes.add_argument("--creer-crl", action="store_true", help="Signer la CRL de site.test sur Ubuntu-CA")
    parser.add_argument("--ip", default="192.168.47.136")
    args = parser.parse_args()
    if args.creer_crl:
        import getpass
        dossier = Path(__file__).resolve().parent
        if not all((dossier / f).is_file() for f in ("ca.key", "ca.crt", "server.crt")):
            parser.error("Exécute cette commande dans le dossier ca sur Ubuntu-CA. Laisse ca.key sur la CA.")
        try:
            generer_crl(dossier, getpass.getpass("Phrase secrète de ca.key : ").encode())
        except ImportError:
            parser.error("Installe python3-cryptography sur Ubuntu-CA.")
        except (ValueError, OSError) as exc:
            parser.error(str(exc))
        raise SystemExit
    if args.serveur:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(CA.parent / "server.crt", CA.parent / "server.key")
        with ThreadingHTTPServer((args.ip, PORT), Reception) as serveur:
            serveur.socket = ctx.wrap_socket(serveur.socket, server_side=True)
            print(f"HTTPS sur {args.ip}:{PORT} · En attente de messages")
            try:
                serveur.serve_forever()
            except KeyboardInterrupt:
                pass
        raise SystemExit
    with ThreadingHTTPServer(("127.0.0.1", 8765), Interface) as serveur:
        print("Ouvre http://" + LOCAL + " dans Firefox sur Ubuntu-Client")
        try:
            serveur.serve_forever()
        except KeyboardInterrupt:
            pass
