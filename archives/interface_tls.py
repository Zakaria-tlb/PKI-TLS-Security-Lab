"""Tableau local de validation HTTPS. Exécuter sur Ubuntu-Client à côté de ca.crt."""
import hashlib
import json
import socket
import ssl
from http.client import HTTPResponse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

CA = Path(__file__).with_name("ca.crt")
HOST, PORT = "site.test", 4443
LOCAL = "127.0.0.1:8765"


def tester(mode):
    contexte = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if mode != "inconnue":
        contexte.load_verify_locations(cafile=str(CA))
    ip = socket.gethostbyname(HOST)
    nom = ip if mode == "ip" else HOST
    resultat = dict(nom=nom, ip=ip, envoye=False, etat="Erreur")
    try:
        with socket.create_connection((ip, PORT), timeout=5) as tcp:
            with contexte.wrap_socket(tcp, server_hostname=nom) as tls:
                cert = tls.getpeercert()
                issuer = dict(pair for field in cert["issuer"] for pair in field)
                resultat.update(version=tls.version(), suite=tls.cipher()[0],
                                emetteur=issuer.get("commonName", "?"),
                                empreinte=hashlib.sha256(tls.getpeercert(True)).hexdigest(),
                                fin=cert["notAfter"])
                tls.sendall(f"GET / HTTP/1.1\r\nHost: {nom}:{PORT}\r\nConnection: close\r\n\r\n".encode())
                resultat["envoye"] = True
                with HTTPResponse(tls) as reponse:
                    reponse.begin()
                    resultat.update(etat=f"HTTP {reponse.status}", page=reponse.read(131072).decode("utf-8","replace"))
    except ssl.SSLCertVerificationError as exc:
        resultat.update(etat="Refus TLS", code=exc.verify_code, motif=exc.verify_message)
    except (OSError, ValueError) as exc:
        resultat["motif"] = str(exc)
    return resultat


PAGE = """<!doctype html><html lang="fr"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Observatoire TLS | Zakaria</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f2f5f8;color:#152b42;font:16px/1.5 system-ui}
main{max-width:1080px;margin:auto;padding:32px 5%}header,aside{display:flex;align-items:center;justify-content:space-between;gap:16px}
header{border-bottom:1px solid #ccd6dd;padding-bottom:18px}b,small{letter-spacing:1.4px;font-size:12px}
h1{font-size:clamp(30px,5vw,46px);letter-spacing:-1.6px;margin:32px 0 4px}p{margin:0 0 20px;color:#465c72}
section{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}
button,article{border:1px solid #ccd6dd;background:white;padding:20px;border-radius:15px}
button{cursor:pointer;text-align:left;font:inherit;color:inherit}button:hover,button[aria-pressed=true]{border-color:#008478;box-shadow:inset 0 0 0 1px #008478;background:#eefffa}
button:disabled{cursor:wait}strong{display:block;font-size:18px;margin:5px 0}small{color:#007366}
article{margin-top:20px;padding:24px}aside{background:#132d46;color:white;padding:18px;border-radius:10px;flex-wrap:wrap}
aside span{font-size:14px}h2{margin:0;font-size:24px}pre{font:14px/1.8 monospace;white-space:pre-wrap;overflow-wrap:anywhere}
iframe{border:0;border-radius:12px;background:#0f172a;width:100%;height:450px}
footer{margin-top:20px;color:#526579;font-size:14px} @media(max-width:700px){section{grid-template-columns:1fr}button{padding:12px}}
</style><main><header><b>PKI / LABORATOIRE TLS</b><span>Zakaria · Ubuntu-Client</span></header>
<h1>Le client peut-il faire confiance au serveur ?</h1>
<p>Choisis un test. Le programme sur Ubuntu-Client ouvre une nouvelle connexion à site.test sur le port 4443.</p>
<section>
<button data-test="valide"><small>T1 / CONFIANCE</small><strong>CA approuvée</strong>Vérifier site.test avec ca.crt</button>
<button data-test="inconnue"><small>T2 / ÉMETTEUR</small><strong>CA inconnue</strong>Utiliser une liste de CA vide</button>
<button data-test="ip"><small>T3 / IDENTITÉ</small><strong>Adresse IP</strong>Vérifier l’IP avec ca.crt</button>
</section>
<article aria-live="polite"><aside><h2 id="etat">Prêt pour le premier test</h2><span id="http">Aucune requête envoyée</span></aside>
<pre id="details"></pre><div id="vue"></div></article>
<footer>Le navigateur affiche les résultats en local. Python vérifie le certificat avant d’envoyer GET / au serveur HTTPS.</footer></main>
<script>
const buttons=document.querySelectorAll('button'), el=id=>document.getElementById(id);
for(const button of buttons)button.onclick=async()=>{
 for(const b of buttons){b.disabled=true;b.setAttribute('aria-pressed',String(b===button))}
 el('vue').replaceChildren();el('details').textContent='';el('etat').textContent='Connexion…';el('http').textContent='';
 try{
 const r=await fetch('/test/'+button.dataset.test,{method:'POST',headers:{'X-Labo':'1'}});
 if(!r.ok)throw Error('Interface locale indisponible');
 const d=await r.json();
 el('etat').textContent=d.etat;
 el('http').textContent=d.envoye===true?'GET / envoyé':d.envoye===false?'Aucune requête HTTP envoyée au serveur':'';
 const lignes=[];
 if(d.ip)lignes.push('Serveur     '+d.ip+':4443','Identité    '+d.nom);
 if(d.version)lignes.push('Protocole   '+d.version,'Suite       '+d.suite,'Émetteur    '+d.emetteur,'Expiration  '+d.fin,'SHA-256     '+d.empreinte);
 if(d.motif)lignes.push((d.code?'OpenSSL '+d.code+' · ':'')+d.motif);
 if(d.code===20)lignes.push('Le client ne trouve pas d’autorité approuvée pour ce certificat.');
 if(d.code===64)lignes.push('Le certificat couvre site.test. Il ne couvre pas cette adresse IP.');
 el('details').textContent=lignes.join('\\n');
 if(d.page){const frame=document.createElement('iframe');frame.setAttribute('sandbox','');frame.title='Page reçue du serveur';frame.srcdoc=d.page;el('vue').append(frame)}
 }catch(e){el('etat').textContent='Erreur locale';el('details').textContent=e.message}
 finally{for(const b of buttons)b.disabled=false}
}
</script></html>"""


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
        if self.path not in ("/test/valide", "/test/inconnue", "/test/ip"):
            return self.send_error(404)
        try:
            data = tester(self.path.split("/")[-1])
        except Exception as exc:
            data = dict(etat="Erreur de configuration", motif=str(exc))
        self.repondre(json.dumps(data), "application/json")


if __name__ == "__main__":
    with ThreadingHTTPServer(("127.0.0.1", 8765), Interface) as serveur:
        print("Ouvre http://" + LOCAL + " dans Firefox sur Ubuntu-Client")
        try:
            serveur.serve_forever()
        except KeyboardInterrupt:
            pass
