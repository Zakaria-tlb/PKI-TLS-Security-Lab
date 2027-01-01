"""Démonstration autonome, ajoutée pour la reproduction après la soutenance."""
import http.client
import json
import secrets
import shutil
import ssl
import sys
import tempfile
import threading
from datetime import datetime, timezone, timedelta
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa
import demo_tls as app
import labo
import creer_crl


def prepare(folder):
    now = datetime.now(timezone.utc)
    secret = secrets.token_bytes(32).hex().encode()
    root = rsa.generate_private_key(65537, 3072)
    leaf = rsa.generate_private_key(65537, 2048)
    for name, key, subject, days in [('ca', root, 'CA-LAB-ROOT', 365),
                                     ('server', leaf, 'site.test', 90)]:
        cert = labo.emettre(labo.identite(subject), key.public_key(), root,
                            now - timedelta(minutes=1), now + timedelta(days=days), name == 'ca')
        (folder / (name+'.crt')).write_bytes(cert.public_bytes(ser.Encoding.PEM))
        (folder / (name+'.key')).write_bytes(key.private_bytes(
            ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.BestAvailableEncryption(secret)))
    shutil.copytree(Path(__file__).parent/'www', folder/'www')
    app.CA = folder/'ca.crt'
    app.DATE_TEST = (now + timedelta(days=91)).replace(hour=0, minute=0, second=0, microsecond=0)
    date = app.DATE_TEST.strftime('%d/%m/%Y')
    app.PAGE = app.PAGE.replace('1er avril 2027', date).replace('01/04/2027', date)
    creer_crl.creer(folder, secret)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(folder/'server.crt', folder/'server.key', secret)
    return ctx


def check():
    for mode in ('valide','inconnue','ip','expire','crl'):
        conn = http.client.HTTPConnection(app.LOCAL, timeout=8)
        conn.request('POST','/test/'+mode,body=b'Bonjour',headers={
            'X-Labo':'1','Origin':'http://'+app.LOCAL})
        result = json.load(conn.getresponse())
        conn.close()
        assert result['envoye'] == (mode == 'valide')
        assert result.get('code') == {'inconnue':20,'ip':64,'crl':23}.get(mode)
        if mode == 'expire': assert result['expire']
        if mode == 'valide': assert result['identique']
        print(mode, result['etat'])
    print('OK - démonstration autonome')


def main():
    test = '--test' in sys.argv
    with tempfile.TemporaryDirectory() as tmp:
        ctx = prepare(Path(tmp))
        with app.ThreadingHTTPServer(('127.0.0.1', 0 if test else 4443), app.Reception) as server, \
             app.ThreadingHTTPServer(('127.0.0.1', 0 if test else 8765), app.Interface) as web:
            app.PORT = server.server_port
            app.LOCAL = '127.0.0.1:'+str(web.server_port)
            server.socket = ctx.wrap_socket(server.socket, server_side=True)
            # Résolution locale limitée à ce processus, sans toucher au fichier hosts.
            with patch.object(app.socket,'gethostbyname',return_value='127.0.0.1'):
                for srv in (server,web):
                    threading.Thread(target=srv.serve_forever,daemon=True).start()
                try:
                    if test:
                        check()
                    else:
                        print('Ouvrir http://'+app.LOCAL+' • Ctrl+C pour quitter',flush=True)
                        print('T1 sans CRL, T6 avec CRL. Utiliser uniquement du texte fictif.')
                        while True: threading.Event().wait(1)
                except KeyboardInterrupt:
                    pass
                finally:
                    web.shutdown()
                    server.shutdown()


if __name__ == '__main__':
    main()

