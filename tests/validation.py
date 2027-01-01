"""Validation sur loopback, certificats éphémères. Exécuter sans -O."""
from pathlib import Path
import sys,os,platform
if not __debug__: raise RuntimeError("Assertions obligatoires")
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import demo_tls as u, creer_crl,labo,threading,tempfile,json,http.client,ssl
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives import serialization as ser,hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography import x509
from datetime import datetime,timezone,timedelta
import xml.etree.ElementTree as ET
p=Path(__file__).resolve().parent
print(datetime.now(timezone.utc).isoformat(),platform.python_version(),ssl.OPENSSL_VERSION)
print('Validation locale sur 127.0.0.1')
ET.fromstring('<svg'+u.PAGE.split('<svg')[1].split('</svg>')[0]+'</svg>')
(p/'ui.js').write_text(u.PAGE.split('<script>')[1].split('</script>')[0],encoding='utf-8')
with tempfile.TemporaryDirectory() as tmp:
 d=Path(tmp)
 k=rsa.generate_private_key(65537,3072)
 l=rsa.generate_private_key(65537,2048)
 n=datetime.now(timezone.utc)
 for name,key,cn in [('ca',k,'CA-LAB-ROOT'),('server',l,'site.test')]:
  cert=labo.emettre(labo.identite(cn),key.public_key(),k,n-timedelta(days=1),n+timedelta(days=30),name=='ca')
  (d/(name+'.crt')).write_bytes(cert.public_bytes(ser.Encoding.PEM))
  (d/(name+'.key')).write_bytes(key.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.PKCS8,ser.BestAvailableEncryption(b'test')))
 u.DATE_TEST=n+timedelta(days=31)
 u.CA=d/'ca.crt'
 assert u.tester('crl')['etat']=='CRL absente'
 creer_crl.creer(d,b'test')
 ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
 ctx.load_cert_chain(d/'server.crt',d/'server.key',b'test')
 hits=[]
 class Page(u.Reception):
  def do_POST(self):
   hits.append(self.path)
   super().do_POST()
 s=u.ThreadingHTTPServer(('127.0.0.1',0),Page)
 u.PORT=s.server_port
 s.socket=ctx.wrap_socket(s.socket,server_side=True)
 w=u.ThreadingHTTPServer(('127.0.0.1',0),u.Interface)
 u.LOCAL='127.0.0.1:'+str(w.server_port)
 for x in (w,s): threading.Thread(target=x.serve_forever,daemon=True).start()
 def post(url):
  c=http.client.HTTPConnection(u.LOCAL)
  c.request('POST',url,body=b'Bonjour' if url.startswith('/test') else b'',headers={'Origin':'http://'+u.LOCAL,'X-Labo':'1'})
  return json.load(c.getresponse())
 with patch('socket.gethostbyname',return_value='127.0.0.1'):
  for m,code in [('valide',None),('inconnue',20),('ip',64),('expire',None),('crl',23)]:
   r=post('/test/'+m)
   if m=='valide': assert r['identique'] and r['recu']=='Bonjour' and r['etat']=='HTTP 200'
   if m=='expire': assert r['expire'] and r['simulation']
   print(m,r['etat'],r.get('code'),r['envoye'])
   assert r['tcp'] and r['envoye']==(m=='valide') and r.get('code')==code
  a,b=post('/inspect'),post('/fichiers')
  print('Inspection du certificat et de la CRL')
  assert a['signe'] and a['serveur']==b['serveur'] and a['crl']['État']=='Certificat révoqué'
  assert hits==['/message']
  for days,code in [(-1,12),(1,None)]:
   crl=x509.CertificateRevocationListBuilder().issuer_name(cert.issuer).last_update(n-timedelta(days=3)).next_update(n+timedelta(days=days)).sign(k,hashes.SHA256())
   (d/'labo.crl.pem').write_bytes(crl.public_bytes(ser.Encoding.PEM))
   r=post('/test/crl')
   print(r['etat'],r['envoye'])
   assert r.get('code')==code and r['envoye']==(code is None)
  assert len(hits)==2
  print('OK : deux POST, uniquement T1 et le contrôle avec liste vide valide.')
 for srv in (w,s): srv.shutdown(); srv.server_close()
