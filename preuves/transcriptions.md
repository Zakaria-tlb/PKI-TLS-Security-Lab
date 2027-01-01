# Extraits du terminal des VM

Ces extraits proviennent des sorties de travail communiquées par le binôme. Les lignes intermédiaires sont omises. Les journaux complets n’ont pas été récupérés.

## Racine et serveur sur Ubuntu-CA

```text
RSA key ok
subject=C=MA, O=Laboratoire PKI, CN=CA-LAB-ROOT
issuer=C=MA, O=Laboratoire PKI, CN=CA-LAB-ROOT
sha256 Fingerprint=6B:7E:E4:F4:3D:15:5E:22:DD:09:D3:BF:22:00:AE:5B:88:9D:C5:FB:4E:A5:47:18:2A:54:63:7C:A6:3B:E5:5E

Certificate request self-signature verify OK
subject=C=MA, O=Laboratoire TLS, CN=site.test
server.crt: OK
issuer=C=MA, O=Laboratoire PKI, CN=CA-LAB-ROOT
notBefore=Dec 28 22:26:50 2026 GMT
notAfter=Mar 28 22:26:50 2027 GMT
X509v3 Subject Alternative Name:
    DNS:site.test
```

## Ubuntu-Client

```text
$ curl -v --cacert ca.crt https://site.test:4443/
* SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / X25519MLKEM768 / RSASSA-PSS
* SSL certificate verified via OpenSSL.
< HTTP/1.0 200 OK

$ curl -v https://site.test:4443/
curl: (60) SSL certificate OpenSSL verify result: unable to get local issuer certificate (20)

$ curl -v --cacert ca.crt https://192.168.47.136:4443/
curl: (60) SSL: no alternative certificate subject name matches target ipv4 address '192.168.47.136'

$ openssl verify -CAfile ca.crt -attime $(date -u -d "2027-04-01" +%s) server.crt
error 10 at 0 depth lookup: certificate has expired
error server.crt: verification failed
```

curl retourne 60 pour les deux erreurs. Le code détaillé de la plateforme distingue 20 et 64. L’erreur 10 appartient au contrôle indépendant à date imposée.
