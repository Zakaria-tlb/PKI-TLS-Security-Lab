# Reconstituer le laboratoire sur trois VM Ubuntu

## Préparation

Chaque VM dispose d’une copie de ce dossier. Depuis la racine de chaque copie, définir `DEPOT="$PWD"`. Utiliser un réseau privé, trois noms distincts et des répertoires neufs. Les transferts ci-dessous supposent SSH accessible sur la CA et l’utilisateur zakaria. Adapter les adresses et vérifier les empreintes SSH sur les consoles avant la première connexion. Installer Python 3, python3-cryptography et OpenSSL. Installer aussi curl et Wireshark sur le client.

|Hôte|IP de la démonstration|
|---|---|
|ubuntu-ca|192.168.47.133|
|ubuntu-server|192.168.47.136|
|ubuntu-client|192.168.47.137|

## 1. Autorité

```bash
umask 077
mkdir -p ~/projet-pki-tls/ca && cd ~/projet-pki-tls/ca
cp "$DEPOT/configuration/server.ext" "$DEPOT/creer_crl.py" .
openssl genrsa -aes256 -out ca.key 3072
openssl req -x509 -new -key ca.key -sha256 -days 365 -out ca.crt -subj "/C=MA/O=Laboratoire PKI/CN=CA-LAB-ROOT" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
openssl x509 -in ca.crt -noout -fingerprint -sha256
```

## 2. Demande sur le serveur

```bash
umask 077
mkdir -p ~/projet-pki-tls/server && cd ~/projet-pki-tls/server
cp "$DEPOT/demo_tls.py" .
cp -r "$DEPOT/www" .
openssl genrsa -out server.key 2048
openssl req -new -key server.key -out server.csr -subj "/C=MA/O=Laboratoire TLS/CN=site.test"
scp server.csr zakaria@192.168.47.133:~/projet-pki-tls/ca/
```

## 3. Validation sur la CA

Vérifier la demande et le nom autorisé avant de signer.

```bash
cd ~/projet-pki-tls/ca
openssl req -in server.csr -noout -subject -verify
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt -days 90 -sha256 -extfile server.ext
openssl verify -purpose sslserver -verify_hostname site.test -CAfile ca.crt server.crt
```

## 4. Service HTTPS sur le serveur

```bash
cd ~/projet-pki-tls/server
scp zakaria@192.168.47.133:~/projet-pki-tls/ca/server.crt .
python3 demo_tls.py --serveur --ip 192.168.47.136
```

## 5. Client

Dans /etc/hosts du client, faire correspondre site.test à 192.168.47.136. Vérifier avec `getent hosts site.test`.

```bash
mkdir -p ~/projet-pki-tls/client && cd ~/projet-pki-tls/client
cp "$DEPOT/demo_tls.py" .
scp zakaria@192.168.47.133:~/projet-pki-tls/ca/ca.crt .
scp zakaria@192.168.47.133:~/projet-pki-tls/ca/server.crt .
openssl x509 -in ca.crt -noout -fingerprint -sha256
```

Comparer l’empreinte à celle affichée sur la CA. Si elles concordent, lancer `python3 demo_tls.py` et ouvrir http://127.0.0.1:8765. Tester les scénarios T1 à T5, puis contrôler le terminal du serveur. Sur ens33, utiliser le filtre d’affichage `ip.addr == 192.168.47.136 && tcp.port == 4443`.

La version archivée emploie le 1er avril 2027 pour T4. Si le nouveau certificat expire après cette date, ce scénario ne bloquera pas l’envoi. Utiliser demo_local.py pour une date relative ou adapter DATE_TEST et les libellés dans une copie de travail.

## 6. Extension de révocation

Sur la CA de test, depuis le dossier ca, lancer `python3 creer_crl.py`. Sur le client, depuis le dossier client, récupérer uniquement la liste publique et vérifier le résultat.

```bash
scp zakaria@192.168.47.133:~/projet-pki-tls/ca/labo.crl.pem .
openssl verify -CAfile ca.crt -CRLfile labo.crl.pem -crl_check server.crt
```

T6 applique la CRL et attend l’erreur 23. T1 ne charge pas cette liste. La liste est valable sept jours. Pour arrêter les services, utiliser Ctrl+C dans chaque terminal.
