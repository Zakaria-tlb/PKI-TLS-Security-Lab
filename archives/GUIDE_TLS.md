# Observatoire TLS — installation du laboratoire

Copier observatoire-tls.zip dans Téléchargements sur Ubuntu-Client via le gestionnaire de fichiers. L’archive ne contient ni certificat ni clé privée. Les dossiers existants des VM sont conservés. Les commandes supposent les adresses du laboratoire initial.

## 1. Ubuntu-Client

Arrêter l’ancienne interface avec Ctrl+C puis lancer les commandes suivantes.

```bash
cd ~/projet-pki-tls/client
sudo apt install -y python3-cryptography
cp -n demo_tls.py demo_tls_avant_T6.py
python3 -m zipfile -e "$(xdg-user-dir DOWNLOAD)/observatoire-tls.zip" maj_tls
cp maj_tls/demo_tls.py .
scp maj_tls/creer_crl.py zakaria@192.168.47.133:~/projet-pki-tls/ca/
```

## 2. Ubuntu-CA

Vérifier que server.crt correspond au certificat de site.test à révoquer. La clé ca.key reste ici. Le script crée une liste de démonstration dédiée à ce seul certificat et remplace la version précédente de labo.crl.pem. Ne jamais l’utiliser pour une CA de production.

```bash
cd ~/projet-pki-tls/ca
sudo apt install -y python3-cryptography
openssl x509 -in server.crt -noout -serial -subject -fingerprint -sha256
python3 creer_crl.py
openssl crl -in labo.crl.pem -CAfile ca.crt -verify -noout -lastupdate -nextupdate
```

## 3. Ubuntu-Server

Le serveur existant est compatible. S’il est arrêté, le relancer.

```bash
cd ~/projet-pki-tls/server
python3 demo_tls.py --serveur
```

## 4. Ubuntu-Client

```bash
cd ~/projet-pki-tls/client
scp zakaria@192.168.47.133:~/projet-pki-tls/ca/labo.crl.pem .
openssl verify -CAfile ca.crt -CRLfile labo.crl.pem -crl_check server.crt
python3 demo_tls.py
```

L’erreur 23 est attendue si server.crt est le certificat révoqué. Ouvrir http://127.0.0.1:8765 et actualiser avec Ctrl+F5. La CA peut ensuite être éteinte. La CRL expire après sept jours. La régénérer puis la recopier avant une démonstration ultérieure.

## Démonstration

1. Dans Inspecteur X.509, lire les fichiers locaux puis inspecter site.test. Comparer les empreintes. Vérifier le numéro de série, le SAN, la signature et la date de révocation.
2. T1 vérifie le nom, la chaîne et la date réelle sans appliquer la CRL. Il peut donc accepter un certificat révoqué dans cette liste privée. Utiliser des messages fictifs.
3. T6 impose la CRL à la connexion. Le refus 23 doit se produire avant POST /message. Une CRL absente, expirée ou invalide ne suffit pas pour conclure à une révocation.
4. T5 est une animation sans accès réseau. La scène A représente un message altéré sur une liaison sans protection. Dans B, le client rejette une chaîne inconnue avant l’envoi. TLS protège aussi les enregistrements contre les modifications grâce au chiffrement authentifié.
5. T4 vérifie la date fictive après validation TLS à la date réelle. L’historique et le CSV distinguent les scénarios.
