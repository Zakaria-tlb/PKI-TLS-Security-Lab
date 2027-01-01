# Laboratoire PKI et TLS

**TALBAOUI ZAKARIA et ELGAMIRI ELBATOUL**  
Encadrement de NOUR - EL-AINE YOUSSEF · EMSI · 2026–2027

Dans quelles conditions un client peut-il envoyer un message à `site.test` ? Ce projet suit une requête HTTPS depuis le contrôle du certificat jusqu’à sa réception. L’application Python compare le texte et les empreintes SHA-256 aux deux extrémités.

[Rapport PDF](docs/Rapport_PKI_TLS.pdf) · [Word](docs/Rapport_PKI_TLS.docx) · [Soutenance](docs/Soutenance.pptx) · [23 captures](preuves/INDEX.md) · [Guide de reproduction](docs/INSTALLATION.md)

![Architecture des trois machines](docs/architecture.png)

## Démonstration rapide sans VMware

Utiliser Python 3.13 et Node.js 22 ou plus récent. Depuis la racine du dossier décompressé sous Ubuntu, exécuter les commandes ci-dessous.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python tests/validation_integrite.py
python tests/validation.py
node tests/check6.cjs
python demo_local.py
```

Sous Windows, créer l’environnement avec `py -3.13 -m venv .venv` et utiliser `.venv\Scripts\python.exe` à la place de `python`. Le serveur de démonstration et le client tournent sur la boucle locale. Ouvrir **http://127.0.0.1:8765** et terminer par Ctrl+C. La démonstration recrée des clés éphémères. Les dates et empreintes diffèrent de la soutenance.

## Résultats documentés

|Essai|Observation|Pièce|
|---|---|---|
|T1 • CA approuvée|HTTP 200, texte identique et POST enregistré|[Client](preuves/captures/C09.png) et [serveur](preuves/captures/C10.png)|
|T2 • CA inconnue|Code 20, aucune requête vers le serveur|[Historique](preuves/captures/C11.png)|
|T3 • IP hors SAN|Code 64, aucune requête vers le serveur|[Historique](preuves/captures/C11.png)|
|T4 • date simulée|Contrôle applicatif avant envoi, distinct du code 10 obtenu hors ligne|[Expiration](preuves/captures/C12.png)|
|T5 • simulation MITM|Huit étapes hors réseau dans le navigateur|[Dernière étape](preuves/captures/C23.png)|
|T6 • CRL, extension|Code 23 lors du nouveau test local, hors soutenance|[Journal de contrôle](preuves/validation/python.txt)|

![Envoi réussi](preuves/captures/C08.png)

## Lire les preuves

- [Provenance des fichiers](docs/PROVENANCE.md) et [extraits des commandes historiques](preuves/transcriptions.md).
- [Wireshark](preuves/captures/C15.png) montre les enregistrements TLS. Les captures seules ne permettent pas de reconstituer le trafic brut.
- [Contrôle de l’animation et du CSV](preuves/validation/javascript.txt) avec un DOM simulé. [Manifeste SHA-256](SHA256SUMS) pour contrôler la distribution.
- [demo_tls.py](demo_tls.py) contient l’interface web et le serveur. [creer_crl.py](creer_crl.py) sert à l’extension. [labo.py](labo.py) est un prototype indépendant.
- [Workflow GitHub Actions](.github/workflows/validation.yml) prévu pour les prochains envois et demandes de fusion. Les journaux fournis correspondent à une exécution locale.

## Publication

Décompresser l’archive et placer son contenu à la racine d’un dépôt vide. Le dossier caché `.github` contient les tests automatisés. Vérifier les noms, les adresses privées et les identifiants visibles dans les captures avant de rendre le dépôt public. Aucun mot de passe de VM, disque virtuel ou fichier de clé privée n’est fourni. Employer uniquement des messages fictifs. Le serveur de démonstration imprime le texte reçu.
