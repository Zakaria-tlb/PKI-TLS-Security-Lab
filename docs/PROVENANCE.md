# Provenance et portée

|Pièce|Origine et limite|
|---|---|
|Soutenance.pptx|Copie du fichier remis, contenant les noms et les schémas.|
|C01 à C23|PNG originaux conservés sur le poste, renommés par ordre de lecture. Les deux représentations Wireshark n’ont pas la même numérotation.|
|demo_tls.py, creer_crl.py, labo.py, archives/interface_tls.py|Copies du répertoire de travail. La version locale de demo_tls.py inclut l’inspecteur et T6. Les versions exactes installées sur les VM supprimées ne sont plus disponibles pour comparaison.|
|archives/GUIDE_TLS.md|Guide historique de mise à jour. Pour ce dépôt suivre INSTALLATION.md.|
|archives/server_https.py, www/index.html|Transcription du premier serveur et reconstitution fonctionnelle de la page HTML à partir de la sortie curl.|
|configuration/server.ext|Profil de reproduction. La ligne DNS:site.test du SAN est confirmée, le fichier original de la CA ne subsiste pas.|
|preuves/prototype|Certificats publics, CSR et journal de labo.py. Le prototype utilisait autre.test (erreur 62) et un certificat réellement expiré. Ces certificats ne sont pas ceux du réseau VMware.|
|preuves/transcriptions.md|Extraits de terminal recopiés à partir des échanges de travail.|
|tests/validation.py|Adaptation du banc de tests local. Les clés sont générées dans un dossier temporaire. La date T4 est fixée au lendemain de l’expiration.|
|tests/check6.cjs et data.json|Test du JavaScript et réponses de référence locales, distincts du trafic des VM. Le script Python crée tests/ui.js à chaque passage.|
|demo_local.py et workflow GitHub|Ajouts de reproduction réalisés pour l’archivage.|
|preuves/validation|Nouveaux journaux sur boucle locale. Le chemin personnel temporaire a été retiré du journal.|
|SHA256SUMS|Intégrité des fichiers à la livraison. Aucun horodatage certifié ni historique Git antérieur ne sont revendiqués.|

Les fichiers .pcapng, le CSV original et les clés des VM ne sont pas disponibles. Les captures montrent les résultats observés. Aucun test d’interception réseau n’est revendiqué. Le rapport emploie les fonds du modèle FORENSIQ fourni pour la soutenance.
