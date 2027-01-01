from pathlib import Path
import hashlib
root=Path(__file__).resolve().parents[1]
lines=(root/'SHA256SUMS').read_text(encoding='utf-8').splitlines()
for line in lines:
    expected,name=line.split('  ',1)
    if hashlib.sha256((root/name).read_bytes()).hexdigest()!=expected:
        raise SystemExit('Écart détecté : '+name)
print(len(lines),'fichiers conformes au manifeste')
