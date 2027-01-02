#!/bin/bash
# Prepara a recolha e guarda cópias dos registos. Corre no Mac; nada sai das suas máquinas.
#   bash preparar.sh         cópia + cenários + versão + ambiente (uma vez, antes do C1)
#   bash preparar.sh copia   só a cópia dos registos (no fim de cada sessão)
# Não mostra tempos nem resultados do DarkSherlock. Não abra as cópias antes do último baseline.
set -o pipefail
H=${DS_HOST:-root@192.168.1.234}
C=~/copias_tese
SSH=(-o ConnectTimeout=10 -o ControlMaster=auto -o "ControlPath=/tmp/ds-%C" -o ControlPersist=4h)
morre() { echo "ERRO: $*" >&2; exit 1; }

ssh -n "${SSH[@]}" "$H" true || morre "não consigo ligar a $H. Está na rede de casa e o contentor está ligado?"
ssh -n "${SSH[@]}" "$H" "pgrep -f '[r]un_(scenarios|battery)' > /dev/null" && morre "há execuções automáticas a correr. Espere que acabem."

echo "== 1. Cópia dos registos"
mkdir -p "$C" || morre "não criei $C"
D=$(date -u +%Y%m%dT%H%M%SZ)
ssh -n "${SSH[@]}" "$H" 'tar czf - $(ls -d A? B? C? D? auto_*.log ambiente DarkSherlock/investigations DarkSherlock/logs DarkSherlock/evaluation/results DarkSherlock/evaluation/scenarios.local.json DarkSherlock/evaluation/baseline_manual 2>/dev/null)' \
  > "$C/servidor_$D.tar.gz" && gzip -t "$C/servidor_$D.tar.gz" || morre "a cópia do servidor falhou"
(cd ~ && tar czf "$C/mac_$D.tar.gz" $(ls -d A? B? C? D? 2>/dev/null)) || morre "a cópia das pastas do Mac falhou"
(cd "$C" && shasum -a 256 "servidor_$D.tar.gz" "mac_$D.tar.gz" | tee -a SHA256SUMS.txt) || morre "não calculei os hashes"
echo "Registos de etapas manuais na cópia: $(tar tzf "$C/servidor_$D.tar.gz" | grep -c 'timing_log.csv')"
[ "$1" = copia ] && { echo "Cópia feita. Passe a pasta $C para o disco externo."; exit 0; }

echo "== 2. Cenários"
ssh "${SSH[@]}" "$H" 'cd DarkSherlock/evaluation && python3 -' <<'EOF' || morre "não consegui confirmar os cenários"
import json, shutil, sys
certo = {"C1": "john.doe@example-corp.test breach", "D1": "Twitch source code leak",
         "A2": "RockYou2024 password leak", "B2": "Ragnar Locker TAP Air Portugal",
         "C2": "LinkedIn scraped data 700 million", "D2": "Toyota T-Connect access key leak",
         "B3": "SmokeLoader malware", "D3": "Lapsus$ Impresa leak"}
local = json.load(open("scenarios.local.json", encoding="utf-8"))
publico = {s["id"]: s for s in json.load(open("scenarios.public.json", encoding="utf-8"))["scenarios"]}
tem = {s["id"] for s in local["scenarios"]}
novos = [publico[i] for i in ("B3", "D3") if i not in tem]
if novos:
    shutil.copy2("scenarios.local.json", "scenarios.local.json.antes")
    local["scenarios"] += novos
    json.dump(local, open("scenarios.local.json", "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    print("Acrescentados:", ", ".join(s["id"] for s in novos))
q = {s["id"]: s["query"] for s in local["scenarios"]}
for i, texto in certo.items():
    print(i, "OK" if q.get(i) == texto else "DIFERENTE do protocolo")
sys.exit(any(q.get(i) != t for i, t in certo.items()))
EOF

echo "== 3. Versão avaliada (c93f58e)"
ssh -n "${SSH[@]}" "$H" "cd DarkSherlock && git cat-file -e c93f58e && git diff --quiet c93f58e -- . ':!evaluation' ':!tests' ':!*.md'" \
  || morre "o código no servidor não é o da versão avaliada"
echo "OK"

echo "== 4. Ambiente"
ssh "${SSH[@]}" "$H" 'bash -s' <<'EOF' || morre "não consegui registar o ambiente"
mkdir -p ~/ambiente && cd ~/DarkSherlock || exit 1
{ date -u; uname -a; cat /etc/os-release; lscpu; free -h; tor --version; } > ~/ambiente/sistema.txt 2>&1
git log -1 --format='%H %cI' > ~/ambiente/versao.txt
.venv/bin/python -m pip freeze > ~/ambiente/dependencias.txt
.venv/bin/python -c "from engine_manager import get_active_engines as g
for e in g(): print(e['name'], e['url'])" > ~/ambiente/motores.txt
M=$(.venv/bin/python -c "from config import MODELS_DIR; print(MODELS_DIR)")
find -L "$M" -name 'Phi-3.5*.gguf' -exec sha256sum {} + > ~/ambiente/modelos.txt
for f in dependencias motores modelos; do
  [ -s ~/ambiente/$f.txt ] || { echo "$f.txt ficou vazio"; exit 1; }
done
[ -f ~/csv_fontes.py ] || { echo "falta o csv_fontes.py na pasta inicial do servidor"; exit 1; }
EOF
echo "Tudo pronto para o C1."
