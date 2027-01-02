#!/bin/bash
# Guião de um cenário do baseline manual. Corre no Mac; a máquina de teste é comandada por ssh.
# Uso: bash cenario.sh C1            (do início)
#      bash cenario.sh C1 4          (retomar na etapa 4; "p" = pausa entre a 3 e a 4)
#      bash cenario.sh verificar FICHEIRO.md
set -u
H="${DS_HOST:-root@192.168.1.234}"
R='DarkSherlock/evaluation/baseline_manual'
PY='DarkSherlock/.venv/bin/python'
SSH=(-o ControlMaster=auto -o "ControlPath=/tmp/ds-%C" -o ControlPersist=4h)

maq() { ssh -n ${SSH[@]+"${SSH[@]}"} "$H" "$1"; }
diz() { printf '\n\033[1m%s\033[0m\n' "$*"; }
enter() { printf '\n>>> %s [Enter] ' "$1"; read -r _; }
sim() { local r; printf '\n>>> %s [s/n] ' "$1"; read -r r; [ "$r" = s ] || [ "$r" = S ]; }
morre() { printf '\nERRO: %s\n' "$*"; exit 1; }
nota() { echo "$(date -u +%FT%TZ) $*" >> "$P/notas.txt"; }

# Relatório completo: sem marcas por preencher, sem campos vazios, secções 2 a 5 com texto.
verificar() {
  local f="$1" mal=0 s
  [ -s "$f" ] || { echo "  - o ficheiro não existe ou está vazio"; return 1; }
  s=$(grep -c 'ESCREVER' "$f"); [ "$s" = 0 ] || { echo "  - $s marca(s) [ESCREVER] por substituir"; mal=1; }
  awk '
    campo != "" { if ($0 ~ /^[ \t]*$/ || $0 ~ /^- \*\*/) {print "  - campo vazio: " campo; m=1}; campo="" }
    /^- \*\*(Excerto citado|Relev.*ncia):\*\*[ \t]*$/ {campo=$0}
    END { if (campo != "") {print "  - campo vazio: " campo; m=1}; exit m }' "$f" || mal=1
  awk '
    /^## [2-5]\. / {n=substr($2,1,1); next}
    n != "" && !/^#/ && !/^[ \t]*$/ {t[n]=1}
    END { for (i=2;i<=5;i++) if (!t[i]) {print "  - secção " i " sem texto"; m=1}; exit m }' "$f" || mal=1
  return $mal
}

[ $# -ge 1 ] || morre "falta o cenário, por exemplo: bash cenario.sh C1"
if [ "$1" = verificar ]; then verificar "${2:?falta o ficheiro}" && echo "Completo."; exit $?; fi

S="$1"; DE="${2:-1}"; P="$HOME/$S"
case "$S" in
  C1) Q='john.doe@example-corp.test breach';;
  D1) Q='Twitch source code leak';;
  A2) Q='RockYou2024 password leak';;
  B2) Q='Ragnar Locker TAP Air Portugal';;
  C2) Q='LinkedIn scraped data 700 million';;
  D2) Q='Toyota T-Connect access key leak';;
  B3) Q='SmokeLoader malware';;
  D3) Q='Lapsus$ Impresa leak';;
  *) morre "cenário desconhecido: $S";;
esac
case "$DE" in 1|2|3|p|4|5) ;; *) morre "etapa desconhecida: $DE";; esac

inicia() {
  local st
  st=$(maq "if grep -q '^$S,$1,' $R/timing_log.csv 2>/dev/null; then echo feita; elif grep -q '\"$S:$1\"' $R/.timer_state.json 2>/dev/null; then echo aberta; else echo nova; fi") || morre "sem ligação à máquina"
  [ "$1" = 1 ] || maq "grep -q '^$S,$(($1-1)),' $R/timing_log.csv" || morre "falta a etapa $(($1-1)) do $S"
  case "$st" in
    feita) morre "a etapa $1 do $S já está registada. Não se repete.";;
    aberta) echo "O cronómetro da etapa $1 já estava a contar; continua sem reiniciar."; nota "etapa $1 retomada com o cronómetro a contar";;
    *) maq "$PY $R/baseline_helper.py start $S $1" || morre "o cronómetro não arrancou";;
  esac
}
para() { maq "$PY $R/baseline_helper.py stop $S $1" || morre "o cronómetro não parou: corra de novo com a etapa $1"; }

etapa1() {
  diz "Antes de começar: abra os três motores no Tor Browser, em Safest"
  echo "  http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion"
  echo "  http://tor66sewebgixwhcqfnp5inzp5x5uohhdy3kvtnyfxc2e5mxiuh34iid.onion"
  echo "  http://searchgf7gdtauh7bhnbyed4ivxqmuoat3nm6zfrg3ymkq6mtnpye3ad.onion"
  sim "Os três estão abertos nestes endereços .onion, no Tor Browser em Safest?" || morre "abra-os e volte a correr. Nada foi registado."
  if maq "test -e auto_$S.log"; then echo "Execuções automáticas do $S já lançadas."
  else
    maq "pgrep -f '[r]un_scenarios.py' > /dev/null" && morre "ainda há execuções automáticas a correr. Espere que acabem."
    maq "cd DarkSherlock && nohup .venv/bin/python evaluation/run_scenarios.py --scenarios $S --runs 3 --model 'Phi-3.5-mini (embutido, médio)' > ~/auto_$S.log 2>&1 < /dev/null &"
    sleep "${DS_ESPERA:-5}"
    maq "pgrep -f '[r]un_scenarios.py' > /dev/null" || { maq "mv auto_$S.log auto_$S.falhou.\$(date +%s).log"; morre "as execuções automáticas não arrancaram. Não comece; envie-me esta mensagem."; }
    echo "Execuções automáticas lançadas."
  fi
  diz "Etapa 1: decidir as palavras. Query: $Q"
  enter "Pronto para começar?"; inicia 1
  enter "Já decidiu as palavras?"; para 1
}
etapa2() {
  diz "Etapa 2: pesquisar nos três motores"
  enter "Pronto para começar?"; inicia 2
  enter "A última página de resultados já carregou?"; para 2
}
etapa3() {
  diz "Etapa 3: escolher as fontes e abri-las em separadores (sem anúncios)"
  enter "Pronto para começar?"; inicia 3
  enter "Já escolheu tudo?"; para 3
}
pausa() {
  local m f t
  diz "Pausa (cronómetro parado): guardar as páginas de resultados"
  echo "Cmd + S em cada uma, formato só HTML, com os nomes ahmia.html, tor66.html e deep.html."
  echo "Podem ficar em Transferências (Downloads): eu mudo-as de pasta."
  while :; do
    enter "Já guardou as três?"
    for f in ahmia tor66 deep; do
      find "$HOME/Downloads" -maxdepth 1 -name "$f*.htm*" -newer "$P/.inicio" -exec mv {} "$P/" \; 2>/dev/null
    done
    m=''; for f in ahmia tor66 deep; do ls "$P/$f"*.htm* > /dev/null 2>&1 || m="$m $f"; done
    [ -z "$m" ] && break
    echo "Falta:$m"
    sim "Esse motor não abriu mesmo, nem à segunda tentativa?" && { nota "motores sem página:$m"; break; }
  done
  grep -q 'www\.tor66\.net' "$P"/tor66*.htm* 2>/dev/null && { echo "AVISO: a página do Tor66 parece vir de www.tor66.net e não do .onion."; nota "tor66 com www.tor66.net"; }
  diz "Escolhas: um endereço por linha (Copy Link no título), por esta ordem = [FONTE 1], [FONTE 2]..."
  touch "$P/escolhidos.txt"; open -e "$P/escolhidos.txt"
  while :; do
    enter "Colou os endereços e guardou (Cmd + S)? Se não escolheu nenhum, deixe vazio."
    scp -q ${SSH[@]+"${SSH[@]}"} "$P"/*.htm* "$P/escolhidos.txt" "$H:$S/" || { echo "O envio falhou; tento outra vez."; continue; }
    maq "$PY csv_fontes.py $S $S" && sim "O número de escolhidos está certo?" && break
    sim "Quer seguir assim, sem corrigir?" && { nota "lista de fontes aceite com aviso"; break; }
  done
  maq "mkdir -p $R/reports && cp $S/manual_sources_$S.csv $R/reports/" || morre "não copiei o CSV"
  t=$(grep -c onion "$P/escolhidos.txt")
  for ((f=1; f<=t; f++)); do touch "$P/sources/$(printf 'fonte%02d.txt' "$f")"; done
  echo "$t ficheiro(s) de fonte criado(s)."
}
etapa4() {
  local f n
  ls "$P/sources/"*.txt > /dev/null 2>&1 && open -e "$P/sources/"*.txt
  diz "Etapa 4: em cada página Cmd + A, Cmd + C, colar no ficheiro com o mesmo número, Cmd + S"
  echo "Todo o texto da página. Dados pessoais de vítimas: [omitido]."
  enter "Pronto para começar?"; inicia 4
  while :; do
    enter "Já guardou todas?"
    n=0
    for f in "$P/sources/"*.txt; do
      [ -e "$f" ] || continue
      t=$(wc -c < "$f" | tr -d ' '); echo "  $(basename "$f"): $t bytes"; [ "$t" -ge 200 ] || n=$((n+1))
    done
    [ "$n" = 0 ] && break
    sim "$n ficheiro(s) com menos de 200 bytes. É mesmo todo o texto, ou a página não abriu?" && { nota "$n fonte(s) com menos de 200 bytes, confirmadas"; break; }
  done
  para 4
  find "$P/sources" -name '*.txt' -size 0 -delete
  if ls "$P/sources/"*.txt > /dev/null 2>&1; then
    scp -pq ${SSH[@]+"${SSH[@]}"} "$P/sources/"*.txt "$H:$R/sources/$S/" || morre "o envio falhou. Repita: scp -p ~/$S/sources/*.txt $H:$R/sources/$S/ e depois etapa 5"
    maq "$PY $R/baseline_helper.py hash-global $R/sources/$S"
  else nota "sem fontes recolhidas"; fi
}
modelo() {
  ssh ${SSH[@]+"${SSH[@]}"} "$H" "PYTHONUTF8=1 $PY - '$S' '$Q' '$R/sources/$S' '$S/escolhidos.txt'" > "$P/report_$S.tmp" <<'PYEOF'
import datetime as d, hashlib, pathlib, sys
s, q, src, esc = sys.argv[1:]
urls = [u for u in pathlib.Path(esc).read_text(encoding="utf-8").split() if "onion" in u]
print(f"# Baseline Manual — Investigação {s}\n\n## Metadados\n\n- **Cenário:** {s}\n- **Query original:** `{q}`\n- **Investigador:** Miguel Silva")
fs, tudo = [], ""
for i, u in enumerate(urls, 1):
    p = pathlib.Path(src) / f"fonte{i:02d}.txt"
    if p.exists():
        t = p.read_text(encoding="utf-8", errors="replace"); tudo += t
        fs.append((i, u, hashlib.sha256(t.encode("utf-8", errors="replace")).hexdigest(), d.datetime.fromtimestamp(p.stat().st_mtime, d.timezone.utc)))
print("- **Hash global SHA-256:** " + (hashlib.sha256(tudo.encode("utf-8", errors="replace")).hexdigest() if fs else "sem fontes"))
print(f"\n## 1. Query: {q}\n\n## 2. Análise por Fonte\n")
for i, u, h, t in fs:
    print(f"### [FONTE {i}]\n\n- **URL:** {u}\n- **SHA-256:** {h}\n- **Timestamp de recolha (UTC):** {t:%Y-%m-%d %H:%M:%S}\n- **Excerto citado:**\n  [ESCREVER]\n- **Relevância:**\n  [ESCREVER]\n")
if not fs:
    print("[ESCREVER: sem fontes recolhidas; indicar porquê]\n")
print("## 3. Artefactos / IOCs\n\n[ESCREVER, ou «Nenhum identificado»]\n\n## 4. Insights Chave\n\n[ESCREVER 3 a 5]\n\n## 5. Próximos Passos\n\n[ESCREVER]")
PYEOF
  [ $? = 0 ] && [ -s "$P/report_$S.tmp" ] || morre "não consegui gerar o relatório"
  mv "$P/report_$S.tmp" "$P/report_$S.md"
}
etapa5() {
  local r
  # nunca escrever por cima de um relatório começado
  if [ -e "$P/report_$S.md" ]; then echo "O relatório já existe; não lhe mexo."; else modelo; fi
  open -e "$P/report_$S.md"; ls "$P/sources/"*.txt > /dev/null 2>&1 && open -e "$P/sources/"*.txt
  diz "Etapa 5: ler e escrever em report_$S.md. Substitua cada [ESCREVER...]. Sem IA."
  enter "Pronto para começar?"; inicia 5
  while :; do
    printf '\n>>> Acabou e guardou (Cmd + S)? [Enter]   (ou escreva "incompleto" para desistir) '; read -r r
    [ "$r" = incompleto ] && { nota "RELATÓRIO INCOMPLETO: o cenário não conta"; echo "Registado como incompleto."; break; }
    if verificar "$P/report_$S.md"; then echo "Relatório completo."; break; fi
    echo "O ficheiro guardado ainda não está completo. O cronómetro continua a contar."
  done
  para 5
}
fim() {
  scp -q ${SSH[@]+"${SSH[@]}"} "$P/report_$S.md" "$H:$R/reports/" || morre "o envio falhou. Repita: scp ~/$S/report_$S.md $H:$R/reports/"
  [ -e "$P/notas.txt" ] && scp -q ${SSH[@]+"${SSH[@]}"} "$P/notas.txt" "$H:$S/"
  diz "Resumo do $S"
  maq "$PY $R/baseline_helper.py summary $S; pgrep -f '[r]un_scenarios.py' > /dev/null && echo 'automáticas: ainda a correr' || echo 'automáticas: terminaram'; echo \"concluídas: \$(grep -c ' OK (' auto_$S.log) de 3\""
  wc -c "$P/report_$S.md"; [ -e "$P/notas.txt" ] && cat "$P/notas.txt"
  exit 0
}

mkdir -p "$P/sources"; [ -e "$P/.inicio" ] || touch "$P/.inicio"
maq "mkdir -p $S $R/sources/$S $R/reports && test -e csv_fontes.py" || morre "sem ligação à máquina, ou falta lá o csv_fontes.py"
case "$DE" in
  1) etapa1; etapa2; etapa3; pausa; etapa4; etapa5;;
  2) etapa2; etapa3; pausa; etapa4; etapa5;;
  3) etapa3; pausa; etapa4; etapa5;;
  p) pausa; etapa4; etapa5;;
  4) etapa4; etapa5;;
  5) etapa5;;
esac
fim
