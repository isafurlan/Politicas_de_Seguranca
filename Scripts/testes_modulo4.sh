#!/bin/sh
# Modulo 4 - testes de firewall, controle de acesso e monitoramento.
# Pre-requisito: servicos do Modulo 4 no ar (normalmente chamado por Scripts/modulo4.sh).
#
# Parte A: cenario NAO PROTEGIDO (firewall so roteia, sem filtragem), para comparacao.
# Parte B: cenario PROTEGIDO (Firewall/regras.nft): conexoes permitidas e bloqueadas.
#
# Evidencias em Capturas/Modulo4/:
#   testes_firewall.log      saida deste script, com o resultado de cada teste
#   firewall_bloqueios.log   pacotes bloqueados registrados pelo firewall (ulogd2/NFLOG)
#   regras_contadores.txt    politica aplicada com os contadores de pacotes por regra
#   firewall.pcap            trafego que passou pelo firewall durante os testes
set -e

# Git Bash (Windows) converte argumentos como /capturas/... em caminhos do Windows.
export MSYS_NO_PATHCONV=1

cd "$(dirname "$0")/.."
OUT=Capturas/Modulo4
mkdir -p "$OUT"

SERVIDOR=10.40.2.10
CLIENTE=10.40.1.10
FIREWALL=10.40.1.2
OK=0
FALHA=0

ex() { docker compose exec -T "$@"; }

passo() {
  echo
  echo "=== $1"
  echo "\$ $2"
}

confere() {  # $1 esperado, $2 obtido
  if [ "$1" = "$2" ]; then
    OK=$((OK + 1)); echo "-> esperado: $1 | obtido: $2 | OK"
  else
    FALHA=$((FALHA + 1)); echo "-> esperado: $1 | obtido: $2 | FALHA"
  fi
}

# Conexao TCP: PERMITIDO se o handshake completa, BLOQUEADO se nao ha resposta.
tcp() {  # $1 origem, $2 destino, $3 porta, $4 esperado
  if ex "$1" nc -zv -w 3 "$2" "$3" 2>&1; then r=PERMITIDO; else r=BLOQUEADO; fi
  confere "$4" "$r"
}

# Requisicao HTTP(S): PERMITIDO se o servidor responde 200.
web() {  # $1 origem, $2 url, $3 esperado
  code=$(ex "$1" curl -sk --max-time 4 -o /dev/null -w '%{http_code}' "$2" || true)
  echo "HTTP $code"
  if [ "$code" = "200" ]; then r=PERMITIDO; else r=BLOQUEADO; fi
  confere "$3" "$r"
}

# Ping: PERMITIDO se alguma resposta chega.
ping_() {  # $1 origem, $2 destino, $3 esperado
  saida=$(ex "$1" ping -c 2 -W 2 "$2" 2>&1 || true)
  echo "$saida" | tail -2
  if echo "$saida" | grep -qE ' [1-9][0-9]* (packets )?received'; then r=PERMITIDO; else r=BLOQUEADO; fi
  confere "$3" "$r"
}

aplica() {  # $1 arquivo de regras dentro do firewall
  ex firewall-m4 nft -f "/etc/firewall/$1"
}

# Se o script for interrompido, o firewall volta para a politica protegida.
trap 'aplica regras.nft 2>/dev/null || true' EXIT

testes() {
  echo "Modulo 4 - Testes de firewall ($(date '+%Y-%m-%d %H:%M:%S'))"
  echo "Topologia: clientes 10.40.1.0/24 (cliente $CLIENTE, admin 10.40.1.20)"
  echo "           <-> firewall ($FIREWALL / 10.40.2.2) <-> servidores 10.40.2.0/24 (servidor $SERVIDOR)"

  # -------------------------------------------------------------------------
  echo
  echo "################ PARTE A - SEM POLITICA DE FIREWALL (cenario nao protegido)"
  aplica regras_aberto.nft

  passo "A1. Varredura de portas do servidor a partir da estacao comum" "nmap -Pn -p 22,80,443,3306 $SERVIDOR   (em cliente-m4)"
  ex cliente-m4 nmap -Pn -n -p 22,80,443,3306 "$SERVIDOR" | grep -E '^[0-9]+/tcp' || true
  echo "-> sem firewall, todos os servicos do servidor ficam expostos a qualquer estacao"

  passo "A2. Estacao comum acessa o banco de dados (esperado: PERMITIDO, exposicao indevida)" "nc -zv $SERVIDOR 3306   (em cliente-m4)"
  tcp cliente-m4 "$SERVIDOR" 3306 PERMITIDO

  passo "A3. Estacao comum acessa a aplicacao por HTTP em texto claro (esperado: PERMITIDO)" "curl http://$SERVIDOR/   (em cliente-m4)"
  web cliente-m4 "http://$SERVIDOR/" PERMITIDO

  # -------------------------------------------------------------------------
  echo
  echo "################ PARTE B - COM POLITICA DE FIREWALL (Firewall/regras.nft)"
  aplica regras.nft     # recarregar zera os contadores: eles refletem so a parte B
  ex firewall-m4 sh -c ': > /capturas/firewall_bloqueios.log'

  echo
  echo "---- Conexoes permitidas"

  passo "B1. Estacao comum -> HTTPS no servidor (esperado: PERMITIDO, regra R4)" "curl -k https://$SERVIDOR/   (em cliente-m4)"
  web cliente-m4 "https://$SERVIDOR/" PERMITIDO

  passo "B2. Estacao admin -> HTTPS no servidor (esperado: PERMITIDO, regra R4)" "curl -k https://$SERVIDOR/   (em admin-m4)"
  web admin-m4 "https://$SERVIDOR/" PERMITIDO

  passo "B3. Estacao admin -> SSH no servidor (esperado: PERMITIDO, regra R5)" "nc $SERVIDOR 22   (em admin-m4)"
  ex admin-m4 sh -c "echo | nc -w 3 $SERVIDOR 22" || true
  tcp admin-m4 "$SERVIDOR" 22 PERMITIDO

  passo "B4. Estacao comum -> ping no servidor (esperado: PERMITIDO, regra R6)" "ping -c 2 $SERVIDOR   (em cliente-m4)"
  ping_ cliente-m4 "$SERVIDOR" PERMITIDO

  echo
  echo "---- Conexoes bloqueadas"

  passo "B5. Estacao comum -> HTTP em texto claro (esperado: BLOQUEADO, regra R7)" "curl http://$SERVIDOR/   (em cliente-m4)"
  web cliente-m4 "http://$SERVIDOR/" BLOQUEADO

  passo "B6. Estacao comum -> SSH no servidor (esperado: BLOQUEADO, regra R9)" "nc -zv $SERVIDOR 22   (em cliente-m4)"
  tcp cliente-m4 "$SERVIDOR" 22 BLOQUEADO

  passo "B7. Estacao comum -> banco de dados (esperado: BLOQUEADO, regra R8)" "nc -zv $SERVIDOR 3306   (em cliente-m4)"
  tcp cliente-m4 "$SERVIDOR" 3306 BLOQUEADO

  passo "B8. Estacao admin -> banco de dados (esperado: BLOQUEADO, regra R8)" "nc -zv $SERVIDOR 3306   (em admin-m4)"
  tcp admin-m4 "$SERVIDOR" 3306 BLOQUEADO

  passo "B9. Servidor inicia conexao para uma estacao (esperado: BLOQUEADO, regra R10)" "ping -c 2 $CLIENTE   (em servidor-m4)"
  ping_ servidor-m4 "$CLIENTE" BLOQUEADO

  passo "B10. Estacao comum tenta acessar o proprio firewall (esperado: BLOQUEADO, regra R12)" "nc -zv $FIREWALL 22   (em cliente-m4)"
  tcp cliente-m4 "$FIREWALL" 22 BLOQUEADO

  passo "B11. Rajada de 40 pings em ~0,4 s (esperado: LIMITADO, regra R1)" "ping -c 40 -i 0.01 $SERVIDOR   (em cliente-m4)"
  saida=$(ex cliente-m4 ping -q -c 40 -i 0.01 -W 1 "$SERVIDOR" 2>&1 || true)
  echo "$saida" | grep -E 'packets transmitted'
  rec=$(echo "$saida" | sed -n 's/.* \([0-9][0-9]*\) received.*/\1/p')
  if [ -n "$rec" ] && [ "$rec" -gt 0 ] && [ "$rec" -lt 40 ]; then r=LIMITADO; else r="NAO_LIMITADO($rec)"; fi
  confere LIMITADO "$r"

  echo
  echo "---- Indisponibilidade dos servicos nao autorizados"

  passo "B12. Controle: no proprio servidor, os servicos estao ativos (o bloqueio e do firewall)" "nc 127.0.0.1 22 / 3306; curl http://127.0.0.1/   (em servidor-m4)"
  ex servidor-m4 sh -c 'nc -w 2 127.0.0.1 22 </dev/null; nc -w 2 127.0.0.1 3306 </dev/null; wget -qO- http://127.0.0.1/' || true

  passo "B13. Varredura de portas a partir da estacao comum" "nmap -Pn -p 22,80,443,3306 $SERVIDOR   (em cliente-m4)"
  ex cliente-m4 nmap -Pn -n --max-retries 1 -p 22,80,443,3306 "$SERVIDOR" | grep -E '^[0-9]+/tcp' || true
  echo "-> so 443 (HTTPS) aparece aberta; as demais ficam 'filtered' (sem resposta)"

  passo "B14. Varredura de portas a partir da estacao admin" "nmap -Pn -p 22,80,443,3306 $SERVIDOR   (em admin-m4)"
  ex admin-m4 nmap -Pn -n --max-retries 1 -p 22,80,443,3306 "$SERVIDOR" | grep -E '^[0-9]+/tcp' || true
  echo "-> a estacao admin alcanca 22 (SSH) e 443 (HTTPS); 80 e 3306 continuam filtradas"

  echo
  echo "################ RESUMO: $OK OK, $FALHA FALHA"
}

# Captura de todo o trafego que passa pelo firewall durante os testes.
ex firewall-m4 pkill tcpdump 2>/dev/null || true
docker compose exec -d firewall-m4 tcpdump -i any -nn -U -w /capturas/firewall.pcap 'not port 53'
sleep 1

testes 2>&1 | tee "$OUT/testes_firewall.log"

sleep 1
ex firewall-m4 pkill tcpdump || true
trap - EXIT   # a politica protegida ja esta aplicada; recarregar zeraria os contadores
ex firewall-m4 nft list table inet modulo4 > "$OUT/regras_contadores.txt"

echo
echo "Saidas em $OUT/: testes_firewall.log, firewall_bloqueios.log, regras_contadores.txt, firewall.pcap"

grep -q 'RESUMO: [0-9]* OK, 0 FALHA' "$OUT/testes_firewall.log"
