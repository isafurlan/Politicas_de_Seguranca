#!/bin/sh
# Modulo 3 - testes de autenticacao e integridade.
# Executa as requisicoes a partir do conteiner "cliente" e grava as saidas em
# Capturas/Modulo3/testes_autenticacao.log e Capturas/Modulo3/testes_integridade.log.
# Pre-requisito: ambiente no ar (normalmente chamado por Scripts/modulo3.sh).
set -e

# Git Bash (Windows) converte argumentos como /tmp/... em caminhos do Windows antes de
# repassa-los ao docker; isso desliga a conversao. Sem efeito no Linux.
export MSYS_NO_PATHCONV=1

cd "$(dirname "$0")/.."
OUT=Capturas/Modulo3
mkdir -p "$OUT"
URL=https://web-m3:4443
JAR=/tmp/cookies_m3.txt

# curl dentro do cliente; -k porque o certificado de laboratorio e autoassinado.
c() {
  docker compose exec -T cliente curl -sk -w '\n-> HTTP %{http_code}\n' "$@"
}

passo() {
  echo
  echo "=== $1"
  echo "\$ curl $2"
}

autenticacao() {
  echo "Modulo 3 - Testes de autenticacao ($(date '+%Y-%m-%d %H:%M:%S'))"

  passo "1. Acesso a area protegida sem login (esperado: 401)" "$URL/area-protegida"
  c "$URL/area-protegida"

  passo "2. Login com senha errada (esperado: 401)" "-d usuario=bob&senha=errada $URL/login"
  c -d "usuario=bob&senha=errada" "$URL/login"

  passo "3. Login com usuario inexistente (esperado: 401)" "-d usuario=mallory&senha=123456 $URL/login"
  c -d "usuario=mallory&senha=123456" "$URL/login"

  passo "4. Cookie de sessao forjado (esperado: 401)" "-b sessao=abc123 $URL/area-protegida"
  c -b "sessao=abc123" "$URL/area-protegida"

  passo "5. Login valido como bob, papel usuario (esperado: 200 + cookie)" "-c $JAR -d usuario=bob&senha=*** $URL/login"
  c -c "$JAR" -d "usuario=bob&senha=Bob#Seguro42" "$URL/login"

  passo "6. bob acessa a area protegida (esperado: 200)" "-b $JAR $URL/area-protegida"
  c -b "$JAR" "$URL/area-protegida"

  passo "7. bob tenta o painel admin (esperado: 403)" "-b $JAR $URL/admin"
  c -b "$JAR" "$URL/admin"

  passo "8. Logout de bob e reuso do cookie antigo (esperado: 200, depois 401)" "-b $JAR -X POST $URL/logout; curl -b $JAR $URL/area-protegida"
  docker compose exec -T cliente cp "$JAR" /tmp/cookie_antigo.txt
  c -b "$JAR" -X POST "$URL/logout"
  c -b /tmp/cookie_antigo.txt "$URL/area-protegida"

  passo "9. Login valido como alice, papel admin, e acesso ao painel (esperado: 200, 200)" "-c $JAR -d usuario=alice&senha=*** $URL/login; curl -b $JAR $URL/admin"
  c -c "$JAR" -d "usuario=alice&senha=Alice@2026!" "$URL/login"
  c -b "$JAR" "$URL/admin"

  passo "10. Forca bruta: 5 senhas erradas para bob e depois a senha correta (esperado: 5x 401, depois 429)" "-d usuario=bob&senha=tentativaN $URL/login"
  for n in 1 2 3 4 5; do
    c -d "usuario=bob&senha=tentativa$n" "$URL/login"
  done
  c -d "usuario=bob&senha=Bob#Seguro42" "$URL/login"
  echo "(bob fica bloqueado por 60 s)"
}

integridade() {
  MSG='transferencia;origem=alice;destino=bob;valor=100'
  ALTERADA='transferencia;origem=alice;destino=mallory;valor=9000'

  echo "Modulo 3 - Testes de integridade com HMAC-SHA256 ($(date '+%Y-%m-%d %H:%M:%S'))"

  passo "1. alice (autenticada) obtem a mensagem com HMAC e SHA-256" "-b $JAR --data-urlencode mensagem=$MSG $URL/mensagem/assinar"
  c -c "$JAR" -d "usuario=alice&senha=Alice@2026!" "$URL/login" > /dev/null
  RESP=$(c -b "$JAR" --data-urlencode "mensagem=$MSG" "$URL/mensagem/assinar")
  echo "$RESP"
  HMAC=$(echo "$RESP" | sed -n 's/.*"hmac": *"\([0-9a-f]*\)".*/\1/p')
  SHA=$(echo "$RESP" | sed -n 's/.*"sha256": *"\([0-9a-f]*\)".*/\1/p')

  passo "2. Verificacao da mensagem original com o HMAC (esperado: 200, integra=true)" "--data-urlencode mensagem=$MSG -d hmac=$HMAC $URL/mensagem/verificar"
  c --data-urlencode "mensagem=$MSG" -d "hmac=$HMAC" "$URL/mensagem/verificar"

  passo "3. Mensagem ALTERADA em transito, mesmo HMAC (esperado: 400, integra=false)" "--data-urlencode mensagem=$ALTERADA -d hmac=$HMAC $URL/mensagem/verificar"
  c --data-urlencode "mensagem=$ALTERADA" -d "hmac=$HMAC" "$URL/mensagem/verificar"

  FALSO=$(printf %s "$ALTERADA" | openssl dgst -sha256 -hmac "chave-do-atacante" | sed 's/.*= //')
  passo "4. Atacante altera a mensagem e gera HMAC com uma chave que nao e a do servidor (esperado: 400)" "--data-urlencode mensagem=$ALTERADA -d hmac=$FALSO $URL/mensagem/verificar"
  c --data-urlencode "mensagem=$ALTERADA" -d "hmac=$FALSO" "$URL/mensagem/verificar"

  passo "5. Contraexemplo, apenas SHA-256: mensagem original (esperado: 200)" "--data-urlencode mensagem=$MSG -d sha256=$SHA $URL/mensagem/verificar-hash"
  c --data-urlencode "mensagem=$MSG" -d "sha256=$SHA" "$URL/mensagem/verificar-hash"

  passo "6. Contraexemplo, apenas SHA-256: mensagem alterada com hash antigo (esperado: 400)" "--data-urlencode mensagem=$ALTERADA -d sha256=$SHA $URL/mensagem/verificar-hash"
  c --data-urlencode "mensagem=$ALTERADA" -d "sha256=$SHA" "$URL/mensagem/verificar-hash"

  SHA2=$(printf %s "$ALTERADA" | openssl dgst -sha256 | sed 's/.*= //')
  passo "7. Contraexemplo, apenas SHA-256: atacante recalcula o hash da mensagem alterada (esperado: 200, alteracao NAO detectada)" "--data-urlencode mensagem=$ALTERADA -d sha256=$SHA2 $URL/mensagem/verificar-hash"
  c --data-urlencode "mensagem=$ALTERADA" -d "sha256=$SHA2" "$URL/mensagem/verificar-hash"
  echo
  echo "Conclusao: o SHA-256 sozinho detecta alteracao, mas nao impede que o atacante gere um"
  echo "hash novo. O HMAC depende da chave secreta, entao a alteracao e sempre detectada."
}

if ! docker compose exec -T cliente curl -sk -o /dev/null "$URL/area-protegida"; then
  echo "ERRO: $URL inacessivel a partir do cliente. Verifique 'docker compose ps' e" >&2
  echo "'docker compose logs web-m3 auth' (o certificado foi gerado?)." >&2
  exit 1
fi

autenticacao 2>&1 | tee "$OUT/testes_autenticacao.log"
integridade 2>&1 | tee "$OUT/testes_integridade.log"

echo
echo "Saidas em $OUT/testes_autenticacao.log e $OUT/testes_integridade.log"
echo "Registro do servidor em $OUT/auth.log"
