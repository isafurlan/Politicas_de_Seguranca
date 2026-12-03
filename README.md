# Ambiente de Rede com Políticas de Segurança

Ambiente virtualizado (Docker Compose) para a disciplina CIC0201 - Segurança Computacional, com mecanismos de segurança em diferentes camadas da arquitetura TCP/IP.

## Integrantes

| Nome | Matrícula |
|---|---|
| Érica Feitosa | 23/1003470 |
| Isabela Furlan | 23/1013636 |
| João Davi | 22/2001322 |
| Laíssa Soares | 22/2032982 |

## Módulo 1: Comunicação insegura (HTTP)

Serviço web acessível por HTTP, com captura do tráfego para mostrar que usuário, senha e cookie circulam em texto claro.

## Módulo 2: Criptografia, certificados e comunicação segura (HTTPS/TLS)

O mesmo serviço (`app`) passa a ser acessível também por HTTPS, com o Nginx (`web`) terminando TLS na porta 443 usando um certificado autoassinado gerado para o ambiente de laboratório. O objetivo é comparar, na mesma aplicação, o tráfego HTTP (texto claro) com o tráfego HTTPS (criptografado), e analisar o handshake TLS e o certificado apresentado pelo servidor.

## Arquitetura

| Serviço | Função |
|---|---|
| `web` | Nginx, proxy reverso nas portas 80 (HTTP) e 443 (HTTPS/TLS) |
| `app` | Aplicação Flask (login e área protegida) |
| `cliente` | Contêiner com `curl` que gera as requisições |
| `monitor` | `tcpdump` capturando o tráfego HTTP (porta 80) do `web` |
| `monitor_tls` | `tcpdump` capturando o tráfego HTTPS (porta 443) do `web` |


## Pré-requisitos

- Docker e Docker Compose
- OpenSSL (para gerar o certificado usado no Módulo 2)
- Wireshark (instalado no host, para analisar o `.pcap`)

## Instalação de dependências (Ubuntu/Debian)

```bash
sudo apt install docker.io docker-compose-v2 docker-buildx
sudo usermod -aG docker $USER
```

Faça logout e login novamente para usar o Docker sem `sudo`. O `docker-buildx` é opcional, mas remove o aviso do Bake no build.

## Como reproduzir

Clone o repositório e entre na pasta:

```bash
git clone <url-do-repositorio>
cd Politicas_de_Seguranca
```

O Nginx (`web`) precisa do certificado TLS do Módulo 2 mesmo para subir o serviço HTTP do Módulo 1, já que os dois ficam no mesmo servidor. Gere-o antes de subir o ambiente:

```bash
chmod +x Scripts/gerar_certificado.sh
./Scripts/gerar_certificado.sh
```

1. Subir o ambiente:

```bash
docker compose up -d --build
docker compose ps
docker compose logs monitor
```

O `monitor` usa `tcpdump` para gravar o tráfego automaticamente em `Capturas/Modulo1/http_inseguro.pcap`.

2. Gerar o tráfego a partir do cliente:

```bash
docker compose exec cliente curl -v http://web/
docker compose exec cliente curl -v -d "usuario=user&senha=123456" http://web/login
docker compose exec cliente curl -v -H "Cookie: sessao=abc123" http://web/admin
```

O primeiro acessa a página de login, o segundo envia as credenciais (resposta `302`) e o terceiro reutiliza o cookie, simulando um atacante que o capturou.

3. Encerrar e finalizar a captura:

```bash
docker compose down
```

## Análise no Wireshark

Abra `Capturas/Modulo1/http_inseguro.pcap` e use:

| Filtro | O que mostra |
|---|---|
| `http.request.method == "POST"` | Credenciais no corpo do login |
| `http.set_cookie` / `http.cookie` | Cookie de sessão |
| `tcp.flags.syn == 1` | Handshake TCP |

Se o arquivo ficar com dono root: `sudo chown $USER Capturas/Modulo1/*.pcap`.

## Módulo 2: HTTPS/TLS

O certificado autoassinado (`Servidor/certs/server.crt` e `Servidor/certs/server.key`) já foi gerado no passo "Como reproduzir" acima, com `CN=web` e `subjectAltName` para `web`, `localhost` e `127.0.0.1`. Com o ambiente no ar (`docker compose up -d --build`), o `monitor_tls` grava o tráfego HTTPS em `Capturas/Modulo2/https_seguro.pcap`.

### 1. Gerar tráfego HTTP e HTTPS para comparar

```bash
# HTTP (texto claro, porta 80)
docker compose exec cliente curl -v http://web/

# HTTPS (criptografado, porta 443) - certificado autoassinado, por isso -k
docker compose exec cliente curl -vk https://web/
docker compose exec cliente curl -vk -d "usuario=user&senha=123456" https://web/login
```

### 2. Inspecionar o certificado apresentado pelo servidor

```bash
docker compose exec cliente curl -vk https://web/ 2>&1 | grep -A5 "Server certificate"
```

ou, do host, usando o `openssl s_client` para ver a cadeia e os detalhes do handshake TLS:

```bash
openssl s_client -connect localhost:8443 -servername web < /dev/null
```

### 3. Encerrar

```bash
docker compose down
```

### Análise no Wireshark (Módulo 2)

Abra `Capturas/Modulo1/http_inseguro.pcap` (HTTP) e `Capturas/Modulo2/https_seguro.pcap` (HTTPS) lado a lado e compare:

| Filtro | O que mostra |
|---|---|
| `http.request.method == "POST"` (pcap do Módulo 1) | Usuário e senha visíveis em texto claro no corpo da requisição |
| `tls.handshake.type == 1` (Client Hello) | Início do handshake TLS: versões e cifras suportadas pelo cliente |
| `tls.handshake.type == 2` (Server Hello) | Cifra escolhida pelo servidor |
| `tls.handshake.type == 11` (Certificate) | Certificado apresentado pelo servidor (CN, validade, SAN) |
| `tls.record.content_type == 23` | Application Data: payload cifrado, ilegível sem a chave de sessão |

No pcap do Módulo 2, mesmo filtrando por `http`, o Wireshark não decodifica a requisição `POST /login`: o conteúdo (usuário/senha) aparece apenas como `Application Data` cifrado, diferente do pcap do Módulo 1, em que o mesmo conteúdo aparece em texto claro.

## Módulo 3: Autenticação e integridade

O Módulo 3 é **independente dos Módulos 1 e 2**: tem aplicação própria (`auth`, Flask), Nginx próprio (`web-m3`) e certificado próprio (`Servidor/certs_m3/`). É publicado **somente por HTTPS** (porta 4443 no contêiner, `https://localhost:9443` no host). Não usa nem altera os serviços `app`, `web`, `monitor` e `monitor_tls`; apenas reutiliza o contêiner `cliente` (curl) para gerar as requisições.

**Autenticação**
- As senhas são guardadas apenas como hash PBKDF2-SHA256 com salt (200.000 iterações). A comparação é feita em tempo constante.
- Após o login, o servidor cria um token de sessão aleatório (`secrets.token_urlsafe`), guardado do lado do servidor e com validade de 15 min, e o envia num cookie `HttpOnly`, `Secure` e `SameSite=Strict`. Cookies forjados ou usados depois do logout são recusados.
- Há dois papéis: `/area-protegida` aceita qualquer usuário autenticado e `/admin` só aceita o papel admin.
- 5 senhas erradas seguidas bloqueiam o usuário por 60 s (HTTP 429).

| Usuário | Senha (laboratório) | Papel |
|---|---|---|
| `alice` | `Alice@2026!` | admin |
| `bob` | `Bob#Seguro42` | usuario |

**Integridade (HMAC-SHA256)**
- `POST /mensagem/assinar` (exige login) devolve a mensagem com o HMAC-SHA256, calculado com a chave secreta do servidor, e com o SHA-256 puro.
- `POST /mensagem/verificar` recalcula o HMAC e rejeita a mensagem (HTTP 400) se ela tiver sido alterada.
- `POST /mensagem/verificar-hash` é um contraexemplo que verifica só o SHA-256: um atacante que altera a mensagem e recalcula o hash passa na verificação, o que mostra por que é preciso o HMAC, que depende de uma chave.

Todos os eventos (login ok/falha, bloqueio, acesso negado, HMAC válido/inválido) ficam em `Capturas/Modulo3/auth.log`.

### Como executar

Um único comando gera a chave HMAC (`.env`) e o certificado do Módulo 3, se ainda não existirem, sobe **somente** `auth`, `web-m3` e `cliente` e executa os testes:

```bash
./Scripts/modulo3.sh          # prepara, sobe e testa
./Scripts/modulo3.sh parar    # para os serviços do Módulo 3
```

No Windows, rode no **Git Bash** (não no PowerShell). Como os monitores dos Módulos 1 e 2 não são iniciados, os pcaps deles não são sobrescritos.

O script roda os testes a partir do contêiner `cliente` e grava:

| Arquivo | Conteúdo |
|---|---|
| `Capturas/Modulo3/testes_autenticacao.log` | sem login (401), senha errada (401), usuário inexistente (401), cookie forjado (401), login do bob (200), área protegida (200), admin com bob (403), reuso do cookie após logout (401), alice no admin (200), força bruta (401 ×5 → 429) |
| `Capturas/Modulo3/testes_integridade.log` | HMAC da mensagem original (200), mensagem alterada com o mesmo HMAC (400), HMAC gerado com chave errada (400), e o contraexemplo com SHA-256 (hash recalculado pelo atacante passa: 200) |
| `Capturas/Modulo3/auth.log` | registro do servidor com data/hora, IP, usuário e evento |

O teste de força bruta deixa o `bob` bloqueado por 60 s. Espere esse tempo antes de rodar o script de novo.

### Encerrar

```bash
./Scripts/modulo3.sh parar
```

Para somente os serviços do Módulo 3 (`auth`, `web-m3` e `cliente`), sem afetar os dos Módulos 1 e 2. Os logs em `Capturas/Modulo3/`, o `.env` e o certificado são mantidos, e o próximo `./Scripts/modulo3.sh` os reaproveita.

Para remover todos os contêineres e a rede do projeto (de todos os módulos), use `docker compose down`.

## Estrutura do projeto

```text
.
├── docker-compose.yml            # Todos os serviços e a rede do ambiente
├── .env                          # (gerado) chave HMAC do Módulo 3, fora do git
├── Servidor/
│   ├── app/                      # M1/M2: aplicação Flask (login e área protegida)
│   │   ├── Dockerfile
│   │   └── main.py
│   ├── auth/                     # M3: autenticação e verificação de HMAC
│   │   ├── Dockerfile
│   │   └── main.py
│   ├── nginx.conf                # M1/M2: Nginx "web", portas 80 (HTTP) e 443 (HTTPS)
│   ├── nginx_modulo3.conf        # M3: Nginx "web-m3", porta 4443 (somente HTTPS)
│   ├── certs/                    # (gerado) certificado do M2, fora do git
│   └── certs_m3/                 # (gerado) certificado do M3, fora do git
├── Scripts/
│   ├── gerar_certificado.sh      # M2: gera o certificado de Servidor/certs/
│   ├── modulo3.sh                # M3: prepara, sobe e testa (ou "parar")
│   ├── testes_modulo3.sh         # M3: testes de autenticação e integridade
│   ├── gerar_chave_hmac.sh       # M3: gera a HMAC_KEY no .env
│   └── gerar_certificado_m3.sh   # M3: gera o certificado de Servidor/certs_m3/
└── Capturas/                     # Evidências de cada módulo
    ├── Modulo1/                  # http_inseguro.pcap (tráfego HTTP em texto claro)
    ├── Modulo2/                  # https_seguro.pcap (tráfego HTTPS cifrado)
    └── Modulo3/                  # auth.log e logs dos testes de autenticação/HMAC
```

Os itens marcados com "(gerado)" são criados pelos scripts e não vão para o repositório (veja `.gitignore`).

### Serviços do `docker-compose.yml`

| Serviço | Módulo | Função |
|---|---|---|
| `app` | M1/M2 | Aplicação Flask (porta interna 5000) |
| `web` | M1/M2 | Nginx: HTTP em `localhost:8080` e HTTPS em `localhost:8443` |
| `monitor` | M1 | `tcpdump` da porta 80 → `Capturas/Modulo1/` |
| `monitor_tls` | M2 | `tcpdump` da porta 443 → `Capturas/Modulo2/` |
| `auth` | M3 | Autenticação e HMAC (porta interna 5001) |
| `web-m3` | M3 | Nginx: HTTPS em `localhost:9443` |
| `cliente` | todos | Contêiner com `curl` que gera as requisições |