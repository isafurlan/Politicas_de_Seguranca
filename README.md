# Ambiente de Rede com Políticas de Segurança

Ambiente virtualizado (Docker Compose) para a disciplina CIC0201 - Segurança Computacional, com mecanismos de segurança em diferentes camadas da arquitetura TCP/IP.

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

## Estrutura do projeto

```text
.
├── docker-compose.yml
├── Servidor/
├── Cliente/
├── Firewall/
├── Scripts/
└── Capturas/
```