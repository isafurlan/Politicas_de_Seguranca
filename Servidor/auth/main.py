"""Modulo 3 - Autenticacao e integridade.

- Autenticacao: senhas armazenadas como hash PBKDF2-SHA256 com salt, sessao com token
  aleatorio guardado no servidor (cookie HttpOnly/Secure/SameSite) e expiracao.
- Autorizacao: /area-protegida para qualquer usuario autenticado, /admin so para papel admin.
- Bloqueio temporario apos tentativas de login erradas seguidas.
- Integridade: HMAC-SHA256 com chave secreta do servidor, comparado com SHA-256 puro.
Todos os eventos sao registrados em $LOG_DIR/auth.log (padrao /logs).
"""
import hashlib
import hmac
import logging
import os
import secrets
import time

from flask import Flask, jsonify, make_response, request

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Configuracao
# ---------------------------------------------------------------------------
HMAC_KEY = os.environ.get("HMAC_KEY", "").encode()
if len(HMAC_KEY) < 32:
    raise SystemExit("HMAC_KEY ausente ou curta (minimo 32 caracteres)")

PBKDF2_ITER = 200_000
SESSAO_TTL = 15 * 60          # segundos
MAX_FALHAS = 5                # tentativas erradas antes do bloqueio
BLOQUEIO = 60                 # segundos de bloqueio

# Usuarios de laboratorio: apenas salt + hash PBKDF2 ficam no codigo, nunca a senha.
USUARIOS = {
    "alice": {
        "salt": "a1f3c9e27b4d8e10",
        "hash": "27a713814f2bd73671125392ceaacbc2b4f4088606a4842b7ed690a79aafb3e5",
        "papel": "admin",
    },
    "bob": {
        "salt": "5c7e2a9d0f3b6e84",
        "hash": "31cbb3430de31644371b79dc60f706e7ecead8dc435fbb01d6e4c2271c83d1da",
        "papel": "usuario",
    },
}

sessoes = {}   # token -> {"usuario": str, "expira": float}
falhas = {}    # usuario -> {"n": int, "ate": float}

LOG_DIR = os.environ.get("LOG_DIR", "/logs")
os.makedirs(LOG_DIR, exist_ok=True)
log = logging.getLogger("auth")
log.setLevel(logging.INFO)
_h = logging.FileHandler(os.path.join(LOG_DIR, "auth.log"))
_h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
log.addHandler(_h)
log.addHandler(logging.StreamHandler())


def ip():
    return request.headers.get("X-Real-IP", request.remote_addr)


# ---------------------------------------------------------------------------
# Autenticacao
# ---------------------------------------------------------------------------
def senha_confere(usuario, senha):
    u = USUARIOS.get(usuario)
    # Calcula o hash mesmo para usuario inexistente para nao vazar, pelo tempo de
    # resposta, quais usuarios existem.
    salt = bytes.fromhex(u["salt"]) if u else b"\x00" * 8
    calc = hashlib.pbkdf2_hmac("sha256", senha.encode(), salt, PBKDF2_ITER).hex()
    return u is not None and hmac.compare_digest(calc, u["hash"])


def usuario_logado():
    token = request.cookies.get("sessao")
    s = sessoes.get(token) if token else None
    if not s:
        return None
    if s["expira"] < time.time():
        sessoes.pop(token, None)
        return None
    return s["usuario"]


def exige_login():
    """Retorna (usuario, None) ou (None, resposta_de_erro)."""
    usuario = usuario_logado()
    if usuario is None:
        log.warning("ACESSO_NEGADO ip=%s rota=%s motivo=sem_sessao_valida", ip(), request.path)
        return None, (jsonify(erro="nao autenticado"), 401)
    return usuario, None


@app.post("/login")
def login():
    usuario = request.form.get("usuario", "")
    senha = request.form.get("senha", "")
    agora = time.time()

    f = falhas.get(usuario)
    if f and f["ate"] > agora:
        log.warning("LOGIN_BLOQUEADO ip=%s usuario=%s restante=%ds", ip(), usuario, f["ate"] - agora)
        return jsonify(erro="usuario temporariamente bloqueado"), 429

    if not senha_confere(usuario, senha):
        f = falhas.setdefault(usuario, {"n": 0, "ate": 0})
        f["n"] += 1
        if f["n"] >= MAX_FALHAS:
            f["n"], f["ate"] = 0, agora + BLOQUEIO
            log.warning("CONTA_BLOQUEADA ip=%s usuario=%s por=%ds", ip(), usuario, BLOQUEIO)
        log.warning("LOGIN_FALHA ip=%s usuario=%s", ip(), usuario)
        return jsonify(erro="credenciais invalidas"), 401

    falhas.pop(usuario, None)
    token = secrets.token_urlsafe(32)
    sessoes[token] = {"usuario": usuario, "expira": agora + SESSAO_TTL}
    log.info("LOGIN_OK ip=%s usuario=%s", ip(), usuario)
    resp = make_response(jsonify(ok=True, usuario=usuario, papel=USUARIOS[usuario]["papel"]))
    resp.set_cookie("sessao", token, max_age=SESSAO_TTL, httponly=True, secure=True, samesite="Strict")
    return resp


@app.post("/logout")
def logout():
    token = request.cookies.get("sessao")
    s = sessoes.pop(token, None) if token else None
    log.info("LOGOUT ip=%s usuario=%s", ip(), s["usuario"] if s else "-")
    resp = make_response(jsonify(ok=True))
    resp.delete_cookie("sessao")
    return resp


@app.get("/area-protegida")
def area_protegida():
    usuario, erro = exige_login()
    if erro:
        return erro
    log.info("ACESSO_OK ip=%s usuario=%s rota=%s", ip(), usuario, request.path)
    return jsonify(mensagem=f"Bem-vindo(a) a area protegida, {usuario}")


@app.get("/admin")
def admin():
    usuario, erro = exige_login()
    if erro:
        return erro
    if USUARIOS[usuario]["papel"] != "admin":
        log.warning("ACESSO_NEGADO ip=%s usuario=%s rota=%s motivo=sem_permissao", ip(), usuario, request.path)
        return jsonify(erro="sem permissao"), 403
    log.info("ACESSO_OK ip=%s usuario=%s rota=%s", ip(), usuario, request.path)
    return jsonify(mensagem="Painel administrativo")


# ---------------------------------------------------------------------------
# Integridade
# ---------------------------------------------------------------------------
def calc_hmac(mensagem):
    return hmac.new(HMAC_KEY, mensagem.encode(), hashlib.sha256).hexdigest()


@app.post("/mensagem/assinar")
def assinar():
    """Usuario autenticado obtem a mensagem acompanhada do HMAC e do SHA-256."""
    usuario, erro = exige_login()
    if erro:
        return erro
    mensagem = request.form.get("mensagem", "")
    log.info("HMAC_GERADO usuario=%s mensagem=%r", usuario, mensagem)
    return jsonify(
        mensagem=mensagem,
        hmac=calc_hmac(mensagem),
        sha256=hashlib.sha256(mensagem.encode()).hexdigest(),
    )


@app.post("/mensagem/verificar")
def verificar():
    """Verifica a mensagem pelo HMAC (exige a chave secreta, que so o servidor tem)."""
    mensagem = request.form.get("mensagem", "")
    recebido = request.form.get("hmac", "")
    esperado = calc_hmac(mensagem)
    if hmac.compare_digest(esperado, recebido):
        log.info("HMAC_VALIDO ip=%s mensagem=%r", ip(), mensagem)
        return jsonify(integra=True, mensagem=mensagem)
    log.warning("HMAC_INVALIDO ip=%s mensagem=%r hmac_recebido=%s hmac_esperado=%s",
                ip(), mensagem, recebido, esperado)
    return jsonify(integra=False, erro="integridade violada: HMAC nao confere"), 400


@app.post("/mensagem/verificar-hash")
def verificar_hash():
    """Contraexemplo: verificacao so com SHA-256, sem chave.

    Detecta alteracao acidental, mas um atacante que altera a mensagem pode simplesmente
    recalcular o hash, e a verificacao passa.
    """
    mensagem = request.form.get("mensagem", "")
    recebido = request.form.get("sha256", "")
    esperado = hashlib.sha256(mensagem.encode()).hexdigest()
    ok = hmac.compare_digest(esperado, recebido)
    log.info("SHA256_%s ip=%s mensagem=%r", "VALIDO" if ok else "INVALIDO", ip(), mensagem)
    return jsonify(integra=ok, mensagem=mensagem), (200 if ok else 400)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5001)
