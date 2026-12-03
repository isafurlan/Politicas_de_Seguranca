# Modulo 4: firewall/gateway entre a rede de clientes e a rede de servidores.
# nftables filtra o trafego; ulogd2 grava os pacotes bloqueados (NFLOG) em arquivo;
# tcpdump e usado pelos testes para capturar o trafego que passa pelo firewall.
FROM debian:bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends nftables ulogd2 iproute2 tcpdump procps \
 && rm -rf /var/lib/apt/lists/* \
 && ln -s "$(dirname "$(find /usr/lib -name ulogd_inppkt_NFLOG.so | head -1)")" /usr/lib/ulogd-plugins

COPY regras.nft regras_aberto.nft ulogd.conf entrypoint.sh /etc/firewall/
RUN chmod +x /etc/firewall/entrypoint.sh

ENTRYPOINT ["/etc/firewall/entrypoint.sh"]
