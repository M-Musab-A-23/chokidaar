"""The optional HTTPS front for Docker Compose."""
import re
from pathlib import Path

from proxy.clientip import client_address, parse_trusted

ROOT = Path(__file__).resolve().parent.parent
COMPOSE = (ROOT / "docker-compose.tls.yml").read_text(encoding="utf-8")
CADDYFILE = (ROOT / "Caddyfile").read_text(encoding="utf-8")


def test_https_ports_are_published_on_this_machine_only():
    published = re.findall(r'- "([\d.:]+)"', COMPOSE)
    assert published == ["127.0.0.1:8443:8443", "127.0.0.1:8444:8444"]


def test_only_the_tls_service_is_a_trusted_proxy():
    address = re.search(r"ipv4_address: (\S+)", COMPOSE).group(1)
    trusted = re.search(r"TRUSTED_PROXIES: (\S+)", COMPOSE).group(1)
    assert trusted == address
    gateway = address.rsplit(".", 1)[0] + ".1"
    assert client_address(gateway, ["203.0.113.9"], parse_trusted(trusted)) == gateway


def test_caddy_serves_both_services_with_its_own_certificate():
    assert "reverse_proxy chokidaar:8080" in CADDYFILE
    assert "reverse_proxy dashboard:8081" in CADDYFILE
    assert CADDYFILE.count("tls internal") == 2
    # So that https://127.0.0.1 gets a certificate for that address.
    assert "default_sni 127.0.0.1" in CADDYFILE
