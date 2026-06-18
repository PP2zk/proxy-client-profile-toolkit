#!/usr/bin/env python3
"""Convert Clash/Mihomo proxies to Shadowrocket-friendly proxy URI lists."""

from __future__ import annotations

import argparse
import base64
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import socket
import threading
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

from toolkit_config import bool_value, default_config_path, load_config, path_value, safe_load, value


SUPPORTED_TYPES = {
    "ss",
    "ssr",
    "trojan",
    "vmess",
    "vless",
    "http",
    "socks5",
    "socks",
    "hysteria",
    "hysteria2",
    "hy2",
    "tuic",
    "snell",
}


def b64_urlsafe_no_pad(value: str) -> str:
    return base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")


def b64_standard(value: str) -> str:
    return base64.b64encode(value.encode()).decode()


def node_name(proxy: dict[str, Any]) -> str:
    return quote(str(proxy.get("name") or proxy.get("server") or "proxy"), safe="")


def format_host(server: Any) -> str:
    text = str(server)
    if ":" in text and not (text.startswith("[") and text.endswith("]")):
        return f"[{text}]"
    return text


def require_fields(proxy: dict[str, Any], proxy_type: str, fields: tuple[str, ...]) -> list[Any]:
    values = [proxy.get(field) for field in fields]
    missing = [field for field, value in zip(fields, values) if value in (None, "")]
    if missing:
        raise ValueError(f"{proxy_type} proxy requires {', '.join(missing)}")
    return values


def bool_param(value: Any) -> str:
    return "1" if bool(value) else "0"


def clean_params(params: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, value in params.items():
        if value is None or value == "" or value == []:
            continue
        if isinstance(value, bool):
            out[key] = bool_param(value)
        elif isinstance(value, list):
            out[key] = ",".join(str(item) for item in value)
        else:
            out[key] = str(value)
    return out


def transport_params(proxy: dict[str, Any]) -> dict[str, Any]:
    network = proxy.get("network") or proxy.get("type")
    params: dict[str, Any] = {
        "type": network,
        "sni": proxy.get("servername") or proxy.get("sni"),
        "fp": proxy.get("client-fingerprint") or proxy.get("fingerprint"),
        "alpn": proxy.get("alpn"),
        "allowInsecure": proxy.get("skip-cert-verify"),
    }

    ws_opts = proxy.get("ws-opts")
    if isinstance(ws_opts, dict):
        params["host"] = ws_opts.get("headers", {}).get("Host")
        params["path"] = ws_opts.get("path")

    grpc_opts = proxy.get("grpc-opts")
    if isinstance(grpc_opts, dict):
        params["serviceName"] = grpc_opts.get("grpc-service-name")

    h2_opts = proxy.get("h2-opts")
    if isinstance(h2_opts, dict):
        params["host"] = h2_opts.get("host")
        params["path"] = h2_opts.get("path")

    reality_opts = proxy.get("reality-opts")
    if isinstance(reality_opts, dict):
        params["pbk"] = reality_opts.get("public-key")
        params["sid"] = reality_opts.get("short-id")

    return params


def vless_uri(proxy: dict[str, Any]) -> str:
    uuid, server, port = require_fields(proxy, "vless", ("uuid", "server", "port"))

    tls_enabled = bool(proxy.get("tls"))
    reality_enabled = isinstance(proxy.get("reality-opts"), dict)
    params = {
        "encryption": proxy.get("encryption") or "none",
        "security": "reality" if reality_enabled else ("tls" if tls_enabled else "none"),
        "flow": proxy.get("flow"),
    }
    params.update(transport_params(proxy))
    query = urlencode(clean_params(params), doseq=False, safe="/,:")
    return f"vless://{quote(str(uuid), safe='')}@{format_host(server)}:{port}?{query}#{node_name(proxy)}"


def trojan_uri(proxy: dict[str, Any]) -> str:
    password, server, port = require_fields(proxy, "trojan", ("password", "server", "port"))
    params = {
        "security": "tls" if proxy.get("tls", True) else "none",
    }
    params.update(transport_params(proxy))
    query = urlencode(clean_params(params), safe="/,:")
    return f"trojan://{quote(str(password), safe='')}@{format_host(server)}:{port}?{query}#{node_name(proxy)}"


def ss_uri(proxy: dict[str, Any]) -> str:
    cipher, password, server, port = require_fields(proxy, "ss", ("cipher", "password", "server", "port"))
    userinfo = base64.urlsafe_b64encode(f"{cipher}:{password}".encode()).decode().rstrip("=")
    params = {}
    if proxy.get("plugin"):
        plugin_opts = proxy.get("plugin-opts")
        params["plugin"] = proxy.get("plugin")
        if isinstance(plugin_opts, dict):
            params["plugin-opts"] = ";".join(f"{key}={value}" for key, value in plugin_opts.items())
    query = urlencode(clean_params(params), safe="=;,:")
    suffix = f"?{query}" if query else ""
    return f"ss://{userinfo}@{format_host(server)}:{port}{suffix}#{node_name(proxy)}"


def ssr_uri(proxy: dict[str, Any]) -> str:
    server, port, cipher, password = require_fields(proxy, "ssr", ("server", "port", "cipher", "password"))
    protocol = proxy.get("protocol") or "origin"
    obfs = proxy.get("obfs") or "plain"
    main = f"{server}:{port}:{protocol}:{cipher}:{obfs}:{b64_urlsafe_no_pad(str(password))}"
    params = {
        "obfsparam": b64_urlsafe_no_pad(str(proxy.get("obfs-param") or "")),
        "protoparam": b64_urlsafe_no_pad(str(proxy.get("protocol-param") or "")),
        "remarks": b64_urlsafe_no_pad(str(proxy.get("name") or server)),
    }
    query = urlencode(clean_params(params), safe="=")
    return f"ssr://{b64_urlsafe_no_pad(main + '/?' + query)}"


def vmess_uri(proxy: dict[str, Any]) -> str:
    server, port, uuid = require_fields(proxy, "vmess", ("server", "port", "uuid"))
    payload = {
        "v": "2",
        "ps": proxy.get("name") or server,
        "add": server,
        "port": str(port),
        "id": uuid,
        "aid": str(proxy.get("alterId", proxy.get("alter-id", 0))),
        "scy": proxy.get("cipher") or "auto",
        "net": proxy.get("network") or "tcp",
        "type": "none",
        "host": "",
        "path": "",
        "tls": "tls" if proxy.get("tls") else "",
        "sni": proxy.get("servername") or proxy.get("sni") or "",
    }
    if isinstance(proxy.get("ws-opts"), dict):
        payload["host"] = proxy["ws-opts"].get("headers", {}).get("Host", "")
        payload["path"] = proxy["ws-opts"].get("path", "")
    body = base64.b64encode(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()).decode()
    return f"vmess://{body}"


def http_uri(proxy: dict[str, Any]) -> str:
    server, port = require_fields(proxy, "http", ("server", "port"))
    username = proxy.get("username")
    password = proxy.get("password")
    scheme = "https" if proxy.get("tls") else "http"
    auth = ""
    if username not in (None, ""):
        auth = quote(str(username), safe="")
        if password not in (None, ""):
            auth += ":" + quote(str(password), safe="")
        auth += "@"
    return f"{scheme}://{auth}{format_host(server)}:{port}#{node_name(proxy)}"


def socks_uri(proxy: dict[str, Any]) -> str:
    server, port = require_fields(proxy, "socks5", ("server", "port"))
    username = proxy.get("username")
    password = proxy.get("password")
    auth = ""
    if username not in (None, ""):
        auth = quote(str(username), safe="")
        if password not in (None, ""):
            auth += ":" + quote(str(password), safe="")
        auth += "@"
    return f"socks5://{auth}{format_host(server)}:{port}#{node_name(proxy)}"


def hysteria_uri(proxy: dict[str, Any]) -> str:
    server, port = require_fields(proxy, "hysteria", ("server", "port"))
    auth = proxy.get("auth-str") or proxy.get("auth") or ""
    params = {
        "protocol": proxy.get("protocol"),
        "peer": proxy.get("sni"),
        "upmbps": proxy.get("up"),
        "downmbps": proxy.get("down"),
        "obfs": proxy.get("obfs"),
        "insecure": proxy.get("skip-cert-verify"),
    }
    query = urlencode(clean_params(params), safe="/,:")
    user = quote(str(auth), safe="")
    return f"hysteria://{user}@{format_host(server)}:{port}?{query}#{node_name(proxy)}"


def hysteria2_uri(proxy: dict[str, Any]) -> str:
    password, server, port = require_fields(proxy, "hysteria2", ("password", "server", "port"))
    params = {
        "sni": proxy.get("sni"),
        "insecure": proxy.get("skip-cert-verify"),
        "obfs": proxy.get("obfs"),
        "obfs-password": proxy.get("obfs-password"),
        "alpn": proxy.get("alpn"),
    }
    query = urlencode(clean_params(params), safe="/,:")
    return f"hysteria2://{quote(str(password), safe='')}@{format_host(server)}:{port}?{query}#{node_name(proxy)}"


def tuic_uri(proxy: dict[str, Any]) -> str:
    uuid, password, server, port = require_fields(proxy, "tuic", ("uuid", "password", "server", "port"))
    params = {
        "sni": proxy.get("sni"),
        "alpn": proxy.get("alpn"),
        "congestion_control": proxy.get("congestion-controller"),
        "udp_relay_mode": proxy.get("udp-relay-mode"),
        "allow_insecure": proxy.get("skip-cert-verify"),
        "disable_sni": proxy.get("disable-sni"),
        "reduce_rtt": proxy.get("reduce-rtt"),
    }
    query = urlencode(clean_params(params), safe="/,:")
    userinfo = f"{quote(str(uuid), safe='')}:{quote(str(password), safe='')}"
    return f"tuic://{userinfo}@{format_host(server)}:{port}?{query}#{node_name(proxy)}"


def snell_uri(proxy: dict[str, Any]) -> str:
    server, port = require_fields(proxy, "snell", ("server", "port"))
    password = proxy.get("psk") or proxy.get("password")
    if not password:
        raise ValueError("snell proxy requires psk or password")
    obfs_opts = proxy.get("obfs-opts") if isinstance(proxy.get("obfs-opts"), dict) else {}
    params = {
        "version": proxy.get("version"),
        "obfs": proxy.get("obfs"),
        "obfs-host": obfs_opts.get("host"),
    }
    query = urlencode(clean_params(params), safe="/,:")
    return f"snell://{quote(str(password), safe='')}@{format_host(server)}:{port}?{query}#{node_name(proxy)}"


CONVERTERS = {
    "ss": ss_uri,
    "ssr": ssr_uri,
    "trojan": trojan_uri,
    "vmess": vmess_uri,
    "vless": vless_uri,
    "http": http_uri,
    "socks": socks_uri,
    "socks5": socks_uri,
    "hysteria": hysteria_uri,
    "hysteria2": hysteria2_uri,
    "hy2": hysteria2_uri,
    "tuic": tuic_uri,
    "snell": snell_uri,
}


def int_config_value(config: dict[str, Any], key: str, default: int) -> int:
    raw = value(config, key, default)
    try:
        number = int(raw)
    except (TypeError, ValueError) as exc:
        raise SystemExit(f"config key {key!r} must be an integer") from exc
    if number < 0 or number > 65535:
        raise SystemExit(f"config key {key!r} must be between 0 and 65535")
    return number


def serve_path_value(raw: Any) -> str:
    text = str(raw or "/shadowrocket_subscription_base64.txt").strip()
    if not text.startswith("/"):
        text = "/" + text
    parts = urlsplit(text)
    if parts.scheme or parts.netloc or parts.query or parts.fragment or parts.path != text:
        raise SystemExit("Shadowrocket serve path must be a plain URL path without query or fragment")
    return text


def local_ipv4_addresses(bind_host: str) -> list[str]:
    addresses: list[str] = []

    def add(address: str) -> None:
        if address and address not in addresses:
            addresses.append(address)

    if bind_host not in {"", "0.0.0.0", "::"}:
        add(bind_host)
        return addresses

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("8.8.8.8", 80))
            add(probe.getsockname()[0])
    except OSError:
        pass

    try:
        hostname = socket.gethostname()
        for result in socket.getaddrinfo(hostname, None, socket.AF_INET, socket.SOCK_STREAM):
            add(result[4][0])
    except OSError:
        pass

    routable = [
        address
        for address in addresses
        if not address.startswith("127.") and not address.startswith("169.254.")
    ]
    if routable:
        return routable
    return addresses or ["127.0.0.1"]


def delete_file(path: Path) -> bool:
    try:
        path.unlink()
    except FileNotFoundError:
        return False
    except OSError as exc:
        print(f"warning: could not delete {path}: {exc}")
        return False
    print(f"deleted: {path}")
    return True


def same_output_path(left: Path, right: Path) -> bool:
    return left.resolve() == right.resolve()


def cleanup_shadowrocket_outputs(output: Path, base64_output: Path, delete_base64: bool) -> None:
    same_path = same_output_path(output, base64_output)
    if not same_path or delete_base64:
        delete_file(output)
    elif same_path:
        print(f"kept shared output file: {output}")
    if delete_base64 and not same_path:
        delete_file(base64_output)


def serve_subscription(subscription_path: Path, bind_host: str, port: int, route_path: str) -> bool:
    content = subscription_path.read_bytes()
    filename = quote(subscription_path.name, safe="")

    class SubscriptionHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
            if urlsplit(self.path).path != route_path:
                self.send_error(HTTPStatus.NOT_FOUND, "not found")
                return

            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Disposition", f"inline; filename*=UTF-8''{filename}")
            self.end_headers()
            self.wfile.write(content)

        def do_HEAD(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
            if urlsplit(self.path).path != route_path:
                self.send_error(HTTPStatus.NOT_FOUND, "not found")
                return

            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:
            print(f"[shadowrocket-serve] {self.address_string()} - {format % args}", flush=True)

    server = ThreadingHTTPServer((bind_host, port), SubscriptionHandler)
    actual_host, actual_port = server.server_address[:2]
    display_hosts = local_ipv4_addresses(bind_host)
    if actual_host not in {"0.0.0.0", "::", ""}:
        display_hosts = [actual_host]

    print("serving Shadowrocket base64 subscription")
    print(f"file: {subscription_path}")
    print("warning: this URL exposes proxy credentials to devices on the same network while the server is running")
    print("subscription URL:")
    for host in display_hosts:
        print(f"  http://{host}:{actual_port}{route_path}")
    print("after Shadowrocket finishes adding/updating the subscription, press Enter here to stop and delete outputs")

    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    confirmed = False
    try:
        input()
        confirmed = True
    except KeyboardInterrupt:
        print("\nstopped Shadowrocket subscription server without cleanup confirmation")
    except EOFError:
        print("stopped Shadowrocket subscription server without cleanup confirmation")
    finally:
        server.shutdown()
        server.server_close()
        server_thread.join(timeout=2)
    return confirmed


def convert_proxy(proxy: dict[str, Any]) -> str:
    proxy_type = str(proxy.get("type") or "").lower()
    converter = CONVERTERS.get(proxy_type)
    if converter is None:
        raise ValueError(f"unsupported proxy type: {proxy_type or '<missing>'}")
    return converter(proxy)


def main() -> int:
    parser = argparse.ArgumentParser(description="Convert Clash/Mihomo proxies to Shadowrocket URI lists.")
    parser.add_argument("--config", type=Path, default=default_config_path())
    parser.add_argument("--profile", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--base64-output", type=Path)
    parser.add_argument("--write-base64", action=argparse.BooleanOptionalAction, default=None)
    parser.add_argument("--skip-unsupported", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument(
        "--serve",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="serve the base64 subscription over temporary LAN HTTP",
    )
    parser.add_argument("--serve-host", default=None, help="host/interface to bind for --serve")
    parser.add_argument("--serve-port", type=int, default=None, help="port to bind for --serve; 0 chooses a free port")
    parser.add_argument("--serve-path", default=None, help="URL path to serve for --serve")
    args = parser.parse_args()

    config_data = load_config(args.config)
    profile = (args.profile or path_value(config_data, "profile_path", "extracted_profile.yaml")).resolve()
    output = args.output or path_value(config_data, "shadowrocket_output_path", "shadowrocket_links.txt")
    base64_output = args.base64_output or path_value(
        config_data,
        "shadowrocket_base64_output_path",
        "shadowrocket_subscription_base64.txt",
    )
    write_base64 = (
        args.write_base64
        if args.write_base64 is not None
        else bool_value(config_data, "shadowrocket_write_base64", True)
    )
    serve = args.serve if args.serve is not None else bool_value(config_data, "shadowrocket_serve", True)
    serve_host = args.serve_host or str(value(config_data, "shadowrocket_serve_host", "0.0.0.0"))
    serve_port = (
        args.serve_port
        if args.serve_port is not None
        else int_config_value(config_data, "shadowrocket_serve_port", 0)
    )
    serve_path = serve_path_value(args.serve_path or value(config_data, "shadowrocket_serve_path", ""))

    if serve and not write_base64:
        raise SystemExit("--serve requires the base64 subscription output; remove --no-write-base64")

    config = safe_load(profile.read_text(encoding="utf-8")) or {}
    links: list[str] = []
    skipped: list[str] = []
    for proxy in config.get("proxies") or []:
        name = str(proxy.get("name") or "<unnamed>")
        try:
            links.append(convert_proxy(proxy))
        except ValueError as exc:
            if not args.skip_unsupported:
                raise SystemExit(f"{name}: {exc}") from exc
            skipped.append(f"{name}: {exc}")

    if not links:
        raise SystemExit("no supported proxies converted")

    output.parent.mkdir(parents=True, exist_ok=True)
    text = "\n".join(links) + "\n"
    output.write_text(text, encoding="utf-8")

    if write_base64:
        base64_output.parent.mkdir(parents=True, exist_ok=True)
        base64_output.write_text(base64.b64encode(text.encode("utf-8")).decode() + "\n", encoding="utf-8")

    print(f"converted proxies: {len(links)}")
    print(f"wrote: {output}")
    if write_base64:
        print(f"wrote base64 subscription: {base64_output}")
    if skipped:
        print(f"skipped unsupported proxies: {len(skipped)}")
    if serve:
        if serve_subscription(base64_output.resolve(), serve_host, serve_port, serve_path):
            cleanup_shadowrocket_outputs(output, base64_output, delete_base64=True)
    elif write_base64:
        cleanup_shadowrocket_outputs(output, base64_output, delete_base64=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
