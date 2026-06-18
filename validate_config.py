#!/usr/bin/env python3
"""Validate a Clash/Mihomo profile by asking the configured core to load it."""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


VALIDATE_ID = "validate#profile-toolkit"


class ValidationTransportError(RuntimeError):
    pass


def listen_unix(path: Path) -> socket.socket:
    try:
        path.unlink()
    except FileNotFoundError:
        pass
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(path))
    listener.listen(1)
    listener.settimeout(10)
    return listener


def validation_request(config: Path) -> bytes:
    request = json.dumps(
        {"method": "validateConfig", "data": str(config), "id": VALIDATE_ID},
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return (request + "\n").encode("utf-8")


def run_validation_python_unix(core: Path, config: Path) -> str:
    sock_path = Path(tempfile.gettempdir()) / f"profile-toolkit-validate-{os.getpid()}.sock"
    listener = listen_unix(sock_path)
    proc: subprocess.Popen[bytes] | None = None
    conn: socket.socket | None = None
    try:
        proc = subprocess.Popen(
            [str(core), str(sock_path)],
            cwd=str(core.parent),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        conn, _ = listener.accept()
        conn.settimeout(10)
        conn.sendall(validation_request(config))

        chunks: list[bytes] = []
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                chunk = conn.recv(65536)
            except TimeoutError:
                break
            if not chunk:
                break
            chunks.append(chunk)
            text = b"".join(chunks).decode("utf-8", errors="replace")
            if VALIDATE_ID in text:
                return text
        return b"".join(chunks).decode("utf-8", errors="replace")
    finally:
        if conn is not None:
            conn.close()
        listener.close()
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
        try:
            sock_path.unlink()
        except FileNotFoundError:
            pass


def run_validation_windows_unix(core: Path, config: Path) -> str:
    if os.name != "nt":
        raise ValidationTransportError("this Python does not support AF_UNIX sockets")

    from ctypes import wintypes

    af_unix = 1
    sock_stream = 1
    socket_error = -1
    socket_type = ctypes.c_size_t
    invalid_socket = socket_type(-1).value

    class WSAData(ctypes.Structure):
        _fields_ = [
            ("wVersion", wintypes.WORD),
            ("wHighVersion", wintypes.WORD),
            ("szDescription", ctypes.c_char * 257),
            ("szSystemStatus", ctypes.c_char * 129),
            ("iMaxSockets", ctypes.c_ushort),
            ("iMaxUdpDg", ctypes.c_ushort),
            ("lpVendorInfo", ctypes.c_char_p),
        ]

    class SockaddrUn(ctypes.Structure):
        _fields_ = [
            ("sun_family", ctypes.c_ushort),
            ("sun_path", ctypes.c_char * 108),
        ]

    class FdSet(ctypes.Structure):
        _fields_ = [
            ("fd_count", ctypes.c_uint),
            ("fd_array", socket_type * 64),
        ]

    class Timeval(ctypes.Structure):
        _fields_ = [
            ("tv_sec", ctypes.c_long),
            ("tv_usec", ctypes.c_long),
        ]

    ws2_32 = ctypes.WinDLL("ws2_32", use_last_error=True)
    ws2_32.WSAStartup.argtypes = [wintypes.WORD, ctypes.POINTER(WSAData)]
    ws2_32.WSAStartup.restype = ctypes.c_int
    ws2_32.WSACleanup.argtypes = []
    ws2_32.WSACleanup.restype = ctypes.c_int
    ws2_32.WSAGetLastError.argtypes = []
    ws2_32.WSAGetLastError.restype = ctypes.c_int
    ws2_32.socket.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int]
    ws2_32.socket.restype = socket_type
    ws2_32.bind.argtypes = [socket_type, ctypes.c_void_p, ctypes.c_int]
    ws2_32.bind.restype = ctypes.c_int
    ws2_32.listen.argtypes = [socket_type, ctypes.c_int]
    ws2_32.listen.restype = ctypes.c_int
    ws2_32.select.argtypes = [
        ctypes.c_int,
        ctypes.POINTER(FdSet),
        ctypes.POINTER(FdSet),
        ctypes.POINTER(FdSet),
        ctypes.POINTER(Timeval),
    ]
    ws2_32.select.restype = ctypes.c_int
    ws2_32.accept.argtypes = [socket_type, ctypes.c_void_p, ctypes.c_void_p]
    ws2_32.accept.restype = socket_type
    ws2_32.send.argtypes = [socket_type, ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
    ws2_32.send.restype = ctypes.c_int
    ws2_32.recv.argtypes = [socket_type, ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
    ws2_32.recv.restype = ctypes.c_int
    ws2_32.closesocket.argtypes = [socket_type]
    ws2_32.closesocket.restype = ctypes.c_int

    def wsa_error(label: str) -> ValidationTransportError:
        return ValidationTransportError(f"{label} failed with WSA error {ws2_32.WSAGetLastError()}")

    def socket_ready(sock: int, timeout_seconds: float) -> bool:
        timeout_seconds = max(0, timeout_seconds)
        readfds = FdSet()
        readfds.fd_count = 1
        readfds.fd_array[0] = sock
        timeout = Timeval(int(timeout_seconds), int((timeout_seconds % 1) * 1_000_000))
        result = ws2_32.select(0, ctypes.byref(readfds), None, None, ctypes.byref(timeout))
        if result == socket_error:
            raise wsa_error("select")
        return result > 0

    def close_socket(sock: int | None) -> None:
        if sock is not None and sock != invalid_socket:
            ws2_32.closesocket(sock)

    sock_path = Path(tempfile.gettempdir()) / f"profile-toolkit-validate-{os.getpid()}.sock"
    raw_sock_path = os.fsencode(str(sock_path))
    if len(raw_sock_path) >= 108:
        raise ValidationTransportError(f"AF_UNIX socket path is too long: {sock_path}")

    try:
        sock_path.unlink()
    except FileNotFoundError:
        pass

    wsa = WSAData()
    if ws2_32.WSAStartup(0x0202, ctypes.byref(wsa)) != 0:
        raise wsa_error("WSAStartup")

    listener: int | None = None
    conn: int | None = None
    proc: subprocess.Popen[bytes] | None = None
    try:
        listener = ws2_32.socket(af_unix, sock_stream, 0)
        if listener == invalid_socket:
            raise wsa_error("socket(AF_UNIX)")

        addr = SockaddrUn()
        addr.sun_family = af_unix
        addr.sun_path = raw_sock_path
        if ws2_32.bind(listener, ctypes.byref(addr), ctypes.sizeof(addr)) == socket_error:
            raise wsa_error("bind(AF_UNIX)")
        if ws2_32.listen(listener, 1) == socket_error:
            raise wsa_error("listen(AF_UNIX)")

        proc = subprocess.Popen(
            [str(core), str(sock_path)],
            cwd=str(core.parent),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )

        if not socket_ready(listener, 10):
            raise ValidationTransportError("core did not connect to validation socket within 10 seconds")
        conn = ws2_32.accept(listener, None, None)
        if conn == invalid_socket:
            raise wsa_error("accept(AF_UNIX)")

        payload = validation_request(config)
        sent = 0
        send_buffer = ctypes.create_string_buffer(payload)
        while sent < len(payload):
            n = ws2_32.send(conn, ctypes.byref(send_buffer, sent), len(payload) - sent, 0)
            if n == socket_error:
                raise wsa_error("send")
            if n == 0:
                break
            sent += n

        chunks: list[bytes] = []
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            remaining = deadline - time.monotonic()
            if not socket_ready(conn, remaining):
                break
            recv_buffer = ctypes.create_string_buffer(65536)
            n = ws2_32.recv(conn, recv_buffer, len(recv_buffer), 0)
            if n == socket_error:
                raise wsa_error("recv")
            if n == 0:
                break
            chunks.append(recv_buffer.raw[:n])
            text = b"".join(chunks).decode("utf-8", errors="replace")
            if VALIDATE_ID in text:
                return text
        return b"".join(chunks).decode("utf-8", errors="replace")
    finally:
        close_socket(conn)
        close_socket(listener)
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
        try:
            sock_path.unlink()
        except FileNotFoundError:
            pass
        ws2_32.WSACleanup()


def run_validation(core: Path, config: Path) -> str:
    if hasattr(socket, "AF_UNIX"):
        return run_validation_python_unix(core, config)
    return run_validation_windows_unix(core, config)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate a Clash/Mihomo config with a core executable.")
    parser.add_argument("core", type=Path)
    parser.add_argument("config", type=Path)
    args = parser.parse_args(argv)

    core = args.core.resolve()
    config = args.config.resolve()
    if not core.is_file():
        print(f"core not found: {core}", file=sys.stderr)
        return 2
    if not config.is_file():
        print(f"config not found: {config}", file=sys.stderr)
        return 2

    try:
        response = run_validation(core, config)
    except ValidationTransportError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if response:
        print(response, end="" if response.endswith("\n") else "\n")
    if '"code":0' not in response:
        print("core validation did not return code 0", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
