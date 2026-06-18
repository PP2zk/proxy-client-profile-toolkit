#!/usr/bin/env python3
"""Capture a decrypted Clash/Mihomo profile from a configured Windows client."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import os
import signal
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Iterator

from export_config_from_ipc import load_configs
from toolkit_config import bool_value, default_config_path, load_config, path_value, value


PROJECT_DIR = Path(__file__).resolve().parent
CAPTURE_POLL_SECONDS = 5
IPC_PROXY_LOG_DIR_ENV = "CORE_IPC_PROXY_LOG_DIR"
IPC_LOG_PATTERNS = ("*_ipc.txt", "*_ui_to_core.bin", "*_core_to_ui.bin")


def progress(message: str) -> None:
    print(f"[capture] {message}", flush=True)


def clean_text(raw: Any) -> str:
    return "" if raw in (None, "") else str(raw)


def file_stem(exe_name: str) -> str:
    return Path(exe_name).stem


def exe_process_name(name: str) -> str:
    return name if name.lower().endswith(".exe") else f"{name}.exe"


def helper_needs_build(source: Path, output: Path) -> bool:
    if not output.exists():
        return True
    if not source.exists():
        return False
    return source.stat().st_mtime > output.stat().st_mtime


def gcc_command_and_env(gcc_path: str) -> tuple[str, dict[str, str], str]:
    compiler = gcc_path or "gcc"
    compiler_dir = ""
    env = os.environ.copy()

    if gcc_path:
        compiler_path = Path(gcc_path)
        if compiler_path.is_dir():
            compiler_path = compiler_path / "gcc.exe"
        compiler = str(compiler_path)
        compiler_dir = str(compiler_path.parent)
        path = env.get("PATH", "")
        path_parts = [p for p in path.split(os.pathsep) if p]
        if compiler_dir and compiler_dir.lower() not in {p.lower() for p in path_parts}:
            env["PATH"] = os.pathsep.join([compiler_dir, *path_parts])

    return compiler, env, compiler_dir


def build_failure_message(
    command: list[str],
    result: subprocess.CompletedProcess[str],
    output: Path,
    source: Path,
    compiler_dir: str,
) -> str:
    lines = [
        f"failed to build helper {output} from {source}",
        f"exit code: {result.returncode}",
        f"command: {subprocess.list2cmdline(command)}",
    ]
    if compiler_dir:
        lines.append(f"PATH prefix: {compiler_dir}")
    lines.append("stdout:")
    lines.append((result.stdout or "").rstrip() or "<empty>")
    lines.append("stderr:")
    lines.append((result.stderr or "").rstrip() or "<empty>")
    return "\n".join(lines)


def build_helper(source: Path, output: Path, gcc_path: str) -> None:
    compiler, env, compiler_dir = gcc_command_and_env(gcc_path)
    command = [compiler, str(source), "-o", str(output), "-lws2_32"]
    try:
        result = subprocess.run(
            command,
            cwd=str(PROJECT_DIR),
            env=env,
            check=False,
            text=True,
            capture_output=True,
        )
    except OSError as exc:
        detail = [
            f"failed to run gcc for {output}: {exc}",
            f"command: {subprocess.list2cmdline(command)}",
        ]
        if compiler_dir:
            detail.append(f"PATH prefix: {compiler_dir}")
        raise SystemExit("\n".join(detail)) from exc

    if result.returncode != 0:
        raise SystemExit(build_failure_message(command, result, output, source, compiler_dir))
    if not output.exists():
        raise SystemExit(
            "\n".join(
                [
                    f"gcc completed but helper was not created: {output}",
                    f"command: {subprocess.list2cmdline(command)}",
                ]
            )
        )


def stop_processes(process_names: list[str]) -> None:
    for name in dict.fromkeys(process_names):
        if not name:
            continue
        exe_name = exe_process_name(name)
        subprocess.run(
            ["taskkill", "/IM", exe_name, "/F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )


def stop_process_tree(process_id: int | None) -> None:
    if not process_id:
        return
    subprocess.run(
        ["taskkill", "/PID", str(process_id), "/T", "/F"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )


@contextmanager
def defer_keyboard_interrupt() -> Iterator[None]:
    interrupted = False
    previous_handler = signal.getsignal(signal.SIGINT)

    def handler(_signum: int, _frame: Any) -> None:
        nonlocal interrupted
        if not interrupted:
            progress("interrupt received; finishing cleanup first")
        interrupted = True

    try:
        signal.signal(signal.SIGINT, handler)
    except ValueError:
        yield
        return

    raised = False
    try:
        yield
    except BaseException:
        raised = True
        raise
    finally:
        signal.signal(signal.SIGINT, previous_handler)
        if interrupted and not raised:
            raise KeyboardInterrupt


def hidden_startupinfo() -> Any | None:
    startupinfo_type = getattr(subprocess, "STARTUPINFO", None)
    if os.name != "nt" or startupinfo_type is None:
        return None

    startupinfo = startupinfo_type()
    startupinfo.dwFlags |= getattr(subprocess, "STARTF_USESHOWWINDOW", 1)
    startupinfo.wShowWindow = getattr(subprocess, "SW_HIDE", 0)
    return startupinfo


def windows_process_ids_by_names(process_names: list[str]) -> set[int]:
    if os.name != "nt":
        return set()

    wanted = {exe_process_name(name).lower() for name in process_names if name}
    if not wanted:
        return set()

    import ctypes
    from ctypes import wintypes

    max_path = 260
    th32cs_snapprocess = 0x00000002
    invalid_handle_value = ctypes.c_void_p(-1).value
    ulong_ptr = ctypes.c_ulonglong if ctypes.sizeof(ctypes.c_void_p) == 8 else ctypes.c_ulong

    class ProcessEntry32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ulong_ptr),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * max_path),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(ProcessEntry32W)]
    kernel32.Process32FirstW.restype = wintypes.BOOL
    kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(ProcessEntry32W)]
    kernel32.Process32NextW.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    snapshot = kernel32.CreateToolhelp32Snapshot(th32cs_snapprocess, 0)
    if snapshot == invalid_handle_value:
        return set()

    process_ids: set[int] = set()
    try:
        entry = ProcessEntry32W()
        entry.dwSize = ctypes.sizeof(ProcessEntry32W)
        if not kernel32.Process32FirstW(snapshot, ctypes.byref(entry)):
            return process_ids

        while True:
            if entry.szExeFile.lower() in wanted:
                process_ids.add(int(entry.th32ProcessID))
            if not kernel32.Process32NextW(snapshot, ctypes.byref(entry)):
                break
    finally:
        kernel32.CloseHandle(snapshot)

    return process_ids


def hide_windows_for_processes(process_names: list[str], extra_process_ids: set[int] | None = None) -> None:
    if os.name != "nt":
        return

    process_ids = windows_process_ids_by_names(process_names)
    if extra_process_ids:
        process_ids.update(extra_process_ids)
    if not process_ids:
        return

    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    enum_windows_proc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows.argtypes = [enum_windows_proc, wintypes.LPARAM]
    user32.EnumWindows.restype = wintypes.BOOL
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.GetWindowThreadProcessId.restype = wintypes.DWORD
    user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
    user32.ShowWindow.restype = wintypes.BOOL

    @enum_windows_proc
    def hide_if_matching(hwnd: int, _lparam: int) -> bool:
        pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if int(pid.value) in process_ids:
            user32.ShowWindow(hwnd, 0)
        return True

    user32.EnumWindows(hide_if_matching, 0)


def capture_log_dir(config: dict[str, Any]) -> Path:
    ipc_log_dir = clean_text(value(config, "ipc_log_dir", ""))
    if ipc_log_dir:
        return path_value(config, "ipc_log_dir", "ipc_logs")
    return PROJECT_DIR / "ipc_logs"


def cleanup_ipc_logs(log_dir: Path) -> None:
    if not log_dir.exists():
        return

    deleted = 0
    for pattern in IPC_LOG_PATTERNS:
        for path in log_dir.glob(pattern):
            try:
                if path.is_file() or path.is_symlink():
                    path.unlink()
                    deleted += 1
            except OSError as exc:
                progress(f"could not delete IPC log {path}: {exc}")

    try:
        log_dir.rmdir()
    except OSError:
        pass

    if deleted:
        progress(f"cleaned IPC logs: {log_dir}")


def existing_core_to_ui_logs(log_dir: Path) -> set[Path]:
    if not log_dir.exists():
        return set()
    return set(log_dir.glob("*_core_to_ui.bin"))


def sort_by_modified_desc(paths: list[Path]) -> list[Path]:
    def modified(path: Path) -> float:
        try:
            return path.stat().st_mtime
        except OSError:
            return 0.0

    return sorted(paths, key=modified, reverse=True)


def completed_capture_log(log_dir: Path, known_logs: set[Path]) -> Path | None:
    if not log_dir.exists():
        return None

    logs = sort_by_modified_desc([path for path in log_dir.glob("*_core_to_ui.bin") if path not in known_logs])
    for log in logs:
        try:
            if load_configs(log):
                return log
        except OSError:
            continue
    return None


def sleep_for_capture(
    wait_seconds: int,
    hide_client_ui: bool,
    process_names: list[str],
    pid: int,
    log_dir: Path,
    known_logs: set[Path],
) -> Path | None:
    def report_completed(log: Path, elapsed: int) -> Path:
        progress(f"captured usable IPC profile after {elapsed}s: {log.name}")
        return log

    if wait_seconds <= 0:
        progress("capture wait skipped")
        return None

    start = time.monotonic()
    deadline = time.monotonic() + wait_seconds
    next_report = start + min(CAPTURE_POLL_SECONDS, wait_seconds)
    extra_process_ids = {pid} if pid else set()
    while True:
        if hide_client_ui:
            hide_windows_for_processes(process_names, extra_process_ids)

        now = time.monotonic()
        if now >= next_report:
            log = completed_capture_log(log_dir, known_logs)
            if log is not None:
                elapsed = min(wait_seconds, round(now - start))
                return report_completed(log, elapsed)

            elapsed = min(wait_seconds, round(now - start))
            progress(f"capturing IPC traffic... {elapsed}/{wait_seconds}s")
            next_report += CAPTURE_POLL_SECONDS

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(0.25, remaining))

    log = completed_capture_log(log_dir, known_logs)
    if log is not None:
        return report_completed(log, wait_seconds)
    return None


def retry_locked_operation(
    label: str,
    operation: Callable[[], None],
    lock_process_names: list[str],
    attempts: int = 20,
    delay_seconds: float = 0.5,
) -> PermissionError | None:
    last_error: PermissionError | None = None
    for attempt in range(1, attempts + 1):
        try:
            operation()
            return None
        except PermissionError as exc:
            last_error = exc
            stop_processes(lock_process_names)
            if attempt == 1:
                progress(f"{label} is still locked; waiting for processes to exit")
            if attempt < attempts:
                time.sleep(delay_seconds)
    return last_error


def restore_core(core: Path, real: Path, lock_process_names: list[str]) -> None:
    with defer_keyboard_interrupt():
        def restore_original() -> None:
            if real.exists():
                if core.exists():
                    core.unlink()
                real.replace(core)

        error = retry_locked_operation("core executable", restore_original, lock_process_names)
        if error is not None:
            raise SystemExit(
                "\n".join(
                    [
                        f"failed to restore original core after waiting for locked files: {core}",
                        f"backup still exists: {real}",
                        "Close the client/core processes and rerun capture_profile.py to retry the restore.",
                    ]
                )
            ) from error


def run_exporter(
    exporter: Path,
    config: Path,
    log_dir: Path,
    output: Path,
    log: Path | None = None,
) -> None:
    progress(f"exporting profile from IPC logs: {log_dir}")
    command = [
        sys.executable,
        str(exporter),
        "--config",
        str(config),
        "--log-dir",
        str(log_dir),
        "--output",
        str(output),
    ]
    if log is not None:
        command.extend(["--log", str(log)])
    result = subprocess.run(
        command,
        cwd=str(PROJECT_DIR),
        check=False,
    )
    if result.returncode != 0:
        raise SystemExit(result.returncode)


def validate_profile(validator: Path, core: Path, output: Path) -> None:
    progress(f"validating exported profile: {output}")
    result = subprocess.run(
        [sys.executable, str(validator), str(core), str(output)],
        cwd=str(PROJECT_DIR),
        check=False,
        text=True,
        capture_output=True,
    )
    if result.stdout:
        print(result.stdout, end="")
    if result.stderr:
        print(result.stderr, end="", file=sys.stderr)
    if result.returncode != 0:
        raise SystemExit(result.returncode)


def capture(args: argparse.Namespace) -> int:
    config_path = args.config.resolve()
    progress(f"loading config: {config_path}")
    config = load_config(config_path)

    install_dir = args.install_dir or path_value(config, "client_install_dir", "")
    if not str(install_dir):
        raise SystemExit(f"client_install_dir is missing in config: {config_path}")
    install_dir = Path(install_dir).resolve()

    output = args.output or path_value(config, "profile_path", "extracted_profile.yaml")
    output = Path(output).resolve()

    wait_seconds = args.wait_seconds
    if wait_seconds < 0:
        wait_seconds = int(value(config, "capture_wait_seconds", 30))

    hide_client_ui = bool_value(config, "capture_hide_client_ui", True) and not args.show_client_ui
    gcc_path = clean_text(value(config, "gcc_path", ""))

    client_exe_name = clean_text(value(config, "client_exe_name", ""))
    core_exe_name = clean_text(value(config, "client_core_exe_name", ""))
    if not client_exe_name:
        raise SystemExit(f"client_exe_name is missing in config: {config_path}")
    if not core_exe_name:
        raise SystemExit(f"client_core_exe_name is missing in config: {config_path}")

    client_process_name = clean_text(value(config, "client_process_name", "")) or file_stem(client_exe_name)
    core_process_name = clean_text(value(config, "client_core_process_name", "")) or file_stem(core_exe_name)

    core = install_dir / core_exe_name
    real = install_dir / f"{core.stem}.real{core.suffix}"
    log_dir = capture_log_dir(config)
    cleanup_process_names = [
        client_process_name,
        core_process_name,
        file_stem(real.name),
    ]
    proxy = PROJECT_DIR / "tools" / "core_ipc_proxy.exe"
    proxy_source = PROJECT_DIR / "tools" / "core_ipc_proxy.c"
    exporter = PROJECT_DIR / "export_config_from_ipc.py"
    validator = PROJECT_DIR / "validate_config.py"

    if not exporter.exists():
        raise SystemExit(f"missing exporter beside capture script: {exporter}")
    if not validator.exists():
        raise SystemExit(f"missing validator beside capture script: {validator}")
    if not core.exists() and not real.exists():
        raise SystemExit(f"client core not found: {core}")

    progress(f"client install dir: {install_dir}")
    progress(f"profile output: {output}")
    progress(f"IPC log dir: {log_dir}")
    progress(f"capture wait: {wait_seconds}s")
    progress(f"client UI hidden: {'yes' if hide_client_ui else 'no'}")

    if helper_needs_build(proxy_source, proxy):
        progress(f"building IPC proxy helper: {proxy}")
        build_helper(proxy_source, proxy, gcc_path)
        progress("IPC proxy helper built")
    else:
        progress(f"IPC proxy helper up to date: {proxy}")

    progress("stopping existing client/core processes")
    stop_processes(cleanup_process_names)
    progress("restoring original core if a previous capture left backups")
    restore_core(core, real, cleanup_process_names)
    if not core.exists():
        raise SystemExit(f"client core not found after restore attempt: {core}")

    client_proc: subprocess.Popen[Any] | None = None
    captured_log: Path | None = None
    try:
        cleanup_ipc_logs(log_dir)
        log_dir.mkdir(parents=True, exist_ok=True)
        try:
            progress(f"renaming original core: {core.name} -> {real.name}")
            with defer_keyboard_interrupt():
                core.replace(real)
                progress(f"installing IPC proxy as core: {core.name}")
                shutil.copy2(proxy, core)

            client_command = [str(install_dir / client_exe_name)]
            client_env = os.environ.copy()
            client_env[IPC_PROXY_LOG_DIR_ENV] = str(log_dir)
            popen_kwargs: dict[str, Any] = {
                "cwd": str(install_dir),
                "env": client_env,
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.DEVNULL,
            }
            if hide_client_ui:
                startupinfo = hidden_startupinfo()
                if startupinfo is not None:
                    popen_kwargs["startupinfo"] = startupinfo
                popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)

            known_logs = existing_core_to_ui_logs(log_dir)
            progress(f"starting client: {client_exe_name}")
            client_proc = subprocess.Popen(client_command, **popen_kwargs)
            progress(f"capturing IPC traffic for up to {wait_seconds}s")
            captured_log = sleep_for_capture(
                wait_seconds,
                hide_client_ui,
                [client_process_name],
                client_proc.pid,
                log_dir,
                known_logs,
            )
        finally:
            with defer_keyboard_interrupt():
                progress("stopping client/core before cleanup")
                if client_proc is not None:
                    stop_process_tree(client_proc.pid)
                stop_processes(cleanup_process_names)
                time.sleep(1)
                progress("restoring original core")
                restore_core(core, real, cleanup_process_names)

        if captured_log is None and wait_seconds > 0:
            raise SystemExit(
                "\n".join(
                    [
                        f"no usable getConfig response captured within {wait_seconds}s",
                        f"IPC log dir: {log_dir}",
                        "Try increasing capture_wait_seconds if the client needs more time to start.",
                    ]
                )
            )

        run_exporter(exporter, config_path, log_dir, output, captured_log)
        validate_profile(validator, core, output)
        progress(f"exported and validated: {output}")
        return 0
    finally:
        with defer_keyboard_interrupt():
            cleanup_ipc_logs(log_dir)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Capture a decrypted Clash/Mihomo profile from a configured client.")
    parser.add_argument("--config", type=Path, default=default_config_path())
    parser.add_argument("--install-dir", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--wait-seconds", type=int, default=-1)
    parser.add_argument("--show-client-ui", action="store_true", help="allow the client UI window to appear during capture")
    args = parser.parse_args(argv)
    return capture(args)


if __name__ == "__main__":
    raise SystemExit(main())
