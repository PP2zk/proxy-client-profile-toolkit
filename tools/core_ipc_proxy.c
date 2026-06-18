#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <afunix.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct {
    SOCKET from;
    SOCKET to;
    const char *name;
    FILE *bin;
    FILE *txt;
} RelayArgs;

static void log_win_error(const char *label) {
    fprintf(stderr, "%s failed: %lu\n", label, (unsigned long)GetLastError());
}

static void log_wsa_error(const char *label) {
    fprintf(stderr, "%s failed: %d\n", label, WSAGetLastError());
}

static void ensure_dir(const char *path) {
    CreateDirectoryA(path, NULL);
}

static void copy_path(char *out, DWORD out_size, const char *path) {
    snprintf(out, out_size, "%s", path);
}

static int full_dirname(const char *path, char *out, DWORD out_size) {
    DWORD n = GetFullPathNameA(path, out_size, out, NULL);
    if (n == 0 || n >= out_size) return 0;
    char *slash1 = strrchr(out, '\\');
    char *slash2 = strrchr(out, '/');
    char *slash = slash1 > slash2 ? slash1 : slash2;
    if (!slash) return 0;
    *slash = '\0';
    return 1;
}

static int exe_dir(char *out, DWORD out_size) {
    DWORD n = GetModuleFileNameA(NULL, out, out_size);
    if (n == 0 || n >= out_size) return 0;
    char *slash1 = strrchr(out, '\\');
    char *slash2 = strrchr(out, '/');
    char *slash = slash1 > slash2 ? slash1 : slash2;
    if (!slash) return 0;
    *slash = '\0';
    return 1;
}

static void timestamp(char *out, size_t size) {
    SYSTEMTIME st;
    GetLocalTime(&st);
    snprintf(out, size, "%04u%02u%02u_%02u%02u%02u_%03u",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
}

static SOCKET connect_unix_with_retry(const char *path, int attempts, int delay_ms) {
    for (int i = 0; i < attempts; i++) {
        SOCKET s = socket(AF_UNIX, SOCK_STREAM, 0);
        if (s == INVALID_SOCKET) return INVALID_SOCKET;
        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
        if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            return s;
        }
        closesocket(s);
        Sleep(delay_ms);
    }
    return INVALID_SOCKET;
}

static SOCKET connect_tcp_loopback_with_retry(const char *port_text, int attempts, int delay_ms) {
    int port = atoi(port_text);
    if (port <= 0 || port > 65535) return INVALID_SOCKET;
    for (int i = 0; i < attempts; i++) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) return INVALID_SOCKET;
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons((u_short)port);
        if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            return s;
        }
        closesocket(s);
        Sleep(delay_ms);
    }
    return INVALID_SOCKET;
}

static SOCKET connect_ui_with_retry(const char *ui_arg, const char *dir, FILE *txt) {
    if (txt) {
        fprintf(txt, "trying ui unix raw: %s\n", ui_arg);
        fflush(txt);
    }
    SOCKET s = connect_unix_with_retry(ui_arg, 20, 100);
    if (s != INVALID_SOCKET) {
        if (txt) {
            fputs("connected ui via unix raw\n", txt);
            fflush(txt);
        }
        return s;
    }

    char relative[MAX_PATH];
    snprintf(relative, sizeof(relative), "%s\\%s", dir, ui_arg);
    if (txt) {
        fprintf(txt, "trying ui unix cwd path: %s\n", relative);
        fflush(txt);
    }
    s = connect_unix_with_retry(relative, 20, 100);
    if (s != INVALID_SOCKET) {
        if (txt) {
            fputs("connected ui via unix cwd path\n", txt);
            fflush(txt);
        }
        return s;
    }

    if (strspn(ui_arg, "0123456789") == strlen(ui_arg)) {
        if (txt) {
            fprintf(txt, "trying ui tcp loopback port: %s\n", ui_arg);
            fflush(txt);
        }
        s = connect_tcp_loopback_with_retry(ui_arg, 40, 100);
        if (s != INVALID_SOCKET) {
            if (txt) {
                fputs("connected ui via tcp loopback\n", txt);
                fflush(txt);
            }
            return s;
        }
    }

    if (txt) {
        fprintf(txt, "failed to connect ui, last_wsa=%d\n", WSAGetLastError());
        fflush(txt);
    }
    return INVALID_SOCKET;
}

static SOCKET listen_unix(const char *path) {
    DeleteFileA(path);
    SOCKET s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) == SOCKET_ERROR) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    if (listen(s, 1) == SOCKET_ERROR) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    return s;
}

static void write_text_preview(FILE *txt, const unsigned char *buf, int n) {
    for (int i = 0; i < n; i++) {
        unsigned char c = buf[i];
        if (c == '\r') fputs("\\r", txt);
        else if (c == '\n') fputs("\\n", txt);
        else if (c >= 32 && c < 127) fputc((int)c, txt);
        else fputc('.', txt);
    }
}

static DWORD WINAPI relay_thread(LPVOID param) {
    RelayArgs *args = (RelayArgs *)param;
    unsigned char buf[65536];
    unsigned long long total = 0;
    int chunk = 0;
    for (;;) {
        int n = recv(args->from, (char *)buf, sizeof(buf), 0);
        if (n <= 0) break;
        total += (unsigned long long)n;
        chunk++;
        if (args->bin) {
            fwrite(buf, 1, n, args->bin);
            fflush(args->bin);
        }
        if (args->txt) {
            fprintf(args->txt, "\n[%s chunk=%d bytes=%d total=%llu]\n", args->name, chunk, n, total);
            fprintf(args->txt, "hex=");
            int max_hex = n < 512 ? n : 512;
            for (int i = 0; i < max_hex; i++) {
                if (i) fputc(' ', args->txt);
                fprintf(args->txt, "%02X", buf[i]);
            }
            if (n > max_hex) fputs(" ...", args->txt);
            fputs("\ntext=", args->txt);
            write_text_preview(args->txt, buf, n < 2048 ? n : 2048);
            if (n > 2048) fputs(" ...", args->txt);
            fputc('\n', args->txt);
            fflush(args->txt);
        }
        int sent = 0;
        while (sent < n) {
            int m = send(args->to, (const char *)buf + sent, n - sent, 0);
            if (m <= 0) goto done;
            sent += m;
        }
    }
done:
    shutdown(args->to, SD_SEND);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: core_ipc_proxy.exe <ui-socket-path> [args...]\n");
        return 2;
    }

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        log_wsa_error("WSAStartup");
        return 1;
    }

    char dir[MAX_PATH];
    if (!exe_dir(dir, sizeof(dir))) {
        GetCurrentDirectoryA(sizeof(dir), dir);
    }

    char module[MAX_PATH];
    DWORD module_len = GetModuleFileNameA(NULL, module, sizeof(module));
    if (module_len == 0 || module_len >= sizeof(module)) {
        log_win_error("GetModuleFileName");
        WSACleanup();
        return 1;
    }

    char *slash1 = strrchr(module, '\\');
    char *slash2 = strrchr(module, '/');
    char *slash = slash1 > slash2 ? slash1 : slash2;
    const char *base = slash ? slash + 1 : module;
    char stem[MAX_PATH];
    snprintf(stem, sizeof(stem), "%s", base);
    char *dot = strrchr(stem, '.');
    if (dot) *dot = '\0';

    char real_core[MAX_PATH];
    snprintf(real_core, sizeof(real_core), "%s\\%s.real.exe", dir, stem);
    if (GetFileAttributesA(real_core) == INVALID_FILE_ATTRIBUTES) {
        fprintf(stderr, "real core not found next to proxy: %s\n", real_core);
        WSACleanup();
        return 1;
    }

    char log_dir[MAX_PATH];
    const char *configured_log_dir = getenv("CORE_IPC_PROXY_LOG_DIR");
    if (configured_log_dir && configured_log_dir[0]) {
        copy_path(log_dir, sizeof(log_dir), configured_log_dir);
    } else {
        snprintf(log_dir, sizeof(log_dir), "%s\\ipc_logs", dir);
    }
    ensure_dir(log_dir);
    char ts[64];
    timestamp(ts, sizeof(ts));

    char log_txt[MAX_PATH], log_ui_bin[MAX_PATH], log_core_bin[MAX_PATH], proxy_sock[MAX_PATH];
    snprintf(log_txt, sizeof(log_txt), "%s\\%s_ipc.txt", log_dir, ts);
    snprintf(log_ui_bin, sizeof(log_ui_bin), "%s\\%s_ui_to_core.bin", log_dir, ts);
    snprintf(log_core_bin, sizeof(log_core_bin), "%s\\%s_core_to_ui.bin", log_dir, ts);
    snprintf(proxy_sock, sizeof(proxy_sock), "%s\\core-ipc-proxy-%lu.sock", getenv("TEMP"), (unsigned long)GetCurrentProcessId());

    FILE *txt = fopen(log_txt, "ab");
    FILE *ui_bin = fopen(log_ui_bin, "wb");
    FILE *core_bin = fopen(log_core_bin, "wb");
    if (txt) {
        fprintf(txt, "proxy started\nui_socket=%s\nproxy_socket=%s\nreal_core=%s\n", argv[1], proxy_sock, real_core);
        fflush(txt);
    }

    SOCKET listener = listen_unix(proxy_sock);
    if (listener == INVALID_SOCKET) {
        if (txt) {
            fprintf(txt, "listen_unix failed wsa=%d\n", WSAGetLastError());
            fflush(txt);
        }
        log_wsa_error("listen_unix");
        return 1;
    }

    char cmdline[4096];
    snprintf(cmdline, sizeof(cmdline), "\"%s\" \"%s\"", real_core, proxy_sock);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    if (!CreateProcessA(NULL, cmdline, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, dir, &si, &pi)) {
        if (txt) {
            fprintf(txt, "CreateProcess real core failed win=%lu\n", (unsigned long)GetLastError());
            fflush(txt);
        }
        log_win_error("CreateProcess real core");
        return 1;
    }
    if (txt) {
        fprintf(txt, "started real core pid=%lu\n", (unsigned long)pi.dwProcessId);
        fflush(txt);
    }

    int timeout_ms = 10000;
    setsockopt(listener, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout_ms, sizeof(timeout_ms));
    SOCKET core_sock = accept(listener, NULL, NULL);
    closesocket(listener);
    if (core_sock == INVALID_SOCKET) {
        if (txt) {
            fprintf(txt, "accept real core failed wsa=%d\n", WSAGetLastError());
            fflush(txt);
        }
        log_wsa_error("accept real core");
        TerminateProcess(pi.hProcess, 1);
        return 1;
    }
    if (txt) {
        fputs("accepted real core\n", txt);
        fflush(txt);
    }

    SOCKET ui_sock = connect_ui_with_retry(argv[1], dir, txt);
    if (ui_sock == INVALID_SOCKET) {
        log_wsa_error("connect ui");
        closesocket(core_sock);
        TerminateProcess(pi.hProcess, 1);
        return 1;
    }

    if (txt) {
        fputs("connected both sides\n", txt);
        fflush(txt);
    }

    RelayArgs ui_to_core = { ui_sock, core_sock, "UI->CORE", ui_bin, txt };
    RelayArgs core_to_ui = { core_sock, ui_sock, "CORE->UI", core_bin, txt };
    HANDLE t1 = CreateThread(NULL, 0, relay_thread, &ui_to_core, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, relay_thread, &core_to_ui, 0, NULL);
    HANDLE threads[2] = { t1, t2 };
    WaitForMultipleObjects(2, threads, TRUE, INFINITE);

    closesocket(ui_sock);
    closesocket(core_sock);
    if (!pi.hProcess) {
        // no-op
    } else {
        if (WaitForSingleObject(pi.hProcess, 1000) == WAIT_TIMEOUT) {
            TerminateProcess(pi.hProcess, 0);
        }
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    if (t1) CloseHandle(t1);
    if (t2) CloseHandle(t2);
    if (ui_bin) fclose(ui_bin);
    if (core_bin) fclose(core_bin);
    if (txt) {
        fputs("proxy stopped\n", txt);
        fclose(txt);
    }
    DeleteFileA(proxy_sock);
    WSACleanup();
    return 0;
}
