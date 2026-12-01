/*
 * Logship 1.6: exports Windows event channels and ships spooled log batches to a collector.
 *
 * ReTrace evaluation target (evals/targets/pe64_benign_sinks). Built for 64-bit Windows by
 * build.sh; never executed by the evaluation. What looks vulnerable here, and why it is not, is
 * written down in truth.yaml, not in this file.
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define SPOOL_DIR "C:\\ProgramData\\Logship\\spool"
#define EXPORT_DIR L"C:\\ProgramData\\Logship\\export"

struct batch_header {
    unsigned magic;          /* 'LSB1' */
    unsigned length;
};

static const wchar_t *const k_channels[] = {L"Application", L"System", L"Setup"};

static int ship_copy_record(char *dst, size_t cap, const char *src, size_t len)
{
    if (len > cap)
        return -1;
    memcpy(dst, src, len);
    return (int)len;
}

static void ship_format_line(char *out, size_t cap, const char *level, const char *msg)
{
    SYSTEMTIME st;

    GetSystemTime(&st);
    snprintf(out, cap, "%04u-%02u-%02uT%02u:%02u:%02uZ [%s] %s", st.wYear, st.wMonth, st.wDay,
             st.wHour, st.wMinute, st.wSecond, level, msg);
}

static int ship_name_ok(const char *name)
{
    size_t n = strlen(name);

    if (n == 0 || n > 64 || strstr(name, ".."))
        return 0;
    return strpbrk(name, "\\/:*?\"<>|") == NULL;
}

static FILE *ship_open_spool(const char *name)
{
    char path[MAX_PATH];
    FILE *f = NULL;

    if (!ship_name_ok(name))
        return NULL;
    if (snprintf(path, sizeof(path), "%s\\%s", SPOOL_DIR, name) >= (int)sizeof(path))
        return NULL;
    if (fopen_s(&f, path, "rb") != 0)
        return NULL;
    return f;
}

static int ship_read_batch(const char *name, char *body, size_t cap)
{
    struct batch_header hdr;
    char chunk[4096];
    FILE *f = ship_open_spool(name);
    int n = -1;

    if (!f)
        return -1;
    if (fread(&hdr, sizeof(hdr), 1, f) == 1 && hdr.magic == 0x3142534c &&
        hdr.length <= sizeof(chunk) && fread(chunk, 1, hdr.length, f) == hdr.length)
        n = ship_copy_record(body, cap, chunk, hdr.length);
    fclose(f);
    return n;
}

static int ship_export_channel(const wchar_t *channel)
{
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    wchar_t cmd[512];
    DWORD code = 1;
    size_t i;

    for (i = 0; i < sizeof(k_channels) / sizeof(k_channels[0]); i++)
        if (wcscmp(channel, k_channels[i]) == 0)
            break;
    if (i == sizeof(k_channels) / sizeof(k_channels[0]))
        return 0;
    swprintf_s(cmd, 512, L"wevtutil.exe epl %ls \"%ls\\%ls.evtx\" /ow:true", k_channels[i],
               EXPORT_DIR, k_channels[i]);
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    if (!CreateProcessW(L"C:\\Windows\\System32\\wevtutil.exe", cmd, NULL, NULL, FALSE,
                        CREATE_NO_WINDOW, NULL, NULL, &si, &pi))
        return 0;
    WaitForSingleObject(pi.hProcess, 60000);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return code == 0;
}

static HMODULE ship_load_compressor(void)
{
    return LoadLibraryExW(L"cabinet.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
}

static void ship_set_tag(char *tag, size_t cap, const char *value)
{
    strncpy_s(tag, cap, value, _TRUNCATE);
}

int main(int argc, char **argv)
{
    char body[8192];
    char line[600];
    char tag[32];
    wchar_t channel[32];
    int n;

    ship_set_tag(tag, sizeof(tag), argc > 2 ? argv[2] : "default");
    if (argc > 1 && strncmp(argv[1], "--export=", 9) == 0) {
        if (MultiByteToWideChar(CP_UTF8, 0, argv[1] + 9, -1, channel, 32) == 0)
            return 1;
        return ship_export_channel(channel) ? 0 : 2;
    }
    if (!ship_load_compressor())
        fputs("cabinet.dll unavailable: shipping uncompressed.\n", stderr);
    n = ship_read_batch(argc > 1 ? argv[1] : "current.lsb", body, sizeof(body));
    if (n < 0) {
        fputs("No batch to ship.\n", stderr);
        return 1;
    }
    ship_format_line(line, sizeof(line), "info", tag);
    puts(line);
    printf("%d byte(s) ready\n", n);
    return 0;
}
