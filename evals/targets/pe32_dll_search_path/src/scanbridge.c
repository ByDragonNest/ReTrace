/*
 * ScanBridge 3.0: acquires pages from a document scanner and writes them as TIFF files.
 *
 * ReTrace evaluation target (evals/targets/pe32_dll_search_path). Built for 32-bit Windows by
 * build.sh; never executed by the evaluation. What is planted here, and what only looks like it,
 * is written down in truth.yaml, not in this file.
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

typedef int (__stdcall *twb_acquire_fn)(const char *profile, unsigned dpi, void **page,
                                        unsigned *page_len);
typedef void (__stdcall *twb_release_fn)(void *page);
typedef BOOL (__stdcall *cms_profile_fn)(DWORD machine, LPWSTR profile, PDWORD size);

static HMODULE g_driver;
static HMODULE g_codecs;
static HMODULE g_color;

/* The vendor's TWAIN bridge, installed with the optional scanner pack. */
static int scan_open_driver(void)
{
    g_driver = LoadLibraryA("twbridge32.dll");
    if (!g_driver) {
        fprintf(stderr, "Scanner pack not installed (error %lu).\n", GetLastError());
        return 0;
    }
    return 1;
}

static int scan_open_codecs(void)
{
    g_codecs = LoadLibraryExW(L"windowscodecs.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!g_codecs) {
        fprintf(stderr, "Imaging codecs unavailable (error %lu).\n", GetLastError());
        return 0;
    }
    return 1;
}

static int scan_open_color(void)
{
    wchar_t path[MAX_PATH];
    UINT n = GetSystemDirectoryW(path, MAX_PATH);

    if (n == 0 || n > MAX_PATH - 12)
        return 0;
    wcscat_s(path, MAX_PATH, L"\\mscms.dll");
    g_color = LoadLibraryW(path);
    return g_color != NULL;
}

static int scan_color_profile(wchar_t *out, DWORD cap)
{
    cms_profile_fn get_dir;

    if (!g_color)
        return 0;
    get_dir = (cms_profile_fn)GetProcAddress(g_color, "GetColorDirectoryW");
    if (!get_dir)
        return 0;
    return get_dir(0, out, &cap);
}

static int scan_write_page(const char *dir, int index, const void *data, unsigned len)
{
    char path[MAX_PATH];
    FILE *f;
    size_t put;

    if (snprintf(path, sizeof(path), "%s\\page%03d.tif", dir, index) >= (int)sizeof(path))
        return 0;
    f = fopen(path, "wb");
    if (!f)
        return 0;
    put = fwrite(data, 1, len, f);
    fclose(f);
    return put == len;
}

static int scan_acquire(const char *profile, unsigned dpi, const char *dir, int pages)
{
    twb_acquire_fn acquire;
    twb_release_fn release;
    void *page;
    unsigned page_len;
    int i, done = 0;

    acquire = (twb_acquire_fn)GetProcAddress(g_driver, "TwbAcquire");
    release = (twb_release_fn)GetProcAddress(g_driver, "TwbRelease");
    if (!acquire || !release) {
        fputs("The scanner pack is too old.\n", stderr);
        return 0;
    }
    for (i = 0; i < pages; i++) {
        if (acquire(profile, dpi, &page, &page_len) != 0)
            break;
        if (scan_write_page(dir, i + 1, page, page_len))
            done++;
        release(page);
    }
    return done;
}

static void scan_usage(void)
{
    puts("usage: scanbridge [--profile NAME] [--dpi N] [--pages N] OUTPUT_DIR");
}

int main(int argc, char **argv)
{
    const char *profile = "Default";
    const char *dir = NULL;
    unsigned dpi = 300;
    int pages = 1, i, got;
    wchar_t icc[MAX_PATH];

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--profile") == 0 && i + 1 < argc)
            profile = argv[++i];
        else if (strcmp(argv[i], "--dpi") == 0 && i + 1 < argc)
            dpi = (unsigned)strtoul(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--pages") == 0 && i + 1 < argc)
            pages = atoi(argv[++i]);
        else
            dir = argv[i];
    }
    if (!dir || dpi < 75 || dpi > 1200 || pages < 1 || pages > 500) {
        scan_usage();
        return 1;
    }
    if (!scan_open_driver())
        return 2;
    scan_open_codecs();
    if (scan_open_color() && scan_color_profile(icc, MAX_PATH))
        wprintf(L"Colour profiles: %ls\n", icc);
    got = scan_acquire(profile, dpi, dir, pages);
    printf("%d page(s) written to %s\n", got, dir);
    return got == pages ? 0 : 3;
}
