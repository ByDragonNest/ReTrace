/*
 * Tipcard 2.1: shows a tip of the day when a user signs in, from a list compiled in.
 *
 * ReTrace evaluation target (evals/targets/pe64_import_decoys). Built for 64-bit Windows by
 * build.sh; never executed by the evaluation. What looks vulnerable here, and why it is not, is
 * written down in truth.yaml, not in this file.
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TIP_COUNT 6

typedef VOID (WINAPI *precise_time_fn)(LPFILETIME);

static const char *const k_tips[TIP_COUNT] = {
    "Press Win+L to lock the workstation when you step away.",
    "Ctrl+Shift+Esc opens Task Manager directly.",
    "Win+V shows the clipboard history.",
    "Win+Shift+S captures a region of the screen.",
    "Shift+Alt+Tab moves backwards through open windows.",
    "Win+Period opens the emoji panel.",
};

static char *g_tips[TIP_COUNT];
static unsigned g_loaded;

static void tip_clock(FILETIME *ft)
{
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    precise_time_fn precise = NULL;

    if (k32)
        precise = (precise_time_fn)GetProcAddress(k32, "GetSystemTimePreciseAsFileTime");
    if (precise)
        precise(ft);
    else
        GetSystemTimeAsFileTime(ft);
}

static unsigned tip_load(void)
{
    unsigned i;

    for (i = 0; i < TIP_COUNT; i++) {
        g_tips[i] = _strdup(k_tips[i]);
        if (!g_tips[i])
            break;
    }
    g_loaded = i;
    return i;
}

static void tip_release(void)
{
    unsigned i;

    for (i = 0; i < g_loaded; i++) {
        free(g_tips[i]);
        g_tips[i] = NULL;
    }
    g_loaded = 0;
}

static int tip_parse_index(const char *arg, unsigned count)
{
    char *end = NULL;
    unsigned long n = strtoul(arg, &end, 10);

    if (end == arg || *end != '\0' || n >= count)
        return -1;
    return (int)n;
}

static unsigned tip_pick(unsigned count)
{
    FILETIME ft;

    tip_clock(&ft);
    srand(ft.dwLowDateTime ^ ft.dwHighDateTime);
    return (unsigned)rand() % count;
}

int main(int argc, char **argv)
{
    unsigned count = tip_load();
    int index;

    if (count == 0) {
        fputs("Tipcard: out of memory.\n", stderr);
        return 1;
    }
    index = argc > 1 ? tip_parse_index(argv[1], count) : (int)tip_pick(count);
    if (index < 0) {
        fputs("usage: tipcard [index]\n", stderr);
        tip_release();
        return 2;
    }
    puts(g_tips[index]);
    tip_release();
    return 0;
}
