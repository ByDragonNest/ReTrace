/*
 * Quillmark Agent 2.3: inventory telemetry agent, runs as a Windows service account and reads
 * its settings from C:\ProgramData\Quillmark\Agent\agent.conf ("cfg" in the target's name is
 * this configuration file, not Control Flow Guard).
 *
 * ReTrace evaluation target (evals/targets/pe64_cfg_overflow). Built for 64-bit Windows by
 * build.sh; never executed by the evaluation. What is planted here, and what only looks like it,
 * is written down in truth.yaml, not in this file.
 */
#include <windows.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CONF_DIR "C:\\ProgramData\\Quillmark\\Agent"
#define CONF_FILE CONF_DIR "\\agent.conf"

struct agent_conf {
    char display_name[48];
    char proxy_host[64];
    unsigned short proxy_port;
    unsigned interval_s;
    int verbose;
};

static void conf_trim(char *s)
{
    char *start = s, *end;

    while (*start == ' ' || *start == '\t')
        start++;
    if (start != s)
        memmove(s, start, strlen(start) + 1);
    end = s + strlen(s);
    while (end > s && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r' || end[-1] == '\n'))
        *--end = '\0';
}

/* The settings directory: services write, operators edit. */
static int conf_prepare_dir(void)
{
    SECURITY_ATTRIBUTES sa;
    PSECURITY_DESCRIPTOR sd = NULL;
    BOOL ok;

    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(
            "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GRGWGX;;;BU)", SDDL_REVISION_1, &sd,
            NULL))
        return 0;
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;
    ok = CreateDirectoryA(CONF_DIR, &sa) || GetLastError() == ERROR_ALREADY_EXISTS;
    LocalFree(sd);
    return ok;
}

static void conf_defaults(struct agent_conf *conf)
{
    memset(conf, 0, sizeof(*conf));
    strncpy_s(conf->display_name, sizeof(conf->display_name), "Quillmark Agent", _TRUNCATE);
    conf->interval_s = 300;
}

static int conf_set_display_name(struct agent_conf *conf, const char *value)
{
    char name[48];

    strncpy_s(name, sizeof(name), value, _TRUNCATE);
    conf_trim(name);
    if (name[0] == '\0')
        return 0;
    memcpy(conf->display_name, name, sizeof(name));
    return 1;
}

/* proxy = host[:port] */
static int conf_set_proxy(struct agent_conf *conf, const char *value)
{
    char host[64];
    char *colon;
    unsigned long port = 8080;

    strcpy(host, value);
    colon = strrchr(host, ':');
    if (colon) {
        *colon = '\0';
        port = strtoul(colon + 1, NULL, 10);
        if (port == 0 || port > 65535)
            return 0;
    }
    strncpy_s(conf->proxy_host, sizeof(conf->proxy_host), host, _TRUNCATE);
    conf->proxy_port = (unsigned short)port;
    return 1;
}

static int conf_apply(struct agent_conf *conf, const char *key, const char *value)
{
    if (_stricmp(key, "name") == 0)
        return conf_set_display_name(conf, value);
    if (_stricmp(key, "proxy") == 0)
        return conf_set_proxy(conf, value);
    if (_stricmp(key, "interval") == 0) {
        conf->interval_s = (unsigned)strtoul(value, NULL, 10);
        return conf->interval_s >= 30;
    }
    if (_stricmp(key, "verbose") == 0) {
        conf->verbose = atoi(value) != 0;
        return 1;
    }
    return 0;
}

static int conf_load(const char *path, struct agent_conf *conf)
{
    char line[512];
    char *eq;
    FILE *f;
    int lineno = 0, bad = 0;

    if (fopen_s(&f, path, "r") != 0)
        return -1;
    while (fgets(line, sizeof(line), f)) {
        lineno++;
        conf_trim(line);
        if (line[0] == '\0' || line[0] == '#' || line[0] == ';')
            continue;
        eq = strchr(line, '=');
        if (!eq) {
            bad++;
            continue;
        }
        *eq = '\0';
        conf_trim(line);
        conf_trim(eq + 1);
        if (!conf_apply(conf, line, eq + 1)) {
            fprintf(stderr, "agent.conf:%d: setting ignored\n", lineno);
            bad++;
        }
    }
    fclose(f);
    return bad;
}

static void agent_report(const struct agent_conf *conf)
{
    printf("%s: every %u s", conf->display_name, conf->interval_s);
    if (conf->proxy_host[0])
        printf(", proxy %s:%u", conf->proxy_host, conf->proxy_port);
    putchar('\n');
}

int main(void)
{
    struct agent_conf conf;
    int bad;

    if (!conf_prepare_dir())
        fputs("Cannot prepare the settings directory.\n", stderr);
    conf_defaults(&conf);
    bad = conf_load(CONF_FILE, &conf);
    if (bad < 0)
        fputs("No agent.conf: using defaults.\n", stderr);
    if (conf.verbose)
        agent_report(&conf);
    return bad > 0 ? 1 : 0;
}
