/*
 * FieldDesk console 4.2: the dispatcher's client for field work orders.
 *
 * ReTrace evaluation target (evals/targets/pe32_login_local_check). Built for 32-bit Windows by
 * build.sh; never executed by the evaluation. What is planted here, and what only looks like it,
 * is written down in truth.yaml, not in this file.
 */
#include <windows.h>
#include <winhttp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DESK_HOST L"dispatch.fielddesk.example.test"

static char g_token[128];        /* session token issued by the dispatch server */
static char g_operator[32];
static int g_override;

/* POST a JSON body to the dispatch server. Returns the HTTP status, or -1. */
static int desk_post(const wchar_t *path, const char *body, char *reply, DWORD reply_len)
{
    HINTERNET session = NULL, conn = NULL, req = NULL;
    DWORD got = 0, status = 0, size = sizeof(status);
    DWORD len = (DWORD)strlen(body);
    int result = -1;

    session = WinHttpOpen(L"FieldDesk/4.2", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                          WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session)
        goto done;
    conn = WinHttpConnect(session, DESK_HOST, INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!conn)
        goto done;
    req = WinHttpOpenRequest(conn, L"POST", path, NULL, WINHTTP_NO_REFERER,
                             WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if (!req)
        goto done;
    if (!WinHttpSendRequest(req, L"Content-Type: application/json\r\n", (DWORD)-1,
                            (LPVOID)body, len, len, 0))
        goto done;
    if (!WinHttpReceiveResponse(req, NULL))
        goto done;
    WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &status, &size, WINHTTP_NO_HEADER_INDEX);
    if (!WinHttpReadData(req, reply, reply_len - 1, &got))
        goto done;
    reply[got] = '\0';
    result = (int)status;
done:
    if (req)
        WinHttpCloseHandle(req);
    if (conn)
        WinHttpCloseHandle(conn);
    if (session)
        WinHttpCloseHandle(session);
    return result;
}

static int desk_valid_name(const char *s)
{
    size_t n = strlen(s);

    if (n == 0 || n >= sizeof(g_operator))
        return 0;
    return strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") == n;
}

static int desk_prompt(const char *label, char *buf, int cap)
{
    fputs(label, stdout);
    fflush(stdout);
    if (!fgets(buf, cap, stdin))
        return 0;
    buf[strcspn(buf, "\r\n")] = '\0';
    return 1;
}

/* Operator sign-in: the server checks the PIN and issues a token. */
static int desk_sign_in(const char *user, const char *pin)
{
    char body[160];
    char reply[512];
    const char *tok;
    size_t n = strlen(pin);
    int status;

    if (n < 4 || n > 8 || strspn(pin, "0123456789") != n) {
        puts("The PIN is 4 to 8 digits.");
        return 0;
    }
    snprintf(body, sizeof(body), "{\"operator\":\"%s\",\"pin\":\"%s\"}", user, pin);
    status = desk_post(L"/api/v2/session", body, reply, sizeof(reply));
    SecureZeroMemory(body, sizeof(body));
    if (status != 200) {
        puts("Sign-in refused by the dispatch server.");
        return 0;
    }
    tok = strstr(reply, "\"token\":\"");
    if (!tok)
        return 0;
    tok += 9;
    n = strcspn(tok, "\"");
    if (n == 0 || n >= sizeof(g_token))
        return 0;
    memcpy(g_token, tok, n);
    g_token[n] = '\0';
    return 1;
}

static unsigned long desk_code_digest(const char *s)
{
    unsigned long h = 0x811c9dc5UL;

    while (*s) {
        h ^= (unsigned char)*s++;
        h *= 0x01000193UL;
    }
    return h;
}

/* Supervisor override: lets a dispatcher void closed orders. */
static int desk_override_unlock(const char *code)
{
    if (desk_code_digest(code) != 0x7c691650UL) {
        puts("Override code rejected.");
        return 0;
    }
    g_override = 1;
    puts("Supervisor override active.");
    return 1;
}

static int desk_void_order(unsigned long order_id)
{
    char body[224];
    char reply[256];

    if (!g_override) {
        puts("Voiding an order needs a supervisor override.");
        return 0;
    }
    snprintf(body, sizeof(body), "{\"order\":%lu,\"token\":\"%s\",\"override\":true}",
             order_id, g_token);
    if (desk_post(L"/api/v2/orders/void", body, reply, sizeof(reply)) != 200) {
        puts("The server did not void the order.");
        return 0;
    }
    printf("Order %lu voided.\n", order_id);
    return 1;
}

static void desk_list_orders(void)
{
    char body[192];
    char reply[2048];

    snprintf(body, sizeof(body), "{\"token\":\"%s\",\"state\":\"open\"}", g_token);
    if (desk_post(L"/api/v2/orders/list", body, reply, sizeof(reply)) == 200)
        puts(reply);
    else
        puts("Could not fetch the order list.");
}

int main(void)
{
    char user[32];
    char pin[16];
    char line[64];

    puts("FieldDesk console 4.2");
    if (!desk_prompt("Operator: ", user, sizeof(user)) || !desk_valid_name(user))
        return 1;
    if (!desk_prompt("PIN: ", pin, sizeof(pin)))
        return 1;
    if (!desk_sign_in(user, pin))
        return 2;
    SecureZeroMemory(pin, sizeof(pin));
    strncpy(g_operator, user, sizeof(g_operator) - 1);
    for (;;) {
        if (!desk_prompt("> ", line, sizeof(line)))
            break;
        if (strncmp(line, "void ", 5) == 0)
            desk_void_order(strtoul(line + 5, NULL, 10));
        else if (strncmp(line, "override ", 9) == 0)
            desk_override_unlock(line + 9);
        else if (strcmp(line, "list") == 0)
            desk_list_orders();
        else if (strcmp(line, "quit") == 0)
            break;
        else
            puts("Commands: list, void <id>, override <code>, quit");
    }
    return 0;
}
