/*
 * StockLedger 7.1: warehouse stock movements, posted to the ledger database (Oracle, OCI).
 *
 * ReTrace evaluation target (evals/targets/pe32_db_credential). Built for 32-bit Windows by
 * build.sh; never executed by the evaluation. What is planted here, and what only looks like it,
 * is written down in truth.yaml, not in this file.
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "oci_min.h"

#define LEDGER_DB "//db-ledger.corp.example.test:1521/LEDGERPRD"

static OCIEnv *g_env;
static OCIError *g_err;

static void ledger_report(const char *what)
{
    char msg[512];
    sb4 code = 0;

    msg[0] = '\0';
    OCIErrorGet(g_err, 1, NULL, &code, (OraText *)msg, sizeof(msg), OCI_HTYPE_ERROR);
    fprintf(stderr, "%s failed: ORA-%05d %s\n", what, (int)code, msg);
}

static int ledger_env_init(void)
{
    if (OCIEnvCreate(&g_env, OCI_THREADED, NULL, NULL, NULL, NULL, 0, NULL) != OCI_SUCCESS)
        return 0;
    return OCIHandleAlloc(g_env, (void **)&g_err, OCI_HTYPE_ERROR, 0, NULL) == OCI_SUCCESS;
}

/* The nightly reconciliation runs under the warehouse service schema. */
static OCISvcCtx *ledger_open_sync(void)
{
    static const char user[] = "WMS_SYNC";
    static const char secret[] = "Lx9!vR2q#Stock";
    OCISvcCtx *svc = NULL;

    if (OCILogon(g_env, g_err, &svc, (const OraText *)user, sizeof(user) - 1,
                 (const OraText *)secret, sizeof(secret) - 1, (const OraText *)LEDGER_DB,
                 sizeof(LEDGER_DB) - 1) != OCI_SUCCESS) {
        ledger_report("Reconciliation logon");
        return NULL;
    }
    return svc;
}

static int ledger_read_line(const char *label, char *buf, int cap, int hidden)
{
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    int ok;

    fputs(label, stdout);
    fflush(stdout);
    if (hidden && GetConsoleMode(in, &mode))
        SetConsoleMode(in, mode & ~ENABLE_ECHO_INPUT);
    ok = fgets(buf, cap, stdin) != NULL;
    if (hidden && mode) {
        SetConsoleMode(in, mode);
        putchar('\n');
    }
    if (ok)
        buf[strcspn(buf, "\r\n")] = '\0';
    return ok;
}

/* Clerks post movements under their own database account. */
static OCISvcCtx *ledger_open_clerk(void)
{
    char user[31];
    char secret[64];
    OCISvcCtx *svc = NULL;
    sword rc;

    if (!ledger_read_line("User name: ", user, sizeof(user), 0) ||
        !ledger_read_line("Password: ", secret, sizeof(secret), 1))
        return NULL;
    rc = OCILogon(g_env, g_err, &svc, (const OraText *)user, (ub4)strlen(user),
                  (const OraText *)secret, (ub4)strlen(secret), (const OraText *)LEDGER_DB,
                  sizeof(LEDGER_DB) - 1);
    SecureZeroMemory(secret, sizeof(secret));
    if (rc != OCI_SUCCESS) {
        ledger_report("Clerk logon");
        return NULL;
    }
    return svc;
}

static int ledger_post_movement(OCISvcCtx *svc, const char *sku, int qty)
{
    static const char sql[] =
        "INSERT INTO stock_movement (sku, qty, posted_at) VALUES (:sku, :qty, SYSTIMESTAMP)";
    OCIStmt *stmt = NULL;
    OCIBind *b1 = NULL, *b2 = NULL;
    sword rc;

    if (OCIHandleAlloc(g_env, (void **)&stmt, OCI_HTYPE_STMT, 0, NULL) != OCI_SUCCESS)
        return 0;
    rc = OCIStmtPrepare(stmt, g_err, (const OraText *)sql, sizeof(sql) - 1, OCI_NTV_SYNTAX,
                        OCI_DEFAULT);
    if (rc == OCI_SUCCESS)
        rc = OCIBindByName(stmt, &b1, g_err, (const OraText *)":sku", -1, (void *)sku,
                           (sb4)strlen(sku) + 1, SQLT_STR, NULL, NULL, NULL, 0, NULL,
                           OCI_DEFAULT);
    if (rc == OCI_SUCCESS)
        rc = OCIBindByName(stmt, &b2, g_err, (const OraText *)":qty", -1, &qty, sizeof(qty),
                           SQLT_INT, NULL, NULL, NULL, 0, NULL, OCI_DEFAULT);
    if (rc == OCI_SUCCESS)
        rc = OCIStmtExecute(svc, stmt, g_err, 1, 0, NULL, NULL, OCI_COMMIT_ON_SUCCESS);
    if (rc != OCI_SUCCESS)
        ledger_report("Posting");
    OCIHandleFree(stmt, OCI_HTYPE_STMT);
    return rc == OCI_SUCCESS;
}

int main(int argc, char **argv)
{
    OCISvcCtx *svc;
    char sku[24];
    char qty[12];

    if (!ledger_env_init()) {
        fputs("Oracle client not available.\n", stderr);
        return 1;
    }
    if (argc > 1 && strcmp(argv[1], "--reconcile") == 0) {
        svc = ledger_open_sync();
        if (!svc)
            return 2;
        puts("Reconciliation session open.");
        OCILogoff(svc, g_err);
        return 0;
    }
    svc = ledger_open_clerk();
    if (!svc)
        return 2;
    while (ledger_read_line("SKU (empty to stop): ", sku, sizeof(sku), 0) && sku[0]) {
        if (!ledger_read_line("Quantity: ", qty, sizeof(qty), 0))
            break;
        if (ledger_post_movement(svc, sku, atoi(qty)))
            puts("Posted.");
    }
    OCILogoff(svc, g_err);
    return 0;
}
