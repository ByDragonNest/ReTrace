/*
 * The few Oracle Call Interface declarations StockLedger uses, as oci.h (Oracle Instant Client
 * 19c) declares them. The Instant Client SDK is not redistributable, so the target carries this
 * subset and build.sh makes an import library for oci.dll from oci.def.
 */
#ifndef OCI_MIN_H
#define OCI_MIN_H

typedef unsigned char OraText;
typedef unsigned int ub4;
typedef int sb4;
typedef unsigned short ub2;
typedef short sb2;
typedef unsigned char ub1;
typedef int sword;

typedef struct OCIEnv OCIEnv;
typedef struct OCIError OCIError;
typedef struct OCISvcCtx OCISvcCtx;
typedef struct OCIStmt OCIStmt;
typedef struct OCIBind OCIBind;
typedef struct OCISnapshot OCISnapshot;

#define OCI_SUCCESS 0
#define OCI_THREADED 0x00000001
#define OCI_DEFAULT 0x00000000
#define OCI_HTYPE_ERROR 2
#define OCI_HTYPE_STMT 4
#define OCI_NTV_SYNTAX 1
#define OCI_COMMIT_ON_SUCCESS 0x00000020
#define SQLT_STR 5
#define SQLT_INT 3

sword OCIEnvCreate(OCIEnv **envp, ub4 mode, void *ctxp, void *malocfp, void *ralocfp,
                   void *mfreefp, size_t xtramemsz, void **usrmempp);
sword OCIHandleAlloc(const void *parenth, void **hndlpp, ub4 type, size_t xtramem_sz,
                     void **usrmempp);
sword OCIHandleFree(void *hndlp, ub4 type);
sword OCILogon(OCIEnv *envhp, OCIError *errhp, OCISvcCtx **svchp, const OraText *username,
               ub4 uname_len, const OraText *password, ub4 passwd_len, const OraText *dbname,
               ub4 dbname_len);
sword OCILogoff(OCISvcCtx *svchp, OCIError *errhp);
sword OCIErrorGet(void *hndlp, ub4 recordno, OraText *sqlstate, sb4 *errcodep, OraText *bufp,
                  ub4 bufsiz, ub4 type);
sword OCIStmtPrepare(OCIStmt *stmtp, OCIError *errhp, const OraText *stmt, ub4 stmt_len,
                     ub4 language, ub4 mode);
sword OCIBindByName(OCIStmt *stmtp, OCIBind **bindp, OCIError *errhp, const OraText *placeholder,
                    sb4 placeh_len, void *valuep, sb4 value_sz, ub2 dty, void *indp,
                    ub2 *alenp, ub2 *rcodep, ub4 maxarr_len, ub4 *curelep, ub4 mode);
sword OCIStmtExecute(OCISvcCtx *svchp, OCIStmt *stmtp, OCIError *errhp, ub4 iters,
                     ub4 rowoff, const OCISnapshot *snap_in, OCISnapshot *snap_out, ub4 mode);

#endif
