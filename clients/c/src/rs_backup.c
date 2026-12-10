#define _POSIX_C_SOURCE 200809L

#include "rustsql_internal.h"

#include <fcntl.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* =========================================================================
 * Online Snapshot & Backup (DumpDb / DumpChunk)
 * ========================================================================= */
int rustsql_serialize(rustsql_conn *c, uint8_t **out_bytes, size_t *out_len) {
    if (!c || !out_bytes || !out_len) return RUSTSQL_MISUSE;
    *out_bytes = NULL;
    *out_len = 0;

    if (!rs_write_frame(c, RS_MSG_DUMP_DB, 0, NULL, 0)) return RUSTSQL_ERROR;
    rs_buf all = {0};
    for (;;) {
        uint8_t mt = 0, flags = 0;
        uint8_t *payload = NULL;
        uint32_t plen = 0;
        if (!rs_read_frame(c, &mt, &flags, &payload, &plen)) {
            rs_buf_free(&all);
            return RUSTSQL_ERROR;
        }
        if (mt == RS_MSG_ERROR) {
            int rc = rs_decode_server_error(c, payload, plen);
            free(payload);
            rs_buf_free(&all);
            return rc;
        }
        if (mt != RS_MSG_DUMP_CHUNK) {
            free(payload);
            rs_buf_free(&all);
            rs_set_err(c, RUSTSQL_ERROR, "unexpected message during DumpDb");
            rs_mark_broken(c);
            return RUSTSQL_ERROR;
        }
        if (plen > 0 && !rs_buf_bytes(&all, payload, plen)) {
            free(payload);
            rs_buf_free(&all);
            rs_set_err(c, RUSTSQL_ERROR, "OOM during DumpDb");
            rs_mark_broken(c);
            return RUSTSQL_ERROR;
        }
        free(payload);
        if ((flags & RS_FLAG_MORE) == 0) break;
    }
    *out_bytes = all.data;
    *out_len = all.len;
    return RUSTSQL_OK;
}

int rustsql_backup(rustsql_conn *c, const char *dest_path) {
    if (!c || !dest_path || !*dest_path) return RUSTSQL_MISUSE;

    static atomic_uint_fast64_t backup_seq = 0;
    uint64_t seq = (uint64_t)atomic_fetch_add(&backup_seq, 1u) + 1u;
    size_t dlen = strlen(dest_path);
    if (dlen > SIZE_MAX - 80u) {
        rs_set_err(c, RUSTSQL_ERROR, "backup path too long");
        return RUSTSQL_ERROR;
    }
    char *tmp_path = (char *)malloc(dlen + 80u);
    if (!tmp_path) {
        rs_set_err(c, RUSTSQL_NOMEM, "out of memory");
        return RUSTSQL_NOMEM;
    }
    snprintf(tmp_path, dlen + 80u, "%s.rustsql.%ld.%llu.tmp",
             dest_path, (long)getpid(), (unsigned long long)seq);

    int tfd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (tfd < 0) {
        free(tmp_path);
        rs_set_err(c, RUSTSQL_ERROR, "failed creating backup temp file");
        return RUSTSQL_ERROR;
    }
    FILE *fp = fdopen(tfd, "wb");
    if (!fp) {
        close(tfd);
        remove(tmp_path);
        free(tmp_path);
        rs_set_err(c, RUSTSQL_ERROR, "failed opening backup temp file stream");
        return RUSTSQL_ERROR;
    }

    if (!rs_write_frame(c, RS_MSG_DUMP_DB, 0, NULL, 0)) {
        fclose(fp);
        remove(tmp_path);
        free(tmp_path);
        return RUSTSQL_ERROR;
    }

    int rc = RUSTSQL_OK;
    for (;;) {
        uint8_t mt = 0, flags = 0;
        uint8_t *payload = NULL;
        uint32_t plen = 0;
        if (!rs_read_frame(c, &mt, &flags, &payload, &plen)) {
            rc = RUSTSQL_ERROR;
            break;
        }
        if (mt == RS_MSG_ERROR) {
            rc = rs_decode_server_error(c, payload, plen);
            free(payload);
            break;
        }
        if (mt != RS_MSG_DUMP_CHUNK) {
            free(payload);
            rs_set_err(c, RUSTSQL_ERROR, "unexpected message during DumpDb");
            rs_mark_broken(c);
            rc = RUSTSQL_ERROR;
            break;
        }
        if (plen > 0 && fwrite(payload, 1, plen, fp) != plen) {
            free(payload);
            rs_set_err(c, RUSTSQL_ERROR, "failed writing backup file");
            if ((flags & RS_FLAG_MORE) != 0) rs_mark_broken(c);
            rc = RUSTSQL_ERROR;
            break;
        }
        free(payload);
        if ((flags & RS_FLAG_MORE) == 0) break;
    }

    if (rc != RUSTSQL_OK) {
        fclose(fp);
        remove(tmp_path);
        free(tmp_path);
        return rc;
    }

    int flush_err = (fflush(fp) != 0);
    int sync_err = (!flush_err && fsync(fileno(fp)) != 0);
    int close_err = (fclose(fp) != 0);
    if (flush_err || sync_err || close_err) {
        remove(tmp_path);
        free(tmp_path);
        rs_set_err(c, RUSTSQL_ERROR, "failed flushing/closing backup file");
        return RUSTSQL_ERROR;
    }

    if (rename(tmp_path, dest_path) != 0) {
        remove(tmp_path);
        free(tmp_path);
        rs_set_err(c, RUSTSQL_ERROR, "failed renaming backup file");
        return RUSTSQL_ERROR;
    }
    free(tmp_path);
    return RUSTSQL_OK;
}

void rustsql_free(void *ptr) {
    free(ptr);
}
