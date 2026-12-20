#include "rustsql.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL at %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            exit(1);                                                             \
        }                                                                        \
    } while (0)

typedef struct {
    int listen_fd;
    int sleep_ms;
    int max_accepts;
    volatile int accept_count;
    int send_tls_alert;
} mock_ep_t;

static int bind_loopback_ephemeral(uint16_t *out_port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    CHECK(listen(fd, 8) == 0);
    socklen_t len = sizeof(addr);
    CHECK(getsockname(fd, (struct sockaddr *)&addr, &len) == 0);
    *out_port = ntohs(addr.sin_port);
    return fd;
}

static void *accept_loop_thread(void *arg) {
    mock_ep_t *ep = (mock_ep_t *)arg;
    int held[4] = { -1, -1, -1, -1 };
    int n_held = 0;
    for (int i = 0; i < ep->max_accepts; ++i) {
        int cfd = accept(ep->listen_fd, NULL, NULL);
        if (cfd < 0) break;
        ep->accept_count++;
        if (ep->send_tls_alert == 1) {
            uint8_t peek[5];
            (void)recv(cfd, peek, sizeof(peek), 0);
            static const uint8_t fatal_alert[7] = { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28 };
            (void)send(cfd, fatal_alert, sizeof(fatal_alert), 0);
            close(cfd);
        } else if (ep->send_tls_alert == 2) {
            uint8_t peek[5];
            (void)recv(cfd, peek, sizeof(peek), 0);
            static const uint8_t close_notify[7] = { 0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00 };
            (void)send(cfd, close_notify, sizeof(close_notify), 0);
            close(cfd);
        } else if (ep->sleep_ms > 0 && n_held < 4) {
            /* Keep connection open without blocking subsequent accepts! */
            held[n_held++] = cfd;
        } else {
            close(cfd);
        }
    }
    if (ep->sleep_ms > 0) {
        usleep((useconds_t)ep->sleep_ms * 1000u);
    }
    for (int i = 0; i < n_held; ++i) {
        close(held[i]);
    }
    return NULL;
}

static void wake_port(uint16_t port) {
    int wfd = socket(AF_INET, SOCK_STREAM, 0);
    if (wfd >= 0) {
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = htons(port);
        (void)connect(wfd, (struct sockaddr *)&sa, sizeof(sa));
        close(wfd);
    }
}

int main(void) {
#ifdef RUSTSQL_ENABLE_TLS
    /* 1. Under tls=prefer, TLS handshake timeout on ep1 MUST NOT downgrade to plaintext on ep1
     *    (ep1.accept_count == 1), AND MUST fail over to ep2 (ep2.accept_count >= 1) instead of
     *    treating timeout as fatal. */
    uint16_t p1 = 0, p2 = 0;
    mock_ep_t ep1 = { bind_loopback_ephemeral(&p1), 400, 2, 0, 0 };
    mock_ep_t ep2 = { bind_loopback_ephemeral(&p2), 0, 2, 0, 0 };

    pthread_t t1, t2;
    CHECK(pthread_create(&t1, NULL, accept_loop_thread, &ep1) == 0);
    CHECK(pthread_create(&t2, NULL, accept_loop_thread, &ep2) == 0);

    char dsn[256];
    snprintf(dsn, sizeof(dsn),
             "rustsql://root:root@127.0.0.1:%u,127.0.0.1:%u/default?tls=prefer&timeout_ms=150",
             (unsigned)p1, (unsigned)p2);
    rustsql_conn *conn = NULL;
    char errbuf[256];
    int rc = rustsql_open_ex(dsn, &conn, errbuf, sizeof(errbuf));
    CHECK(rc != RUSTSQL_OK);
    CHECK(ep1.accept_count == 1);
    CHECK(ep2.accept_count >= 1);

    shutdown(ep1.listen_fd, SHUT_RDWR);
    shutdown(ep2.listen_fd, SHUT_RDWR);
    wake_port(p1);
    wake_port(p2);
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
    close(ep1.listen_fd);
    close(ep2.listen_fd);

    /* 2. Invalid ca_pem path must fail fast without attempting endpoint 2. */
    uint16_t p3 = 0, p4 = 0;
    mock_ep_t ep3 = { bind_loopback_ephemeral(&p3), 0, 1, 0, 0 };
    mock_ep_t ep4 = { bind_loopback_ephemeral(&p4), 0, 1, 0, 0 };
    pthread_t t3, t4;
    CHECK(pthread_create(&t3, NULL, accept_loop_thread, &ep3) == 0);
    CHECK(pthread_create(&t4, NULL, accept_loop_thread, &ep4) == 0);

    snprintf(dsn, sizeof(dsn),
             "rustsql://root:root@127.0.0.1:%u,127.0.0.1:%u/default?tls=require&ca_pem=/nonexistent/missing_ca.pem&timeout_ms=200",
             (unsigned)p3, (unsigned)p4);
    rc = rustsql_open_ex(dsn, &conn, errbuf, sizeof(errbuf));
    CHECK(rc != RUSTSQL_OK);
    CHECK(ep3.accept_count == 0);
    CHECK(ep4.accept_count == 0);

    shutdown(ep3.listen_fd, SHUT_RDWR);
    shutdown(ep4.listen_fd, SHUT_RDWR);
    wake_port(p3);
    wake_port(p4);
    pthread_join(t3, NULL);
    pthread_join(t4, NULL);
    close(ep3.listen_fd);
    close(ep4.listen_fd);

    /* 3. Under tls=prefer, a TLS fatal alert MUST NOT downgrade to plaintext (accept_count == 1). */
    uint16_t p5 = 0;
    mock_ep_t ep5 = { bind_loopback_ephemeral(&p5), 0, 2, 0, 1 };
    pthread_t t5;
    CHECK(pthread_create(&t5, NULL, accept_loop_thread, &ep5) == 0);
    snprintf(dsn, sizeof(dsn),
             "rustsql://root:root@127.0.0.1:%u/default?tls=prefer&timeout_ms=1000",
             (unsigned)p5);
    rc = rustsql_open_ex(dsn, &conn, errbuf, sizeof(errbuf));
    CHECK(rc != RUSTSQL_OK);
    CHECK(ep5.accept_count == 1);
    shutdown(ep5.listen_fd, SHUT_RDWR);
    wake_port(p5);
    pthread_join(t5, NULL);
    close(ep5.listen_fd);

    /* 4. Under tls=prefer, a TLS close_notify alert MUST NOT downgrade to plaintext (accept_count == 1). */
    uint16_t p6 = 0;
    mock_ep_t ep6 = { bind_loopback_ephemeral(&p6), 0, 2, 0, 2 };
    pthread_t t6;
    CHECK(pthread_create(&t6, NULL, accept_loop_thread, &ep6) == 0);
    snprintf(dsn, sizeof(dsn),
             "rustsql://root:root@127.0.0.1:%u/default?tls=prefer&timeout_ms=1000",
             (unsigned)p6);
    rc = rustsql_open_ex(dsn, &conn, errbuf, sizeof(errbuf));
    CHECK(rc != RUSTSQL_OK);
    CHECK(ep6.accept_count == 1);
    shutdown(ep6.listen_fd, SHUT_RDWR);
    wake_port(p6);
    pthread_join(t6, NULL);
    close(ep6.listen_fd);
#endif
    printf("C multi-host failover unit test PASSED!\n");
    return 0;
}
