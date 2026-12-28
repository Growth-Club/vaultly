// libcurl owns TLS, certificate and hostname verification, framing and timeouts.
// This adapter sends one request. Blood selects the provider and handles retries.
#include <curl/curl.h>
#include <openssl/crypto.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifndef CURL_WRITEFUNC_ERROR
/* Returning any count other than the bytes offered aborts the transfer. */
#define CURL_WRITEFUNC_ERROR ((size_t)-1)
#endif

typedef struct {
    unsigned char *body;
    size_t used, capacity;
    int32_t status;
} ReplyBuffer;

static size_t receive_bytes(char *data, size_t size, size_t count, void *user) {
    ReplyBuffer *reply = user;
    const size_t limit = 64U * 1024 * 1024;
    if (!size || count > (limit - reply->used) / size) return CURL_WRITEFUNC_ERROR;
    const size_t len = count * size;
    if (!len) return 0;
    if (reply->used + len > reply->capacity) {
        size_t next = reply->capacity ? reply->capacity : 8192;
        while (next < reply->used + len) next *= 2;
        unsigned char *p = OPENSSL_malloc(next);
        if (!p) return CURL_WRITEFUNC_ERROR;
        if (reply->used) memcpy(p, reply->body, reply->used);
        OPENSSL_clear_free(reply->body, reply->capacity);
        reply->body = p;
        reply->capacity = next;
    }
    memcpy(reply->body + reply->used, data, len);
    reply->used += len;
    return len;
}

static char *terminated(const unsigned char *s, size_t n) {
    if (!n || n > 1024 * 1024 || memchr(s, 0, n)) return NULL;
    char *p = OPENSSL_malloc(n + 1);
    if (p) {
        memcpy(p, s, n);
        p[n] = 0;
    }
    return p;
}

void vaultly_response_free(ReplyBuffer *reply) {
    if (!reply) return;
    OPENSSL_clear_free(reply->body, reply->capacity);
    free(reply);
}

uint64_t vaultly_response_size(const ReplyBuffer *reply) { return reply->used; }
int32_t vaultly_response_status(const ReplyBuffer *reply) { return reply->status; }

int32_t vaultly_response_read(const ReplyBuffer *reply, unsigned char *out, size_t len) {
    if (len != reply->used) return 0;
    if (len) memcpy(out, reply->body, len);
    return 1;
}

ReplyBuffer *vaultly_send(int32_t verb, const unsigned char *url, size_t url_len,
                          const unsigned char *headers, size_t header_len,
                          const unsigned char *body, size_t body_len,
                          int32_t local, int32_t deadline) {
    static const char *const methods[] = { "GET", "POST", "PUT", "PATCH", "DELETE" };
    if (deadline < 1 || deadline > 300 || verb < 0 || verb > 4 || body_len > INT64_MAX || header_len > 1024 * 1024) return NULL;
    CURL *handle = curl_easy_init();
    if (!handle) return NULL;
    char *address = terminated(url, url_len);
    struct curl_slist *list = NULL;
    ReplyBuffer *reply = NULL;
    long status = 0;
    if (!address) goto done;
    for (size_t i = 0; i < header_len;) {
        size_t end = i;
        while (end < header_len && headers[end]) end++;
        if (end == header_len || i == end ||
            memchr(headers + i, '\r', end - i) || memchr(headers + i, '\n', end - i)) goto done;
        struct curl_slist *next = curl_slist_append(list, (const char *)headers + i);
        if (!next) goto done;
        list = next;
        i = end + 1;
    }
    reply = calloc(1, sizeof *reply);
    if (!reply) goto done;
#define SET(option, value) do { if (curl_easy_setopt(handle, option, value) != CURLE_OK) goto done; } while (0)
#ifdef __APPLE__
    /* Apple's system curl can predate CURLOPT_PROTOCOLS_STR. The original
     * bit mask restricts each handle to the same single scheme. */
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    SET(CURLOPT_PROTOCOLS, local ? (long)CURLPROTO_HTTP : (long)CURLPROTO_HTTPS);
#pragma clang diagnostic pop
#else
    SET(CURLOPT_PROTOCOLS_STR, local ? "http" : "https");
#endif
    SET(CURLOPT_FOLLOWLOCATION, 0L);
    SET(CURLOPT_PROXY, "");
    SET(CURLOPT_SSL_VERIFYPEER, 1L);
    SET(CURLOPT_SSL_VERIFYHOST, 2L);
    SET(CURLOPT_NOSIGNAL, 1L);
    SET(CURLOPT_CONNECTTIMEOUT, 20L);
    SET(CURLOPT_TIMEOUT, (long)deadline);
    SET(CURLOPT_URL, address);
    SET(CURLOPT_HTTPHEADER, list);
    SET(CURLOPT_CUSTOMREQUEST, methods[verb]);
    if (body_len || verb == 1 || verb == 2 || verb == 3) {
        SET(CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)body_len);
        SET(CURLOPT_POSTFIELDS, body_len ? (const char *)body : "");
    }
    SET(CURLOPT_WRITEFUNCTION, receive_bytes);
    SET(CURLOPT_WRITEDATA, reply);
#undef SET
    CURLcode rc = curl_easy_perform(handle);
    if (rc == CURLE_OK && curl_easy_getinfo(handle, CURLINFO_RESPONSE_CODE, &status) == CURLE_OK) {
        reply->status = (int32_t)status;
    } else if (rc == CURLE_COULDNT_CONNECT || rc == CURLE_COULDNT_RESOLVE_HOST) {
        reply->status = -2;
    } else if (rc == CURLE_OPERATION_TIMEDOUT || rc == CURLE_PARTIAL_FILE) {
        reply->status = -1;
    }
done:
    curl_easy_cleanup(handle);
    OPENSSL_clear_free(address, url_len + 1);
    for (struct curl_slist *p = list; p; p = p->next) OPENSSL_cleanse(p->data, strlen(p->data));
    curl_slist_free_all(list);
    return reply;
}
