// libcurl owns TLS, certificate and hostname verification, framing and timeouts.
// Blood supplies a single checked request and owns the request and retry rules.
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
    uint64_t limit;
    int32_t connect, deadline, local, with_body;
} HttpOptions;

typedef struct {
    unsigned char *body;
    size_t used, capacity, limit;
    int32_t status;
} ReplyBuffer;

static size_t receive_bytes(char *data, size_t size, size_t count, void *user) {
    ReplyBuffer *reply = user;
    if (!size || count > (reply->limit - reply->used) / size) return CURL_WRITEFUNC_ERROR;
    const size_t len = count * size;
    if (!len) return 0;
    if (reply->used + len > reply->capacity) {
        size_t next = reply->capacity ? reply->capacity : 8192;
        while (next < reply->used + len) next *= 2;
        if (next > reply->limit) next = reply->limit;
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

ReplyBuffer *vaultly_send(const char *method, const unsigned char *url, size_t url_len,
                          const unsigned char *headers, size_t header_len,
                          const unsigned char *body, size_t body_len,
                          const HttpOptions *options) {
    if (!options || !options->limit || options->limit > SIZE_MAX / 2 ||
        !method || !*method || url_len < 2 || url[url_len - 1] || memchr(url, 0, url_len - 1) ||
        options->connect <= 0 || options->deadline <= 0 || body_len > INT64_MAX) return NULL;
    CURL *handle = curl_easy_init();
    if (!handle) return NULL;
    struct curl_slist *list = NULL;
    ReplyBuffer *reply = NULL;
    long status = 0;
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
    reply->limit = (size_t)options->limit;
#define SET(option, value) do { if (curl_easy_setopt(handle, option, value) != CURLE_OK) goto done; } while (0)
#ifdef __APPLE__
    /* Apple's system curl can predate CURLOPT_PROTOCOLS_STR. The original
     * bit mask restricts each handle to the same single scheme. */
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    SET(CURLOPT_PROTOCOLS, options->local ? (long)CURLPROTO_HTTP : (long)CURLPROTO_HTTPS);
#pragma clang diagnostic pop
#else
    SET(CURLOPT_PROTOCOLS_STR, options->local ? "http" : "https");
#endif
    SET(CURLOPT_FOLLOWLOCATION, 0L);
    SET(CURLOPT_PROXY, "");
    SET(CURLOPT_SSL_VERIFYPEER, 1L);
    SET(CURLOPT_SSL_VERIFYHOST, 2L);
    SET(CURLOPT_NOSIGNAL, 1L);
    SET(CURLOPT_CONNECTTIMEOUT, (long)options->connect);
    SET(CURLOPT_TIMEOUT, (long)options->deadline);
    SET(CURLOPT_URL, (const char *)url);
    SET(CURLOPT_HTTPHEADER, list);
    SET(CURLOPT_CUSTOMREQUEST, method);
    if (options->with_body) {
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
    for (struct curl_slist *p = list; p; p = p->next) OPENSSL_cleanse(p->data, strlen(p->data));
    curl_slist_free_all(list);
    return reply;
}
