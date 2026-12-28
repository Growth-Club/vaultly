// Single bounded expansion into Blood's wipeable output buffer. -1 denotes
// malformed input, -2 means more space is needed. No process or file I/O.
#include <brotli/decode.h>
#include <zlib.h>
#include <limits.h>
#include <stdint.h>
#include <stddef.h>

static int64_t decode_gzip(const uint8_t *in, size_t n, uint8_t *out, size_t cap) {
    if (!cap || !n || n > UINT_MAX || cap > UINT_MAX) return -1;
    z_stream state = {0};
    state.next_in = (Bytef *)in;
    state.avail_in = (uInt)n;
    state.next_out = out;
    state.avail_out = (uInt)cap;
    if (inflateInit2(&state, 16 + MAX_WBITS) != Z_OK) return -1;
    int64_t result = -1;
    for (;;) {
        int code = inflate(&state, Z_NO_FLUSH);
        if (state.avail_out == 0) {
            result = -2;
            break;
        }
        if (code == Z_STREAM_END) {
            if (!state.avail_in) {
                result = (int64_t)(cap - state.avail_out);
                break;
            }
            // The gzip format allows a sequence of members.
            if (inflateReset(&state) != Z_OK) break;
        } else if (code != Z_OK) {
            break;
        }
    }
    inflateEnd(&state);
    return result;
}

int64_t vaultly_unpack(int32_t brotli, const uint8_t *in, size_t size, uint8_t *out, size_t cap) {
    if (!brotli) return decode_gzip(in, size, out, cap);
    BrotliDecoderState *state = BrotliDecoderCreateInstance(NULL, NULL, NULL);
    if (!state) return -1;
    size_t left = cap;
    BrotliDecoderResult code = BrotliDecoderDecompressStream(state, &size, &in, &left, &out, NULL);
    BrotliDecoderDestroyInstance(state);
    if (code == BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT) return -2;
    if (code != BROTLI_DECODER_RESULT_SUCCESS) return -1;
    return (int64_t)(cap - left);
}
