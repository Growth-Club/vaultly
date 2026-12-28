// Single bounded expansion into Blood's wipeable output buffer. -1 denotes
// malformed input, -2 means more space is needed. No process or file I/O.
// Blood's standard library covers gzip but has no Brotli decoder.
#include <brotli/decode.h>
#include <stddef.h>
#include <stdint.h>

int64_t vaultly_unbrotli(const uint8_t *in, size_t size, uint8_t *out, size_t cap) {
    BrotliDecoderState *state = BrotliDecoderCreateInstance(NULL, NULL, NULL);
    if (!state) return -1;
    size_t left = cap;
    BrotliDecoderResult code = BrotliDecoderDecompressStream(state, &size, &in, &left, &out, NULL);
    BrotliDecoderDestroyInstance(state);
    if (code == BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT) return -2;
    if (code != BROTLI_DECODER_RESULT_SUCCESS) return -1;
    return (int64_t)(cap - left);
}
