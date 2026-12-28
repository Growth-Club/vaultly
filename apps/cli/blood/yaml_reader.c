/* A bounded libyaml adapter. The caller supplies a wipeable output buffer.
 * The parser never opens a file and an error returns only source positions. */
#include <yaml.h>
#include <openssl/crypto.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

static void forget_document(yaml_document_t *doc) {
    for (yaml_node_t *p = doc->nodes.start; p && p != doc->nodes.top; ++p)
        if (p->type == YAML_SCALAR_NODE)
            OPENSSL_cleanse(p->data.scalar.value, p->data.scalar.length);
    yaml_document_delete(doc);
}

void vaultly_yaml_close(yaml_document_t *doc) {
    if (doc) {
        forget_document(doc);
        free(doc);
    }
}

yaml_document_t *vaultly_yaml_open(const unsigned char *data, size_t len,
                                   uint64_t *info, size_t n) {
    if (!data || n < 3) return NULL;
    yaml_parser_t parser;
    yaml_document_t *doc = calloc(1, sizeof *doc);
    if (!doc || !yaml_parser_initialize(&parser)) { free(doc); return NULL; }
    yaml_parser_set_input_string(&parser, data, len);
    if (!yaml_parser_load(&parser, doc)) {
        info[1] = parser.problem_mark.line + 1;
        info[2] = parser.problem_mark.column + 1;
        free(doc);
        doc = NULL;
    } else {
        yaml_node_t *root = yaml_document_get_root_node(doc);
        yaml_document_t extra;
        if (!root || root->type != YAML_MAPPING_NODE) {
            info[0] = UINT64_MAX;
            vaultly_yaml_close(doc);
            doc = NULL;
        } else if (!yaml_parser_load(&parser, &extra)) {
            info[1] = parser.problem_mark.line + 1;
            info[2] = parser.problem_mark.column + 1;
            vaultly_yaml_close(doc);
            doc = NULL;
        } else {
            info[0] = (uint64_t)(root->data.mapping.pairs.top - root->data.mapping.pairs.start);
            if (yaml_document_get_root_node(&extra)) {
                vaultly_yaml_close(doc);
                doc = NULL;
            }
            forget_document(&extra);
        }
    }
    yaml_parser_delete(&parser);
    return doc;
}

/* serde_yaml serializes a non-scalar field as a standalone block document.
 * Bound both recursion and alias expansion when emitting that subtree. */
static int emit_subtree(yaml_document_t *doc, yaml_emitter_t *emitter, int id,
                        int *stack, unsigned depth, size_t *remaining) {
    if (depth == 64 || *remaining == 0) return 0;
    --*remaining;
    for (unsigned i = 0; i < depth; ++i) if (stack[i] == id) return 0;
    stack[depth] = id;
    yaml_node_t *node = yaml_document_get_node(doc, id);
    if (!node) return 0;
    yaml_event_t ev;
    switch (node->type) {
    case YAML_SCALAR_NODE:
        if (node->data.scalar.length > INT_MAX ||
            !yaml_scalar_event_initialize(&ev, NULL, NULL, node->data.scalar.value,
                                         (int)node->data.scalar.length, 1, 1, YAML_ANY_SCALAR_STYLE))
            return 0;
        break;
    case YAML_SEQUENCE_NODE:
        if (!yaml_sequence_start_event_initialize(&ev, NULL, NULL, 1, YAML_BLOCK_SEQUENCE_STYLE) ||
            !yaml_emitter_emit(emitter, &ev)) return 0;
        for (yaml_node_item_t *i = node->data.sequence.items.start; i != node->data.sequence.items.top; ++i)
            if (!emit_subtree(doc, emitter, *i, stack, depth + 1, remaining)) return 0;
        if (!yaml_sequence_end_event_initialize(&ev)) return 0;
        break;
    case YAML_MAPPING_NODE:
        if (!yaml_mapping_start_event_initialize(&ev, NULL, NULL, 1, YAML_BLOCK_MAPPING_STYLE) ||
            !yaml_emitter_emit(emitter, &ev)) return 0;
        for (yaml_node_pair_t *p = node->data.mapping.pairs.start; p != node->data.mapping.pairs.top; ++p) {
            if (!emit_subtree(doc, emitter, p->key, stack, depth + 1, remaining) ||
                !emit_subtree(doc, emitter, p->value, stack, depth + 1, remaining)) return 0;
        }
        if (!yaml_mapping_end_event_initialize(&ev)) return 0;
        break;
    default: return 0;
    }
    return yaml_emitter_emit(emitter, &ev);
}

int64_t vaultly_yaml_field(yaml_document_t *doc, uint64_t index, int key,
                           unsigned char *out, size_t cap, uint64_t *info, size_t count) {
    if (!doc || !out || count < 1) return -1;
    yaml_node_t *root = yaml_document_get_root_node(doc);
    if (!root || root->type != YAML_MAPPING_NODE ||
        index >= (uint64_t)(root->data.mapping.pairs.top - root->data.mapping.pairs.start)) return -1;
    yaml_node_pair_t item = root->data.mapping.pairs.start[index];
    int id = key ? item.key : item.value;
    yaml_node_t *node = yaml_document_get_node(doc, id);
    if (!node) return -1;
    info[0] = 0;
    if (node->type == YAML_SCALAR_NODE) {
        if (node->data.scalar.length > cap) return -2;
        if (node->data.scalar.style == YAML_PLAIN_SCALAR_STYLE) info[0] = 1;
        memcpy(out, node->data.scalar.value, node->data.scalar.length);
        return (int64_t)node->data.scalar.length;
    }
    if (key) return -3;
    yaml_event_t event;
    yaml_emitter_t emitter;
    int stack[64];
    size_t n = 0, remaining = 65536;
    if (!yaml_emitter_initialize(&emitter)) return -1;
    yaml_emitter_set_output_string(&emitter, out, cap, &n);
    yaml_emitter_set_unicode(&emitter, 1);
    int ok = yaml_stream_start_event_initialize(&event, YAML_UTF8_ENCODING) &&
             yaml_emitter_emit(&emitter, &event) &&
             yaml_document_start_event_initialize(&event, NULL, NULL, NULL, 1) &&
             yaml_emitter_emit(&emitter, &event) &&
             emit_subtree(doc, &emitter, id, stack, 0, &remaining) &&
             yaml_document_end_event_initialize(&event, 1) &&
             yaml_emitter_emit(&emitter, &event) &&
             yaml_stream_end_event_initialize(&event) &&
             yaml_emitter_emit(&emitter, &event);
    yaml_emitter_delete(&emitter);
    return ok ? (int64_t)n : -1;
}
