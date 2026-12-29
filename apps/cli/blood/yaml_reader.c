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

/* libyaml resolves a missing tag and an explicit !!str to the same node. Read
 * the events again and mark tagged strings as quoted, so that `!!str null`
 * stays text. Nodes are numbered in the order of their start events. */
static int keep_tagged_strings(yaml_document_t *doc, const unsigned char *data, size_t len) {
    yaml_parser_t parser;
    if (!yaml_parser_initialize(&parser)) return 0;
    yaml_parser_set_input_string(&parser, data, len);
    int id = 0, ok = 1, done = 0;
    while (ok && !done) {
        yaml_event_t event;
        if (!yaml_parser_parse(&parser, &event)) { ok = 0; break; }
        if (event.type == YAML_DOCUMENT_END_EVENT || event.type == YAML_STREAM_END_EVENT) done = 1;
        if (event.type == YAML_SEQUENCE_START_EVENT || event.type == YAML_MAPPING_START_EVENT) id++;
        if (event.type == YAML_SCALAR_EVENT) {
            yaml_node_t *node = yaml_document_get_node(doc, ++id);
            const char *tag = (const char *)event.data.scalar.tag;
            if (!node || node->type != YAML_SCALAR_NODE) ok = 0;
            else if (tag && (!strcmp(tag, "!") || !strcmp(tag, YAML_STR_TAG)) &&
                     node->data.scalar.style == YAML_PLAIN_SCALAR_STYLE)
                node->data.scalar.style = YAML_SINGLE_QUOTED_SCALAR_STYLE;
        }
        /* Scalars here can hold credentials. */
        if (event.type == YAML_SCALAR_EVENT && event.data.scalar.value)
            OPENSSL_cleanse(event.data.scalar.value, event.data.scalar.length);
        yaml_event_delete(&event);
    }
    yaml_parser_delete(&parser);
    return ok;
}

yaml_document_t *vaultly_yaml_open(const unsigned char *data, size_t len,
                                   uint64_t *info, size_t n) {
    if (!data || n < 3) return NULL;
    yaml_parser_t parser;
    yaml_document_t *doc = calloc(1, sizeof *doc);
    if (!doc || !yaml_parser_initialize(&parser)) { free(doc); return NULL; }
    yaml_parser_set_input_string(&parser, data, len);
    if (!yaml_parser_load(&parser, doc)) {
        info[0] = parser.problem_mark.line + 1;
        info[1] = parser.problem_mark.column + 1;
        free(doc);
        doc = NULL;
    } else if (yaml_document_get_root_node(doc)) {
        yaml_document_t extra;
        if (!yaml_parser_load(&parser, &extra)) {
            info[0] = parser.problem_mark.line + 1;
            info[1] = parser.problem_mark.column + 1;
        } else {
            info[2] = yaml_document_get_root_node(&extra) != NULL;
            forget_document(&extra);
        }
    }
    yaml_parser_delete(&parser);
    if (doc && yaml_document_get_root_node(doc) && !keep_tagged_strings(doc, data, len)) {
        forget_document(doc);
        free(doc);
        doc = NULL;
    }
    return doc;
}

/* Only node numbers and sizes leave libyaml during traversal. Mapping entries
 * are indexed as alternating key/value children. Parent zero selects the root. */
typedef struct {
    int32_t id, kind;
    uint64_t children;
} YamlNode;

int32_t vaultly_yaml_node(yaml_document_t *doc, int32_t parent, uint64_t index, YamlNode *result) {
    if (!doc || !result) return 0;
    int id = 1;
    if (parent) {
        yaml_node_t *p = yaml_document_get_node(doc, parent);
        if (!p) return 0;
        if (p->type == YAML_MAPPING_NODE) {
            if (index / 2 >= (uint64_t)(p->data.mapping.pairs.top - p->data.mapping.pairs.start)) return 0;
            yaml_node_pair_t pair = p->data.mapping.pairs.start[index / 2];
            id = index % 2 ? pair.value : pair.key;
        } else if (p->type == YAML_SEQUENCE_NODE) {
            if (index >= (uint64_t)(p->data.sequence.items.top - p->data.sequence.items.start)) return 0;
            id = p->data.sequence.items.start[index];
        } else return 0;
    }
    yaml_node_t *node = yaml_document_get_node(doc, id);
    if (!node) return 0;
    *result = (YamlNode){.id = id};
    switch (node->type) {
    case YAML_SCALAR_NODE:
        result->kind = node->data.scalar.style == YAML_PLAIN_SCALAR_STYLE ? 1 : 2;
        break;
    case YAML_SEQUENCE_NODE:
        result->kind = 3;
        result->children = (uint64_t)(node->data.sequence.items.top - node->data.sequence.items.start);
        break;
    case YAML_MAPPING_NODE:
        result->kind = 4;
        result->children = (uint64_t)(node->data.mapping.pairs.top - node->data.mapping.pairs.start) * 2;
        break;
    default: return 0;
    }
    return 1;
}

int64_t vaultly_yaml_scalar(yaml_document_t *doc, int32_t id, unsigned char *out, size_t cap) {
    if (!doc || !out) return -1;
    yaml_node_t *node = yaml_document_get_node(doc, id);
    if (!node || node->type != YAML_SCALAR_NODE || node->data.scalar.length > cap) return -1;
    memcpy(out, node->data.scalar.value, node->data.scalar.length);
    return (int64_t)node->data.scalar.length;
}

/* A negative number closes the corresponding collection. No recursive C
 * calls or pointers into Blood buffers survive this call. */
static int emit_node(yaml_document_t *doc, yaml_emitter_t *emitter, int32_t id, int quote) {
    if (id == 0 || id == INT32_MIN) return 0;
    yaml_node_t *node = yaml_document_get_node(doc, id < 0 ? -id : id);
    if (!node) return 0;
    yaml_event_t ev;
    int ok;
    switch (node->type) {
    case YAML_SCALAR_NODE:
        if (id < 0 || node->data.scalar.length > INT_MAX) return 0;
        ok = yaml_scalar_event_initialize(&ev, NULL, NULL, node->data.scalar.value,
                                          (int)node->data.scalar.length, !quote, 1,
                                          quote ? YAML_SINGLE_QUOTED_SCALAR_STYLE : YAML_ANY_SCALAR_STYLE);
        break;
    case YAML_SEQUENCE_NODE:
        ok = id < 0 ? yaml_sequence_end_event_initialize(&ev)
                    : yaml_sequence_start_event_initialize(&ev, NULL, NULL, 1, YAML_BLOCK_SEQUENCE_STYLE);
        break;
    case YAML_MAPPING_NODE:
        ok = id < 0 ? yaml_mapping_end_event_initialize(&ev)
                    : yaml_mapping_start_event_initialize(&ev, NULL, NULL, 1, YAML_BLOCK_MAPPING_STYLE);
        break;
    default: return 0;
    }
    return ok && yaml_emitter_emit(emitter, &ev);
}

int64_t vaultly_yaml_emit(yaml_document_t *doc, const int32_t *events, size_t count,
                          unsigned char *out, size_t cap) {
    if (!doc || !out || !events || !count) return -1;
    yaml_event_t event;
    yaml_emitter_t emitter;
    size_t n = 0;
    if (!yaml_emitter_initialize(&emitter)) return -1;
    yaml_emitter_set_output_string(&emitter, out, cap, &n);
    yaml_emitter_set_unicode(&emitter, 1);
    int ok = yaml_stream_start_event_initialize(&event, YAML_UTF8_ENCODING) &&
             yaml_emitter_emit(&emitter, &event) &&
             yaml_document_start_event_initialize(&event, NULL, NULL, NULL, 1) &&
             yaml_emitter_emit(&emitter, &event);
    /* INT32_MIN asks for quotes around the scalar that follows it. */
    for (size_t i = 0; ok && i < count; ++i) {
        int quote = events[i] == INT32_MIN;
        if (quote && ++i == count) ok = 0;
        else ok = emit_node(doc, &emitter, events[i], quote);
    }
    ok = ok && yaml_document_end_event_initialize(&event, 1) &&
         yaml_emitter_emit(&emitter, &event) &&
         yaml_stream_end_event_initialize(&event) &&
         yaml_emitter_emit(&emitter, &event);
    yaml_emitter_delete(&emitter);
    return ok ? (int64_t)n : -1;
}
