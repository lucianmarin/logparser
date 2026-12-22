// Logparser — C11 implementation
//
// Command line parser for Combined and Common log formats (Nginx default).
// Standalone ISO C11 with no external dependencies beyond libc and the system
// zlib loaded dynamically via dlopen.
//
// Build & CLI usage:
//   cc -std=c11 -O2 logparser.c -o logparser
//   ./logparser logs/*.log.gz
//   ./logparser logs/moss.log.gz --hide 1 --skip "subreply.com" --html out.html

#include <ctype.h>
#include <dlfcn.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

// -------------------------------------------------------------------------
// Dynamic zlib Interface (works with `pura --compile` without `-lz`)
// -------------------------------------------------------------------------

typedef void* (*GzOpenFn)(const char*, const char*);
typedef int32_t (*GzBufferFn)(void*, uint32_t);
typedef int32_t (*GzReadFn)(void*, void*, uint32_t);
typedef int32_t (*GzWriteFn)(void*, const char*, uint32_t);
typedef int32_t (*GzCloseFn)(void*);

struct ZlibApi {
    void* handle;
    GzOpenFn open;
    GzBufferFn buffer;
    GzReadFn read;
    GzWriteFn write;
    GzCloseFn close;
};
static bool zlib_load(struct ZlibApi* z) {
    const char* libs[3] = {"libz.1.dylib", "libz.so.1", "libz.so"};
    z->handle = NULL;
    for (int32_t i = 0; i < 3; i++) {
        z->handle = dlopen(libs[i], RTLD_LAZY);
        if (z->handle != NULL) {
            break;
        }
    }
    if (z->handle == NULL) {
        fprintf(stderr, "logparser error: could not load zlib (%s)\n", dlerror());
        return false;
    }
    z->open = (GzOpenFn)dlsym(z->handle, "gzopen");
    z->buffer = (GzBufferFn)dlsym(z->handle, "gzbuffer");
    z->read = (GzReadFn)dlsym(z->handle, "gzread");
    z->write = (GzWriteFn)dlsym(z->handle, "gzwrite");
    z->close = (GzCloseFn)dlsym(z->handle, "gzclose");
    if (z->open == NULL || z->read == NULL || z->write == NULL || z->close == NULL) {
        fprintf(stderr, "logparser error: missing zlib symbols\n");
        return false;
    }
    return true;
}

// -------------------------------------------------------------------------
// Arena Allocator & Growable Byte Buffer
// -------------------------------------------------------------------------

struct ArenaBlock {
    struct ArenaBlock* next;
    size_t cap;
    size_t used;
    uint8_t data[];
};
struct Arena {
    struct ArenaBlock* head;
    size_t block_size;
};
static void arena_init(struct Arena* a, size_t block_size) {
    a->head = NULL;
    a->block_size = block_size;
}
static void arena_free(struct Arena* a) {
    struct ArenaBlock* blk = a->head;
    while (blk != NULL) {
        struct ArenaBlock* nxt = blk->next;
        free(blk);
        blk = nxt;
    }
    a->head = NULL;
}
static inline void* arena_alloc(struct Arena* a, size_t size) {
    size_t aligned = (size + 7) & ~(size_t)7;
    if (aligned == 0) {
        aligned = 8;
    }
    struct ArenaBlock* blk = a->head;
    if (blk == NULL || blk->cap - blk->used < aligned) {
        size_t cap = a->block_size;
        if (aligned > cap) {
            cap = aligned;
        }
        blk = (struct ArenaBlock*)malloc(sizeof(struct ArenaBlock) + cap);
        if (blk == NULL) {
            fprintf(stderr, "logparser error: out of memory\n");
            exit(1);
        }
        blk->cap = cap;
        blk->used = 0;
        blk->next = a->head;
        a->head = blk;
    }
    void* p = blk->data + blk->used;
    blk->used += aligned;
    return p;
}
static char* arena_strdup(struct Arena* a, const char* s, size_t n) {
    char* p = (char*)arena_alloc(a, n + 1);
    if (n > 0) {
        memcpy(p, s, n);
    }
    p[n] = '\0';
    return p;
}
struct ByteBuf {
    char* data;
    size_t len;
    size_t cap;
};
static void buf_init(struct ByteBuf* b, size_t cap) {
    if (cap < 256) {
        cap = 256;
    }
    b->data = (char*)malloc(cap);
    b->len = 0;
    b->cap = cap;
    b->data[0] = '\0';
}
static void buf_free(struct ByteBuf* b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}
static inline void buf_reserve(struct ByteBuf* b, size_t extra) {
    if (b->len + extra + 1 <= b->cap) {
        return;
    }
    size_t ncap = b->cap * 2;
    while (ncap < b->len + extra + 1) {
        ncap *= 2;
    }
    b->data = (char*)realloc(b->data, ncap);
    b->cap = ncap;
}
static inline void buf_append(struct ByteBuf* b, const char* s, size_t n) {
    if (n == 0) {
        return;
    }
    buf_reserve(b, n);
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
}

// -------------------------------------------------------------------------
// Hashing, String Interning, and Category Unique-IP Sets
// -------------------------------------------------------------------------

static inline uint64_t hash_bytes(const char* s, size_t n) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < n; i++) {
        h ^= (uint64_t)(uint8_t)s[i];
        h *= 1099511628211ULL;
    }
    if (h == 0) {
        h = 1;
    }
    return h;
}
struct StrEntry {
    uint64_t hash;
    const char* s;
    uint32_t len;
};
struct StrInterner {
    uint32_t* buckets;
    size_t mask;
    struct StrEntry* entries;
    uint32_t count;
    uint32_t cap;
    struct Arena* arena;
};
static void intern_init(struct StrInterner* t, struct Arena* arena, size_t init_buckets) {
    t->arena = arena;
    t->mask = init_buckets - 1;
    t->buckets = (uint32_t*)calloc(init_buckets, sizeof(uint32_t));
    t->cap = 1024;
    t->count = 0;
    t->entries = (struct StrEntry*)malloc((size_t)t->cap * sizeof(struct StrEntry));
}
static void intern_free(struct StrInterner* t) {
    free(t->buckets);
    free(t->entries);
}
static void intern_rehash(struct StrInterner* t) {
    size_t new_n = (t->mask + 1) * 2;
    uint32_t* nb = (uint32_t*)calloc(new_n, sizeof(uint32_t));
    size_t nmask = new_n - 1;
    for (uint32_t idx = 0; idx < t->count; idx++) {
        size_t slot = (size_t)t->entries[idx].hash & nmask;
        while (nb[slot] != 0) {
            slot = (slot + 1) & nmask;
        }
        nb[slot] = idx + 1;
    }
    free(t->buckets);
    t->buckets = nb;
    t->mask = nmask;
}
static inline uint32_t intern_str(struct StrInterner* t, const char* s, uint32_t n) {
    uint64_t h = hash_bytes(s, (size_t)n);
    size_t slot = (size_t)h & t->mask;
    while (t->buckets[slot] != 0) {
        uint32_t idx = t->buckets[slot] - 1;
        if (t->entries[idx].hash == h && t->entries[idx].len == n && (n == 0 || memcmp(t->entries[idx].s, s, (size_t)n) == 0)) {
            return idx;
        }
        slot = (slot + 1) & t->mask;
    }
    if ((size_t)(t->count + 1) * 10 >= (t->mask + 1) * 7) {
        intern_rehash(t);
        slot = (size_t)h & t->mask;
        while (t->buckets[slot] != 0) {
            slot = (slot + 1) & t->mask;
        }
    }
    if (t->count == t->cap) {
        t->cap *= 2;
        t->entries = (struct StrEntry*)realloc(t->entries, (size_t)t->cap * sizeof(struct StrEntry));
    }
    uint32_t id = t->count;
    t->count += 1;
    t->entries[id].hash = h;
    t->entries[id].s = arena_strdup(t->arena, s, (size_t)n);
    t->entries[id].len = n;
    t->buckets[slot] = id + 1;
    return id;
}
struct U64Set {
    uint64_t* keys;
    size_t mask;
    size_t count;
};
static void u64set_init(struct U64Set* s, size_t init_cap) {
    s->mask = init_cap - 1;
    s->keys = (uint64_t*)calloc(init_cap, sizeof(uint64_t));
    s->count = 0;
}
static void u64set_free(struct U64Set* s) {
    free(s->keys);
}
static inline uint64_t mix64(uint64_t k) {
    k ^= k >> 33;
    k *= 0xff51afd7ed558ccdULL;
    k ^= k >> 33;
    k *= 0xc4ceb9fe1a85ec53ULL;
    k ^= k >> 33;
    return k;
}
static void u64set_rehash(struct U64Set* s) {
    size_t new_n = (s->mask + 1) * 2;
    uint64_t* nk = (uint64_t*)calloc(new_n, sizeof(uint64_t));
    size_t nmask = new_n - 1;
    size_t old_n = s->mask + 1;
    for (size_t i = 0; i < old_n; i++) {
        uint64_t k = s->keys[i];
        if (k != 0) {
            size_t slot = (size_t)mix64(k) & nmask;
            while (nk[slot] != 0) {
                slot = (slot + 1) & nmask;
            }
            nk[slot] = k;
        }
    }
    free(s->keys);
    s->keys = nk;
    s->mask = nmask;
}
static inline bool u64set_insert(struct U64Set* s, uint64_t raw_key) {
    uint64_t k = raw_key + 1;
    if ((s->count + 1) * 10 >= (s->mask + 1) * 7) {
        u64set_rehash(s);
    }
    size_t slot = (size_t)mix64(k) & s->mask;
    while (s->keys[slot] != 0) {
        if (s->keys[slot] == k) {
            return false;
        }
        slot = (slot + 1) & s->mask;
    }
    s->keys[slot] = k;
    s->count += 1;
    return true;
}
struct CatEntry {
    uint64_t hash;
    const char* key;
    uint32_t len;
    uint32_t count;
    uint32_t order;
};
struct CatMap {
    uint32_t* buckets;
    size_t mask;
    struct CatEntry* entries;
    uint32_t count;
    uint32_t cap;
    struct U64Set pairs;
    struct Arena* arena;
};
static void cat_init(struct CatMap* m, struct Arena* arena, size_t init_buckets, size_t init_pairs) {
    m->arena = arena;
    m->mask = init_buckets - 1;
    m->buckets = (uint32_t*)calloc(init_buckets, sizeof(uint32_t));
    m->cap = 256;
    m->count = 0;
    m->entries = (struct CatEntry*)malloc((size_t)m->cap * sizeof(struct CatEntry));
    u64set_init(&m->pairs, init_pairs);
}
static void cat_free(struct CatMap* m) {
    free(m->buckets);
    free(m->entries);
    u64set_free(&m->pairs);
}
static void cat_rehash(struct CatMap* m) {
    size_t new_n = (m->mask + 1) * 2;
    uint32_t* nb = (uint32_t*)calloc(new_n, sizeof(uint32_t));
    size_t nmask = new_n - 1;
    for (uint32_t idx = 0; idx < m->count; idx++) {
        size_t slot = (size_t)m->entries[idx].hash & nmask;
        while (nb[slot] != 0) {
            slot = (slot + 1) & nmask;
        }
        nb[slot] = idx + 1;
    }
    free(m->buckets);
    m->buckets = nb;
    m->mask = nmask;
}
static inline void cat_add(struct CatMap* m, const char* key, uint32_t klen, uint32_t ip_id) {
    uint64_t h = hash_bytes(key, (size_t)klen);
    size_t slot = (size_t)h & m->mask;
    uint32_t cat_id = 0;
    bool found = false;
    while (m->buckets[slot] != 0) {
        uint32_t idx = m->buckets[slot] - 1;
        if (m->entries[idx].hash == h && m->entries[idx].len == klen && (klen == 0 || memcmp(m->entries[idx].key, key, (size_t)klen) == 0)) {
            cat_id = idx;
            found = true;
            break;
        }
        slot = (slot + 1) & m->mask;
    }
    if (!found) {
        if ((size_t)(m->count + 1) * 10 >= (m->mask + 1) * 7) {
            cat_rehash(m);
            slot = (size_t)h & m->mask;
            while (m->buckets[slot] != 0) {
                slot = (slot + 1) & m->mask;
            }
        }
        if (m->count == m->cap) {
            m->cap *= 2;
            m->entries = (struct CatEntry*)realloc(m->entries, (size_t)m->cap * sizeof(struct CatEntry));
        }
        cat_id = m->count;
        m->count += 1;
        m->entries[cat_id].hash = h;
        m->entries[cat_id].key = arena_strdup(m->arena, key, (size_t)klen);
        m->entries[cat_id].len = klen;
        m->entries[cat_id].count = 0;
        m->entries[cat_id].order = cat_id;
        m->buckets[slot] = cat_id + 1;
    }
    uint64_t pair = ((uint64_t)cat_id << 32) | (uint64_t)ip_id;
    if (u64set_insert(&m->pairs, pair)) {
        m->entries[cat_id].count += 1;
    }
}

// -------------------------------------------------------------------------
// Compact Pike VM Regex Engine for ua-parser Rules
// -------------------------------------------------------------------------

enum ReOp {
    OP_CHAR = 0,
    OP_ANY = 1,
    OP_CLASS = 2,
    OP_BOL = 3,
    OP_EOL = 4,
    OP_WB = 5,
    OP_SPLIT = 6,
    OP_JMP = 7,
    OP_SAVE = 8,
    OP_MATCH = 9,
};
struct ReInst {
    uint8_t op;
    uint8_t arg;
    int32_t x;
    int32_t y;
};
struct ReClass {
    uint64_t bits[4];
};
struct ReProg {
    struct ReInst* insts;
    int32_t n_inst;
    struct ReClass* classes;
    int32_t num_cc;
    bool icase;
    bool anchored;
};
struct ReBuilder {
    struct ReInst* insts;
    int32_t n_inst;
    int32_t cap_inst;
    struct ReClass* classes;
    int32_t num_cc;
    int32_t cap_cc;
    const char* pat;
    int32_t len;
    int32_t pos;
    bool icase;
    int32_t next_cap;
};
static int32_t rb_emit(struct ReBuilder* b, uint8_t op, uint8_t arg, int32_t x, int32_t y) {
    if (b->n_inst == b->cap_inst) {
        if (b->cap_inst == 0) {
            b->cap_inst = 256;
        } else {
            b->cap_inst *= 2;
        }
        b->insts = (struct ReInst*)realloc(b->insts, (size_t)b->cap_inst * sizeof(struct ReInst));
    }
    int32_t id = b->n_inst;
    b->n_inst += 1;
    b->insts[id].op = op;
    b->insts[id].arg = arg;
    b->insts[id].x = x;
    b->insts[id].y = y;
    return id;
}
static int32_t rb_add_class(struct ReBuilder* b, struct ReClass* cc) {
    if (b->num_cc == b->cap_cc) {
        if (b->cap_cc == 0) {
            b->cap_cc = 32;
        } else {
            b->cap_cc *= 2;
        }
        b->classes = (struct ReClass*)realloc(b->classes, (size_t)b->cap_cc * sizeof(struct ReClass));
    }
    int32_t id = b->num_cc;
    b->num_cc += 1;
    b->classes[id] = *cc;
    return id;
}
static inline void cc_set(struct ReClass* cc, uint8_t ch) {
    cc->bits[ch >> 6] |= ((uint64_t)1 << (ch & 63));
}
static inline bool cc_get(struct ReClass* cc, uint8_t ch) {
    return ((cc->bits[ch >> 6] >> (ch & 63)) & (uint64_t)1) != 0;
}
static void cc_add_builtin(struct ReClass* cc, char code) {
    if (code == 'd') {
        for (int32_t c = '0'; c < '9' + 1; c++) {
            cc_set(cc, (uint8_t)c);
        }
    } else if (code == 'w') {
        for (int32_t c = '0'; c < '9' + 1; c++) {
            cc_set(cc, (uint8_t)c);
        }
        for (int32_t c = 'A'; c < 'Z' + 1; c++) {
            cc_set(cc, (uint8_t)c);
        }
        for (int32_t c = 'a'; c < 'z' + 1; c++) {
            cc_set(cc, (uint8_t)c);
        }
        cc_set(cc, (uint8_t)'_');
    } else if (code == 's') {
        cc_set(cc, (uint8_t)(' '));
        cc_set(cc, (uint8_t)'\t');
        cc_set(cc, (uint8_t)'\n');
        cc_set(cc, (uint8_t)'\r');
        cc_set(cc, (uint8_t)'\f');
        cc_set(cc, (uint8_t)'\v');
    } else if (code == 'S') {
        for (int32_t c = 0; c < 256; c++) {
            if (c != ' ' && c != '\t' && c != '\n' && c != '\r' && c != '\f' && c != '\v') {
                cc_set(cc, (uint8_t)c);
            }
        }
    }
}
static void rb_parse_alt(struct ReBuilder* b);

static void rb_parse_class(struct ReBuilder* b) {
    struct ReClass cc;
    memset(&cc, 0, sizeof(struct ReClass));
    bool neg = false;
    b->pos += 1;
    if (b->pos < b->len && b->pat[b->pos] == '^') {
        neg = true;
        b->pos += 1;
    }
    bool first = true;
    while (b->pos < b->len) {
        char ch = b->pat[b->pos];
        if (ch == ']' && !first) {
            b->pos += 1;
            break;
        }
        first = false;
        if (ch == '\\' && b->pos + 1 < b->len) {
            char esc = b->pat[b->pos + 1];
            b->pos += 2;
            if (esc == 'd' || esc == 'w' || esc == 's' || esc == 'S') {
                cc_add_builtin(&cc, esc);
                continue;
            }
            ch = esc;
        } else {
            b->pos += 1;
        }
        // Check for range `a-z`
        if (b->pos + 1 < b->len && b->pat[b->pos] == '-' && b->pat[b->pos + 1] != ']') {
            b->pos += 1;
            char hi = b->pat[b->pos];
            if (hi == '\\' && b->pos + 1 < b->len) {
                hi = b->pat[b->pos + 1];
                b->pos += 2;
            } else {
                b->pos += 1;
            }
            int32_t lo_u = (int32_t)(uint8_t)ch;
            int32_t hi_u = (int32_t)(uint8_t)hi;
            for (int32_t k = lo_u; k < hi_u + 1; k++) {
                cc_set(&cc, (uint8_t)k);
            }
        } else {
            cc_set(&cc, (uint8_t)ch);
        }
    }
    if (b->icase) {
        for (int32_t c = 'A'; c < 'Z' + 1; c++) {
            uint8_t lc = (uint8_t)(c + 32);
            if (cc_get(&cc, (uint8_t)c) || cc_get(&cc, lc)) {
                cc_set(&cc, (uint8_t)c);
                cc_set(&cc, lc);
            }
        }
    }
    if (neg) {
        for (int32_t w = 0; w < 4; w++) {
            cc.bits[w] = ~cc.bits[w];
        }
    }
    int32_t cid = rb_add_class(b, &cc);
    rb_emit(b, (uint8_t)OP_CLASS, 0, cid, 0);
}
static bool rb_parse_atom(struct ReBuilder* b) {
    if (b->pos >= b->len) {
        return false;
    }
    char c = b->pat[b->pos];
    if (c == '|' || c == ')') {
        return false;
    }
    if (c == '(') {
        b->pos += 1;
        bool capturing = true;
        if (b->pos + 1 < b->len && b->pat[b->pos] == '?' && b->pat[b->pos + 1] == ':') {
            capturing = false;
            b->pos += 2;
        }
        int32_t cap_id = 0;
        if (capturing) {
            b->next_cap += 1;
            cap_id = b->next_cap;
        }
        if (cap_id == 1) {
            rb_emit(b, (uint8_t)OP_SAVE, 0, 0, 0);
        }
        rb_parse_alt(b);
        if (b->pos < b->len && b->pat[b->pos] == ')') {
            b->pos += 1;
        }
        if (cap_id == 1) {
            rb_emit(b, (uint8_t)OP_SAVE, 1, 0, 0);
        }
        return true;
    }
    if (c == '[') {
        rb_parse_class(b);
        return true;
    }
    if (c == '^') {
        b->pos += 1;
        rb_emit(b, (uint8_t)OP_BOL, 0, 0, 0);
        return true;
    }
    if (c == '$') {
        b->pos += 1;
        rb_emit(b, (uint8_t)OP_EOL, 0, 0, 0);
        return true;
    }
    if (c == '.') {
        b->pos += 1;
        rb_emit(b, (uint8_t)OP_ANY, 0, 0, 0);
        return true;
    }
    if (c == '\\' && b->pos + 1 < b->len) {
        char esc = b->pat[b->pos + 1];
        b->pos += 2;
        if (esc == 'b') {
            rb_emit(b, (uint8_t)OP_WB, 0, 0, 0);
        } else if (esc == 'd' || esc == 'w' || esc == 's' || esc == 'S') {
            struct ReClass cc;
            memset(&cc, 0, sizeof(struct ReClass));
            cc_add_builtin(&cc, esc);
            int32_t cid = rb_add_class(b, &cc);
            rb_emit(b, (uint8_t)OP_CLASS, 0, cid, 0);
        } else {
            uint8_t ch_v = (uint8_t)esc;
            if (b->icase && ch_v >= 'A' && ch_v <= 'Z') {
                ch_v += 32;
            }
            rb_emit(b, (uint8_t)OP_CHAR, ch_v, 0, 0);
        }
        return true;
    }
    b->pos += 1;
    uint8_t ch_v = (uint8_t)c;
    if (b->icase && ch_v >= 'A' && ch_v <= 'Z') {
        ch_v += 32;
    }
    rb_emit(b, (uint8_t)OP_CHAR, ch_v, 0, 0);
    return true;
}
static bool rb_parse_quant(struct ReBuilder* b) {
    int32_t atom_pat_pos = b->pos;
    int32_t saved_cap = b->next_cap;
    int32_t start_pc = b->n_inst;
    if (!rb_parse_atom(b)) {
        return false;
    }
    if (b->pos >= b->len) {
        return true;
    }
    char q = b->pat[b->pos];
    if (q == '*' || q == '+' || q == '?') {
        b->pos += 1;
        bool nongreedy = false;
        if (b->pos < b->len && b->pat[b->pos] == '?') {
            nongreedy = true;
            b->pos += 1;
        }
        int32_t end_pc = b->n_inst;
        int32_t atom_len = end_pc - start_pc;
        if (q == '+') {
            int32_t sp_pc = rb_emit(b, (uint8_t)OP_SPLIT, 0, 0, 0);
            int32_t after_pc = b->n_inst;
            b->insts[sp_pc].x = (nongreedy ? after_pc : start_pc);
            b->insts[sp_pc].y = (nongreedy ? start_pc : after_pc);
        } else if (q == '?') {
            // Make room at start_pc for SPLIT
            rb_emit(b, (uint8_t)OP_JMP, 0, 0, 0);
            for (int32_t k = atom_len - 1; k > -1; k--) {
                b->insts[start_pc + 1 + k] = b->insts[start_pc + k];
                if (b->insts[start_pc + 1 + k].op == OP_SPLIT || b->insts[start_pc + 1 + k].op == OP_JMP) {
                    b->insts[start_pc + 1 + k].x += 1;
                    if (b->insts[start_pc + 1 + k].op == OP_SPLIT) {
                        b->insts[start_pc + 1 + k].y += 1;
                    }
                }
            }
            int32_t after_pc = b->n_inst;
            b->insts[start_pc].op = (uint8_t)OP_SPLIT;
            b->insts[start_pc].x = (nongreedy ? after_pc : (start_pc + 1));
            b->insts[start_pc].y = (nongreedy ? (start_pc + 1) : after_pc);
        } else {
            // `*` -> SPLIT + atom + JMP(SPLIT)
            rb_emit(b, (uint8_t)OP_JMP, 0, 0, 0);
            for (int32_t k = atom_len - 1; k > -1; k--) {
                b->insts[start_pc + 1 + k] = b->insts[start_pc + k];
                if (b->insts[start_pc + 1 + k].op == OP_SPLIT || b->insts[start_pc + 1 + k].op == OP_JMP) {
                    b->insts[start_pc + 1 + k].x += 1;
                    if (b->insts[start_pc + 1 + k].op == OP_SPLIT) {
                        b->insts[start_pc + 1 + k].y += 1;
                    }
                }
            }
            int32_t jmp_pc = rb_emit(b, (uint8_t)OP_JMP, 0, start_pc, 0);
            int32_t after_pc = jmp_pc + 1;
            b->insts[start_pc].op = (uint8_t)OP_SPLIT;
            b->insts[start_pc].x = (nongreedy ? after_pc : (start_pc + 1));
            b->insts[start_pc].y = (nongreedy ? (start_pc + 1) : after_pc);
        }
        return true;
    }
    if (q == '{') {
        int32_t p = b->pos + 1;
        if (p < b->len && b->pat[p] >= '0' && b->pat[p] <= '9') {
            int32_t min_r = 0;
            while (p < b->len && b->pat[p] >= '0' && b->pat[p] <= '9') {
                min_r = min_r * 10 + (b->pat[p] - '0');
                p += 1;
            }
            bool has_comma = false;
            int32_t max_r = min_r;
            if (p < b->len && b->pat[p] == ',') {
                has_comma = true;
                p += 1;
                if (p < b->len && b->pat[p] >= '0' && b->pat[p] <= '9') {
                    max_r = 0;
                    while (p < b->len && b->pat[p] >= '0' && b->pat[p] <= '9') {
                        max_r = max_r * 10 + (b->pat[p] - '0');
                        p += 1;
                    }
                } else {
                    max_r = -1;
                }
            }
            if (p < b->len && b->pat[p] == '}') {
                p += 1;
                bool nongreedy = false;
                if (p < b->len && b->pat[p] == '?') {
                    nongreedy = true;
                    p += 1;
                }
                // Roll back the first copy and emit exact repetitions
                b->n_inst = start_pc;
                b->next_cap = saved_cap;
                for (int32_t rep_i = 0; rep_i < min_r; rep_i++) {
                    b->pos = atom_pat_pos;
                    b->next_cap = saved_cap;
                    rb_parse_atom(b);
                }
                if (max_r == -1) {
                    // {min_r,}
                    int32_t loop_s = rb_emit(b, (uint8_t)OP_SPLIT, 0, 0, 0);
                    int32_t body_s = b->n_inst;
                    b->pos = atom_pat_pos;
                    b->next_cap = saved_cap;
                    rb_parse_atom(b);
                    rb_emit(b, (uint8_t)OP_JMP, 0, loop_s, 0);
                    int32_t after_l = b->n_inst;
                    b->insts[loop_s].x = (nongreedy ? after_l : body_s);
                    b->insts[loop_s].y = (nongreedy ? body_s : after_l);
                } else if (has_comma && max_r > min_r) {
                    int32_t opt_n = max_r - min_r;
                    for (int32_t opt_i = 0; opt_i < opt_n; opt_i++) {
                        int32_t sp_p = rb_emit(b, (uint8_t)OP_SPLIT, 0, 0, 0);
                        int32_t body_p = b->n_inst;
                        b->pos = atom_pat_pos;
                        b->next_cap = saved_cap;
                        rb_parse_atom(b);
                        int32_t after_p = b->n_inst;
                        b->insts[sp_p].x = (nongreedy ? after_p : body_p);
                        b->insts[sp_p].y = (nongreedy ? body_p : after_p);
                    }
                }
                b->pos = p;
                return true;
            }
        }
    }
    return true;
}
static void rb_parse_seq(struct ReBuilder* b) {
    while (rb_parse_quant(b)) {
    }
}
static void rb_parse_alt(struct ReBuilder* b) {
    int32_t start_pc = b->n_inst;
    rb_parse_seq(b);
    if (b->pos >= b->len || b->pat[b->pos] != '|') {
        return;
    }
    // Collect branch start/end JMP fixups
    int32_t jmp_fixups[512];
    int32_t n_fix = 0;
    while (b->pos < b->len && b->pat[b->pos] == '|') {
        b->pos += 1;
        // Insert SPLIT before start_pc
        int32_t branch_len = b->n_inst - start_pc;
        rb_emit(b, (uint8_t)OP_JMP, 0, 0, 0);
        for (int32_t k = branch_len - 1; k > -1; k--) {
            b->insts[start_pc + 1 + k] = b->insts[start_pc + k];
            if (b->insts[start_pc + 1 + k].op == OP_SPLIT || b->insts[start_pc + 1 + k].op == OP_JMP) {
                b->insts[start_pc + 1 + k].x += 1;
                if (b->insts[start_pc + 1 + k].op == OP_SPLIT) {
                    b->insts[start_pc + 1 + k].y += 1;
                }
            }
        }
        for (int32_t f_i = 0; f_i < n_fix; f_i++) {
            jmp_fixups[f_i] += 1;
        }
        int32_t jmp_pc = rb_emit(b, (uint8_t)OP_JMP, 0, 0, 0);
        if (n_fix < 512) {
            jmp_fixups[n_fix] = jmp_pc;
            n_fix += 1;
        }
        b->insts[start_pc].op = (uint8_t)OP_SPLIT;
        b->insts[start_pc].x = start_pc + 1;
        b->insts[start_pc].y = b->n_inst;
        rb_parse_seq(b);
    }
    int32_t after_pc = b->n_inst;
    for (int32_t f_i = 0; f_i < n_fix; f_i++) {
        b->insts[jmp_fixups[f_i]].x = after_pc;
    }
}
static struct ReProg* compile_regex(struct Arena* arena, const char* pat, bool icase) {
    struct ReBuilder b;
    memset(&b, 0, sizeof(struct ReBuilder));
    b.pat = pat;
    b.len = (int32_t)strlen(pat);
    b.icase = icase;
    rb_parse_alt(&b);
    rb_emit(&b, (uint8_t)OP_MATCH, 0, 0, 0);

    struct ReProg* prog = (struct ReProg*)arena_alloc(arena, sizeof(struct ReProg));
    prog->n_inst = b.n_inst;
    prog->insts = (struct ReInst*)arena_alloc(arena, (size_t)b.n_inst * sizeof(struct ReInst));
    memcpy(prog->insts, b.insts, (size_t)b.n_inst * sizeof(struct ReInst));
    prog->num_cc = b.num_cc;
    if (b.num_cc > 0) {
        prog->classes = (struct ReClass*)arena_alloc(arena, (size_t)b.num_cc * sizeof(struct ReClass));
        memcpy(prog->classes, b.classes, (size_t)b.num_cc * sizeof(struct ReClass));
    } else {
        prog->classes = NULL;
    }
    prog->icase = icase;
    // Check if top-level anchored with ^ and no top-level |
    bool anchored = false;
    if (b.len > 0 && pat[0] == '^') {
        anchored = true;
        int32_t depth = 0;
        bool in_cc = false;
        for (int32_t i = 0; i < b.len; i++) {
            char ch = pat[i];
            if (ch == '\\') {
                continue;
            }
            if (ch == '[' && !in_cc) {
                in_cc = true;
            } else if (ch == ']' && in_cc) {
                in_cc = false;
            } else if (!in_cc) {
                if (ch == '(') {
                    depth += 1;
                } else if (ch == ')' && depth > 0) {
                    depth -= 1;
                } else if (ch == '|' && depth == 0) {
                    anchored = false;
                    break;
                }
            }
        }
    }
    prog->anchored = anchored;
    free(b.insts);
    free(b.classes);
    return prog;
}
struct VmThread {
    int32_t pc;
    int32_t s1;
    int32_t e1;
};
struct VmScratch {
    struct VmThread* curr;
    struct VmThread* next;
    uint32_t* gen;
    uint32_t cur_gen;
    int32_t cap;
};
static struct VmScratch g_vm;

static void vm_ensure(int32_t n_inst) {
    if (n_inst <= g_vm.cap) {
        return;
    }
    int32_t ncap = (g_vm.cap == 0 ? 1024 : g_vm.cap * 2);
    while (ncap < n_inst) {
        ncap *= 2;
    }
    g_vm.curr = (struct VmThread*)realloc(g_vm.curr, (size_t)ncap * sizeof(struct VmThread));
    g_vm.next = (struct VmThread*)realloc(g_vm.next, (size_t)ncap * sizeof(struct VmThread));
    g_vm.gen = (uint32_t*)realloc(g_vm.gen, (size_t)ncap * sizeof(uint32_t));
    memset(g_vm.gen, 0, (size_t)ncap * sizeof(uint32_t));
    g_vm.cap = ncap;
}
static inline bool is_word_ch(uint8_t c) {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
}
static inline bool is_word_boundary(const char* s, int32_t len, int32_t pos) {
    bool left = (pos <= 0 ? false : is_word_ch((uint8_t)s[pos - 1]));
    bool right = (pos >= len ? false : is_word_ch((uint8_t)s[pos]));
    return left != right;
}
static void vm_add_thread(struct ReProg* prog, struct VmThread* list, int32_t* n_list, const char* s, int32_t len, int32_t pos, int32_t pc, int32_t s1, int32_t e1, bool* matched, int32_t* best_s1, int32_t* best_e1) {
    if (g_vm.gen[pc] == g_vm.cur_gen) {
        return;
    }
    g_vm.gen[pc] = g_vm.cur_gen;
    struct ReInst inst = prog->insts[pc];
    if (inst.op == OP_SPLIT) {
        vm_add_thread(prog, list, n_list, s, len, pos, inst.x, s1, e1, matched, best_s1, best_e1);
        if (!*matched) {
            vm_add_thread(prog, list, n_list, s, len, pos, inst.y, s1, e1, matched, best_s1, best_e1);
        }
        return;
    }
    if (inst.op == OP_JMP) {
        vm_add_thread(prog, list, n_list, s, len, pos, inst.x, s1, e1, matched, best_s1, best_e1);
        return;
    }
    if (inst.op == OP_SAVE) {
        if (inst.arg == 0) {
            vm_add_thread(prog, list, n_list, s, len, pos, pc + 1, pos, e1, matched, best_s1, best_e1);
        } else {
            vm_add_thread(prog, list, n_list, s, len, pos, pc + 1, s1, pos, matched, best_s1, best_e1);
        }
        return;
    }
    if (inst.op == OP_BOL) {
        if (pos == 0) {
            vm_add_thread(prog, list, n_list, s, len, pos, pc + 1, s1, e1, matched, best_s1, best_e1);
        }
        return;
    }
    if (inst.op == OP_EOL) {
        if (pos == len) {
            vm_add_thread(prog, list, n_list, s, len, pos, pc + 1, s1, e1, matched, best_s1, best_e1);
        }
        return;
    }
    if (inst.op == OP_WB) {
        if (is_word_boundary(s, len, pos)) {
            vm_add_thread(prog, list, n_list, s, len, pos, pc + 1, s1, e1, matched, best_s1, best_e1);
        }
        return;
    }
    if (inst.op == OP_MATCH) {
        *matched = true;
        *best_s1 = s1;
        *best_e1 = e1;
        return;
    }
    int32_t idx = *n_list;
    *n_list = idx + 1;
    list[idx].pc = pc;
    list[idx].s1 = s1;
    list[idx].e1 = e1;
}
static bool vm_exec(struct ReProg* prog, const char* s, int32_t len, int32_t* out_s1, int32_t* out_e1) {
    vm_ensure(prog->n_inst);
    int32_t n_curr = 0;
    int32_t n_next = 0;
    bool matched = false;
    int32_t best_s1 = -1;
    int32_t best_e1 = -1;

    g_vm.cur_gen += 1;
    if (g_vm.cur_gen == 0) {
        memset(g_vm.gen, 0, (size_t)g_vm.cap * sizeof(uint32_t));
        g_vm.cur_gen = 1;
    }
    vm_add_thread(prog, g_vm.curr, &n_curr, s, len, 0, 0, -1, -1, &matched, &best_s1, &best_e1);

    for (int32_t pos = 0; pos < len; pos++) {
        if (n_curr == 0) {
            if (prog->anchored) {
                break;
            }
        }
        uint8_t ch = (uint8_t)s[pos];
        uint8_t ch_low = ((prog->icase && ch >= 'A' && ch <= 'Z') ? (ch + 32) : ch);
        n_next = 0;
        g_vm.cur_gen += 1;
        if (g_vm.cur_gen == 0) {
            memset(g_vm.gen, 0, (size_t)g_vm.cap * sizeof(uint32_t));
            g_vm.cur_gen = 1;
        }
        bool step_matched = false;
        for (int32_t ti = 0; ti < n_curr; ti++) {
            struct VmThread t = g_vm.curr[ti];
            struct ReInst inst = prog->insts[t.pc];
            bool ok = false;
            if (inst.op == OP_CHAR) {
                if (prog->icase) {
                    ok = (ch_low == inst.arg);
                } else {
                    ok = (ch == inst.arg);
                }
            } else if (inst.op == OP_ANY) {
                ok = (ch != '\n');
            } else if (inst.op == OP_CLASS) {
                ok = cc_get(&prog->classes[inst.x], ch);
            }
            if (ok) {
                vm_add_thread(prog, g_vm.next, &n_next, s, len, pos + 1, t.pc + 1, t.s1, t.e1, &step_matched, &best_s1, &best_e1);
                if (step_matched) {
                    matched = true;
                    break;
                }
            }
        }
        if (!matched && !prog->anchored) {
            vm_add_thread(prog, g_vm.next, &n_next, s, len, pos + 1, 0, -1, -1, &step_matched, &best_s1, &best_e1);
            if (step_matched) {
                matched = true;
            }
        }
        // Swap curr and next
        struct VmThread* tmp = g_vm.curr;
        g_vm.curr = g_vm.next;
        g_vm.next = tmp;
        n_curr = n_next;
        if (n_curr == 0 && matched) {
            break;
        }
    }
    *out_s1 = best_s1;
    *out_e1 = best_e1;
    return matched;
}

// -------------------------------------------------------------------------
// ua-parser Rules, Hint Prefilter, and Memoized User-Agent Classifier
// -------------------------------------------------------------------------

struct HintSlice {
    const char* ptr;
    int32_t len;
    uint16_t bg0;
    uint16_t bg1;
};
struct UaRule {
    const char* pattern;
    const char* rep;
    const char* hint;
    uint8_t hint_len;
    const char* any_hints;
    bool icase;
    struct ReProg* prog;
    struct HintSlice* slices;
    int32_t n_slices;
};
static struct UaRule UA_RULES[] = {
    {"(GeoEvent Server) (\\d+)(?:\\.(\\d+)(?:\\.(\\d+)|)|)", NULL, "geoevent server ", 16, NULL, false, NULL, NULL, 0},
    {"(ArcGIS Pro)(?: (\\d+)\\.(\\d+)\\.([^ ]+)|)", NULL, "arcgis pro", 10, NULL, false, NULL, NULL, 0},
    {"ArcGIS Client Using WinInet", "ArcMap", "arcgis client using wininet", 27, NULL, false, NULL, NULL, 0},
    {"(OperationsDashboard)-(?:Windows)-(\\d+)\\.(\\d+)\\.(\\d+)", "Operations Dashboard for ArcGIS", "operationsdashboard-windows-", 28, NULL, false, NULL, NULL, 0},
    {"(arcgisearth)/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", "ArcGIS Earth", "arcgisearth/", 12, NULL, false, NULL, NULL, 0},
    {"com.esri.(earth).phone/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", "ArcGIS Earth", "phone/", 6, NULL, false, NULL, NULL, 0},
    {"(arcgis-explorer)/(\\d+)\\.(\\d+)\\.(\\d+)", "Explorer for ArcGIS", "arcgis-explorer/", 16, NULL, false, NULL, NULL, 0},
    {"arcgis-(collector|aurora)/(\\d+)\\.(\\d+)\\.(\\d+)", "Collector for ArcGIS", "arcgis-", 7, NULL, false, NULL, NULL, 0},
    {"(arcgis-workforce)/(\\d+)\\.(\\d+)\\.(\\d+)", "Workforce for ArcGIS", "arcgis-workforce/", 17, NULL, false, NULL, NULL, 0},
    {"(Collector|Explorer|Workforce)-(?:Android|iOS)-(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", "$1 for ArcGIS", "", 0, "collector\nexplorer\nworkforce", false, NULL, NULL, 0},
    {"(Explorer|Collector)/(\\d+) CFNetwork", "$1 for ArcGIS", "", 0, "explorer\ncollector", false, NULL, NULL, 0},
    {"ArcGISRuntime-(Android|iOS|NET|Qt)/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", "ArcGIS Runtime SDK for $1", "arcgisruntime-", 14, NULL, false, NULL, NULL, 0},
    {"ArcGIS\\.?(iOS|Android|NET|Qt)(?:-|\\.)(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", "ArcGIS Runtime SDK for $1", "arcgis", 6, NULL, false, NULL, NULL, 0},
    {"ArcGIS\\.Runtime\\.(Qt)\\.(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", "ArcGIS Runtime SDK for $1", "arcgis.runtime.qt.", 18, NULL, false, NULL, NULL, 0},
    {"^(Luminary)[Stage]+/(\\d+) CFNetwork", NULL, "luminary", 8, NULL, false, NULL, NULL, 0},
    {"(ESPN)[%20| ]+Radio/(\\d+)\\.(\\d+)\\.(\\d+) CFNetwork", NULL, "radio/", 6, NULL, false, NULL, NULL, 0},
    {"(Antenna)/(\\d+) CFNetwork", "AntennaPod", "antenna/", 8, NULL, false, NULL, NULL, 0},
    {"(TopPodcasts)Pro/(\\d+) CFNetwork", NULL, "toppodcastspro/", 15, NULL, false, NULL, NULL, 0},
    {"(MusicDownloader)Lite/(\\d+)\\.(\\d+)\\.(\\d+) CFNetwork", NULL, "musicdownloaderlite/", 20, NULL, false, NULL, NULL, 0},
    {"^(.{0,200})-iPad\\/(\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)(?:\\.(\\d+)|) CFNetwork", NULL, "-ipad/", 6, NULL, false, NULL, NULL, 0},
    {"^(.{0,200})-iPhone/(\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)(?:\\.(\\d+)|) CFNetwork", NULL, "-iphone/", 8, NULL, false, NULL, NULL, 0},
    {"^(.{0,200})/(\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)(?:\\.(\\d+)|) CFNetwork", NULL, " cfnetwork", 10, NULL, false, NULL, NULL, 0},
    {"^(Luminary)/(\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)", NULL, "luminary/", 9, NULL, false, NULL, NULL, 0},
    {"(espn\\.go)", "ESPN", "espn.go", 7, NULL, false, NULL, NULL, 0},
    {"(espnradio\\.com)", "ESPN", "espnradio.com", 13, NULL, false, NULL, NULL, 0},
    {"ESPN APP$", "ESPN", "espn app", 8, NULL, false, NULL, NULL, 0},
    {"(audioboom\\.com)", "AudioBoom", "audioboom.com", 13, NULL, false, NULL, NULL, 0},
    {" (Rivo) RHYTHM", NULL, " rivo rhythm", 12, NULL, false, NULL, NULL, 0},
    {"(CFNetwork)(?:/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)|)", "CFNetwork", "cfnetwork", 9, NULL, false, NULL, NULL, 0},
    {"(Pingdom\\.com_bot_version_)(\\d+)\\.(\\d+)", "PingdomBot", "pingdom.com_bot_version_", 24, NULL, false, NULL, NULL, 0},
    {"(PingdomTMS)/(\\d+)\\.(\\d+)\\.(\\d+)", "PingdomBot", "pingdomtms/", 11, NULL, false, NULL, NULL, 0},
    {"(PingdomPageSpeed)/(\\d+)\\.(\\d+)", "PingdomBot", "pingdompagespeed/", 17, NULL, false, NULL, NULL, 0},
    {" (PTST)/(\\d+)(?:\\.(\\d+)|)$", "WebPageTest.org bot", " ptst/", 6, NULL, false, NULL, NULL, 0},
    {"X11; (Datanyze); Linux", NULL, "x11; datanyze; linux", 20, NULL, false, NULL, NULL, 0},
    {"(NewRelicPinger)/(\\d+)\\.(\\d+)", "NewRelicPingerBot", "newrelicpinger/", 15, NULL, false, NULL, NULL, 0},
    {"(RuxitSynthetic)/(\\d+)\\.(\\d+)", "Ruxit Synthetic", "ruxitsynthetic/", 15, NULL, false, NULL, NULL, 0},
    {"(Tableau)/(\\d+)\\.(\\d+)", "Tableau", "tableau/", 8, NULL, false, NULL, NULL, 0},
    {"AppleWebKit/\\d{1,10}\\.\\d{1,10}.{0,200} Safari.{0,200} (CreativeCloud)/(\\d+)\\.(\\d+).(\\d+)", "Adobe CreativeCloud", " creativecloud/", 15, NULL, false, NULL, NULL, 0},
    {"(Salesforce)(?:.)\\/(\\d+)\\.(\\d?)", NULL, "salesforce", 10, NULL, false, NULL, NULL, 0},
    {"(\\(StatusCake\\))", "StatusCakeBot", "(statuscake)", 12, NULL, false, NULL, NULL, 0},
    {"(facebookexternalhit)/(\\d+)\\.(\\d+)", "FacebookBot", "facebookexternalhit/", 20, NULL, false, NULL, NULL, 0},
    {"Google.{0,50}/\\+/web/snippet", "GooglePlusBot", "/+/web/snippet", 14, NULL, false, NULL, NULL, 0},
    {"via ggpht\\.com GoogleImageProxy", "GmailImageProxy", "via ggpht.com googleimageproxy", 30, NULL, false, NULL, NULL, 0},
    {"YahooMailProxy; https://help\\.yahoo\\.com/kb/yahoo-mail-proxy-SLN28749\\.html", "YahooMailProxy", "yahoomailproxy; https://help.yahoo.com/kb/yahoo-mail-proxy-sln28", 64, NULL, false, NULL, NULL, 0},
    {"(Twitterbot)/(\\d+)\\.(\\d+)", "Twitterbot", "twitterbot/", 11, NULL, false, NULL, NULL, 0},
    {"/((?:Ant-|)Nutch|[A-z]+[Bb]ot|[A-z]+[Ss]pider|Axtaris|fetchurl|Isara|ShopSalad|Tailsweep)[ \\-](\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)", NULL, "", 0, "nutch\nbot\nspider\naxtaris\nfetchurl\nisara\nshopsalad\ntailsweep", false, NULL, NULL, 0},
    {"\\b(008|Altresium|Argus|BaiduMobaider|BoardReader|DNSGroup|DataparkSearch|EDI|Goodzer|Grub|INGRID|Infohelfer|LinkedInBot|LOOQ|Nutch|OgScrper|Pandora|PathDefender|Peew|PostPost|Steeler|Twitterbot|VSE|WebCrunch|WebZIP|Y!J-BR[A-Z]|YahooSeeker|envolk|sproose|wminer)/(\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)", NULL, "", 0, "008\naltresium\nargus\nbaidumobaider\nboardreader\ndnsgroup\ndataparksearch\nedi\ngoodzer\ngrub\ningrid\ninfohelfer\nlinkedinbot\nlooq\nnutch\nogscrper\npandora\npathdefender\npeew\npostpost\nsteeler\ntwitterbot\nvse\nwebcrunch\nwebzip\ny!j-br\nyahooseeker\nenvolk\nsproose\nwminer", false, NULL, NULL, 0},
    {"(MSIE) (\\d+)\\.(\\d+)([a-z]\\d|[a-z]|);.{0,200} MSIECrawler", "MSIECrawler", " msiecrawler", 12, NULL, false, NULL, NULL, 0},
    {"(DAVdroid)/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", NULL, "davdroid/", 9, NULL, false, NULL, NULL, 0},
    {"(Google-HTTP-Java-Client|Apache-HttpClient|PostmanRuntime|Go-http-client|scalaj-http|http%20client|Python-urllib|HttpMonitor|TLSProber|WinHTTP|JNLP|okhttp|aihttp|reqwest|axios|unirest-(?:java|python|ruby|nodejs|php|net))(?:[ /](\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)|)", NULL, "", 0, "google-http-java-client\napache-httpclient\npostmanruntime\ngo-http-client\nscalaj-http\nhttp%20client\npython-urllib\nhttpmonitor\ntlsprober\nwinhttp\njnlp\nokhttp\naihttp\nreqwest\naxios\nunirest-", false, NULL, NULL, 0},
    {"(Pinterest(?:bot|))/(\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)[;\\s(]+\\+https://www.pinterest.com/bot.html", "Pinterestbot", "+https://www", 12, NULL, false, NULL, NULL, 0},
    {"(CSimpleSpider|Cityreview Robot|CrawlDaddy|CrawlFire|Finderbots|Index crawler|Job Roboter|KiwiStatus Spider|Lijit Crawler|QuerySeekerSpider|ScollSpider|Trends Crawler|USyd-NLP-Spider|SiteCat Webbot|BotName\\/\\$BotVersion|123metaspider-Bot|1470\\.net crawler|50\\.nu|8bo Crawler Bot|Aboundex|Accoona-[A-z]{1,30}-Agent|AdsBot-Google(?:-[a-z]{1,30}|)|altavista|AppEngine-Google|archive.{0,30}\\.org_bot|archiver|Ask Jeeves|[Bb]ai[Dd]u[Ss]pider(?:-[A-Za-z]{1,30})(?:-[A-Za-z]{1,30}|)|bingbot|BingPreview|blitzbot|BlogBridge|Bloglovin|BoardReader Blog Indexer|BoardReader Favicon Fetcher|boitho.com-dc|BotSeer|BUbiNG|\\b\\w{0,30}favicon\\w{0,30}\\b|\\bYeti(?:-[a-z]{1,30}|)|Catchpoint(?: bot|)|[Cc]harlotte|Checklinks|clumboot|Comodo HTTP\\(S\\) Crawler|Comodo-Webinspector-Crawler|ConveraCrawler|CRAWL-E|CrawlConvera|Daumoa(?:-feedfetcher|)|Feed Seeker Bot|Feedbin|findlinks|Flamingo_SearchEngine|FollowSite Bot|furlbot|Genieo|gigabot|GomezAgent|gonzo1|(?:[a-zA-Z]{1,30}-|)Googlebot(?:-[a-zA-Z]{1,30}|)|GoogleOther|Google SketchUp|grub-client|gsa-crawler|heritrix|HiddenMarket|holmes|HooWWWer|htdig|ia_archiver|ICC-Crawler|Icarus6j|ichiro(?:/mobile|)|IconSurf|IlTrovatore(?:-Setaccio|)|InfuzApp|Innovazion Crawler|InternetArchive|IP2[a-z]{1,30}Bot|jbot\\b|KaloogaBot|Kraken|Kurzor|larbin|LEIA|LesnikBot|Linguee Bot|LinkAider|LinkedInBot|Lite Bot|Llaut|lycos|Mail\\.RU_Bot|masscan|masidani_bot|Mediapartners-Google|Microsoft .{0,30} Bot|mogimogi|mozDex|MJ12bot|msnbot(?:-media {0,2}|)|msrbot|Mtps Feed Aggregation System|netresearch|Netvibes|NewsGator[^/]{0,30}|^NING|Nutch[^/]{0,30}|Nymesis|ObjectsSearch|OgScrper|Orbiter|OOZBOT|PagePeeker|PagesInventory|PaxleFramework|Peeplo Screenshot Bot|PHPCrawl|PlantyNet_WebRobot|Pompos|Qwantify|Read%20Later|Reaper|RedCarpet|Retreiver|Riddler|Rival IQ|scooter|Scrapy|Scrubby|searchsight|seekbot|semanticdiscovery|SemrushBot|Simpy|SimplePie|SEOstats|SimpleRSS|SiteCon|Slackbot-LinkExpanding|Slack-ImgProxy|Slurp|snappy|Speedy Spider|Squrl Java|Stringer|TheUsefulbot|ThumbShotsBot|Thumbshots\\.ru|Tiny Tiny RSS|Twitterbot|WhatsApp|URL2PNG|Vagabondo|VoilaBot|^vortex|Votay bot|^voyager|WASALive.Bot|Web-sniffer|WebThumb|WeSEE:[A-z]{1,30}|WhatWeb|WIRE|WordPress|Wotbox|www\\.almaden\\.ibm\\.com|Xenu(?:.s|) Link Sleuth|Xerka [A-z]{1,30}Bot|yacy(?:bot|)|YahooSeeker|Yahoo! Slurp|Yandex\\w{1,30}|YodaoBot(?:-[A-z]{1,30}|)|YottaaMonitor|Yowedo|^Zao|^Zao-Crawler|ZeBot_www\\.ze\\.bz|ZooShot|ZyBorg|ArcGIS Hub Indexer|GPTBot|Google-InspectionTool)(?:[ /]v?(\\d+)(?:\\.(\\d+)(?:\\.(\\d+)|)|)|)", NULL, "", 0, "csimplespider\ncityreview robot\ncrawldaddy\ncrawlfire\nfinderbots\nindex crawler\njob roboter\nkiwistatus spider\nlijit crawler\nqueryseekerspider\nscollspider\ntrends crawler\nusyd-nlp-spider\nsitecat webbot\nbotname/$botversion\n123metaspider-bot\n1470.net crawler\n50.nu\n8bo crawler bot\naboundex\naccoona-\nadsbot-google\naltavista\nappengine-google\n.org_bot\narchiver\nask jeeves\nbaiduspider\nbingbot\nbingpreview\nblitzbot\nblogbridge\nbloglovin\nboardreader blog indexer\nboardreader favicon fetcher\nboitho\nbotseer\nbubing\nfavicon\nyeti\ncatchpoint\ncharlotte\nchecklinks\nclumboot\ncomodo http(s) crawler\ncomodo-webinspector-crawler\nconveracrawler\ncrawl-e\ncrawlconvera\ndaumoa\nfeed seeker bot\nfeedbin\nfindlinks\nflamingo_searchengine\nfollowsite bot\nfurlbot\ngenieo\ngigabot\ngomezagent\ngonzo1\ngooglebot\ngoogleother\ngoogle sketchup\ngrub-client\ngsa-crawler\nheritrix\nhiddenmarket\nholmes\nhoowwwer\nhtdig\nia_archiver\nicc-crawler\nicarus6j\nichiro\niconsurf\niltrovatore\ninfuzapp\ninnovazion crawler\ninternetarchive\nip2\njbot\nkaloogabot\nkraken\nkurzor\nlarbin\nleia\nlesnikbot\nlinguee bot\nlinkaider\nlinkedinbot\nlite bot\nllaut\nlycos\nmail.ru_bot\nmasscan\nmasidani_bot\nmediapartners-google\nmicrosoft \nmogimogi\nmozdex\nmj12bot\nmsnbot\nmsrbot\nmtps feed aggregation system\nnetresearch\nnetvibes\nnewsgator\nning\nnutch\nnymesis\nobjectssearch\nogscrper\norbiter\noozbot\npagepeeker\npagesinventory\npaxleframework\npeeplo screenshot bot\nphpcrawl\nplantynet_webrobot\npompos\nqwantify\nread%20later\nreaper\nredcarpet\nretreiver\nriddler\nrival iq\nscooter\nscrapy\nscrubby\nsearchsight\nseekbot\nsemanticdiscovery\nsemrushbot\nsimpy\nsimplepie\nseostats\nsimplerss\nsitecon\nslackbot-linkexpanding\nslack-imgproxy\nslurp\nsnappy\nspeedy spider\nsqurl java\nstringer\ntheusefulbot\nthumbshotsbot\nthumbshots.ru\ntiny tiny rss\ntwitterbot\nwhatsapp\nurl2png\nvagabondo\nvoilabot\nvortex\nvotay bot\nvoyager\nwasalive\nweb-sniffer\nwebthumb\nwesee:\nwhatweb\nwire\nwordpress\nwotbox\nwww.almaden.ibm.com\n link sleuth\nxerka \nyacy\nyahooseeker\nyahoo! slurp\nyandex\nyodaobot\nyottaamonitor\nyowedo\nzao\nzao-crawler\nzebot_www.ze.bz\nzooshot\nzyborg\narcgis hub indexer\ngptbot\ngoogle-inspectiontool", false, NULL, NULL, 0},
    {"\\b(Boto3?|JetS3t|aws-(?:cli|sdk-(?:cpp|go|go-v\\d|java|nodejs|ruby2?|dotnet-(?:\\d{1,2}|core)))|s3fs)/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", NULL, "", 0, "boto\njets3t\naws-\ns3fs", false, NULL, NULL, 0},
    {"(FME)\\/(\\d+\\.\\d+)\\.(\\d+)\\.(\\d+)", NULL, "fme/", 4, NULL, false, NULL, NULL, 0},
    {"(QGIS)\\/(\\d)\\.?0?(\\d{1,2})\\.?0?(\\d{1,2})", NULL, "qgis/", 5, NULL, false, NULL, NULL, 0},
    {"(JOSM)/(\\d+)\\.(\\d+)", NULL, "josm/", 5, NULL, false, NULL, NULL, 0},
    {"(Tygron Platform) \\((\\d+)\\.(\\d+)\\.(\\d+(?:\\.\\d+| RC \\d+\\.\\d+))", NULL, "tygron platform (", 17, NULL, false, NULL, NULL, 0},
    {"\\[(FBAN/MessengerForiOS|FB_IAB/MESSENGER);FBAV/(\\d+)(?:\\.(\\d+)(?:\\.(\\d+)(?:\\.(\\d+)|)|)|)", "Facebook Messenger", "", 0, "fban/messengerforios\nfb_iab/messenger", false, NULL, NULL, 0},
    {"\\[FB.{0,300};(FBAV)/(\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)", "Facebook", ";fbav/", 6, NULL, false, NULL, NULL, 0},
    {"\\[FB.{0,300};", "Facebook", "[fb", 3, NULL, false, NULL, NULL, 0},
    {"(RecipeRadar)/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", NULL, "reciperadar/", 12, NULL, false, NULL, NULL, 0},
    {"^.{0,200}?(?:\\/[A-Za-z0-9\\.]{0,50}|) {0,2}([A-Za-z0-9 \\-_\\!\\[\\]:]{0,50}(?:[Aa]rchiver|[Ii]ndexer|[Ss]craper|[Bb]ot|[Ss]pider|[Cc]rawl[a-z]{0,50}))[/ ](\\d+)(?:\\.(\\d+)(?:\\.(\\d+)|)|)", NULL, "", 0, "archiver\nindexer\nscraper\nbot\nspider\ncrawl", false, NULL, NULL, 0},
    {"^.{0,200}?((?:[A-Za-z][A-Za-z0-9 -]{0,50}|)[^C][^Uu][Bb]ot)\\b(?:(?:[ /]| v)(\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)|)", NULL, "bot", 3, NULL, false, NULL, NULL, 0},
    {"^.{0,200}?((?:[A-z0-9]{1,50}|[A-z\\-]{1,50} ?|)(?: the |)(?:[Ss][Pp][Ii][Dd][Ee][Rr]|[Ss]crape|[Cc][Rr][Aa][Ww][Ll])[A-z0-9]{0,50})(?:(?:[ /]| v)(\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)|)", NULL, "", 0, "spider\nscrape\ncrawl", false, NULL, NULL, 0},
    {"(HbbTV)/(\\d+)\\.(\\d+)\\.(\\d+) \\(", NULL, "hbbtv/", 6, NULL, false, NULL, NULL, 0},
    {"(Chimera|SeaMonkey|Camino|Waterfox)/(\\d+)\\.(\\d+)\\.?([ab]?\\d+[a-z]*|)", NULL, "", 0, "chimera\nseamonkey\ncamino\nwaterfox", false, NULL, NULL, 0},
    {"(SailfishBrowser)/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", "Sailfish Browser", "sailfishbrowser/", 16, NULL, false, NULL, NULL, 0},
    {"\\[(Pinterest)/[^\\]]{1,50}\\]", NULL, "[pinterest/", 11, NULL, false, NULL, NULL, 0},
    {"(Pinterest)(?: for Android(?: Tablet|)|)/(\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)", NULL, "pinterest", 9, NULL, false, NULL, NULL, 0},
    {"Mozilla.{1,200}Mobile.{1,100}(Instagram).(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "instagram", 9, NULL, false, NULL, NULL, 0},
    {"(Instagram) (\\d+)\\.(\\d+)\\.(\\d+)", NULL, "instagram ", 10, NULL, false, NULL, NULL, 0},
    {"Mozilla.{1,200}Mobile.{1,100}(Flipboard).(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "flipboard", 9, NULL, false, NULL, NULL, 0},
    {"Mozilla.{1,200}Mobile.{1,100}(Flipboard-Briefing).(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "flipboard-briefing", 18, NULL, false, NULL, NULL, 0},
    {"Mozilla.{1,200}Mobile.{1,100}(Onefootball)\\/Android.(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "onefootball/android", 19, NULL, false, NULL, NULL, 0},
    {"(Snapchat)\\/(\\d+)\\.(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "snapchat/", 9, NULL, false, NULL, NULL, 0},
    {"(Twitter for (?:iPhone|iPad)|TwitterAndroid)(?:\\/(\\d+)\\.(\\d+)|)", "Twitter", "", 0, "twitter for \ntwitterandroid", false, NULL, NULL, 0},
    {"(musical_ly) app_version\\/(\\d+)\\.(\\d+)\\.(\\d+)", "TikTok", "musical_ly app_version/", 23, NULL, false, NULL, NULL, 0},
    {"(musical_ly_)(\\d+)\\.(\\d+)\\.(\\d+)", "TikTok", "musical_ly_", 11, NULL, false, NULL, NULL, 0},
    {"(BytedanceWebview)\\/[a-z0-9]+", "TikTok", "bytedancewebview/", 17, NULL, false, NULL, NULL, 0},
    {"Mozilla.{1,200}Mobile.{1,100}(KAKAOTALK)/(\\d+)\\.(\\d+)\\.(\\d+)", "KakaoTalk", "kakaotalk/", 10, NULL, false, NULL, NULL, 0},
    {"(Telegram-Android)/(\\d+)\\.(\\d+)\\.(\\d+)", "Telegram", "telegram-android/", 17, NULL, false, NULL, NULL, 0},
    {"Mozilla.{1,200}Mobile.{1,100}(Phantom\\/ios|Phantom\\/android).(\\d+)\\.(\\d+)\\.(\\d+)", "Phantom", "", 0, "phantom/ios\nphantom/android", false, NULL, NULL, 0},
    {"Mozilla.{1,100}Mobile.{1,100}(AspiegelBot|PetalBot)", "Spider", "", 0, "aspiegelbot\npetalbot", false, NULL, NULL, 0},
    {"AspiegelBot|PetalBot", "Spider", "", 0, "aspiegelbot\npetalbot", false, NULL, NULL, 0},
    {"(Firefox)/(\\d+)\\.(\\d+) Basilisk/(\\d+)", "Basilisk", " basilisk/", 10, NULL, false, NULL, NULL, 0},
    {"(PaleMoon)/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", "Pale Moon", "palemoon/", 9, NULL, false, NULL, NULL, 0},
    {"(Camoufox) Camoufox (\\d+)\\.(\\d+)", NULL, "camoufox camoufox ", 18, NULL, false, NULL, NULL, 0},
    {"(Fennec)/(\\d+)\\.(\\d+)\\.?([ab]?\\d+[a-z]*)", "Firefox Mobile", "fennec/", 7, NULL, false, NULL, NULL, 0},
    {"(Fennec)/(\\d+)\\.(\\d+)(pre)", "Firefox Mobile", "fennec/", 7, NULL, false, NULL, NULL, 0},
    {"(Fennec)/(\\d+)\\.(\\d+)", "Firefox Mobile", "fennec/", 7, NULL, false, NULL, NULL, 0},
    {"(?:Mobile|Tablet);.{0,200}(Firefox)/(\\d+)\\.(\\d+)", "Firefox Mobile", "firefox/", 8, NULL, false, NULL, NULL, 0},
    {"(Namoroka|Shiretoko|Minefield)/(\\d+)\\.(\\d+)\\.(\\d+(?:pre|))", "Firefox ($1)", "", 0, "namoroka\nshiretoko\nminefield", false, NULL, NULL, 0},
    {"(Firefox)/(\\d+)\\.(\\d+)(a\\d+[a-z]*)", "Firefox Alpha", "firefox/", 8, NULL, false, NULL, NULL, 0},
    {"(Firefox)/(\\d+)\\.(\\d+)(b\\d+[a-z]*)", "Firefox Beta", "firefox/", 8, NULL, false, NULL, NULL, 0},
    {"(Firefox)-(?:\\d+\\.\\d+|)/(\\d+)\\.(\\d+)(a\\d+[a-z]*)", "Firefox Alpha", "firefox-", 8, NULL, false, NULL, NULL, 0},
    {"(Firefox)-(?:\\d+\\.\\d+|)/(\\d+)\\.(\\d+)(b\\d+[a-z]*)", "Firefox Beta", "firefox-", 8, NULL, false, NULL, NULL, 0},
    {"(Namoroka|Shiretoko|Minefield)/(\\d+)\\.(\\d+)([ab]\\d+[a-z]*|)", "Firefox ($1)", "", 0, "namoroka\nshiretoko\nminefield", false, NULL, NULL, 0},
    {"(Firefox).{0,200}Tablet browser (\\d+)\\.(\\d+)\\.(\\d+)", "MicroB", "tablet browser ", 15, NULL, false, NULL, NULL, 0},
    {"(MozillaDeveloperPreview)/(\\d+)\\.(\\d+)([ab]\\d+[a-z]*|)", NULL, "mozilladeveloperpreview/", 24, NULL, false, NULL, NULL, 0},
    {"(FxiOS)/(\\d+)\\.(\\d+)(\\.(\\d+)|)(\\.(\\d+)|)", "Firefox iOS", "fxios/", 6, NULL, false, NULL, NULL, 0},
    {"(Flock)/(\\d+)\\.(\\d+)(b\\d+?)", NULL, "flock/", 6, NULL, false, NULL, NULL, 0},
    {"(RockMelt)/(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "rockmelt/", 9, NULL, false, NULL, NULL, 0},
    {"(Navigator)/(\\d+)\\.(\\d+)\\.(\\d+)", "Netscape", "navigator/", 10, NULL, false, NULL, NULL, 0},
    {"(Navigator)/(\\d+)\\.(\\d+)([ab]\\d+)", "Netscape", "navigator/", 10, NULL, false, NULL, NULL, 0},
    {"(Netscape6)/(\\d+)\\.(\\d+)\\.?([ab]?\\d+|)", "Netscape", "netscape6/", 10, NULL, false, NULL, NULL, 0},
    {"(MyIBrow)/(\\d+)\\.(\\d+)", "My Internet Browser", "myibrow/", 8, NULL, false, NULL, NULL, 0},
    {"(UC? ?Browser|UCWEB|UCMobile|U3)[ /]?(\\d+)\\.(\\d+)\\.(\\d+)", "UC Browser", "", 0, "browser\nucweb\nucmobile\nu3", false, NULL, NULL, 0},
    {"(Opera Tablet).{0,200}Version/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", NULL, "opera tablet", 12, NULL, false, NULL, NULL, 0},
    {"(Opera Mini)(?:/att|)/?(\\d+|)(?:\\.(\\d+)|)(?:\\.(\\d+)|)", NULL, "opera mini", 10, NULL, false, NULL, NULL, 0},
    {"(Opera)/.{1,100}Opera Mobi.{1,100}Version/(\\d+)\\.(\\d+)", "Opera Mobile", "opera mobi", 10, NULL, false, NULL, NULL, 0},
    {"(Opera)/(\\d+)\\.(\\d+).{1,100}Opera Mobi", "Opera Mobile", "opera mobi", 10, NULL, false, NULL, NULL, 0},
    {"Opera Mobi.{1,100}(Opera)(?:/|\\s+)(\\d+)\\.(\\d+)", "Opera Mobile", "opera mobi", 10, NULL, false, NULL, NULL, 0},
    {"Opera Mobi", "Opera Mobile", "opera mobi", 10, NULL, false, NULL, NULL, 0},
    {"(Opera)/9.80.{0,200}Version/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", NULL, "opera/9", 7, NULL, false, NULL, NULL, 0},
    {"(?:Mobile Safari).{1,300}(OPR)/(\\d+)\\.(\\d+)\\.(\\d+)", "Opera Mobile", "opr/", 4, NULL, false, NULL, NULL, 0},
    {"(?:Chrome).{1,300}(OPR)/(\\d+)\\.(\\d+)\\.(\\d+)", "Opera", "opr/", 4, NULL, false, NULL, NULL, 0},
    {"(OPX)/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", "Opera GX", "opx/", 4, NULL, false, NULL, NULL, 0},
    {"(OPT)/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", "Opera Touch", "opt/", 4, NULL, false, NULL, NULL, 0},
    {"(Coast)/(\\d+).(\\d+).(\\d+)", "Opera Coast", "coast/", 6, NULL, false, NULL, NULL, 0},
    {"(OPiOS)/(\\d+).(\\d+).(\\d+)", "Opera Mini", "opios/", 6, NULL, false, NULL, NULL, 0},
    {"Chrome/.{1,200}( MMS)/(\\d+).(\\d+).(\\d+)", "Opera Neon", " mms/", 5, NULL, false, NULL, NULL, 0},
    {"(hpw|web)OS/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", "webOS Browser", "", 0, "hpw\nweb", false, NULL, NULL, 0},
    {"(luakit)", "LuaKit", "luakit", 6, NULL, false, NULL, NULL, 0},
    {"(Snowshoe)/(\\d+)\\.(\\d+).(\\d+)", NULL, "snowshoe/", 9, NULL, false, NULL, NULL, 0},
    {"Gecko/\\d+ (Lightning)/(\\d+)\\.(\\d+)\\.?((?:[ab]?\\d+[a-z]*)|(?:\\d*))", NULL, " lightning/", 11, NULL, false, NULL, NULL, 0},
    {"(Firefox)/(\\d+)\\.(\\d+)\\.(\\d+(?:pre|)) \\(Swiftfox\\)", "Swiftfox", " (swiftfox)", 11, NULL, false, NULL, NULL, 0},
    {"(Firefox)/(\\d+)\\.(\\d+)([ab]\\d+[a-z]*|) \\(Swiftfox\\)", "Swiftfox", " (swiftfox)", 11, NULL, false, NULL, NULL, 0},
    {"(rekonq)/(\\d+)\\.(\\d+)(?:\\.(\\d+)|) Safari", "Rekonq", "rekonq/", 7, NULL, false, NULL, NULL, 0},
    {"rekonq", "Rekonq", "rekonq", 6, NULL, false, NULL, NULL, 0},
    {"(conkeror|Conkeror)/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", "Conkeror", "conkeror", 8, NULL, false, NULL, NULL, 0},
    {"(konqueror)/(\\d+)\\.(\\d+)\\.(\\d+)", "Konqueror", "konqueror/", 10, NULL, false, NULL, NULL, 0},
    {"(WeTab)-Browser", NULL, "wetab-browser", 13, NULL, false, NULL, NULL, 0},
    {"(Comodo_Dragon)/(\\d+)\\.(\\d+)\\.(\\d+)", "Comodo Dragon", "comodo_dragon/", 14, NULL, false, NULL, NULL, 0},
    {"(Symphony) (\\d+).(\\d+)", NULL, "symphony ", 9, NULL, false, NULL, NULL, 0},
    {"PLAYSTATION 3.{1,200}WebKit", "NetFront NX", "playstation 3", 13, NULL, false, NULL, NULL, 0},
    {"PLAYSTATION 3", "NetFront", "playstation 3", 13, NULL, false, NULL, NULL, 0},
    {"(PlayStation Portable)", "NetFront", "playstation portable", 20, NULL, false, NULL, NULL, 0},
    {"(PlayStation Vita)", "NetFront NX", "playstation vita", 16, NULL, false, NULL, NULL, 0},
    {"AppleWebKit.{1,200} (NX)/(\\d+)\\.(\\d+)\\.(\\d+)", "NetFront NX", " nx/", 4, NULL, false, NULL, NULL, 0},
    {"(Nintendo 3DS)", "NetFront NX", "nintendo 3ds", 12, NULL, false, NULL, NULL, 0},
    {"(HuaweiBrowser)/(\\d+)\\.(\\d+)\\.(\\d+)\\.\\d+", "Huawei Browser", "huaweibrowser/", 14, NULL, false, NULL, NULL, 0},
    {"(AVG)/(\\d+)\\.(\\d+)\\.(\\d+)\\.\\d+", "AVG", "avg/", 4, NULL, false, NULL, NULL, 0},
    {"(AvastSecureBrowser|Avast)/(\\d+)\\.(\\d+)\\.(\\d+)", "Avast Secure Browser", "", 0, "avastsecurebrowser\navast", false, NULL, NULL, 0},
    {"(Instabridge)/(\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)", NULL, "instabridge/", 12, NULL, false, NULL, NULL, 0},
    {"(AlohaBrowser|ABB)/(\\d+)\\.(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", "Aloha Browser", "", 0, "alohabrowser\nabb", false, NULL, NULL, 0},
    {"((?:B|b)rave(?:\\sChrome)?)/(\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)(?:\\.(\\d+)|)", "Brave", "rave", 4, NULL, false, NULL, NULL, 0},
    {"(?:\\()?Brave(?:\\))?\\s*$", "Brave", "brave", 5, NULL, false, NULL, NULL, 0},
    {"(Silk)/(\\d+)\\.(\\d+)(?:\\.([0-9\\-]+)|)", "Amazon Silk", "silk/", 5, NULL, false, NULL, NULL, 0},
    {"(Puffin)/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", NULL, "puffin/", 7, NULL, false, NULL, NULL, 0},
    {"Windows Phone .{0,200}(Edge)/(\\d+)\\.(\\d+)", "Edge Mobile", "windows phone ", 14, NULL, false, NULL, NULL, 0},
    {"(EdgiOS|EdgA)/(\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)(?:\\.(\\d+)|)", "Edge Mobile", "", 0, "edgios\nedga", false, NULL, NULL, 0},
    {"(OculusBrowser)/(\\d+)\\.(\\d+)(?:\\.([0-9\\-]+)|)", "Oculus Browser", "oculusbrowser/", 14, NULL, false, NULL, NULL, 0},
    {"(SamsungBrowser)/(\\d+)\\.(\\d+)", "Samsung Internet", "samsungbrowser/", 15, NULL, false, NULL, NULL, 0},
    {"(SznProhlizec)/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", "Seznam prohl\303\255\305\276e\304\215", "sznprohlizec/", 13, NULL, false, NULL, NULL, 0},
    {"(coc_coc_browser)/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", "Coc Coc", "coc_coc_browser/", 16, NULL, false, NULL, NULL, 0},
    {"(MxBrowser)/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", "Maxthon", "mxbrowser/", 10, NULL, false, NULL, NULL, 0},
    {"(Crosswalk)/(\\d+)\\.(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "crosswalk/", 10, NULL, false, NULL, NULL, 0},
    {"(Line)/(\\d+)\\.(\\d+)\\.(\\d+)", "LINE", "line/", 5, NULL, false, NULL, NULL, 0},
    {"(MiuiBrowser)/(\\d+)\\.(\\d+)\\.(\\d+)", "MiuiBrowser", "miuibrowser/", 12, NULL, false, NULL, NULL, 0},
    {"(Mint Browser)/(\\d+)\\.(\\d+)\\.(\\d+)", "Mint Browser", "mint browser/", 13, NULL, false, NULL, NULL, 0},
    {"(TopBuzz)/(\\d+).(\\d+).(\\d+)", "TopBuzz", "topbuzz/", 8, NULL, false, NULL, NULL, 0},
    {"Mozilla.{1,200}Android.{1,200}(GSA)/(\\d+)\\.(\\d+)\\.(\\d+)", "Google", "gsa/", 4, NULL, false, NULL, NULL, 0},
    {"(baidubrowser)[/\\s](\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)", "Baidu Browser", "baidubrowser", 12, NULL, false, NULL, NULL, 0},
    {"(FlyFlow|flyflow|baiduboxapp)/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)", "Baidu Explorer", "", 0, "flyflow\nbaiduboxapp", false, NULL, NULL, 0},
    {"(MQQBrowser/Mini)(?:(\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)|)", "QQ Browser Mini", "mqqbrowser/mini", 15, NULL, false, NULL, NULL, 0},
    {"(MQQBrowser)(?:/(\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)|)", "QQ Browser Mobile", "mqqbrowser", 10, NULL, false, NULL, NULL, 0},
    {"(QQBrowser)(?:/(\\d+)(?:\\.(\\d+)\\.(\\d+)(?:\\.(\\d+)|)|)|)", "QQ Browser", "qqbrowser", 9, NULL, false, NULL, NULL, 0},
    {"Mozilla.{1,200}Mobile.{1,100}(DuckDuckGo)/(\\d+)", "DuckDuckGo Mobile", "duckduckgo/", 11, NULL, false, NULL, NULL, 0},
    {"Mozilla.{1,200}(DuckDuckGo)/(\\d+)", "DuckDuckGo", "duckduckgo/", 11, NULL, false, NULL, NULL, 0},
    {"Mozilla.{1,200}Mobile.{1,100}(Ddg)/(\\d+)(?:\\.(\\d+)|)", "DuckDuckGo Mobile", "ddg/", 4, NULL, false, NULL, NULL, 0},
    {"Mozilla.{1,200}(Ddg)/(\\d+)(?:\\.(\\d+)|)", "DuckDuckGo", "ddg/", 4, NULL, false, NULL, NULL, 0},
    {"(Tenta/)(\\d+)\\.(\\d+)\\.(\\d+)", "Tenta Browser", "tenta/", 6, NULL, false, NULL, NULL, 0},
    {"(Ecosia) ios@(\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)(?:\\.(\\d+)|)", "Ecosia iOS", "ecosia ios@", 11, NULL, false, NULL, NULL, 0},
    {"(Ecosia) android@(\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)(?:\\.(\\d+)|)", "Ecosia Android", "ecosia android@", 15, NULL, false, NULL, NULL, 0},
    {"(VivoBrowser)\\/(\\d+)\\.(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", NULL, "vivobrowser/", 12, NULL, false, NULL, NULL, 0},
    {"(H[Ii]Browser)\\/v(\\d+)\\.(\\d+)\\.(\\d+)\\.(\\d+)", "HiBrowser", "hibrowser/v", 11, NULL, false, NULL, NULL, 0},
    {"(HonorBrowser)/(\\d+)\\.(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", "Honor Browser", "honorbrowser/", 13, NULL, false, NULL, NULL, 0},
    {"(bdhonorbrowser)/(\\d+)\\.(\\d+)\\.(\\d+)\\.(\\d+)", "Honor Browser", "bdhonorbrowser/", 15, NULL, false, NULL, NULL, 0},
    {"(HeyTapBrowser)/(\\d+)\\.(\\d+)\\.(\\d+)\\.(\\d+)", "HeyTap Browser", "heytapbrowser/", 14, NULL, false, NULL, NULL, 0},
    {"(weibo)__(\\d+)\\.(\\d+)\\.(\\d+)", "Weibo", "weibo__", 7, NULL, false, NULL, NULL, 0},
    {"(WeiboliteiOS|WeiboIntliOS)", "Weibo", "", 0, "weiboliteios\nweibointlios", false, NULL, NULL, 0},
    {"(PHX)/(\\d+)\\.(\\d+)", "Phoenix Browser", "phx/", 4, NULL, false, NULL, NULL, 0},
    {"Version/.{1,300}(Chrome)/(\\d+)\\.(\\d+)\\.(\\d+)\\.(\\d+)", "Chrome Mobile WebView", "version/", 8, NULL, false, NULL, NULL, 0},
    {"; wv\\).{1,300}(Chrome)/(\\d+)\\.(\\d+)\\.(\\d+)\\.(\\d+)", "Chrome Mobile WebView", "; wv)", 5, NULL, false, NULL, NULL, 0},
    {"(CrMo)/(\\d+)\\.(\\d+)\\.(\\d+)\\.(\\d+)", "Chrome Mobile", "crmo/", 5, NULL, false, NULL, NULL, 0},
    {"(CriOS)/(\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)(?:\\.(\\d+)|)", "Chrome Mobile iOS", "crios/", 6, NULL, false, NULL, NULL, 0},
    {"(Chrome)/(\\d+)\\.(\\d+)\\.(\\d+)\\.(\\d+) Mobile(?:[ /]|$)", "Chrome Mobile", "chrome/", 7, NULL, false, NULL, NULL, 0},
    {" Mobile .{1,300}(Chrome)/(\\d+)\\.(\\d+)\\.(\\d+)\\.(\\d+)", "Chrome Mobile", " mobile ", 8, NULL, false, NULL, NULL, 0},
    {"(chromeframe)/(\\d+)\\.(\\d+)\\.(\\d+)", "Chrome Frame", "chromeframe/", 12, NULL, false, NULL, NULL, 0},
    {"(SLP Browser)/(\\d+)\\.(\\d+)", "Tizen Browser", "slp browser/", 12, NULL, false, NULL, NULL, 0},
    {"(SE 2\\.X) MetaSr (\\d+)\\.(\\d+)", "Sogou Explorer", "se 2.x metasr ", 14, NULL, false, NULL, NULL, 0},
    {"(Rackspace Monitoring)/(\\d+)\\.(\\d+)", "RackspaceBot", "rackspace monitoring/", 21, NULL, false, NULL, NULL, 0},
    {"(PRTG Network Monitor)", NULL, "prtg network monitor", 20, NULL, false, NULL, NULL, 0},
    {"(PyAMF)/(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "pyamf/", 6, NULL, false, NULL, NULL, 0},
    {"(YaBrowser)/(\\d+)\\.(\\d+)\\.(\\d+)", "Yandex Browser", "yabrowser/", 10, NULL, false, NULL, NULL, 0},
    {"(YaSearchBrowser)/(\\d+)\\.(\\d+)\\.(\\d+)", "Yandex Browser", "yasearchbrowser/", 16, NULL, false, NULL, NULL, 0},
    {"(Chrome)/(\\d+)\\.(\\d+)\\.(\\d+).{0,100} MRCHROME", "Mail.ru Chromium Browser", " mrchrome", 9, NULL, false, NULL, NULL, 0},
    {"(AOL) (\\d+)\\.(\\d+); AOLBuild (\\d+)", NULL, "; aolbuild ", 11, NULL, false, NULL, NULL, 0},
    {"(PodCruncher|Downcast)[ /]?(\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)(?:\\.(\\d+)|)", NULL, "", 0, "podcruncher\ndowncast", false, NULL, NULL, 0},
    {" (BoxNotes)/(\\d+)\\.(\\d+)\\.(\\d+)", NULL, " boxnotes/", 10, NULL, false, NULL, NULL, 0},
    {"(Whale)/(\\d+)\\.(\\d+)\\.(\\d+)\\.(\\d+) Mobile(?:[ /]|$)", "Whale", "whale/", 6, NULL, false, NULL, NULL, 0},
    {"(Whale)/(\\d+)\\.(\\d+)\\.(\\d+)", "Whale", "whale/", 6, NULL, false, NULL, NULL, 0},
    {"(1Password)/(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "1password/", 10, NULL, false, NULL, NULL, 0},
    {"(Ghost)/(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "ghost/", 6, NULL, false, NULL, NULL, 0},
    {"PAN (GlobalProtect)/(\\d+)\\.(\\d+)\\.(\\d+) .{1,100} \\(X11; Linux x86_64\\)", NULL, "pan globalprotect/", 18, NULL, false, NULL, NULL, 0},
    {"^(surveyon)/(\\d+)\\.(\\d+)\\.(\\d+)", "Surveyon", "surveyon/", 9, NULL, false, NULL, NULL, 0},
    {"(115Browser)/(\\d+)\\.(\\d+)\\.(\\d+)\\.(\\d+)", "115 Browser", "115browser/", 11, NULL, false, NULL, NULL, 0},
    {"(Avira)/(\\d+)\\.(\\d+)\\.(\\d+)\\.(\\d+)", "Avira", "avira/", 6, NULL, false, NULL, NULL, 0},
    {"(CCleaner)/(\\d+)\\.(\\d+)\\.(\\d+)\\.(\\d+)", "CCleaner", "ccleaner/", 9, NULL, false, NULL, NULL, 0},
    {"(Norton)/(\\d+)\\.(\\d+)\\.(\\d+)\\.(\\d+)", "Norton", "norton/", 7, NULL, false, NULL, NULL, 0},
    {"(Quark)/(\\d+)\\.(\\d+)\\.(\\d+)", "Quark", "quark/", 6, NULL, false, NULL, NULL, 0},
    {"(QuarkPC)/(\\d+)\\.(\\d+)\\.(\\d+)", "Quark PC", "quarkpc/", 8, NULL, false, NULL, NULL, 0},
    {"(SLBrowser)/(\\d+)\\.(\\d+)\\.(\\d+)", "Smart Lenovo Browser", "slbrowser/", 10, NULL, false, NULL, NULL, 0},
    {"(Atom)/(\\d+)\\.(\\d+)\\.(\\d+)\\.(\\d+)", "Atom Browser", "atom/", 5, NULL, false, NULL, NULL, 0},
    {"(Chrome)/\\d+\\.\\d+\\.\\d+\\.\\d+ .* QIHU 360(?:SEi18n|ENT)", "360 Secure Browser", " qihu 360", 9, NULL, false, NULL, NULL, 0},
    {"(Decentr)", "Decentr Web3 Browser", "decentr", 7, NULL, false, NULL, NULL, 0},
    {"(Sparrow)", "Sparrow Browser", "sparrow", 7, NULL, false, NULL, NULL, 0},
    {"(Chromium GOST)", "Chromium GOST Browser", "chromium gost", 13, NULL, false, NULL, NULL, 0},
    {"(AOLShield)/(\\d+)\\.(\\d+)\\.(\\d+)\\.(\\d+)", "AOL Shield Browser", "aolshield/", 10, NULL, false, NULL, NULL, 0},
    {"(Hola)/(\\d+)\\.(\\d+)\\.(\\d+)", "Hola Browser", "hola/", 5, NULL, false, NULL, NULL, 0},
    {"(CravingExplorer)/(\\d+)\\.(\\d+)\\.(\\d+)", "Craving Explorer Browser", "cravingexplorer/", 16, NULL, false, NULL, NULL, 0},
    {"(Talon)", "Talon Cyber Security Browser", "talon", 5, NULL, false, NULL, NULL, 0},
    {"(Qaxbrowser)", "QAX Browser", "qaxbrowser", 10, NULL, false, NULL, NULL, 0},
    {"(ADG)/(\\d+)\\.(\\d+)\\.(\\d+)", "AOL Desktop Gold Browser", "adg/", 4, NULL, false, NULL, NULL, 0},
    {"(SberBrowser)/(\\d+)\\.(\\d+)\\.(\\d+)\\.(\\d+)", "Sber Browser", "sberbrowser/", 12, NULL, false, NULL, NULL, 0},
    {"(JiSu)/(\\d+)\\.(\\d+)\\.(\\d+)", "JiSu Browser", "jisu/", 5, NULL, false, NULL, NULL, 0},
    {"(Wolvic)/(\\d+)\\.(\\d+)\\.(\\d+)", "Wolvic Browser", "wolvic/", 7, NULL, false, NULL, NULL, 0},
    {"(Thano)/(\\d+)\\.(\\d+)", "SmartTV WebBrowser", "thano/", 6, NULL, false, NULL, NULL, 0},
    {"(MicroMessenger)/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", "WeChat Browser", "micromessenger/", 15, NULL, false, NULL, NULL, 0},
    {"(Odin)/(\\d+)\\.(\\d+)\\.(\\d+)\\.(\\d+)", "Odin", "odin/", 5, NULL, false, NULL, NULL, 0},
    {"(Colt)/(\\d+)\\.(\\d+)", "NetCast Smart TV", "colt/", 5, NULL, false, NULL, NULL, 0},
    {"(Lite Browser)/(\\d+)\\.(\\d+)", "Lite Browser", "lite browser/", 13, NULL, false, NULL, NULL, 0},
    {"(OMI)/(\\d+)\\.(\\d+)\\.(\\d+)", "Vewd Browser", "omi/", 4, NULL, false, NULL, NULL, 0},
    {"(Mypal)/(\\d+)\\.(\\d+)\\.(\\d+)", "Mypal Browser", "mypal/", 6, NULL, false, NULL, NULL, 0},
    {"(Chesscom-Android)/(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "chesscom-android/", 17, NULL, false, NULL, NULL, 0},
    {"(RobloxApp)/(\\d+)\\.(\\d+)\\.(\\d+)", "Roblox App", "robloxapp/", 10, NULL, false, NULL, NULL, 0},
    {"(Roadrunner)/IOS/\\d+/(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "roadrunner/ios/", 15, NULL, false, NULL, NULL, 0},
    {"(AncestryAndroid)/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", NULL, "ancestryandroid/", 16, NULL, false, NULL, NULL, 0},
    {"(Slack_SSB)/(\\d+)\\.(\\d+)\\.(\\d+)", "Slack Desktop Client", "slack_ssb/", 10, NULL, false, NULL, NULL, 0},
    {"(HipChat)/?(\\d+|)", "HipChat Desktop Client", "hipchat", 7, NULL, false, NULL, NULL, 0},
    {"\\b(MobileIron|FireWeb|Jasmine|ANTGalio|Midori|Fresco|Lobo|PaleMoon|Maxthon|Lynx|OmniWeb|Dillo|Camino|Demeter|Fluid|Fennec|Epiphany|Shiira|Sunrise|Spotify|Flock|Netscape|Lunascape|WebPilot|NetFront|Netfront|Konqueror|SeaMonkey|Kazehakase|Vienna|Iceape|Iceweasel|IceWeasel|Iron|K-Meleon|Sleipnir|Galeon|GranParadiso|Opera Mini|iCab|NetNewsWire|ThunderBrowse|Iris|UP\\.Browser|Bunjalloo|Google Earth|Raven for Mac|Openwave|MacOutlook|Electron|OktaMobile)/(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "", 0, "mobileiron\nfireweb\njasmine\nantgalio\nmidori\nfresco\nlobo\npalemoon\nmaxthon\nlynx\nomniweb\ndillo\ncamino\ndemeter\nfluid\nfennec\nepiphany\nshiira\nsunrise\nspotify\nflock\nnetscape\nlunascape\nwebpilot\nnetfront\nkonqueror\nseamonkey\nkazehakase\nvienna\niceape\niceweasel\niron\nk-meleon\nsleipnir\ngaleon\ngranparadiso\nopera mini\nicab\nnetnewswire\nthunderbrowse\niris\nup.browser\nbunjalloo\ngoogle earth\nraven for mac\nopenwave\nmacoutlook\nelectron\noktamobile", false, NULL, NULL, 0},
    {"Microsoft Office Outlook 12\\.\\d+\\.\\d+|MSOffice 12", "Outlook", "", 0, "microsoft office outlook 12.\nmsoffice 12", false, NULL, NULL, 0},
    {"Microsoft Outlook 14\\.\\d+\\.\\d+|MSOffice 14", "Outlook", "", 0, "microsoft outlook 14.\nmsoffice 14", false, NULL, NULL, 0},
    {"Microsoft Outlook 15\\.\\d+\\.\\d+", "Outlook", "microsoft outlook 15.", 21, NULL, false, NULL, NULL, 0},
    {"Microsoft Outlook (?:Mail )?16\\.\\d+\\.\\d+|MSOffice 16", "Outlook", "", 0, "microsoft outlook \nmsoffice 16", false, NULL, NULL, 0},
    {"Microsoft Office (Word) 2014", NULL, "microsoft office word 2014", 26, NULL, false, NULL, NULL, 0},
    {"Outlook-Express\\/7\\.0", "Windows Live Mail", "outlook-express/7.0", 19, NULL, false, NULL, NULL, 0},
    {"(Airmail) (\\d+)\\.(\\d+)(?:\\.(\\d+)|)", NULL, "airmail ", 8, NULL, false, NULL, NULL, 0},
    {"(Thunderbird)/(\\d+)\\.(\\d+)(?:\\.(\\d+(?:pre|))|)", "Thunderbird", "thunderbird/", 12, NULL, false, NULL, NULL, 0},
    {"(Postbox)/(\\d+)\\.(\\d+)\\.(\\d+)", "Postbox", "postbox/", 8, NULL, false, NULL, NULL, 0},
    {"(Barca(?:Pro)?)/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", "Barca", "barca", 5, NULL, false, NULL, NULL, 0},
    {"(Lotus-Notes)/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", "Lotus Notes", "lotus-notes/", 12, NULL, false, NULL, NULL, 0},
    {"Superhuman", "Superhuman", "superhuman", 10, NULL, false, NULL, NULL, 0},
    {"(Vivaldi)/(\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)", NULL, "vivaldi/", 8, NULL, false, NULL, NULL, 0},
    {".{0,200}(Teams)/(\\d+)\\.(\\d+)\\.(\\d+)", "Microsoft Teams", "teams/", 6, NULL, false, NULL, NULL, 0},
    {"(Edge?)/(\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)(?:\\.(\\d+)|)", "Edge", "edg", 3, NULL, false, NULL, NULL, 0},
    {"(Chrome)/(\\d+)\\.(\\d+)\\.(\\d+)[\\d.]{0,100} Iron[^/]", "Iron", " iron", 5, NULL, false, NULL, NULL, 0},
    {"\\b(Dolphin)(?: |HDCN/|/INT\\-)(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", NULL, "dolphin", 7, NULL, false, NULL, NULL, 0},
    {"(HeadlessChrome)(?:/(\\d+)\\.(\\d+)\\.(\\d+)|)", NULL, "headlesschrome", 14, NULL, false, NULL, NULL, 0},
    {"(Evolution)/(\\d+)\\.(\\d+)\\.(\\d+\\.\\d+)", NULL, "evolution/", 10, NULL, false, NULL, NULL, 0},
    {"(RCM CardDAV plugin)/(\\d+)\\.(\\d+)\\.(\\d+(?:-dev|))", NULL, "rcm carddav plugin/", 19, NULL, false, NULL, NULL, 0},
    {"(bingbot|Bolt|AdobeAIR|Jasmine|IceCat|Skyfire|Midori|Maxthon|Lynx|Arora|IBrowse|Dillo|Camino|Shiira|Fennec|Phoenix|Flock|Netscape|Lunascape|Epiphany|WebPilot|Opera Mini|Opera|NetFront|Netfront|Konqueror|Googlebot|SeaMonkey|Kazehakase|Vienna|Iceape|Iceweasel|IceWeasel|Iron|K-Meleon|Sleipnir|Galeon|GranParadiso|iCab|iTunes|MacAppStore|NetNewsWire|Space Bison|Stainless|Orca|Dolfin|BOLT|Minimo|Tizen Browser|Polaris|Abrowser|Planetweb|ICE Browser|mDolphin|qutebrowser|Otter|QupZilla|MailBar|kmail2|YahooMobileMail|ExchangeWebServices|ExchangeServicesClient|Dragon|Outlook-iOS-Android)/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", NULL, "", 0, "bingbot\nbolt\nadobeair\njasmine\nicecat\nskyfire\nmidori\nmaxthon\nlynx\narora\nibrowse\ndillo\ncamino\nshiira\nfennec\nphoenix\nflock\nnetscape\nlunascape\nepiphany\nwebpilot\nopera mini\nopera\nnetfront\nkonqueror\ngooglebot\nseamonkey\nkazehakase\nvienna\niceape\niceweasel\niron\nk-meleon\nsleipnir\ngaleon\ngranparadiso\nicab\nitunes\nmacappstore\nnetnewswire\nspace bison\nstainless\norca\ndolfin\nminimo\ntizen browser\npolaris\nabrowser\nplanetweb\nice browser\nmdolphin\nqutebrowser\notter\nqupzilla\nmailbar\nkmail2\nyahoomobilemail\nexchangewebservices\nexchangeservicesclient\ndragon\noutlook-ios-android", false, NULL, NULL, 0},
    {"(QtWebEngine)/(\\d+)\\.(\\d+)\\.(\\d+)", "Qt Web Engine", "qtwebengine/", 12, NULL, false, NULL, NULL, 0},
    {"(OpenWave)/(\\d+)\\.(\\d+)\\.(\\d+)", "Open Wave", "openwave/", 9, NULL, false, NULL, NULL, 0},
    {"(AtContent)/(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "atcontent/", 10, NULL, false, NULL, NULL, 0},
    {"(Trailer)/(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "trailer/", 8, NULL, false, NULL, NULL, 0},
    {"(Agency)/(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "agency/", 7, NULL, false, NULL, NULL, 0},
    {"(Herring)/(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "herring/", 8, NULL, false, NULL, NULL, 0},
    {"(Config)/(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "config/", 7, NULL, false, NULL, NULL, 0},
    {"(Viewer)/(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "viewer/", 7, NULL, false, NULL, NULL, 0},
    {"(LikeWise)/(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "likewise/", 9, NULL, false, NULL, NULL, 0},
    {"(Unique)/(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "unique/", 7, NULL, false, NULL, NULL, 0},
    {"(CitizenFX)/(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "citizenfx/", 10, NULL, false, NULL, NULL, 0},
    {"(R2Client)/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", NULL, "r2client/", 9, NULL, false, NULL, NULL, 0},
    {"(OBS)/(\\d+)\\.(\\d+)\\.(\\d+)", "OBS Studio", "obs/", 4, NULL, false, NULL, NULL, 0},
    {"(AdobeCEP)/(\\d+)\\.(\\d+)\\.(\\d+)", "Adobe CEP", "adobecep/", 9, NULL, false, NULL, NULL, 0},
    {"Valve Steam (GameOverlay).{1,200}Chrome/(\\d+)\\.(\\d+)\\.(\\d+)", "Steam GameOverlay", "valve steam gameoverlay", 23, NULL, false, NULL, NULL, 0},
    {"Valve Steam (Gamepad)/Steam Deck.{1,200}Chrome/(\\d+)\\.(\\d+)\\.(\\d+)", "Steam Deck", "valve steam gamepad/steam deck", 30, NULL, false, NULL, NULL, 0},
    {"(Valve(?: Steam|) Client).{1,200}Chrome/(\\d+)\\.(\\d+)\\.(\\d+)", "Steam Client", " client", 7, NULL, false, NULL, NULL, 0},
    {"(Ladybird)/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", NULL, "ladybird/", 9, NULL, false, NULL, NULL, 0},
    {"(Chromium|Chrome)/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)", NULL, "", 0, "chromium\nchrome", false, NULL, NULL, 0},
    {"(IEMobile)[ /](\\d+)\\.(\\d+)", "IE Mobile", "iemobile", 8, NULL, false, NULL, NULL, 0},
    {"(BacaBerita App)\\/(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "bacaberita app/", 15, NULL, false, NULL, NULL, 0},
    {"^(bPod|Pocket Casts|Player FM)$", NULL, "", 0, "bpod\npocket casts\nplayer fm", false, NULL, NULL, 0},
    {"^(AlexaMediaPlayer|VLC)/(\\d+)\\.(\\d+)\\.([^.\\s]+)", NULL, "", 0, "alexamediaplayer\nvlc", false, NULL, NULL, 0},
    {"^(AntennaPod|WMPlayer|Zune|Podkicker|Radio|ExoPlayerDemo|Overcast|PocketTunes|NSPlayer|okhttp|DoggCatcher|QuickNews|QuickTime|Peapod|Podcasts|GoldenPod|VLC|Spotify|Miro|MediaGo|Juice|iPodder|gPodder|Banshee)/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)", NULL, "", 0, "antennapod\nwmplayer\nzune\npodkicker\nradio\nexoplayerdemo\novercast\npockettunes\nnsplayer\nokhttp\ndoggcatcher\nquicknews\nquicktime\npeapod\npodcasts\ngoldenpod\nvlc\nspotify\nmiro\nmediago\njuice\nipodder\ngpodder\nbanshee", false, NULL, NULL, 0},
    {"^(Peapod|Liferea)/([^.\\s]+)\\.([^.\\s]+|)\\.?([^.\\s]+|)", NULL, "", 0, "peapod\nliferea", false, NULL, NULL, 0},
    {"^(bPod|Player FM) BMID/(\\S+)", NULL, " bmid/", 6, NULL, false, NULL, NULL, 0},
    {"^(Podcast ?Addict)/v(\\d+) ", NULL, "podcast", 7, NULL, false, NULL, NULL, 0},
    {"^(Podcast ?Addict) ", "PodcastAddict", "podcast", 7, NULL, false, NULL, NULL, 0},
    {"(Replay) AV", NULL, "replay av", 9, NULL, false, NULL, NULL, 0},
    {"(VOX) Music Player", NULL, "vox music player", 16, NULL, false, NULL, NULL, 0},
    {"(CITA) RSS Aggregator/(\\d+)\\.(\\d+)", NULL, "cita rss aggregator/", 20, NULL, false, NULL, NULL, 0},
    {"(Pocket Casts)$", NULL, "pocket casts", 12, NULL, false, NULL, NULL, 0},
    {"(Player FM)$", NULL, "player fm", 9, NULL, false, NULL, NULL, 0},
    {"(LG Player|Doppler|FancyMusic|MediaMonkey|Clementine) (\\d+)\\.(\\d+)\\.?([^.\\s]+|)\\.?([^.\\s]+|)", NULL, "", 0, "lg player\ndoppler\nfancymusic\nmediamonkey\nclementine", false, NULL, NULL, 0},
    {"(philpodder)/(\\d+)\\.(\\d+)\\.?([^.\\s]+|)\\.?([^.\\s]+|)", NULL, "philpodder/", 11, NULL, false, NULL, NULL, 0},
    {"(Player FM|Pocket Casts|DoggCatcher|Spotify|MediaMonkey|MediaGo|BashPodder)", NULL, "", 0, "player fm\npocket casts\ndoggcatcher\nspotify\nmediamonkey\nmediago\nbashpodder", false, NULL, NULL, 0},
    {"(QuickTime)\\.(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "quicktime.", 10, NULL, false, NULL, NULL, 0},
    {"(Kinoma)(\\d+)", NULL, "kinoma", 6, NULL, false, NULL, NULL, 0},
    {"(Fancy) Cloud Music (\\d+)\\.(\\d+)", "FancyMusic", "fancy cloud music ", 18, NULL, false, NULL, NULL, 0},
    {"EspnDownloadManager", "ESPN", "espndownloadmanager", 19, NULL, false, NULL, NULL, 0},
    {"(ESPN) Radio (\\d+)\\.(\\d+)(?:\\.(\\d+)|) ?(?:rv:(\\d+)|) ", NULL, "espn radio ", 11, NULL, false, NULL, NULL, 0},
    {"(podracer|jPodder) v ?(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", NULL, "", 0, "podracer\njpodder", false, NULL, NULL, 0},
    {"(ZDM)/(\\d+)\\.(\\d+)[; ]?", NULL, "zdm/", 4, NULL, false, NULL, NULL, 0},
    {"(Zune|BeyondPod) (\\d+)(?:\\.(\\d+)|)[\\);]", NULL, "", 0, "zune\nbeyondpod", false, NULL, NULL, 0},
    {"(WMPlayer)/(\\d+)\\.(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "wmplayer/", 9, NULL, false, NULL, NULL, 0},
    {"^(Lavf)", "WMPlayer", "lavf", 4, NULL, false, NULL, NULL, 0},
    {"^(RSSRadio)[ /]?(\\d+|)", NULL, "rssradio", 8, NULL, false, NULL, NULL, 0},
    {"(RSS_Radio) (\\d+)\\.(\\d+)", "RSSRadio", "rss_radio ", 10, NULL, false, NULL, NULL, 0},
    {"(Podkicker) \\S+/(\\d+)\\.(\\d+)\\.(\\d+)", "Podkicker", "podkicker ", 10, NULL, false, NULL, NULL, 0},
    {"^(HTC) Streaming Player \\S+ / \\S+ / \\S+ / (\\d+)\\.(\\d+)(?:\\.(\\d+)|)", NULL, "htc streaming player ", 21, NULL, false, NULL, NULL, 0},
    {"^(Stitcher)/iOS", NULL, "stitcher/ios", 12, NULL, false, NULL, NULL, 0},
    {"^(Stitcher)/Android", NULL, "stitcher/android", 16, NULL, false, NULL, NULL, 0},
    {"^(VLC) .{0,200}version (\\d+)\\.(\\d+)\\.(\\d+)", NULL, "vlc ", 4, NULL, false, NULL, NULL, 0},
    {" (VLC) for", NULL, " vlc for", 8, NULL, false, NULL, NULL, 0},
    {"(vlc)/(\\d+)\\.(\\d+)\\.(\\d+)", "VLC", "vlc/", 4, NULL, false, NULL, NULL, 0},
    {"^(foobar)\\S{1,10}/(\\d+)\\.(\\d+|)\\.?([\\da-z]+|)", NULL, "foobar", 6, NULL, false, NULL, NULL, 0},
    {"^(Clementine)\\S{1,10} (\\d+)\\.(\\d+|)\\.?(\\d+|)", NULL, "clementine", 10, NULL, false, NULL, NULL, 0},
    {"(amarok)/(\\d+)\\.(\\d+|)\\.?(\\d+|)", "Amarok", "amarok/", 7, NULL, false, NULL, NULL, 0},
    {"(Custom)-Feed Reader", NULL, "custom-feed reader", 18, NULL, false, NULL, NULL, 0},
    {"(iRider|Crazy Browser|SkipStone|iCab|Lunascape|Sleipnir|Maemo Browser) (\\d+)\\.(\\d+)\\.(\\d+)", NULL, "", 0, "irider\ncrazy browser\nskipstone\nicab\nlunascape\nsleipnir\nmaemo browser", false, NULL, NULL, 0},
    {"(iCab|Lunascape|Opera|Android|Jasmine|Polaris|Microsoft SkyDriveSync|The Bat!) (\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)", NULL, "", 0, "icab\nlunascape\nopera\nandroid\njasmine\npolaris\nmicrosoft skydrivesync\nthe bat!", false, NULL, NULL, 0},
    {"(Kindle)/(\\d+)\\.(\\d+)", NULL, "kindle/", 7, NULL, false, NULL, NULL, 0},
    {"(Android) Donut", NULL, "android donut", 13, NULL, false, NULL, NULL, 0},
    {"(Android) Eclair", NULL, "android eclair", 14, NULL, false, NULL, NULL, 0},
    {"(Android) Froyo", NULL, "android froyo", 13, NULL, false, NULL, NULL, 0},
    {"(Android) Gingerbread", NULL, "android gingerbread", 19, NULL, false, NULL, NULL, 0},
    {"(Android) Honeycomb", NULL, "android honeycomb", 17, NULL, false, NULL, NULL, 0},
    {"(MSIE) (\\d+)\\.(\\d+).{0,100}XBLWP7", "IE Large Screen", "xblwp7", 6, NULL, false, NULL, NULL, 0},
    {"(Nextcloud)", NULL, "nextcloud", 9, NULL, false, NULL, NULL, 0},
    {"(mirall)/(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "mirall/", 7, NULL, false, NULL, NULL, 0},
    {"(ownCloud-android)/(\\d+)\\.(\\d+)\\.(\\d+)", "Owncloud", "owncloud-android/", 17, NULL, false, NULL, NULL, 0},
    {"(OC)/(\\d+)\\.(\\d+)\\.(\\d+)\\.(\\d+) \\(Skype for Business\\)", "Skype", " (skype for business)", 21, NULL, false, NULL, NULL, 0},
    {"(OpenVAS)(?:-VT)?(?:[ \\/](\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)|)", "OpenVAS Scanner", "openvas", 7, NULL, false, NULL, NULL, 0},
    {"(AnyConnect)\\/(\\d+)(?:\\.(\\d+)(?:\\.(\\d+)|)|)", NULL, "anyconnect/", 11, NULL, false, NULL, NULL, 0},
    {"compatible; monitis", "Monitis", "compatible; monitis", 19, NULL, false, NULL, NULL, 0},
    {"(Obigo)InternetBrowser", NULL, "obigointernetbrowser", 20, NULL, false, NULL, NULL, 0},
    {"(Obigo)\\-Browser", NULL, "obigo-browser", 13, NULL, false, NULL, NULL, 0},
    {"(Obigo|OBIGO)[^\\d]*(\\d+)(?:.(\\d+)|)", "Obigo", "obigo", 5, NULL, false, NULL, NULL, 0},
    {"(MAXTHON|Maxthon) (\\d+)\\.(\\d+)", "Maxthon", "maxthon", 7, NULL, false, NULL, NULL, 0},
    {"(Maxthon|MyIE2|Uzbl|Shiira)", NULL, "", 0, "maxthon\nmyie2\nuzbl\nshiira", false, NULL, NULL, 0},
    {"(BrowseX) \\((\\d+)\\.(\\d+)\\.(\\d+)", NULL, "browsex (", 9, NULL, false, NULL, NULL, 0},
    {"(NCSA_Mosaic)/(\\d+)\\.(\\d+)", "NCSA Mosaic", "ncsa_mosaic/", 12, NULL, false, NULL, NULL, 0},
    {"(POLARIS)/(\\d+)\\.(\\d+)", "Polaris", "polaris/", 8, NULL, false, NULL, NULL, 0},
    {"(Embider)/(\\d+)\\.(\\d+)", "Polaris", "embider/", 8, NULL, false, NULL, NULL, 0},
    {"(BonEcho)/(\\d+)\\.(\\d+)\\.?([ab]?\\d+|)", "Bon Echo", "bonecho/", 8, NULL, false, NULL, NULL, 0},
    {"(TopBuzz) com.alex.NewsMaster/(\\d+).(\\d+).(\\d+)", "TopBuzz", "topbuzz com", 11, NULL, false, NULL, NULL, 0},
    {"(TopBuzz) com.mobilesrepublic.newsrepublic/(\\d+).(\\d+).(\\d+)", "TopBuzz", "newsrepublic/", 13, NULL, false, NULL, NULL, 0},
    {"(TopBuzz) com.topbuzz.videoen/(\\d+).(\\d+).(\\d+)", "TopBuzz", "topbuzz com", 11, NULL, false, NULL, NULL, 0},
    {"(iPod|iPhone|iPad).{1,200}GSA/(\\d+)\\.(\\d+)\\.(\\d+)(?:\\.(\\d+)|) Mobile", "Google", "gsa/", 4, NULL, false, NULL, NULL, 0},
    {"(iPod|iPhone|iPad).{1,200}Version/(\\d+)\\.(\\d+)(?:\\.(\\d+)|).{1,200}[ +]Safari", "Mobile Safari", "version/", 8, NULL, false, NULL, NULL, 0},
    {"(iPod|iPod touch|iPhone|iPad);.{0,30}CPU.{0,30}OS[ +](\\d+)_(\\d+)(?:_(\\d+)|).{0,30} AppleNews\\/\\d+\\.\\d+(?:\\.\\d+|)", "Mobile Safari UI/WKWebView", " applenews/", 11, NULL, false, NULL, NULL, 0},
    {"(iPod|iPhone|iPad).{1,200}Version/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", "Mobile Safari UI/WKWebView", "version/", 8, NULL, false, NULL, NULL, 0},
    {"(iPod|iPod touch|iPhone|iPad).{0,200} Safari", "Mobile Safari", " safari", 7, NULL, false, NULL, NULL, 0},
    {"(iPod|iPod touch|iPhone|iPad)", "Mobile Safari UI/WKWebView", "", 0, "ipod\nipod touch\niphone\nipad", false, NULL, NULL, 0},
    {"(Watch)(\\d+),(\\d+)", "Apple $1 App", "watch", 5, NULL, false, NULL, NULL, 0},
    {"(Outlook-iOS)/\\d+\\.\\d+\\.prod\\.iphone \\((\\d+)\\.(\\d+)\\.(\\d+)\\)", NULL, "outlook-ios/", 12, NULL, false, NULL, NULL, 0},
    {"(AvantGo) (\\d+).(\\d+)", NULL, "avantgo ", 8, NULL, false, NULL, NULL, 0},
    {"(OneBrowser)/(\\d+).(\\d+)", "ONE Browser", "onebrowser/", 11, NULL, false, NULL, NULL, 0},
    {"(Avant)", NULL, "avant", 5, NULL, false, NULL, NULL, 0},
    {"(QtCarBrowser)", NULL, "qtcarbrowser", 12, NULL, false, NULL, NULL, 0},
    {"^(iBrowser/Mini)(\\d+).(\\d+)", "iBrowser Mini", "ibrowser/mini", 13, NULL, false, NULL, NULL, 0},
    {"^(iBrowser|iRAPP)/(\\d+).(\\d+)", NULL, "", 0, "ibrowser\nirapp", false, NULL, NULL, 0},
    {"^(Nokia)", "Nokia Services (WAP) Browser", "nokia", 5, NULL, false, NULL, NULL, 0},
    {"(NokiaBrowser)/(\\d+)\\.(\\d+).(\\d+)\\.(\\d+)", "Nokia Browser", "nokiabrowser/", 13, NULL, false, NULL, NULL, 0},
    {"(NokiaBrowser)/(\\d+)\\.(\\d+).(\\d+)", "Nokia Browser", "nokiabrowser/", 13, NULL, false, NULL, NULL, 0},
    {"(NokiaBrowser)/(\\d+)\\.(\\d+)", "Nokia Browser", "nokiabrowser/", 13, NULL, false, NULL, NULL, 0},
    {"(BrowserNG)/(\\d+)\\.(\\d+).(\\d+)", "Nokia Browser", "browserng/", 10, NULL, false, NULL, NULL, 0},
    {"(Series60)/5\\.0", "Nokia Browser", "series60/5.0", 12, NULL, false, NULL, NULL, 0},
    {"(Series60)/(\\d+)\\.(\\d+)", "Nokia OSS Browser", "series60/", 9, NULL, false, NULL, NULL, 0},
    {"(S40OviBrowser)/(\\d+)\\.(\\d+)\\.(\\d+)\\.(\\d+)", "Ovi Browser", "s40ovibrowser/", 14, NULL, false, NULL, NULL, 0},
    {"(Nokia)[EN]?(\\d+)", NULL, "nokia", 5, NULL, false, NULL, NULL, 0},
    {"(PlayBook).{1,200}RIM Tablet OS (\\d+)\\.(\\d+)\\.(\\d+)", "BlackBerry WebKit", "playbook", 8, NULL, false, NULL, NULL, 0},
    {"(Black[bB]erry|BB10).{1,200}Version/(\\d+)\\.(\\d+)\\.(\\d+)", "BlackBerry WebKit", "", 0, "blackberry\nbb10", false, NULL, NULL, 0},
    {"(Black[bB]erry)\\s?(\\d+)", "BlackBerry", "blackberry", 10, NULL, false, NULL, NULL, 0},
    {"(OmniWeb)/v(\\d+)\\.(\\d+)", NULL, "omniweb/v", 9, NULL, false, NULL, NULL, 0},
    {"(Blazer)/(\\d+)\\.(\\d+)", "Palm Blazer", "blazer/", 7, NULL, false, NULL, NULL, 0},
    {"(Pre)/(\\d+)\\.(\\d+)", "Palm Pre", "pre/", 4, NULL, false, NULL, NULL, 0},
    {"(ELinks)/(\\d+)\\.(\\d+)", NULL, "elinks/", 7, NULL, false, NULL, NULL, 0},
    {"(ELinks) \\((\\d+)\\.(\\d+)", NULL, "elinks (", 8, NULL, false, NULL, NULL, 0},
    {"(Links) \\((\\d+)\\.(\\d+)", NULL, "links (", 7, NULL, false, NULL, NULL, 0},
    {"(QtWeb) Internet Browser/(\\d+)\\.(\\d+)", NULL, "qtweb internet browser/", 23, NULL, false, NULL, NULL, 0},
    {"(PhantomJS)/(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "phantomjs/", 10, NULL, false, NULL, NULL, 0},
    {"(AppleWebKit)/(\\d+)(?:\\.(\\d+)|)\\+ .{0,200} Safari", "WebKit Nightly", "+ ", 2, NULL, false, NULL, NULL, 0},
    {"(Version)/(\\d+)\\.(\\d+)(?:\\.(\\d+)|).{0,100}Safari/", "Safari", "version/", 8, NULL, false, NULL, NULL, 0},
    {"(Safari)/\\d+", NULL, "safari/", 7, NULL, false, NULL, NULL, 0},
    {"(OLPC)/Update(\\d+)\\.(\\d+)", NULL, "olpc/update", 11, NULL, false, NULL, NULL, 0},
    {"(OLPC)/Update()\\.(\\d+)", NULL, "olpc/update", 11, NULL, false, NULL, NULL, 0},
    {"(SEMC\\-Browser)/(\\d+)\\.(\\d+)", NULL, "semc-browser/", 13, NULL, false, NULL, NULL, 0},
    {"(Teleca)", "Teleca Browser", "teleca", 6, NULL, false, NULL, NULL, 0},
    {"(Phantom)/V(\\d+)\\.(\\d+)", "Phantom Browser", "phantom/v", 9, NULL, false, NULL, NULL, 0},
    {"(Trident)/(7|8)\\.(0)", "IE", "trident/", 8, NULL, false, NULL, NULL, 0},
    {"(Trident)/(6)\\.(0)", "IE", "trident/6.0", 11, NULL, false, NULL, NULL, 0},
    {"(Trident)/(5)\\.(0)", "IE", "trident/5.0", 11, NULL, false, NULL, NULL, 0},
    {"(Trident)/(4)\\.(0)", "IE", "trident/4.0", 11, NULL, false, NULL, NULL, 0},
    {"(Espial)/(\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)", NULL, "espial/", 7, NULL, false, NULL, NULL, 0},
    {"(AppleWebKit)/(\\d+)\\.(\\d+)\\.(\\d+)", "Apple Mail", "applewebkit/", 12, NULL, false, NULL, NULL, 0},
    {"(Firefox)/(\\d+)\\.(\\d+)(?:\\.(\\d+)|$)", NULL, "firefox/", 8, NULL, false, NULL, NULL, 0},
    {"(Firefox)/(\\d+)\\.(\\d+)(pre|[ab]\\d+[a-z]*|)", NULL, "firefox/", 8, NULL, false, NULL, NULL, 0},
    {"([MS]?IE) (\\d+)\\.(\\d+)", "IE", "ie", 2, NULL, false, NULL, NULL, 0},
    {"(python-requests)/(\\d+)\\.(\\d+)", "Python Requests", "python-requests/", 16, NULL, false, NULL, NULL, 0},
    {"\\b(Windows-Update-Agent|WindowsPowerShell|Microsoft-CryptoAPI|SophosUpdateManager|SophosAgent|Debian APT-HTTP|Ubuntu APT-HTTP|libcurl-agent|libwww-perl|urlgrabber|curl|PycURL|Wget|wget2|aria2|Axel|OpenBSD ftp|lftp|jupdate|insomnia|fetch libfetch|akka-http|got|CloudCockpitBackend|ReactorNetty|axios|Jersey|Vert.x-WebClient|Apache-CXF|Go-CF-client|go-resty|AHC|HTTPie)(?:[ /](\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)|)", NULL, "", 0, "windows-update-agent\nwindowspowershell\nmicrosoft-cryptoapi\nsophosupdatemanager\nsophosagent\ndebian apt-http\nubuntu apt-http\nlibcurl-agent\nlibwww-perl\nurlgrabber\ncurl\npycurl\nwget\nwget2\naria2\naxel\nopenbsd ftp\nlftp\njupdate\ninsomnia\nfetch libfetch\nakka-http\ngot\ncloudcockpitbackend\nreactornetty\naxios\njersey\nx-webclient\napache-cxf\ngo-cf-client\ngo-resty\nahc\nhttpie", false, NULL, NULL, 0},
    {"^(cf)\\/(\\d+)\\.(\\d+)\\.(\\S+)", "CloudFoundry", "cf/", 3, NULL, false, NULL, NULL, 0},
    {"^(sap-leonardo-iot-sdk-nodejs) \\/ (\\d+)\\.(\\d+)\\.(\\d+)", NULL, "sap-leonardo-iot-sdk-nodejs / ", 30, NULL, false, NULL, NULL, 0},
    {"^(SAP NetWeaver Application Server) \\(1.0;(\\d{1})(\\d{2})\\)", NULL, "sap netweaver application server (1", 35, NULL, false, NULL, NULL, 0},
    {"^(\\w+-HTTPClient)\\/(\\d+)\\.(\\d+)-(\\S+)", "HTTPClient", "-httpclient", 11, NULL, false, NULL, NULL, 0},
    {"^(go-cli)\\s(\\d+)\\.(\\d+).(\\S+)", NULL, "go-cli", 6, NULL, false, NULL, NULL, 0},
    {"^(Java-EurekaClient|Java-EurekaClient-Replication|HTTPClient|lua-resty-http)\\/v?(\\d+)\\.(\\d+)\\.?(\\d*)", NULL, "", 0, "java-eurekaclient\njava-eurekaclient-replication\nhttpclient\nlua-resty-http", false, NULL, NULL, 0},
    {"^(ping-service|sap xsuaa|Node-oauth|Site24x7|SAP CPI|JAEGER_SECURITY)", NULL, "", 0, "ping-service\nsap xsuaa\nnode-oauth\nsite24x7\nsap cpi\njaeger_security", false, NULL, NULL, 0},
    {"(Python/3\\.\\d{1,3} aiohttp)/(\\d+)\\.(\\d+)\\.(\\d+)", "Python aiohttp", "python/3.", 9, NULL, false, NULL, NULL, 0},
    {"(Java)[/ ]?\\d{1}\\.(\\d+)\\.(\\d+)[_-]*([a-zA-Z0-9]+|)", NULL, "java", 4, NULL, false, NULL, NULL, 0},
    {"(Java)[/ ]?(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "java", 4, NULL, false, NULL, NULL, 0},
    {"(minio-go)/v(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "minio-go/v", 10, NULL, false, NULL, NULL, 0},
    {"^(ureq)[/ ](\\d+)\\.(\\d+).(\\d+)", NULL, "ureq", 4, NULL, false, NULL, NULL, 0},
    {"^(http\\.rb)/(\\d+)\\.(\\d+).(\\d+)", NULL, "http.rb/", 8, NULL, false, NULL, NULL, 0},
    {"^(GuzzleHttp)/(\\d+)\\.(\\d+).(\\d+)", NULL, "guzzlehttp/", 11, NULL, false, NULL, NULL, 0},
    {"^(grab)\\b", NULL, "grab", 4, NULL, false, NULL, NULL, 0},
    {"^(Cyberduck)/(\\d+)\\.(\\d+)\\.(\\d+)(?:\\.\\d+|)", NULL, "cyberduck/", 10, NULL, false, NULL, NULL, 0},
    {"^(S3 Browser) (\\d+)[.-](\\d+)[.-](\\d+)(?:\\s*https?://s3browser\\.com|)", NULL, "s3 browser ", 11, NULL, false, NULL, NULL, 0},
    {"(S3Gof3r)", NULL, "s3gof3r", 7, NULL, false, NULL, NULL, 0},
    {"\\b(ibm-cos-sdk-(?:core|java|js|python))/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", NULL, "ibm-cos-sdk-", 12, NULL, false, NULL, NULL, 0},
    {"^(rusoto)/(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "rusoto/", 7, NULL, false, NULL, NULL, 0},
    {"^(rclone)/v(\\d+)\\.(\\d+)", NULL, "rclone/v", 8, NULL, false, NULL, NULL, 0},
    {"^(Roku)/DVP-(\\d+)\\.(\\d+)", NULL, "roku/dvp-", 9, NULL, false, NULL, NULL, 0},
    {"(Kurio)\\/(\\d+)\\.(\\d+)\\.(\\d+)", "Kurio App", "kurio/", 6, NULL, false, NULL, NULL, 0},
    {"^(Box(?: Sync)?)/(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "box", 3, NULL, false, NULL, NULL, 0},
    {"^(ViaFree|Viafree)-(?:tvOS-)?[A-Z]{2}/(\\d+)\\.(\\d+)\\.(\\d+)", "ViaFree", "viafree", 7, NULL, false, NULL, NULL, 0},
    {"(Transmit)/(\\d+)\\.(\\d+)\\.(\\d+)", NULL, "transmit/", 9, NULL, false, NULL, NULL, 0},
    {"(Download Master)", NULL, "download master", 15, NULL, false, NULL, NULL, 0},
    {"\\b(HTTrack) (\\d+)\\.(\\d+)(?:[\\.\\-](\\d+)|)", NULL, "httrack ", 8, NULL, false, NULL, NULL, 0},
    {"(Ladybird)\\/(\\d+)\\.(\\d+)", NULL, "ladybird/", 9, NULL, false, NULL, NULL, 0},
    {"(MullvadBrowser)/(\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)", NULL, "mullvadbrowser/", 15, NULL, false, NULL, NULL, 0}
};

static struct UaRule OS_RULES[] = {
    {"HbbTV/\\d+\\.\\d+\\.\\d+ \\( ;(LG)E ;NetCast 4.0", NULL, " ( ;lge ;netcast 4", 18, NULL, false, NULL, NULL, 0},
    {"HbbTV/\\d+\\.\\d+\\.\\d+ \\( ;(LG)E ;NetCast 3.0", NULL, " ( ;lge ;netcast 3", 18, NULL, false, NULL, NULL, 0},
    {"HbbTV/1.1.1 \\(;;;;;\\) Maple_2011", "Samsung", "1 (;;;;;) maple_2011", 20, NULL, false, NULL, NULL, 0},
    {"HbbTV/\\d+\\.\\d+\\.\\d+ \\(;(Samsung);SmartTV([0-9]{4});.{0,200}FXPDEUC", NULL, " (;samsung;smarttv", 18, NULL, false, NULL, NULL, 0},
    {"HbbTV/\\d+\\.\\d+\\.\\d+ \\(;(Samsung);SmartTV([0-9]{4});.{0,200}MST12DEUC", NULL, " (;samsung;smarttv", 18, NULL, false, NULL, NULL, 0},
    {"HbbTV/1\\.1\\.1 \\(; (Philips);.{0,200}NETTV/4", NULL, "hbbtv/1.1.1 (; philips;", 23, NULL, false, NULL, NULL, 0},
    {"HbbTV/1\\.1\\.1 \\(; (Philips);.{0,200}NETTV/3", NULL, "hbbtv/1.1.1 (; philips;", 23, NULL, false, NULL, NULL, 0},
    {"HbbTV/1\\.1\\.1 \\(; (Philips);.{0,200}NETTV/2", NULL, "hbbtv/1.1.1 (; philips;", 23, NULL, false, NULL, NULL, 0},
    {"HbbTV/\\d+\\.\\d+\\.\\d+.{0,100}(firetv)-firefox-plugin (\\d+).(\\d+).(\\d+)", "FireHbbTV", "firetv-firefox-plugin ", 22, NULL, false, NULL, NULL, 0},
    {"HbbTV/\\d+\\.\\d+\\.\\d+ \\(.{0,30}; ?([a-zA-Z]+) ?;.{0,30}(201[1-9]).{0,30}\\)", NULL, "hbbtv/", 6, NULL, false, NULL, NULL, 0},
    {"AspiegelBot|PetalBot", "Other", "", 0, "aspiegelbot\npetalbot", false, NULL, NULL, 0},
    {"(Windows Phone) (?:OS[ /])?(\\d+)\\.(\\d+)", NULL, "windows phone ", 14, NULL, false, NULL, NULL, 0},
    {"(CPU[ +]OS|iPhone[ +]OS|CPU[ +]iPhone)[ +]+(\\d+)[_\\.](\\d+)(?:[_\\.](\\d+)|).{0,100}Outlook-iOS-Android", "iOS", "outlook-ios-android", 19, NULL, false, NULL, NULL, 0},
    {"ArcGIS\\.?(iOS|Android)-\\d+\\.\\d+(?:\\.\\d+|)(?:[^\\/]{1,50}|)\\/(\\d+)(?:\\.(\\d+)(?:\\.(\\d+)|)|)", NULL, "arcgis", 6, NULL, false, NULL, NULL, 0},
    {"ArcGISRuntime-(?:Android|iOS)\\/\\d+\\.\\d+(?:\\.\\d+|) \\((Android|iOS) (\\d+)(?:\\.(\\d+)(?:\\.(\\d+)|)|);", NULL, "arcgisruntime-", 14, NULL, false, NULL, NULL, 0},
    {"(Android) (\\d+)(?:\\.(\\d+)).*CrKey", "Chromecast Android", "crkey", 5, NULL, false, NULL, NULL, 0},
    {"Fuchsia.*(CrKey)(?:[/](\\d+)\\.(\\d+)(?:\\.(\\d+)|)|)", "Chromecast Fuchsia", "fuchsia", 7, NULL, false, NULL, NULL, 0},
    {"Linux.*(CrKey)(?:[/](\\d+)\\.(\\d+)(?:\\.(\\d+)|)|).*DeviceType/SmartSpeaker", "Chromecast SmartSpeaker", "devicetype/smartspeaker", 23, NULL, false, NULL, NULL, 0},
    {"Linux.*(CrKey)(?:[/](\\d+)\\.(\\d+)(?:\\.(\\d+)|)|)", "Chromecast Linux", "crkey", 5, NULL, false, NULL, NULL, 0},
    {"(Android)[ \\-/](\\d+)(?:\\.(\\d+)|)(?:[.\\-]([a-z0-9]+)|)", NULL, "android", 7, NULL, false, NULL, NULL, 0},
    {"(Android) Donut", NULL, "android donut", 13, NULL, false, NULL, NULL, 0},
    {"(Android) Eclair", NULL, "android eclair", 14, NULL, false, NULL, NULL, 0},
    {"(Android) Froyo", NULL, "android froyo", 13, NULL, false, NULL, NULL, 0},
    {"(Android) Gingerbread", NULL, "android gingerbread", 19, NULL, false, NULL, NULL, 0},
    {"(Android) Honeycomb", NULL, "android honeycomb", 17, NULL, false, NULL, NULL, 0},
    {"(Android) (\\d+);", NULL, "android ", 8, NULL, false, NULL, NULL, 0},
    {"(Android): (\\d+)(?:\\.(\\d+)(?:\\.(\\d+)|)|);", NULL, "android: ", 9, NULL, false, NULL, NULL, 0},
    {"^UCWEB.{0,200}; (Adr) (\\d+)\\.(\\d+)(?:[.\\-]([a-z0-9]{1,100})|);", "Android", "; adr ", 6, NULL, false, NULL, NULL, 0},
    {"^UCWEB.{0,200}; (iPad|iPh|iPd) OS (\\d+)_(\\d+)(?:_(\\d+)|);", "iOS", "; ", 2, NULL, false, NULL, NULL, 0},
    {"^UCWEB.{0,200}; (wds) (\\d+)\\.(\\d+)(?:\\.(\\d+)|);", "Windows Phone", "; wds ", 6, NULL, false, NULL, NULL, 0},
    {"^(JUC).{0,200}; ?U; ?(?:Android|)(\\d+)\\.(\\d+)(?:[\\.\\-]([a-z0-9]{1,100})|)", "Android", "juc", 3, NULL, false, NULL, NULL, 0},
    {"(android)\\s(?:mobile\\/)(\\d+)(?:\\.(\\d+)(?:\\.(\\d+)|)|)", "Android", "android", 7, NULL, false, NULL, NULL, 0},
    {"Quest", "Android", "quest", 5, NULL, false, NULL, NULL, 0},
    {"(Silk-Accelerated=[a-z]{4,5})", "Android", "silk-accelerated=", 17, NULL, false, NULL, NULL, 0},
    {"(x86_64|aarch64)\\ (\\d+)\\.(\\d+)\\.(\\d+).{0,100}Chrome.{0,100}(?:CitrixChromeApp)$", "Chrome OS", "citrixchromeapp", 15, NULL, false, NULL, NULL, 0},
    {"(XBLWP7)", "Windows Phone", "xblwp7", 6, NULL, false, NULL, NULL, 0},
    {"(Windows ?Mobile)", "Windows Mobile", "windows", 7, NULL, false, NULL, NULL, 0},
    {"(Windows 10)", "Windows", "windows 10", 10, NULL, false, NULL, NULL, 0},
    {"(Windows (?:NT 5\\.2|NT 5\\.1))", "Windows", "", 0, "nt 5.2\nnt 5.1", false, NULL, NULL, 0},
    {"(Win(?:dows NT |32NT\\/)6\\.1)", "Windows", "", 0, "dows nt \n32nt/", false, NULL, NULL, 0},
    {"(Win(?:dows NT |32NT\\/)6\\.0)", "Windows", "", 0, "dows nt \n32nt/", false, NULL, NULL, 0},
    {"(Win 9x 4\\.90)", "Windows", "win 9x 4.90", 11, NULL, false, NULL, NULL, 0},
    {"(Windows NT 6\\.2; ARM;)", "Windows", "windows nt 6.2; arm;", 20, NULL, false, NULL, NULL, 0},
    {"(Win(?:dows NT |32NT\\/)6\\.2)", "Windows", "", 0, "dows nt \n32nt/", false, NULL, NULL, 0},
    {"(Windows NT 6\\.3; ARM;)", "Windows", "windows nt 6.3; arm;", 20, NULL, false, NULL, NULL, 0},
    {"(Win(?:dows NT |32NT\\/)6\\.3)", "Windows", "", 0, "dows nt \n32nt/", false, NULL, NULL, 0},
    {"(Win(?:dows NT |32NT\\/)6\\.4)", "Windows", "", 0, "dows nt \n32nt/", false, NULL, NULL, 0},
    {"(Windows NT 10\\.0)", "Windows", "windows nt 10.0", 15, NULL, false, NULL, NULL, 0},
    {"(Windows NT 5\\.0)", "Windows", "windows nt 5.0", 14, NULL, false, NULL, NULL, 0},
    {"(WinNT4.0)", "Windows", "winnt4", 6, NULL, false, NULL, NULL, 0},
    {"(Windows ?CE)", "Windows", "ce", 2, NULL, false, NULL, NULL, 0},
    {"Win(?:dows)? ?(95|98|3.1|NT|ME|2000|XP|Vista|7|CE)", "Windows", "win", 3, NULL, false, NULL, NULL, 0},
    {"Win16", "Windows", "win16", 5, NULL, false, NULL, NULL, 0},
    {"Win32", "Windows", "win32", 5, NULL, false, NULL, NULL, 0},
    {"^Box.{0,200}Windows/([\\d.]+);", "Windows", "box", 3, NULL, false, NULL, NULL, 0},
    {"(Tizen)[/ ](\\d+)\\.(\\d+)", NULL, "tizen", 5, NULL, false, NULL, NULL, 0},
    {"Intel Mac OS X.+(CriOS|EdgiOS)/\\d+", "iOS", "intel mac os x", 14, NULL, false, NULL, NULL, 0},
    {"((?:Mac[ +]?|; )OS[ +]X)[\\s+/](?:(\\d+)[_.](\\d+)(?:[_.](\\d+)|)|Mach-O)", "Mac OS X", "os", 2, NULL, false, NULL, NULL, 0},
    {"Mac OS X\\s.{1,50}\\s(\\d+).(\\d+).(\\d+)", "Mac OS X", "mac os x", 8, NULL, false, NULL, NULL, 0},
    {" (Dar)(win)/(9).(\\d+).{0,100}\\((?:i386|x86_64|Power Macintosh)\\)", "Mac OS X", " darwin/9", 9, NULL, false, NULL, NULL, 0},
    {" (Dar)(win)/(10).(\\d+).{0,100}\\((?:i386|x86_64)\\)", "Mac OS X", " darwin/10", 10, NULL, false, NULL, NULL, 0},
    {" (Dar)(win)/(11).(\\d+).{0,100}\\((?:i386|x86_64)\\)", "Mac OS X", " darwin/11", 10, NULL, false, NULL, NULL, 0},
    {" (Dar)(win)/(12).(\\d+).{0,100}\\((?:i386|x86_64)\\)", "Mac OS X", " darwin/12", 10, NULL, false, NULL, NULL, 0},
    {" (Dar)(win)/(13).(\\d+).{0,100}\\((?:i386|x86_64)\\)", "Mac OS X", " darwin/13", 10, NULL, false, NULL, NULL, 0},
    {"Mac_PowerPC", "Mac OS", "mac_powerpc", 11, NULL, false, NULL, NULL, 0},
    {"(?:PPC|Intel) (Mac OS X)", NULL, " mac os x", 9, NULL, false, NULL, NULL, 0},
    {"^Box.{0,200};(Darwin)/(10)\\.(1\\d)(?:\\.(\\d+)|)", "Mac OS X", ";darwin/10.", 11, NULL, false, NULL, NULL, 0},
    {"darwin; arm64", "Mac OS X", "darwin; arm64", 13, NULL, false, NULL, NULL, 0},
    {"(Apple\\s?TV)(?:/(\\d+)\\.(\\d+)|)", "ATV OS X", "apple", 5, NULL, false, NULL, NULL, 0},
    {"(CPU[ +]OS|iPhone[ +]OS|CPU[ +]iPhone|CPU IPhone OS|CPU iPad OS)[ +]+(\\d+)[_\\.](\\d+)(?:[_\\.](\\d+)|)", "iOS", "", 0, "cpu\niphone\ncpu iphone os\ncpu ipad os", false, NULL, NULL, 0},
    {"(iPhone|iPad|iPod); Opera", "iOS", "; opera", 7, NULL, false, NULL, NULL, 0},
    {"(iPhone|iPad|iPod).{0,100}Mac OS X.{0,100}Version/(\\d+)\\.(\\d+)", "iOS", "mac os x", 8, NULL, false, NULL, NULL, 0},
    {"(CFNetwork)/(5)48\\.0\\.3.{0,100} Darwin/11\\.0\\.0", "iOS", "cfnetwork/548.0.3", 17, NULL, false, NULL, NULL, 0},
    {"(CFNetwork)/(5)48\\.(0)\\.4.{0,100} Darwin/(1)1\\.0\\.0", "iOS", "cfnetwork/548.0.4", 17, NULL, false, NULL, NULL, 0},
    {"(CFNetwork)/(5)48\\.(1)\\.4", "iOS", "cfnetwork/548.1.4", 17, NULL, false, NULL, NULL, 0},
    {"(CFNetwork)/(4)85\\.1(3)\\.9", "iOS", "cfnetwork/485.13.9", 18, NULL, false, NULL, NULL, 0},
    {"(CFNetwork)/(6)09\\.(1)\\.4", "iOS", "cfnetwork/609.1.4", 17, NULL, false, NULL, NULL, 0},
    {"(CFNetwork)/(6)(0)9", "iOS", "cfnetwork/609", 13, NULL, false, NULL, NULL, 0},
    {"(CFNetwork)/6(7)2\\.(1)\\.13", "iOS", "cfnetwork/672.1.13", 18, NULL, false, NULL, NULL, 0},
    {"(CFNetwork)/6(7)2\\.(1)\\.(1)4", "iOS", "cfnetwork/672.1.14", 18, NULL, false, NULL, NULL, 0},
    {"(CF)(Network)/6(7)(2)\\.1\\.15", "iOS", "cfnetwork/672.1.15", 18, NULL, false, NULL, NULL, 0},
    {"(CFNetwork)/6(7)2\\.(0)\\.(?:2|8)", "iOS", "cfnetwork/672.0.", 16, NULL, false, NULL, NULL, 0},
    {"(CFNetwork)/709\\.1", "iOS", "cfnetwork/709.1", 15, NULL, false, NULL, NULL, 0},
    {"(CF)(Network)/711\\.(\\d)", "iOS", "cfnetwork/711.", 14, NULL, false, NULL, NULL, 0},
    {"(CF)(Network)/(720)\\.(\\d)", "Mac OS X", "cfnetwork/720.", 14, NULL, false, NULL, NULL, 0},
    {"(CF)(Network)/(760)\\.(\\d)", "Mac OS X", "cfnetwork/760.", 14, NULL, false, NULL, NULL, 0},
    {"CFNetwork/7.{0,100} Darwin/15\\.4\\.\\d+", "iOS", " darwin/15.4.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/7.{0,100} Darwin/15\\.5\\.\\d+", "iOS", " darwin/15.5.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/7.{0,100} Darwin/15\\.6\\.\\d+", "iOS", " darwin/15.6.", 13, NULL, false, NULL, NULL, 0},
    {"(CF)(Network)/758\\.(\\d)", "iOS", "cfnetwork/758.", 14, NULL, false, NULL, NULL, 0},
    {"CFNetwork/808\\.3 Darwin/16\\.3\\.\\d+", "iOS", "cfnetwork/808.3 darwin/16.3.", 28, NULL, false, NULL, NULL, 0},
    {"(CF)(Network)/808\\.(\\d)", "iOS", "cfnetwork/808.", 14, NULL, false, NULL, NULL, 0},
    {"CFNetwork/.{0,100} Darwin/17\\.\\d+.{0,100}\\(x86_64\\)", "Mac OS X", " darwin/17.", 11, NULL, false, NULL, NULL, 0},
    {"CFNetwork/.{0,100} Darwin/16\\.\\d+.{0,100}\\(x86_64\\)", "Mac OS X", " darwin/16.", 11, NULL, false, NULL, NULL, 0},
    {"CFNetwork/8.{0,100} Darwin/15\\.\\d+.{0,100}\\(x86_64\\)", "Mac OS X", " darwin/15.", 11, NULL, false, NULL, NULL, 0},
    {"CFNetwork/.{0,100} Darwin/(9)\\.\\d+", "iOS", " darwin/9.", 10, NULL, false, NULL, NULL, 0},
    {"CFNetwork/.{0,100} Darwin/(10)\\.\\d+", "iOS", " darwin/10.", 11, NULL, false, NULL, NULL, 0},
    {"CFNetwork/.{0,100} Darwin/(11)\\.\\d+", "iOS", " darwin/11.", 11, NULL, false, NULL, NULL, 0},
    {"CFNetwork/.{0,100} Darwin/(13)\\.\\d+", "iOS", " darwin/13.", 11, NULL, false, NULL, NULL, 0},
    {"CFNetwork/6.{0,100} Darwin/(14)\\.\\d+", "iOS", " darwin/14.", 11, NULL, false, NULL, NULL, 0},
    {"CFNetwork/7.{0,100} Darwin/(14)\\.\\d+", "iOS", " darwin/14.", 11, NULL, false, NULL, NULL, 0},
    {"CFNetwork/7.{0,100} Darwin/(15)\\.\\d+", "iOS", " darwin/15.", 11, NULL, false, NULL, NULL, 0},
    {"CFNetwork/8.{0,100} Darwin/16\\.5\\.\\d+", "iOS", " darwin/16.5.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/8.{0,100} Darwin/16\\.6\\.\\d+", "iOS", " darwin/16.6.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/8.{0,100} Darwin/16\\.7\\.\\d+", "iOS", " darwin/16.7.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/8.{0,100} Darwin/(16)\\.\\d+", "iOS", " darwin/16.", 11, NULL, false, NULL, NULL, 0},
    {"CFNetwork/8.{0,100} Darwin/17\\.0\\.\\d+", "iOS", " darwin/17.0.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/8.{0,100} Darwin/17\\.2\\.\\d+", "iOS", " darwin/17.2.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/8.{0,100} Darwin/17\\.3\\.\\d+", "iOS", " darwin/17.3.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/8.{0,100} Darwin/17\\.4\\.\\d+", "iOS", " darwin/17.4.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/8.{0,100} Darwin/17\\.5\\.\\d+", "iOS", " darwin/17.5.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/9.{0,100} Darwin/17\\.6\\.\\d+", "iOS", " darwin/17.6.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/9.{0,100} Darwin/17\\.7\\.\\d+", "iOS", " darwin/17.7.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/8.{0,100} Darwin/(17)\\.\\d+", "iOS", " darwin/17.", 11, NULL, false, NULL, NULL, 0},
    {"CFNetwork/9.{0,100} Darwin/18\\.0\\.\\d+", "iOS", " darwin/18.0.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/9.{0,100} Darwin/18\\.2\\.\\d+", "iOS", " darwin/18.2.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/9.{0,100} Darwin/18\\.5\\.\\d+", "iOS", " darwin/18.5.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/9.{0,100} Darwin/18\\.6\\.\\d+", "iOS", " darwin/18.6.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/9.{0,100} Darwin/18\\.7\\.\\d+", "iOS", " darwin/18.7.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/9.{0,100} Darwin/(18)\\.\\d+", "iOS", " darwin/18.", 11, NULL, false, NULL, NULL, 0},
    {"CFNetwork/11.{0,100} Darwin/19\\.2\\.\\d+", "iOS", " darwin/19.2.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/11.{0,100} Darwin/19\\.3\\.\\d+", "iOS", " darwin/19.3.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/11.{0,100} Darwin/19\\.4\\.\\d+", "iOS", " darwin/19.4.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/11.{0,100} Darwin/19\\.5\\.\\d+", "iOS", " darwin/19.5.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/11.{0,100} Darwin/19\\.6\\.\\d+", "iOS", " darwin/19.6.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/1[01].{0,100} Darwin/19\\.\\d+", "iOS", " darwin/19.", 11, NULL, false, NULL, NULL, 0},
    {"CFNetwork/12.{0,100} Darwin/20\\.1\\.\\d+", "iOS", " darwin/20.1.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/12.{0,100} Darwin/20\\.2\\.\\d+", "iOS", " darwin/20.2.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/12.{0,100} Darwin/20\\.3\\.\\d+", "iOS", " darwin/20.3.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/12.{0,100} Darwin/20\\.4\\.\\d+", "iOS", " darwin/20.4.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/12.{0,100} Darwin/20\\.5\\.\\d+", "iOS", " darwin/20.5.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/12.{0,100} Darwin/20\\.6\\.\\d+", "iOS", " darwin/20.6.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/.{0,100} Darwin/(20)\\.\\d+", "iOS", " darwin/20.", 11, NULL, false, NULL, NULL, 0},
    {"CFNetwork/13.{0,100} Darwin/21\\.0\\.\\d+", "iOS", " darwin/21.0.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/13.{0,100} Darwin/21\\.1\\.\\d+", "iOS", " darwin/21.1.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/13.{0,100} Darwin/21\\.2\\.\\d+", "iOS", " darwin/21.2.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/13.{0,100} Darwin/21\\.3\\.\\d+", "iOS", " darwin/21.3.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/13.{0,100} Darwin/21\\.4\\.\\d+", "iOS", " darwin/21.4.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/13.{0,100} Darwin/21\\.5\\.\\d+", "iOS", " darwin/21.5.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/13.{0,100} Darwin/21\\.6\\.\\d+", "iOS", " darwin/21.6.", 13, NULL, false, NULL, NULL, 0},
    {"CFNetwork/.{0,100} Darwin/(21)\\.\\d+", "iOS", " darwin/21.", 11, NULL, false, NULL, NULL, 0},
    {"CFNetwork/.{0,100} Darwin/22\\.([0-5])\\.\\d+", "iOS", " darwin/22.", 11, NULL, false, NULL, NULL, 0},
    {"CFNetwork/.{0,100} Darwin/(22)\\.\\d+", "iOS", " darwin/22.", 11, NULL, false, NULL, NULL, 0},
    {"CFNetwork/.{0,100} Darwin/23\\.([0-5])\\.\\d+", "iOS", " darwin/23.", 11, NULL, false, NULL, NULL, 0},
    {"CFNetwork/.{0,100} Darwin/(23)\\.\\d+", "iOS", " darwin/23.", 11, NULL, false, NULL, NULL, 0},
    {"CFNetwork/.{0,100} Darwin/24\\.([0-5])\\.\\d+", "iOS", " darwin/24.", 11, NULL, false, NULL, NULL, 0},
    {"CFNetwork/.{0,100} Darwin/(24)\\.\\d+", "iOS", " darwin/24.", 11, NULL, false, NULL, NULL, 0},
    {"CFNetwork/.{0,100} Darwin/", "iOS", "cfnetwork/", 10, NULL, false, NULL, NULL, 0},
    {"\\b(iOS[ /]|iOS; |iPhone(?:/| v|[ _]OS[/,]|; | OS : |\\d,\\d/|\\d,\\d; )|iPad/)(\\d{1,2})[_\\.](\\d{1,2})(?:[_\\.](\\d+)|)", "iOS", "", 0, "ios\nios; \niphone\nipad/", false, NULL, NULL, 0},
    {"\\((iOS);", NULL, "(ios;", 5, NULL, false, NULL, NULL, 0},
    {"(watchOS)[/ ](\\d+)\\.(\\d+)(?:\\.(\\d+)|)", "WatchOS", "watchos", 7, NULL, false, NULL, NULL, 0},
    {"Outlook-(iOS)/\\d+\\.\\d+\\.prod\\.iphone", NULL, "outlook-ios/", 12, NULL, false, NULL, NULL, 0},
    {"(iPod|iPhone|iPad)", "iOS", "", 0, "ipod\niphone\nipad", false, NULL, NULL, 0},
    {"(tvOS)[/ ](\\d+)\\.(\\d+)(?:\\.(\\d+)|)", "tvOS", "tvos", 4, NULL, false, NULL, NULL, 0},
    {"(CrOS) [a-z0-9_]+ (\\d+)\\.(\\d+)(?:\\.(\\d+)|)", "Chrome OS", "cros ", 5, NULL, false, NULL, NULL, 0},
    {"([Dd]ebian)", "Debian", "debian", 6, NULL, false, NULL, NULL, 0},
    {"(Linux Mint)(?:/(\\d+)|)", NULL, "linux mint", 10, NULL, false, NULL, NULL, 0},
    {"(Mandriva)(?: Linux|)/(?:[\\d.-]+m[a-z]{2}(\\d+).(\\d)|)", NULL, "mandriva", 8, NULL, false, NULL, NULL, 0},
    {"(Symbian[Oo][Ss])[/ ](\\d+)\\.(\\d+)", "Symbian OS", "symbianos", 9, NULL, false, NULL, NULL, 0},
    {"(Symbian/3).{1,200}NokiaBrowser/7\\.3", "Symbian^3 Anna", "nokiabrowser/7.3", 16, NULL, false, NULL, NULL, 0},
    {"(Symbian/3).{1,200}NokiaBrowser/7\\.4", "Symbian^3 Belle", "nokiabrowser/7.4", 16, NULL, false, NULL, NULL, 0},
    {"(Symbian/3)", "Symbian^3", "symbian/3", 9, NULL, false, NULL, NULL, 0},
    {"\\b(Series 60|SymbOS|S60Version|S60V\\d|S60\\b)", "Symbian OS", "", 0, "series 60\nsymbos\ns60version\ns60v\ns60", false, NULL, NULL, 0},
    {"(MeeGo)", NULL, "meego", 5, NULL, false, NULL, NULL, 0},
    {"Symbian [Oo][Ss]", "Symbian OS", "symbian os", 10, NULL, false, NULL, NULL, 0},
    {"Series40;", "Nokia Series 40", "series40;", 9, NULL, false, NULL, NULL, 0},
    {"Series30Plus;", "Nokia Series 30 Plus", "series30plus;", 13, NULL, false, NULL, NULL, 0},
    {"(BB10);.{1,200}Version/(\\d+)\\.(\\d+)\\.(\\d+)", "BlackBerry OS", "bb10;", 5, NULL, false, NULL, NULL, 0},
    {"(Black[Bb]erry)[0-9a-z]+/(\\d+)\\.(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", "BlackBerry OS", "blackberry", 10, NULL, false, NULL, NULL, 0},
    {"(Black[Bb]erry).{1,200}Version/(\\d+)\\.(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", "BlackBerry OS", "blackberry", 10, NULL, false, NULL, NULL, 0},
    {"(RIM Tablet OS) (\\d+)\\.(\\d+)\\.(\\d+)", "BlackBerry Tablet OS", "rim tablet os ", 14, NULL, false, NULL, NULL, 0},
    {"(Play[Bb]ook)", "BlackBerry Tablet OS", "playbook", 8, NULL, false, NULL, NULL, 0},
    {"(Black[Bb]erry)", "BlackBerry OS", "blackberry", 10, NULL, false, NULL, NULL, 0},
    {"(K[Aa][Ii]OS)\\/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", "KaiOS", "kaios/", 6, NULL, false, NULL, NULL, 0},
    {"\\((?:Mobile|Tablet);.{1,200}Gecko/18.0 Firefox/\\d+\\.\\d+", "Firefox OS", "0 firefox/", 10, NULL, false, NULL, NULL, 0},
    {"\\((?:Mobile|Tablet);.{1,200}Gecko/18.1 Firefox/\\d+\\.\\d+", "Firefox OS", "1 firefox/", 10, NULL, false, NULL, NULL, 0},
    {"\\((?:Mobile|Tablet);.{1,200}Gecko/26.0 Firefox/\\d+\\.\\d+", "Firefox OS", "0 firefox/", 10, NULL, false, NULL, NULL, 0},
    {"\\((?:Mobile|Tablet);.{1,200}Gecko/28.0 Firefox/\\d+\\.\\d+", "Firefox OS", "0 firefox/", 10, NULL, false, NULL, NULL, 0},
    {"\\((?:Mobile|Tablet);.{1,200}Gecko/30.0 Firefox/\\d+\\.\\d+", "Firefox OS", "0 firefox/", 10, NULL, false, NULL, NULL, 0},
    {"\\((?:Mobile|Tablet);.{1,200}Gecko/32.0 Firefox/\\d+\\.\\d+", "Firefox OS", "0 firefox/", 10, NULL, false, NULL, NULL, 0},
    {"\\((?:Mobile|Tablet);.{1,200}Gecko/34.0 Firefox/\\d+\\.\\d+", "Firefox OS", "0 firefox/", 10, NULL, false, NULL, NULL, 0},
    {"\\((?:Mobile|Tablet);.{1,200}Firefox/\\d+\\.\\d+", "Firefox OS", "firefox/", 8, NULL, false, NULL, NULL, 0},
    {"(BREW)[ /](\\d+)\\.(\\d+)\\.(\\d+)", NULL, "brew", 4, NULL, false, NULL, NULL, 0},
    {"(BREW);", NULL, "brew;", 5, NULL, false, NULL, NULL, 0},
    {"(Brew MP|BMP)[ /](\\d+)\\.(\\d+)\\.(\\d+)", "Brew MP", "", 0, "brew mp\nbmp", false, NULL, NULL, 0},
    {"BMP;", "Brew MP", "bmp;", 4, NULL, false, NULL, NULL, 0},
    {"(GoogleTV)(?: (\\d+)\\.(\\d+)(?:\\.(\\d+)|)|/[\\da-z]+)", NULL, "googletv", 8, NULL, false, NULL, NULL, 0},
    {"(WebTV)/(\\d+).(\\d+)", NULL, "webtv/", 6, NULL, false, NULL, NULL, 0},
    {"(hpw|web)OS/(\\d+)\\.(\\d+)(?:\\.(\\d+)|)", "webOS", "", 0, "hpw\nweb", false, NULL, NULL, 0},
    {"(VRE);", NULL, "vre;", 4, NULL, false, NULL, NULL, 0},
    {"(Fedora|Red Hat|PCLinuxOS|Puppy|Ubuntu|Kindle|Bada|Sailfish|Lubuntu|BackTrack|Slackware|(?:Free|Open|Net|\\b)BSD)[/ ](\\d+)\\.(\\d+)(?:\\.(\\d+)|)(?:\\.(\\d+)|)", NULL, "", 0, "fedora\nred hat\npclinuxos\npuppy\nubuntu\nkindle\nbada\nsailfish\nlubuntu\nbacktrack\nslackware\nbsd", false, NULL, NULL, 0},
    {"(Linux)[ /](\\d+)\\.(\\d+)(?:\\.(\\d+)|).{0,100}gentoo", "Gentoo", "gentoo", 6, NULL, false, NULL, NULL, 0},
    {"\\((Bada);", NULL, "(bada;", 6, NULL, false, NULL, NULL, 0},
    {"(Windows|Android|WeTab|Maemo|Web0S)", NULL, "", 0, "windows\nandroid\nwetab\nmaemo\nweb0s", false, NULL, NULL, 0},
    {"(Ubuntu|Kubuntu|Arch Linux|CentOS|Slackware|Gentoo|openSUSE|SUSE|Red Hat|Fedora|PCLinuxOS|Mageia|SerenityOS|(?:Free|Open|Net|\\b)BSD)", NULL, "", 0, "ubuntu\nkubuntu\narch linux\ncentos\nslackware\ngentoo\nopensuse\nsuse\nred hat\nfedora\npclinuxos\nmageia\nserenityos\nbsd", false, NULL, NULL, 0},
    {"(Linux)(?:[ /](\\d+)\\.(\\d+)(?:\\.(\\d+)|)|)", NULL, "linux", 5, NULL, false, NULL, NULL, 0},
    {"SunOS", "Solaris", "sunos", 5, NULL, false, NULL, NULL, 0},
    {"\\(linux-gnu\\)", "Linux", "(linux-gnu)", 11, NULL, false, NULL, NULL, 0},
    {"\\(x86_64-redhat-linux-gnu\\)", "Red Hat", "(x86_64-redhat-linux-gnu)", 25, NULL, false, NULL, NULL, 0},
    {"\\((freebsd)(\\d+)\\.(\\d+)\\)", "FreeBSD", "(freebsd", 8, NULL, false, NULL, NULL, 0},
    {"linux", "Linux", "linux", 5, NULL, false, NULL, NULL, 0},
    {"^(Roku)/DVP-(\\d+)\\.(\\d+)", NULL, "roku/dvp-", 9, NULL, false, NULL, NULL, 0},
    {"os\\/macos[#]?(\\d*)[.]?(\\d*)[.]?(\\d*)", "Mac OS X", "os/macos", 8, NULL, false, NULL, NULL, 0},
    {"(HarmonyOS)[\\s;]+(\\d+|)\\.?(\\d+|)\\.?(\\d+|)", NULL, "harmonyos", 9, NULL, false, NULL, NULL, 0}
};

static struct UaRule DEV_RULES[] = {
    {"^.{0,100}?(?:(?:iPhone|Windows CE|Windows Phone|Android).{0,300}(?:(?:Bot|Yeti)-Mobile|YRSpider|BingPreview|bots?/\\d|(?:bot|spider)\\.html|Google-InspectionTool)|AdsBot-Google-Mobile.{0,200}iPhone)", "Spider", "", 0, "bot\nyeti\nyrspider\nbingpreview\n.html\ngoogle-inspectiontool\nadsbot-google-mobile", true, NULL, NULL, 0},
    {"^.{0,100}?(?:DoCoMo|\\bMOT\\b|\\bLG\\b|Nokia|Samsung|SonyEricsson).{0,200}(?:(?:Bot|Yeti)-Mobile|bots?/\\d|(?:bot|crawler)\\.html|(?:jump|google|Wukong)bot|ichiro/mobile|/spider|YahooSeeker)", "Spider", "", 0, "bot\nyeti\n.html\njump\ngoogle\nwukong\nichiro/mobile\n/spider\nyahooseeker", true, NULL, NULL, 0},
    {" PTST/\\d+(?:\\.\\d+|)$", "Spider", " ptst/", 6, NULL, false, NULL, NULL, 0},
    {"X11; Datanyze; Linux", "Spider", "x11; datanyze; linux", 20, NULL, false, NULL, NULL, 0},
    {"Mozilla.{1,100}Mobile.{1,100}(AspiegelBot|PetalBot)", "Spider", "", 0, "aspiegelbot\npetalbot", false, NULL, NULL, 0},
    {"Mozilla.{0,200}(AspiegelBot|PetalBot)", "Spider", "", 0, "aspiegelbot\npetalbot", false, NULL, NULL, 0},
    {"\\bSmartWatch {0,2}\\( {0,2}([^;]{1,200}) {0,2}; {0,2}([^;]{1,200}) {0,2};", NULL, "smartwatch", 10, NULL, false, NULL, NULL, 0},
    {"Android Application[^\\-]{1,300} - (Sony) ?(Ericsson|) (.{1,200}) \\w{1,20} - ", NULL, "android application", 19, NULL, false, NULL, NULL, 0},
    {"Android Application[^\\-]{1,300} - (?:HTC|HUAWEI|LGE|LENOVO|MEDION|TCT) (HTC|HUAWEI|LG|LENOVO|MEDION|ALCATEL)[ _\\-](.{1,200}) \\w{1,20} - ", NULL, "android application", 19, NULL, true, NULL, NULL, 0},
    {"Android Application[^\\-]{1,300} - ([^ ]+) (.{1,200}) \\w{1,20} - ", NULL, "android application", 19, NULL, false, NULL, NULL, 0},
    {"; {0,2}([BLRQ]C\\d{4}[A-Z]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "", 0, " build\n) applewebkit", false, NULL, NULL, 0},
    {"; {0,2}(?:3Q_)([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "3q_", 3, NULL, false, NULL, NULL, 0},
    {"Android [34].{0,200}; {0,2}(A100|A101|A110|A200|A210|A211|A500|A501|A510|A511|A700(?: Lite| 3G|)|A701|B1-A71|A1-\\d{3}|B1-\\d{3}|V360|V370|W500|W500P|W501|W501P|W510|W511|W700|Slider SL101|DA22[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "", 0, "a100\na101\na110\na200\na210\na211\na500\na501\na510\na511\na700\na701\nb1-a71\na1-\nb1-\nv360\nv370\nw500\nw500p\nw501\nw501p\nw510\nw511\nw700\nslider sl101\nda22", false, NULL, NULL, 0},
    {"; {0,2}Acer Iconia Tab ([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "acer iconia tab ", 16, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Z1[1235]0|E320[^/]{0,10}|S500|S510|Liquid[^;/]{0,30}|Iconia A\\d+)(?: Build|\\) AppleWebKit)", NULL, "", 0, "z1\ne320\ns500\ns510\nliquid\niconia a", false, NULL, NULL, 0},
    {"; {0,2}(Acer |ACER )([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "acer ", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Advent |)(Vega(?:Bean|Comb|)).{0,200}?(?: Build|\\) AppleWebKit)", NULL, "vega", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Ainol |)((?:NOVO|[Nn]ovo)[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "novo", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}AIRIS[ _\\-]?([^/;\\)]+) {0,2}(?:;|\\)|Build)", NULL, "airis", 5, NULL, true, NULL, NULL, 0},
    {"; {0,2}(OnePAD[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "onepad", 6, NULL, true, NULL, NULL, 0},
    {"; {0,2}Airpad[ \\-]([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "airpad", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(one ?touch) (EVO7|T10|T20)(?: Build|\\) AppleWebKit)", NULL, "touch", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:alcatel[ _]|)(?:(?:one[ _]?touch[ _])|ot[ \\-])([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "", 0, "touch\not", true, NULL, NULL, 0},
    {"; {0,2}(TCL)[ _]([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "tcl", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Vodafone Smart II|Optimus_Madrid)(?: Build|\\) AppleWebKit)", NULL, "", 0, "vodafone smart ii\noptimus_madrid", false, NULL, NULL, 0},
    {"; {0,2}BASE_Lutea_3(?: Build|\\) AppleWebKit)", NULL, "base_lutea_3", 12, NULL, false, NULL, NULL, 0},
    {"; {0,2}BASE_Varia(?: Build|\\) AppleWebKit)", NULL, "base_varia", 10, NULL, false, NULL, NULL, 0},
    {"; {0,2}((?:FINE|Fine)\\d[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "fine", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}(ALLVIEW[ _]?|Allview[ _]?)((?:Speed|SPEED).{0,200}?)(?: Build|\\) AppleWebKit)", NULL, "allview", 7, NULL, false, NULL, NULL, 0},
    {"; {0,2}(ALLVIEW[ _]?|Allview[ _]?|)(AX1_Shine|AX2_Frenzy)(?: Build|\\) AppleWebKit)", NULL, "", 0, "ax1_shine\nax2_frenzy", false, NULL, NULL, 0},
    {"; {0,2}(ALLVIEW[ _]?|Allview[ _]?)([^;/]*?)(?: Build|\\) AppleWebKit)", NULL, "allview", 7, NULL, false, NULL, NULL, 0},
    {"; {0,2}(A13-MID)(?: Build|\\) AppleWebKit)", NULL, "a13-mid", 7, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Allwinner)[ _\\-]?([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "allwinner", 9, NULL, false, NULL, NULL, 0},
    {"; {0,2}(A651|A701B?|A702|A703|A705|A706|A707|A711|A712|A713|A717|A722|A785|A801|A802|A803|A901|A902|A1002|A1003|A1006|A1007|A9701|A9703|Q710|Q80)(?: Build|\\) AppleWebKit)", NULL, "", 0, "a651\na701\na702\na703\na705\na706\na707\na711\na712\na713\na717\na722\na785\na801\na802\na803\na901\na902\na1002\na1003\na1006\na1007\na9701\na9703\nq710\nq80", false, NULL, NULL, 0},
    {"; {0,2}(?:AMOI|Amoi)[ _]([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "amoi", 4, NULL, false, NULL, NULL, 0},
    {"^(?:AMOI|Amoi)[ _]([^;/]{1,100}?) Linux", NULL, "amoi", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}(MW(?:0[789]|10)[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "mw", 2, NULL, false, NULL, NULL, 0},
    {"; {0,2}(G7|M1013|M1015G|M11[CG]?|M-?12[B]?|M15|M19[G]?|M30[ACQ]?|M31[GQ]|M32|M33[GQ]|M36|M37|M38|M701T|M710|M712B|M713|M715G|M716G|M71(?:G|GS|T|)|M72[T]?|M73[T]?|M75[GT]?|M77G|M79T|M7L|M7LN|M81|M810|M81T|M82|M92|M92KS|M92S|M717G|M721|M722G|M723|M725G|M739|M785|M791|M92SK|M93D)(?: Build|\\) AppleWebKit)", NULL, "", 0, "g7\nm1013\nm1015g\nm11\n12\nm15\nm19\nm30\nm31\nm32\nm33\nm36\nm37\nm38\nm701t\nm710\nm712b\nm713\nm715g\nm716g\nm71\nm72\nm73\nm75\nm77g\nm79t\nm7l\nm7ln\nm81\nm810\nm81t\nm82\nm92\nm92ks\nm92s\nm717g\nm721\nm722g\nm723\nm725g\nm739\nm785\nm791\nm92sk\nm93d", false, NULL, NULL, 0},
    {"; {0,2}Aoson ([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "aoson ", 6, NULL, true, NULL, NULL, 0},
    {"; {0,2}[Aa]panda[ _\\-]([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "apanda", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:ARCHOS|Archos) ?(GAMEPAD.{0,200}?)(?: Build|\\) AppleWebKit)", NULL, "gamepad", 7, NULL, false, NULL, NULL, 0},
    {"ARCHOS; GOGI; ([^;]{1,200});", NULL, "archos; gogi; ", 14, NULL, false, NULL, NULL, 0},
    {"(?:ARCHOS|Archos)[ _]?(.{0,200}?)(?: Build|[;/\\(\\)\\-]|$)", NULL, "archos", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(AN(?:7|8|9|10|13)[A-Z0-9]{1,4})(?: Build|\\) AppleWebKit)", NULL, "an", 2, NULL, false, NULL, NULL, 0},
    {"; {0,2}(A28|A32|A43|A70(?:BHT|CHT|HB|S|X)|A101(?:B|C|IT)|A7EB|A7EB-WK|101G9|80G9)(?: Build|\\) AppleWebKit)", NULL, "", 0, "a28\na32\na43\na70\na101\na7eb\na7eb-wk\n101g9\n80g9", false, NULL, NULL, 0},
    {"; {0,2}(PAD-FMD[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "pad-fmd", 7, NULL, false, NULL, NULL, 0},
    {"; {0,2}(BioniQ) ?([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "bioniq", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(AN\\d[^;/]{1,100}|ARCHM\\d+)(?: Build|\\) AppleWebKit)", NULL, "", 0, "an\narchm", false, NULL, NULL, 0},
    {"; {0,2}(?:ARNOVA|Arnova) ?([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "arnova", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:ASSISTANT |)(AP)-?([1789]\\d{2}[A-Z]{0,2}|80104)(?: Build|\\) AppleWebKit)", NULL, "ap", 2, NULL, false, NULL, NULL, 0},
    {"; {0,2}(ME17\\d[^;/]*|ME3\\d{2}[^;/]{1,100}|K00[A-Z]|Nexus 10|Nexus 7(?: 2013|)|PadFone[^;/]*|Transformer[^;/]*|TF\\d{3}[^;/]*|eeepc)(?: Build|\\) AppleWebKit)", NULL, "", 0, "me17\nme3\nk00\nnexus 10\nnexus 7\npadfone\ntransformer\ntf\neeepc", false, NULL, NULL, 0},
    {"; {0,2}ASUS[ _]{0,10}([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "asus", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}Garmin-Asus ([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "garmin-asus ", 12, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Garminfone)(?: Build|\\) AppleWebKit)", NULL, "garminfone", 10, NULL, false, NULL, NULL, 0},
    {"; (@TAB-[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "@tab-", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}(T-(?:07|[^0]\\d)[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "t-", 2, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:Axioo[ _\\-]([^;/]{1,100}?)|(picopad)[ _\\-]([^;/]{1,100}?))(?: Build|\\) AppleWebKit)", NULL, "", 0, "axioo\npicopad", true, NULL, NULL, 0},
    {"; {0,2}(V(?:100|700|800)[^;/]*)(?: Build|\\) AppleWebKit)", NULL, "", 0, "100\n700\n800", false, NULL, NULL, 0},
    {"; {0,2}(IBAK\\-[^;/]*)(?: Build|\\) AppleWebKit)", NULL, "ibak-", 5, NULL, true, NULL, NULL, 0},
    {"; {0,2}(HY5001|HY6501|X12|X21|I5)(?: Build|\\) AppleWebKit)", NULL, "", 0, "hy5001\nhy6501\nx12\nx21\ni5", false, NULL, NULL, 0},
    {"; {0,2}(JC-[^;/]*)(?: Build|\\) AppleWebKit)", NULL, "jc-", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(BB) ([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "bb ", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(BlackBird)[ _](I8.{0,200}?)(?: Build|\\) AppleWebKit)", NULL, "blackbird", 9, NULL, false, NULL, NULL, 0},
    {"; {0,2}(BlackBird)[ _](.{0,200}?)(?: Build|\\) AppleWebKit)", NULL, "blackbird", 9, NULL, false, NULL, NULL, 0},
    {"; {0,2}([0-9]+BP[EM][^;/]*|Endeavour[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "", 0, "bp\nendeavour", false, NULL, NULL, 0},
    {"; {0,2}((?:BLU|Blu)[ _\\-])([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "blu", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:BMOBILE )?(Blu|BLU|DASH [^;/]{1,100}|VIVO 4\\.3|TANK 4\\.5)(?: Build|\\) AppleWebKit)", NULL, "", 0, "blu\ndash \nvivo 4.3\ntank 4.5", false, NULL, NULL, 0},
    {"; {0,2}(TOUCH\\d[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "touch", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}(AX5\\d+)(?: Build|\\) AppleWebKit)", NULL, "ax5", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}([Bb]q) ([^;/]{1,100}?);?(?: Build|\\) AppleWebKit)", NULL, "bq ", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Maxwell [^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "maxwell ", 8, NULL, false, NULL, NULL, 0},
    {"; {0,2}((?:B-Tab|B-TAB) ?\\d[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "b-tab", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Broncho) ([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "broncho ", 8, NULL, false, NULL, NULL, 0},
    {"; {0,2}CAPTIVA ([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "captiva ", 8, NULL, false, NULL, NULL, 0},
    {"; {0,2}(C771|CAL21|IS11CA)(?: Build|\\) AppleWebKit)", NULL, "", 0, "c771\ncal21\nis11ca", false, NULL, NULL, 0},
    {"; {0,2}(?:Cat|CAT) ([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "cat", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:Cat)(Nova.{0,200}?)(?: Build|\\) AppleWebKit)", NULL, "nova", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}(INM8002KP|ADM8000KP_[AB])(?: Build|\\) AppleWebKit)", NULL, "", 0, "inm8002kp\nadm8000kp_", false, NULL, NULL, 0},
    {"; {0,2}(?:[Cc]elkon[ _\\*]|CELKON[ _\\*])([^;/\\)]+) ?(?:Build|;|\\))", NULL, "celkon", 6, NULL, false, NULL, NULL, 0},
    {"Build/(?:[Cc]elkon)+_?([^;/_\\)]+)", NULL, "build/celkon", 12, NULL, false, NULL, NULL, 0},
    {"; {0,2}(CT)-?(\\d+)(?: Build|\\) AppleWebKit)", NULL, "ct", 2, NULL, false, NULL, NULL, 0},
    {"; {0,2}(A19|A19Q|A105|A107[^;/\\)]*) ?(?:Build|;|\\))", NULL, "", 0, "a19\na19q\na105\na107", false, NULL, NULL, 0},
    {"; {0,2}(TPC[0-9]{4,5})(?: Build|\\) AppleWebKit)", NULL, "tpc", 3, NULL, false, NULL, NULL, 0},
    {"CrKey.*DeviceType/([^/]*)", NULL, "devicetype/", 11, NULL, false, NULL, NULL, 0},
    {"Fuchsia.*CrKey", NULL, "fuchsia", 7, NULL, false, NULL, NULL, 0},
    {"Linux.*CrKey/1.36", NULL, "crkey/1", 7, NULL, false, NULL, NULL, 0},
    {"CrKey/", NULL, "crkey/", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Cloudfone)[ _](Excite)([^ ][^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "cloudfone", 9, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Excite|ICE)[ _](\\d+[^;/]{0,100}?)(?: Build|\\) AppleWebKit)", NULL, "", 0, "excite\nice", false, NULL, NULL, 0},
    {"; {0,2}(Cloudfone|CloudPad)[ _]([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "", 0, "cloudfone\ncloudpad", false, NULL, NULL, 0},
    {"; {0,2}((?:Aquila|Clanga|Rapax)[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "", 0, "aquila\nclanga\nrapax", true, NULL, NULL, 0},
    {"; {0,2}(?:CFW-|Kyros )?(MID[0-9]{4}(?:[ABC]|SR|TV)?)(\\(3G\\)-4G| GB 8K| 3G| 8K| GB)? {0,2}(?:Build|[;\\)])", NULL, "mid", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}([^;/]{0,50})Coolpad[ _]([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "coolpad", 7, NULL, false, NULL, NULL, 0},
    {"; {0,2}(CUBE[ _])?([KU][0-9]+ ?GT.{0,200}?|A5300)(?: Build|\\) AppleWebKit)", NULL, "", 0, "gt\na5300", true, NULL, NULL, 0},
    {"; {0,2}CUBOT ([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "cubot ", 6, NULL, true, NULL, NULL, 0},
    {"; {0,2}(BOBBY)(?: Build|\\) AppleWebKit)", NULL, "bobby", 5, NULL, true, NULL, NULL, 0},
    {"; {0,2}(Dslide [^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "dslide ", 7, NULL, false, NULL, NULL, 0},
    {"; {0,2}(XCD)[ _]?(28|35)(?: Build|\\) AppleWebKit)", NULL, "xcd", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(001DL)(?: Build|\\) AppleWebKit)", NULL, "001dl", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:Dell|DELL) (Streak)(?: Build|\\) AppleWebKit)", NULL, " streak", 7, NULL, false, NULL, NULL, 0},
    {"; {0,2}(101DL|GS01|Streak Pro[^;/]{0,100})(?: Build|\\) AppleWebKit)", NULL, "", 0, "101dl\ngs01\nstreak pro", false, NULL, NULL, 0},
    {"; {0,2}([Ss]treak ?7)(?: Build|\\) AppleWebKit)", NULL, "streak", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Mini-3iX)(?: Build|\\) AppleWebKit)", NULL, "mini-3ix", 8, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:Dell|DELL)[ _](Aero|Venue|Thunder|Mini.{0,200}?|Streak[ _]Pro)(?: Build|\\) AppleWebKit)", NULL, "dell", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}Dell[ _]([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "dell", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}(TA[CD]-\\d+[^;/]{0,100})(?: Build|\\) AppleWebKit)", NULL, "ta", 2, NULL, false, NULL, NULL, 0},
    {"; {0,2}(iP[789]\\d{2}(?:-3G)?|IP10\\d{2}(?:-8GB)?)(?: Build|\\) AppleWebKit)", NULL, "", 0, "ip\nip10", false, NULL, NULL, 0},
    {"; {0,2}(AirTab)[ _\\-]([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "airtab", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(F\\-\\d[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "f-", 2, NULL, false, NULL, NULL, 0},
    {"; {0,2}(HT-03A)(?: Build|\\) AppleWebKit)", NULL, "ht-03a", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(HT\\-\\d[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "ht-", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(L\\-\\d[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "l-", 2, NULL, false, NULL, NULL, 0},
    {"; {0,2}(N\\-\\d[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "n-", 2, NULL, false, NULL, NULL, 0},
    {"; {0,2}(P\\-\\d[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "p-", 2, NULL, false, NULL, NULL, 0},
    {"; {0,2}(SC\\-\\d[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "sc-", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(SH\\-\\d[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "sh-", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(SO\\-\\d[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "so-", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(T\\-0[12][^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "t-0", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(DOOV)[ _]([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "doov", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Enot|ENOT)[ -]?([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "enot", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}[^;/]{1,100} Build/(?:CROSS|Cross)+[ _\\-]([^\\)]+)", NULL, "cross", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}(CROSS|Cross)[ _\\-]([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "cross", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}Explay[_ ](.{1,200}?)(?:[\\)]| Build)", NULL, "explay", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(IQ.{0,200}?)(?: Build|\\) AppleWebKit)", NULL, "iq", 2, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Fly|FLY)[ _](IQ[^;]{1,100}?|F[34]\\d+[^;]{0,100}?);?(?: Build|\\) AppleWebKit)", NULL, "fly", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(M532|Q572|FJL21)(?: Build|\\) AppleWebKit)", NULL, "", 0, "m532\nq572\nfjl21", false, NULL, NULL, 0},
    {"; {0,2}(G1)(?: Build|\\) AppleWebKit)", NULL, "g1", 2, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Geeksphone) ([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "geeksphone ", 11, NULL, false, NULL, NULL, 0},
    {"; {0,2}(G[^F]?FIVE) ([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "five", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Gionee)[ _\\-]([^;/]{1,100}?)(?:/[^;/]{1,100}|)(?: Build|\\) AppleWebKit)", NULL, "gionee", 6, NULL, true, NULL, NULL, 0},
    {"; {0,2}(GN\\d+[A-Z]?|INFINITY_PASSION|Ctrl_V1)(?: Build|\\) AppleWebKit)", NULL, "", 0, "gn\ninfinity_passion\nctrl_v1", false, NULL, NULL, 0},
    {"; {0,2}(E3) Build/JOP40D", NULL, "e3 build/jop40d", 15, NULL, false, NULL, NULL, 0},
    {"\\sGIONEE[-\\s_](\\w*)", NULL, "gionee", 6, NULL, true, NULL, NULL, 0},
    {"; {0,2}((?:FONE|QUANTUM|INSIGNIA) \\d+[^;/]{0,100}|PLAYTAB)(?: Build|\\) AppleWebKit)", NULL, "", 0, "fone\nquantum\ninsignia\nplaytab", false, NULL, NULL, 0},
    {"; {0,2}GOCLEVER ([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "goclever ", 9, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Glass \\d+)(?: Build|\\) AppleWebKit)", NULL, "glass ", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}([g|G]oogle)? (Pixel[ a-zA-z0-9]{1,100});(?: Build|.{0,50}\\) AppleWebKit)", NULL, "pixel", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}([g|G]oogle)? (Pixel.{0,200}?)(?: Build|\\) AppleWebKit)", NULL, "pixel", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}(GSmart)[ -]([^/]{1,50})(?: Build|\\) AppleWebKit)", NULL, "gsmart", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(imx5[13]_[^/]{1,50})(?: Build|\\) AppleWebKit)", NULL, "imx5", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}Haier[ _\\-]([^/]{1,50})(?: Build|\\) AppleWebKit)", NULL, "haier", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}(PAD1016)(?: Build|\\) AppleWebKit)", NULL, "pad1016", 7, NULL, false, NULL, NULL, 0},
    {"; {0,2}(M701|M7|M8|M9)(?: Build|\\) AppleWebKit)", NULL, "", 0, "m701\nm7\nm8\nm9", false, NULL, NULL, 0},
    {"; {0,2}(SN\\d+T[^;\\)/]*)(?: Build|[;\\)])", NULL, "sn", 2, NULL, false, NULL, NULL, 0},
    {"Build/HCL ME Tablet ([^;\\)]{1,3})[\\);]", NULL, "build/hcl me tablet ", 20, NULL, false, NULL, NULL, 0},
    {"; {0,2}([^;\\/]+) Build/HCL", NULL, " build/hcl", 10, NULL, false, NULL, NULL, 0},
    {"; {0,2}(MID-?\\d{4}C[EM])(?: Build|\\) AppleWebKit)", NULL, "mid", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(EG\\d{2,}|HS-[^;/]{1,100}|MIRA[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "", 0, "eg\nhs-\nmira", false, NULL, NULL, 0},
    {"; {0,2}(andromax[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "andromax", 8, NULL, true, NULL, NULL, 0},
    {"; {0,2}(?:AMAZE[ _](S\\d+)|(S\\d+)[ _]AMAZE)(?: Build|\\) AppleWebKit)", NULL, "amaze", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}(PlayBook)(?: Build|\\) AppleWebKit)", NULL, "playbook", 8, NULL, false, NULL, NULL, 0},
    {"; {0,2}HP ([^/]{1,50})(?: Build|\\) AppleWebKit)", NULL, "hp ", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}([^/]{1,30}_tenderloin)(?: Build|\\) AppleWebKit)", NULL, "_tenderloin", 11, NULL, false, NULL, NULL, 0},
    {"; {0,2}(HUAWEI |Huawei-|)([UY][^;/]{1,100}) Build/(?:Huawei|HUAWEI)([UY][^\\);]+)\\)", NULL, "huawei", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}([^;/]{1,100}) Build[/ ]Huawei(MT1-U06|[A-Z]{1,50}\\d+[^\\);]{1,50})\\)", NULL, "huawei", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(S7|M860) Build", NULL, "", 0, "s7\nm860", false, NULL, NULL, 0},
    {"; {0,2}((?:HUAWEI|Huawei)[ \\-]?)(MediaPad) Build", NULL, "huawei", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}((?:HUAWEI[ _]?|Huawei[ _]|)Ascend[ _])([^;/]{1,100}) Build", NULL, "ascend", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}((?:HUAWEI|Huawei)[ _\\-]?)((?:G700-|MT-)[^;/]{1,100}) Build", NULL, "huawei", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}((?:HUAWEI|Huawei)[ _\\-]?)([^;/]{1,100}) Build", NULL, "huawei", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(MediaPad[^;]{1,200}|SpringBoard) Build/Huawei", NULL, " build/huawei", 13, NULL, false, NULL, NULL, 0},
    {"; {0,2}([^;]{1,200}) Build/(?:Huawei|HUAWEI)", NULL, "huawei", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}([Uu])([89]\\d{3}) Build", NULL, " build", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:Ideos |IDEOS )(S7) Build", NULL, "ideos ", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:Ideos |IDEOS )([^;/]{1,50}\\s{0,5}|\\s{0,5})Build", NULL, "ideos ", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Orange Daytona|Pulse|Pulse Mini|Vodafone 858|C8500|C8600|C8650|C8660|Nexus 6P|ATH-.{1,200}?) Build[/ ]", NULL, "", 0, "orange daytona\npulse\npulse mini\nvodafone 858\nc8500\nc8600\nc8650\nc8660\nnexus 6p\nath-", false, NULL, NULL, 0},
    {"; {0,2}((?:[A-Z]{3})\\-L[A-Za0-9]{2})[\\)]", NULL, "-l", 2, NULL, false, NULL, NULL, 0},
    {"; {0,2}([^;]{1,200}) Build/(HONOR|Honor)", NULL, "honor", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}HTC[ _]([^;]{1,200}); Windows Phone", NULL, "; windows phone", 15, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:HTC[ _/])+([^ _/]+)(?:[/\\\\]1\\.0 | V|/| +)\\d+\\.\\d[\\d\\.]*(?: {0,2}Build|\\))", NULL, "htc", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:HTC[ _/])+([^ _/]+)(?:[ _/]([^ _/]+)|)(?:[/\\\\]1\\.0 | V|/| +)\\d+\\.\\d[\\d\\.]*(?: {0,2}Build|\\))", NULL, "htc", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:HTC[ _/])+([^ _/]+)(?:[ _/]([^ _/]+)(?:[ _/]([^ _/]+)|)|)(?:[/\\\\]1\\.0 | V|/| +)\\d+\\.\\d[\\d\\.]*(?: {0,2}Build|\\))", NULL, "htc", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:HTC[ _/])+([^ _/]+)(?:[ _/]([^ _/]+)(?:[ _/]([^ _/]+)(?:[ _/]([^ _/]+)|)|)|)(?:[/\\\\]1\\.0 | V|/| +)\\d+\\.\\d[\\d\\.]*(?: {0,2}Build|\\))", NULL, "htc", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:(?:HTC|htc)(?:_blocked|)[ _/])+([^ _/;]+)(?: {0,2}Build|[;\\)]| - )", NULL, "htc", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:(?:HTC|htc)(?:_blocked|)[ _/])+([^ _/]+)(?:[ _/]([^ _/;\\)]+)|)(?: {0,2}Build|[;\\)]| - )", NULL, "htc", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:(?:HTC|htc)(?:_blocked|)[ _/])+([^ _/]+)(?:[ _/]([^ _/]+)(?:[ _/]([^ _/;\\)]+)|)|)(?: {0,2}Build|[;\\)]| - )", NULL, "htc", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:(?:HTC|htc)(?:_blocked|)[ _/])+([^ _/]+)(?:[ _/]([^ _/]+)(?:[ _/]([^ _/]+)(?:[ _/]([^ /;]+)|)|)|)(?: {0,2}Build|[;\\)]| - )", NULL, "htc", 3, NULL, false, NULL, NULL, 0},
    {"HTC Streaming Player [^\\/]{0,30}/[^\\/]{0,10}/ htc_([^/]{1,10}) /", NULL, "htc streaming player ", 21, NULL, false, NULL, NULL, 0},
    {"(?:[;,] {0,2}|^)(?:htccn_chs-|)HTC[ _-]?([^;]{1,200}?)(?: {0,2}Build|clay|Android|-?Mozilla| Opera| Profile| UNTRUSTED|[;/\\(\\)]|$)", NULL, "htc", 3, NULL, true, NULL, NULL, 0},
    {"; {0,2}(A6277|ADR6200|ADR6300|ADR6350|ADR6400[A-Z]*|ADR6425[A-Z]*|APX515CKT|ARIA|Desire[^_ ]*|Dream|EndeavorU|Eris|Evo|Flyer|HD2|Hero|HERO200|Hero CDMA|HTL21|Incredible|Inspire[A-Z0-9]*|Legend|Liberty|Nexus ?(?:One|HD2)|One|One S C2|One[ _]?(?:S|V|X\\+?)\\w*|PC36100|PG06100|PG86100|S31HT|Sensation|Wildfire)(?: Build|[/;\\(\\)])", NULL, "", 0, "a6277\nadr6200\nadr6300\nadr6350\nadr6400\nadr6425\napx515ckt\naria\ndesire\ndream\nendeavoru\neris\nevo\nflyer\nhd2\nhero\nhero200\nhero cdma\nhtl21\nincredible\ninspire\nlegend\nliberty\nnexus\none\none s c2\npc36100\npg06100\npg86100\ns31ht\nsensation\nwildfire", true, NULL, NULL, 0},
    {"; {0,2}(ADR6200|ADR6400L|ADR6425LVW|Amaze|DesireS?|EndeavorU|Eris|EVO|Evo\\d[A-Z]+|HD2|IncredibleS?|Inspire[A-Z0-9]*|Sensation[A-Z0-9]*|Wildfire)[ _-](.{1,200}?)(?:[/;\\)]|Build|MIUI|1\\.0)", NULL, "", 0, "adr6200\nadr6400l\nadr6425lvw\namaze\ndesire\nendeavoru\neris\nevo\nhd2\nincredible\ninspire\nsensation\nwildfire", true, NULL, NULL, 0},
    {"; {0,2}HYUNDAI (T\\d[^/]{0,10})(?: Build|\\) AppleWebKit)", NULL, "hyundai ", 8, NULL, false, NULL, NULL, 0},
    {"; {0,2}HYUNDAI ([^;/]{1,10}?)(?: Build|\\) AppleWebKit)", NULL, "hyundai ", 8, NULL, false, NULL, NULL, 0},
    {"; {0,2}(X700|Hold X|MB-6900)(?: Build|\\) AppleWebKit)", NULL, "", 0, "x700\nhold x\nmb-6900", false, NULL, NULL, 0},
    {"; {0,2}(?:iBall[ _\\-]|)(Andi)[ _]?(\\d[^;/]*)(?: Build|\\) AppleWebKit)", NULL, "andi", 4, NULL, true, NULL, NULL, 0},
    {"; {0,2}(IBall)(?:[ _]([^;/]{1,100}?)|)(?: Build|\\) AppleWebKit)", NULL, "iball", 5, NULL, true, NULL, NULL, 0},
    {"; {0,2}(NT-\\d+[^ ;/]{0,50}|Net[Tt]AB [^;/]{1,50}|Mercury [A-Z]{1,50}|iconBIT)(?: S/N:[^;/]{1,50}|)(?: Build|\\) AppleWebKit)", NULL, "", 0, "nt-\nnettab \nmercury \niconbit", false, NULL, NULL, 0},
    {"; {0,2}(IMO)[ _]([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "imo", 3, NULL, true, NULL, NULL, 0},
    {"; {0,2}i-?mobile[ _]([^/]{1,50})(?: Build|\\) AppleWebKit)", NULL, "mobile", 6, NULL, true, NULL, NULL, 0},
    {"; {0,2}(i-(?:style|note)[^/]{0,10})(?: Build|\\) AppleWebKit)", NULL, "", 0, "style\nnote", true, NULL, NULL, 0},
    {"; {0,2}(ImPAD) ?(\\d+(?:.){0,100}?)(?: Build|\\) AppleWebKit)", NULL, "impad", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Infinix)[ _]([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "infinix", 7, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Informer)[ \\-]([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "informer", 8, NULL, false, NULL, NULL, 0},
    {"; {0,2}(TAB) ?([78][12]4)(?: Build|\\) AppleWebKit)", NULL, "tab", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:Intex[ _]|)(AQUA|Aqua)([ _\\.\\-])([^;/]{1,100}?) {0,2}(?:Build|;)", NULL, "aqua", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:INTEX|Intex)(?:[_ ]([^\\ _;/]+))(?:[_ ]([^\\ _;/]+)|) {0,2}(?:Build|;)", NULL, "intex", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}([iI]Buddy)[ _]?(Connect)(?:_|\\?_| |)([^;/]{0,50}) {0,2}(?:Build|;)", NULL, "connect", 7, NULL, false, NULL, NULL, 0},
    {"; {0,2}(I-Buddy)[ _]([^;/]{1,100}?) {0,2}(?:Build|;)", NULL, "i-buddy", 7, NULL, false, NULL, NULL, 0},
    {"; {0,2}(iOCEAN) ([^/]{1,50})(?: Build|\\) AppleWebKit)", NULL, "iocean ", 7, NULL, true, NULL, NULL, 0},
    {"; {0,2}(TP\\d+(?:\\.\\d+|)\\-\\d[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "tp", 2, NULL, false, NULL, NULL, 0},
    {"; {0,2}(M702pro)(?: Build|\\) AppleWebKit)", NULL, "m702pro", 7, NULL, false, NULL, NULL, 0},
    {"; {0,2}itel ([^;/]*)(?: Build|\\) AppleWebKit)", NULL, "itel ", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}(DE88Plus|MD70)(?: Build|\\) AppleWebKit)", NULL, "", 0, "de88plus\nmd70", false, NULL, NULL, 0},
    {"; {0,2}IVIO[_\\-]([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "ivio", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}(TPC-\\d+|JAY-TECH)(?: Build|\\) AppleWebKit)", NULL, "", 0, "tpc-\njay-tech", false, NULL, NULL, 0},
    {"; {0,2}(JY-[^;/]{1,100}|G[234]S?)(?: Build|\\) AppleWebKit)", NULL, "", 0, " build\n) applewebkit", false, NULL, NULL, 0},
    {"; {0,2}(JXD)[ _\\-]([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "jxd", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}Karbonn[ _]?([^;/]{1,100}) {0,2}(?:Build|;)", NULL, "karbonn", 7, NULL, true, NULL, NULL, 0},
    {"; {0,2}([^;]{1,200}) Build/Karbonn", NULL, " build/karbonn", 14, NULL, false, NULL, NULL, 0},
    {"; {0,2}(A11|A39|A37|A34|ST8|ST10|ST7|Smart Tab3|Smart Tab2|Titanium S\\d) +Build", NULL, "", 0, "a11\na39\na37\na34\nst8\nst10\nst7\nsmart tab3\nsmart tab2\ntitanium s", false, NULL, NULL, 0},
    {"; {0,2}(IS01|IS03|IS05|IS\\d{2}SH)(?: Build|\\) AppleWebKit)", NULL, "", 0, "is01\nis03\nis05\nis", false, NULL, NULL, 0},
    {"; {0,2}(IS04)(?: Build|\\) AppleWebKit)", NULL, "is04", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}(IS06|IS\\d{2}PT)(?: Build|\\) AppleWebKit)", NULL, "", 0, "is06\nis", false, NULL, NULL, 0},
    {"; {0,2}(IS11S)(?: Build|\\) AppleWebKit)", NULL, "is11s", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}(IS11CA)(?: Build|\\) AppleWebKit)", NULL, "is11ca", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(IS11LG)(?: Build|\\) AppleWebKit)", NULL, "is11lg", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(IS11N)(?: Build|\\) AppleWebKit)", NULL, "is11n", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}(IS11PT)(?: Build|\\) AppleWebKit)", NULL, "is11pt", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(IS12F)(?: Build|\\) AppleWebKit)", NULL, "is12f", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}(IS12M)(?: Build|\\) AppleWebKit)", NULL, "is12m", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}(IS12S)(?: Build|\\) AppleWebKit)", NULL, "is12s", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}(ISW11F)(?: Build|\\) AppleWebKit)", NULL, "isw11f", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(ISW11HT)(?: Build|\\) AppleWebKit)", NULL, "isw11ht", 7, NULL, false, NULL, NULL, 0},
    {"; {0,2}(ISW11K)(?: Build|\\) AppleWebKit)", NULL, "isw11k", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(ISW11M)(?: Build|\\) AppleWebKit)", NULL, "isw11m", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(ISW11SC)(?: Build|\\) AppleWebKit)", NULL, "isw11sc", 7, NULL, false, NULL, NULL, 0},
    {"; {0,2}(ISW12HT)(?: Build|\\) AppleWebKit)", NULL, "isw12ht", 7, NULL, false, NULL, NULL, 0},
    {"; {0,2}(ISW13HT)(?: Build|\\) AppleWebKit)", NULL, "isw13ht", 7, NULL, false, NULL, NULL, 0},
    {"; {0,2}(ISW?[0-9]{2}[A-Z]{0,2})(?: Build|\\) AppleWebKit)", NULL, "is", 2, NULL, false, NULL, NULL, 0},
    {"; {0,2}(INFOBAR [^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "infobar ", 8, NULL, false, NULL, NULL, 0},
    {"; {0,2}(JOYPAD|Joypad)[ _]([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "joypad", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Vox|VOX|Arc|K080)(?: Build|\\) AppleWebKit)", NULL, "", 0, "vox\narc\nk080", true, NULL, NULL, 0},
    {"\\b(Kobo Touch)\\b", NULL, "kobo touch", 10, NULL, false, NULL, NULL, 0},
    {"; {0,2}(K-Touch)[ _]([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "k-touch", 7, NULL, true, NULL, NULL, 0},
    {"; {0,2}((?:EV|KM)-S\\d+[A-Z]?)(?: Build|\\) AppleWebKit)", NULL, "-s", 2, NULL, true, NULL, NULL, 0},
    {"; {0,2}(Zio|Hydro|Torque|Event|EVENT|Echo|Milano|Rise|URBANO PROGRESSO|WX04K|WX06K|WX10K|KYL21|101K|C5[12]\\d{2})(?: Build|\\) AppleWebKit)", NULL, "", 0, "zio\nhydro\ntorque\nevent\necho\nmilano\nrise\nurbano progresso\nwx04k\nwx06k\nwx10k\nkyl21\n101k\nc5", false, NULL, NULL, 0},
    {"; {0,2}(?:LAVA[ _]|)IRIS[ _\\-]?([^/;\\)]+) {0,2}(?:;|\\)|Build)", NULL, "iris", 4, NULL, true, NULL, NULL, 0},
    {"; {0,2}LAVA[ _]([^;/]{1,100}) Build", NULL, "lava", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:(Aspire A1)|(?:LEMON|Lemon)[ _]([^;/]{1,100}))_?(?: Build|\\) AppleWebKit)", NULL, "", 0, "aspire a1\nlemon", false, NULL, NULL, 0},
    {"; {0,2}(TAB-1012)(?: Build|\\) AppleWebKit)", NULL, "tab-1012", 8, NULL, false, NULL, NULL, 0},
    {"; Lenco ([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "; lenco ", 8, NULL, false, NULL, NULL, 0},
    {"; {0,2}(A1_07|A2107A-H|S2005A-H|S1-37AH0) Build", NULL, "", 0, "a1_07\na2107a-h\ns2005a-h\ns1-37ah0", false, NULL, NULL, 0},
    {"; {0,2}(Idea[Tp]ab)[ _]([^;/]{1,100});? Build", NULL, "idea", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Idea(?:Tab|pad)) ?([^;/]{1,100}) Build", NULL, "idea", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}(ThinkPad) ?(Tablet) Build/", NULL, "thinkpad", 8, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:LNV-|)(?:=?[Ll]enovo[ _\\-]?|LENOVO[ _])(.{1,200}?)(?:Build|[;/\\)])", NULL, "lenovo", 6, NULL, false, NULL, NULL, 0},
    {"[;,] (?:Vodafone |)(SmartTab) ?(II) ?(\\d+) Build/", NULL, "smarttab", 8, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:Ideapad |)K1 Build/", NULL, "k1 build/", 9, NULL, false, NULL, NULL, 0},
    {"; {0,2}(3GC101|3GW10[01]|A390) Build/", NULL, "", 0, "3gc101\n3gw10\na390", false, NULL, NULL, 0},
    {"\\b(?:Lenovo|LENOVO)+[ _\\-]?([^,;:/ ]+)", NULL, "lenovo", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(MFC\\d+)[A-Z]{2}([^;,/]*),?(?: Build|\\) AppleWebKit)", NULL, "mfc", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(E[34][0-9]{2}|LS[6-8][0-9]{2}|VS[6-9][0-9]+[^;/]{1,30}|Nexus 4|Nexus 5X?|GT540f?|Optimus (?:2X|G|4X HD)|OptimusX4HD) {0,2}(?:Build|;)", NULL, "", 0, NULL, false, NULL, NULL, 0},
    {"[;:] {0,2}(L-\\d+[A-Z]|LGL\\d+[A-Z]?)(?:/V\\d+|) {0,2}(?:Build|[;\\)])", NULL, "", 0, "l-\nlgl", false, NULL, NULL, 0},
    {"; {0,2}(LG-)([A-Z]{1,2}\\d{2,}[^,;/\\)\\(]*?)(?:Build| V\\d+|[,;/\\)\\(]|$)", NULL, "lg-", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(LG[ \\-]|LG)([^;/]{1,100})[;/]? Build", NULL, "lg", 2, NULL, false, NULL, NULL, 0},
    {"^(LG)-([^;/]{1,100})/ Mozilla/.{0,200}; Android", NULL, "lg-", 3, NULL, false, NULL, NULL, 0},
    {"(Web0S); Linux/(SmartTV)", NULL, "web0s; linux/smarttv", 20, NULL, false, NULL, NULL, 0},
    {"; {0,2}((?:SMB|smb)[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "smb", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:Malata|MALATA) ([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "malata", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(MS[45][0-9]{3}|MID0[568][NS]?|MID[1-9]|MID[78]0[1-9]|MID970[1-9]|MID100[1-9])(?: Build|\\) AppleWebKit)", NULL, "", 0, "ms\nmid0\nmid\nmid970\nmid100", false, NULL, NULL, 0},
    {"; {0,2}(M1052|M806|M9000|M9100|M9701|MID100|MID120|MID125|MID130|MID135|MID140|MID701|MID710|MID713|MID727|MID728|MID731|MID732|MID733|MID735|MID736|MID737|MID760|MID800|MID810|MID820|MID830|MID833|MID835|MID860|MID900|MID930|MID933|MID960|MID980)(?: Build|\\) AppleWebKit)", NULL, "", 0, "m1052\nm806\nm9000\nm9100\nm9701\nmid100\nmid120\nmid125\nmid130\nmid135\nmid140\nmid701\nmid710\nmid713\nmid727\nmid728\nmid731\nmid732\nmid733\nmid735\nmid736\nmid737\nmid760\nmid800\nmid810\nmid820\nmid830\nmid833\nmid835\nmid860\nmid900\nmid930\nmid933\nmid960\nmid980", false, NULL, NULL, 0},
    {"; {0,2}(GenxDroid7|MSD7.{0,200}?|AX\\d.{0,200}?|Tab 701|Tab 722)(?: Build|\\) AppleWebKit)", NULL, "", 0, "genxdroid7\nmsd7\nax\ntab 701\ntab 722", false, NULL, NULL, 0},
    {"; {0,2}(M-PP[^;/]{1,30}|PhonePad ?\\d{2,}[^;/]{1,30}?)(?: Build|\\) AppleWebKit)", NULL, "", 0, "m-pp\nphonepad", false, NULL, NULL, 0},
    {"; {0,2}(M-MP[^;/]{1,30}|SmartPad ?\\d{2,}[^;/]{1,30}?)(?: Build|\\) AppleWebKit)", NULL, "", 0, "m-mp\nsmartpad", false, NULL, NULL, 0},
    {"; {0,2}(?:MD_|)LIFETAB[ _]([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "lifetab", 7, NULL, true, NULL, NULL, 0},
    {"; {0,2}MEDION ([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "medion ", 7, NULL, false, NULL, NULL, 0},
    {"; {0,2}(M030|M031|M035|M040|M065|m9)(?: Build|\\) AppleWebKit)", NULL, "", 0, "m030\nm031\nm035\nm040\nm065\nm9", false, NULL, NULL, 0},
    {"; {0,2}(?:meizu_|MEIZU )(.{1,200}?) {0,2}(?:Build|[;\\)])", NULL, "", 0, "meizu_\nmeizu ", false, NULL, NULL, 0},
    {"Quest 3", NULL, "quest 3", 7, NULL, false, NULL, NULL, 0},
    {"Quest 2", NULL, "quest 2", 7, NULL, false, NULL, NULL, 0},
    {"Quest Pro", NULL, "quest pro", 9, NULL, false, NULL, NULL, 0},
    {"Quest", NULL, "quest", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:Micromax[ _](A111|A240)|(A111|A240)) Build", NULL, "", 0, "micromax\na111\na240", true, NULL, NULL, 0},
    {"; {0,2}Micromax[ _](A\\d{2,3}[^;/]*) Build", NULL, "micromax", 8, NULL, true, NULL, NULL, 0},
    {"; {0,2}(A\\d{2}|A[12]\\d{2}|A90S|A110Q) Build", NULL, " build", 6, NULL, true, NULL, NULL, 0},
    {"; {0,2}Micromax[ _](P\\d{3}[^;/]*) Build", NULL, "micromax", 8, NULL, true, NULL, NULL, 0},
    {"; {0,2}(P\\d{3}|P\\d{3}\\(Funbook\\)) Build", NULL, " build", 6, NULL, true, NULL, NULL, 0},
    {"; {0,2}(MITO)[ _\\-]?([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "mito", 4, NULL, true, NULL, NULL, 0},
    {"; {0,2}(Cynus)[ _](F5|T\\d|.{1,200}?) {0,2}(?:Build|[;/\\)])", NULL, "cynus", 5, NULL, true, NULL, NULL, 0},
    {"; {0,2}(MODECOM |)(FreeTab) ?([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "freetab", 7, NULL, true, NULL, NULL, 0},
    {"; {0,2}(MODECOM )([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "modecom ", 8, NULL, true, NULL, NULL, 0},
    {"; {0,2}(MZ\\d{3}\\+?|MZ\\d{3} 4G|Xoom|XOOM[^;/]*) Build", NULL, "", 0, "mz\n 4g\nxoom", false, NULL, NULL, 0},
    {"; {0,2}(Milestone )(XT[^;/]*) Build", NULL, "milestone ", 10, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Motoroi ?x|Droid X|DROIDX) Build", NULL, "", 0, "motoroi\ndroid x\ndroidx", true, NULL, NULL, 0},
    {"; {0,2}(Droid[^;/]*|DROID[^;/]*|Milestone[^;/]*|Photon|Triumph|Devour|Titanium) Build", NULL, "", 0, "droid\nmilestone\nphoton\ntriumph\ndevour\ntitanium", false, NULL, NULL, 0},
    {"; {0,2}(A555|A85[34][^;/]*|A95[356]|ME[58]\\d{2}\\+?|ME600|ME632|ME722|MB\\d{3}\\+?|MT680|MT710|MT870|MT887|MT917|WX435|WX453|WX44[25]|XT\\d{3,4}[A-Z\\+]*|CL[iI]Q|CL[iI]Q XT) Build", NULL, "", 0, "a555\na85\na95\nme\nme600\nme632\nme722\nmb\nmt680\nmt710\nmt870\nmt887\nmt917\nwx435\nwx453\nwx44\nxt\ncliq\ncliq xt", false, NULL, NULL, 0},
    {"; {0,2}(Motorola MOT-|Motorola[ _\\-]|MOT\\-?)([^;/]{1,100}) Build", NULL, "", 0, "motorola mot-\nmotorola\nmot", false, NULL, NULL, 0},
    {"; {0,2}(Moto[_ ]?|MOT\\-)([^;/]{1,100}) Build", NULL, "", 0, "moto\nmot-", false, NULL, NULL, 0},
    {"; {0,2}((?:MP[DQ]C|MPG\\d{1,4}|MP\\d{3,4}|MID(?:(?:10[234]|114|43|7[247]|8[24]|7)C|8[01]1))[^;/]*)(?: Build|\\) AppleWebKit)", NULL, "", 0, "mp\nmpg\nmid", false, NULL, NULL, 0},
    {"; {0,2}(?:MSI[ _]|)(Primo\\d+|Enjoy[ _\\-][^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "", 0, "primo\nenjoy", true, NULL, NULL, 0},
    {"; {0,2}Multilaser[ _]([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "multilaser", 10, NULL, false, NULL, NULL, 0},
    {"; {0,2}(My)[_]?(Pad)[ _]([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "pad", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(My)\\|?(Phone)[ _]([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "phone", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}(A\\d+)[ _](Duo|)(?: Build|\\) AppleWebKit)", NULL, "", 0, " build\n) applewebkit", true, NULL, NULL, 0},
    {"; {0,2}(myTab[^;/]*)(?: Build|\\) AppleWebKit)", NULL, "mytab", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}(NABI2?-)([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "nabi", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}(N-\\d+[CDE])(?: Build|\\) AppleWebKit)", NULL, "n-", 2, NULL, false, NULL, NULL, 0},
    {"; ?(NEC-)(.{0,200}?)(?: Build|\\) AppleWebKit)", NULL, "nec-", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}(LT-NA7)(?: Build|\\) AppleWebKit)", NULL, "lt-na7", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(NXM\\d+[A-Za-z0-9_]{0,50}|Next\\d[A-Za-z0-9_ \\-]{0,50}|NEXT\\d[A-Za-z0-9_ \\-]{0,50}|Nextbook [A-Za-z0-9_ ]{0,50}|DATAM803HC|M805)(?: Build|[\\);])", NULL, "", 0, "nxm\nnext\nnextbook \ndatam803hc\nm805", false, NULL, NULL, 0},
    {"; {0,2}(Nokia)([ _\\-]{0,5})([^;/]{0,50}) Build", NULL, "nokia", 5, NULL, true, NULL, NULL, 0},
    {"; {0,2}(TA\\-\\d{4})(?: Build|\\) AppleWebKit)", NULL, "ta-", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Nook ?|Barnes & Noble Nook |BN )([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "", 0, "nook\nbarnes & noble nook \nbn ", false, NULL, NULL, 0},
    {"; {0,2}(NOOK |)(BNRV200|BNRV200A|BNTV250|BNTV250A|BNTV400|BNTV600|LogicPD Zoom2)(?: Build|\\) AppleWebKit)", NULL, "", 0, "bnrv200\nbnrv200a\nbntv250\nbntv250a\nbntv400\nbntv600\nlogicpd zoom2", false, NULL, NULL, 0},
    {"; Build/(Nook)", NULL, "; build/nook", 12, NULL, false, NULL, NULL, 0},
    {"; {0,2}(OP110|OliPad[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "", 0, "op110\nolipad", false, NULL, NULL, 0},
    {"; {0,2}OMEGA[ _\\-](MID[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "omega", 5, NULL, false, NULL, NULL, 0},
    {"^(MID7500|MID\\d+) Mozilla/5\\.0 \\(iPad;", NULL, " mozilla/5.0 (ipad;", 19, NULL, false, NULL, NULL, 0},
    {"; {0,2}((?:CIUS|cius)[^;/]*)(?: Build|\\) AppleWebKit)", NULL, "cius", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Find ?(?:5|7a)|R8[012]\\d{1,2}|T703\\d?|U70\\d{1,2}T?|X90\\d{1,2}|[AFR]\\d{1,2}[a-z]{1,2})(?: Build|\\) AppleWebKit)", NULL, "", 0, " build\n) applewebkit", false, NULL, NULL, 0},
    {"; {0,2}OPPO ?([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "oppo", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}(CPH\\d{1,4}|RMX\\d{1,4}|P[A-Z]{3}\\d{2})(?: Build|\\) AppleWebKit)", NULL, "", 0, " build\n) applewebkit", false, NULL, NULL, 0},
    {"; {0,2}(A1601)(?: Build|\\) AppleWebKit)", NULL, "a1601", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:Odys\\-|ODYS\\-|ODYS )([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "", 0, "odys-\nodys ", false, NULL, NULL, 0},
    {"; {0,2}(SELECT) ?(7)(?: Build|\\) AppleWebKit)", NULL, "select", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(PEDI)_(PLUS)_(W)(?: Build|\\) AppleWebKit)", NULL, "pedi_plus_w", 11, NULL, false, NULL, NULL, 0},
    {"; {0,2}(AEON|BRAVIO|FUSION|FUSION2IN1|Genio|EOS10|IEOS[^;/]*|IRON|Loox|LOOX|LOOX Plus|Motion|NOON|NOON_PRO|NEXT|OPOS|PEDI[^;/]*|PRIME[^;/]*|STUDYTAB|TABLO|Tablet-PC-4|UNO_X8|XELIO[^;/]*|Xelio ?\\d+ ?[Pp]ro|XENO10|XPRESS PRO)(?: Build|\\) AppleWebKit)", NULL, "", 0, "aeon\nbravio\nfusion\nfusion2in1\ngenio\neos10\nieos\niron\nloox\nloox plus\nmotion\nnoon\nnoon_pro\nnext\nopos\npedi\nprime\nstudytab\ntablo\ntablet-pc-4\nuno_x8\nxelio\nxeno10\nxpress pro", false, NULL, NULL, 0},
    {"; (ONE [a-zA-Z]\\d+)(?: Build|;? {0,2}\\) AppleWebKit)", NULL, "one ", 4, NULL, false, NULL, NULL, 0},
    {"; (ONEPLUS [a-zA-Z]\\d+)(?: Build|;? {0,2}\\) AppleWebKit)", NULL, "oneplus ", 8, NULL, false, NULL, NULL, 0},
    {"; {0,2}(HD1903|GM1917|IN2025|LE2115|LE2127|HD1907|BE2012|BE2025|BE2026|BE2028|BE2029|DE2117|DE2118|EB2101|GM1900|GM1910|GM1915|HD1905|HD1925|IN2015|IN2017|IN2019|KB2005|KB2007|LE2117|LE2125|BE2015|GM1903|HD1900|HD1901|HD1910|HD1913|IN2010|IN2013|IN2020|LE2111|LE2120|LE2121|LE2123|BE2011|IN2023|KB2003|LE2113|NE2215|DN2101)(?: Build|\\) AppleWebKit)", NULL, "", 0, "hd1903\ngm1917\nin2025\nle2115\nle2127\nhd1907\nbe2012\nbe2025\nbe2026\nbe2028\nbe2029\nde2117\nde2118\neb2101\ngm1900\ngm1910\ngm1915\nhd1905\nhd1925\nin2015\nin2017\nin2019\nkb2005\nkb2007\nle2117\nle2125\nbe2015\ngm1903\nhd1900\nhd1901\nhd1910\nhd1913\nin2010\nin2013\nin2020\nle2111\nle2120\nle2121\nle2123\nbe2011\nin2023\nkb2003\nle2113\nne2215\ndn2101", false, NULL, NULL, 0},
    {"; (OnePlus[ a-zA-z0-9]{0,50});((?: Build|.{0,50}\\) AppleWebKit))", NULL, "oneplus", 7, NULL, false, NULL, NULL, 0},
    {"; (OnePlus[ a-zA-z0-9]{0,50})((?: Build|\\) AppleWebKit))", NULL, "oneplus", 7, NULL, false, NULL, NULL, 0},
    {"; {0,2}(TP-\\d+)(?: Build|\\) AppleWebKit)", NULL, "tp-", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(G100W?)(?: Build|\\) AppleWebKit)", NULL, "g100", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Panasonic)[_ ]([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "panasonic", 9, NULL, false, NULL, NULL, 0},
    {"; {0,2}(FZ-A1B|JT-B1)(?: Build|\\) AppleWebKit)", NULL, "", 0, "fz-a1b\njt-b1", false, NULL, NULL, 0},
    {"; {0,2}(dL1|DL1)(?: Build|\\) AppleWebKit)", NULL, "dl1", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(SKY[ _]|)(IM\\-[AT]\\d{3}[^;/]{1,100}).{0,30} Build/", NULL, "im-", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}((?:ADR8995|ADR910L|ADR930L|ADR930VW|PTL21|P8000)(?: 4G|)) Build/", NULL, "", 0, "adr8995\nadr910l\nadr930l\nadr930vw\nptl21\np8000", false, NULL, NULL, 0},
    {"; {0,2}Pantech([^;/]{1,30}).{0,200}? Build/", NULL, "pantech", 7, NULL, false, NULL, NULL, 0},
    {"; {0,2}(papyre)[ _\\-]([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "papyre", 6, NULL, true, NULL, NULL, 0},
    {"; {0,2}(?:Touchlet )?(X10\\.[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "x10.", 4, NULL, false, NULL, NULL, 0},
    {"; PHICOMM (i800)(?: Build|\\) AppleWebKit)", NULL, "; phicomm i800", 14, NULL, false, NULL, NULL, 0},
    {"; PHICOMM ([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "; phicomm ", 10, NULL, false, NULL, NULL, 0},
    {"; {0,2}(FWS\\d{3}[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "fws", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(D633|D822|D833|T539|T939|V726|W335|W336|W337|W3568|W536|W5510|W626|W632|W6350|W6360|W6500|W732|W736|W737|W7376|W820|W832|W8355|W8500|W8510|W930)(?: Build|\\) AppleWebKit)", NULL, "", 0, "d633\nd822\nd833\nt539\nt939\nv726\nw335\nw336\nw337\nw3568\nw536\nw5510\nw626\nw632\nw6350\nw6360\nw6500\nw732\nw736\nw737\nw7376\nw820\nw832\nw8355\nw8500\nw8510\nw930", false, NULL, NULL, 0},
    {"; {0,2}(?:Philips|PHILIPS)[ _]([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "philips", 7, NULL, false, NULL, NULL, 0},
    {"Android 4\\..{0,200}; {0,2}(M[12356789]|U[12368]|S[123])\\ ?(pro)?(?: Build|\\) AppleWebKit)", NULL, "android 4.", 10, NULL, false, NULL, NULL, 0},
    {"; {0,2}(MOMO[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "momo", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:Polaroid[ _]|)((?:MIDC\\d{3,}|PMID\\d{2,}|PTAB\\d{3,})[^;/]{0,30}?)(\\/[^;/]{0,30}|)(?: Build|\\) AppleWebKit)", NULL, "", 0, "midc\npmid\nptab", false, NULL, NULL, 0},
    {"; {0,2}(?:Polaroid )(Tablet)(?: Build|\\) AppleWebKit)", NULL, "polaroid tablet", 15, NULL, false, NULL, NULL, 0},
    {"; {0,2}(POMP)[ _\\-](.{1,200}?) {0,2}(?:Build|[;/\\)])", NULL, "pomp", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}(TB07STA|TB10STA|TB07FTA|TB10FTA)(?: Build|\\) AppleWebKit)", NULL, "", 0, "tb07sta\ntb10sta\ntb07fta\ntb10fta", false, NULL, NULL, 0},
    {"; {0,2}(?:Positivo |)((?:YPY|Ypy)[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "ypy", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(MOB-[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "mob-", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}POV[ _\\-]([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "pov", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}((?:TAB-PLAYTAB|TAB-PROTAB|PROTAB|PlayTabPro|Mobii[ _\\-]|TAB-P)[^;/]*)(?: Build|\\) AppleWebKit)", NULL, "", 0, "tab-playtab\ntab-protab\nprotab\nplaytabpro\nmobii\ntab-p", false, NULL, NULL, 0},
    {"; {0,2}(?:Prestigio |)((?:PAP|PMP)\\d[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "", 0, "pap\npmp", false, NULL, NULL, 0},
    {"; {0,2}(PLT[0-9]{4}.{0,200}?)(?: Build|\\) AppleWebKit)", NULL, "plt", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(A2|A5|A8|A900)_?(Classic|)(?: Build|\\) AppleWebKit)", NULL, "", 0, "a2\na5\na8\na900", false, NULL, NULL, 0},
    {"; {0,2}(Q[Mm]obile)_([^_]+)_([^_]+?)(?: Build|\\) AppleWebKit)", NULL, "qmobile_", 8, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Q\\-?[Mm]obile)[_ ](A[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "mobile", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Q\\-Smart)[ _]([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "q-smart", 7, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Q\\-?[Mm]obile)[ _\\-](S[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "mobile", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(TA1013)(?: Build|\\) AppleWebKit)", NULL, "ta1013", 6, NULL, false, NULL, NULL, 0},
    {"; (RCT\\w+)(?: Build|\\) AppleWebKit)", NULL, "rct", 3, NULL, false, NULL, NULL, 0},
    {"; RCA (\\w+)(?: Build|\\) AppleWebKit)", NULL, "; rca ", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(RK\\d+),?(?: Build|\\) AppleWebKit)", NULL, "rk", 2, NULL, false, NULL, NULL, 0},
    {" Build/(RK\\d+)", NULL, "rk", 2, NULL, false, NULL, NULL, 0},
    {"; {0,2}(SAMSUNG |Samsung |)((?:Galaxy (?:Note II|S\\d)|GT-I9082|GT-I9205|GT-N7\\d{3}|SM-N9005)[^;/]{0,100})\\/?[^;/]{0,50} Build/", NULL, "", 0, "galaxy \ngt-i9082\ngt-i9205\ngt-n7\nsm-n9005", false, NULL, NULL, 0},
    {"; {0,2}(Google |)(Nexus [Ss](?: 4G|)) Build/", NULL, "nexus s", 7, NULL, false, NULL, NULL, 0},
    {"; {0,2}(SAMSUNG |Samsung )([^\\/]{0,50})\\/[^ ]{0,50} Build/", NULL, "samsung ", 8, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Galaxy(?: Ace| Nexus| S ?II+|Nexus S| with MCR 1.2| Mini Plus 4G|)) Build/", NULL, "galaxy", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(SAMSUNG[ _\\-]|)(?:SAMSUNG[ _\\-])([^;/]{1,100}) Build", NULL, "samsung", 7, NULL, false, NULL, NULL, 0},
    {"; {0,2}(SAMSUNG-|)(GT\\-[BINPS]\\d{4}[^\\/]{0,50})(\\/[^ ]{0,50}) Build", NULL, "gt-", 3, NULL, false, NULL, NULL, 0},
    {"(?:; {0,2}|^)((?:GT\\-[BIiNPS]\\d{4}|I9\\d{2}0[A-Za-z\\+]?\\b)[^;/\\)]*?)(?:Build|Linux|MIUI|[;/\\)])", NULL, "", 0, "gt-\ni9", false, NULL, NULL, 0},
    {"; (SAMSUNG-)([A-Za-z0-9\\-]{0,50}).{0,200} Build/", NULL, "; samsung-", 10, NULL, false, NULL, NULL, 0},
    {"; {0,2}((?:SCH|SGH|SHV|SHW|SPH|SC|SM)\\-[A-Za-z0-9 ]{1,50})(/?[^ ]*|) Build", NULL, "", 0, "sch\nsgh\nshv\nshw\nsph\nsc\nsm", false, NULL, NULL, 0},
    {"; {0,2}((?:SC)\\-[A-Za-z0-9 ]{1,50})(/?[^ ]*|)\\)", NULL, "sc-", 3, NULL, false, NULL, NULL, 0},
    {" ((?:SCH)\\-[A-Za-z0-9 ]{1,50})(/?[^ ]*|) Build", NULL, "sch-", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Behold ?(?:2|II)|YP\\-G[^;/]{1,100}|EK-GC100|SCL21|I9300) Build", NULL, "", 0, "behold\nyp-g\nek-gc100\nscl21\ni9300", false, NULL, NULL, 0},
    {"; {0,2}((?:SCH|SGH|SHV|SHW|SPH|SC|SM)\\-[A-Za-z0-9]{5,6})[\\)]", NULL, "", 0, "sch\nsgh\nshv\nshw\nsph\nsc\nsm", false, NULL, NULL, 0},
    {"; {0,2}(SH\\-?\\d\\d[^;/]{1,100}|SBM\\d[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "", 0, "sh\nsbm", false, NULL, NULL, 0},
    {"; {0,2}(SHARP[ -])([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "sharp", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}(SPX[_\\-]\\d[^;/]*)(?: Build|\\) AppleWebKit)", NULL, "spx", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(SX7\\-PEARL\\.GmbH)(?: Build|\\) AppleWebKit)", NULL, "sx7-pearl.gmbh", 14, NULL, false, NULL, NULL, 0},
    {"; {0,2}(SP[T]?\\-\\d{2}[^;/]*)(?: Build|\\) AppleWebKit)", NULL, "sp", 2, NULL, false, NULL, NULL, 0},
    {"; {0,2}(SK\\-.{0,200}?)(?: Build|\\) AppleWebKit)", NULL, "sk-", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:SKYTEX|SX)-([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "", 0, "skytex\nsx", false, NULL, NULL, 0},
    {"; {0,2}(IMAGINE [^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "imagine ", 8, NULL, false, NULL, NULL, 0},
    {"; {0,2}(SmartQ) ?([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "smartq", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(WF7C|WF10C|SBT[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "", 0, "wf7c\nwf10c\nsbt", false, NULL, NULL, 0},
    {"; {0,2}(SBM(?:003SH|005SH|006SH|007SH|102SH)) Build", NULL, "", 0, "003sh\n005sh\n006sh\n007sh\n102sh", false, NULL, NULL, 0},
    {"; {0,2}(003P|101P|101P11C|102P) Build", NULL, "", 0, "003p\n101p\n101p11c\n102p", false, NULL, NULL, 0},
    {"; {0,2}(00\\dZ) Build/", NULL, "00", 2, NULL, false, NULL, NULL, 0},
    {"; HTC(X06HT) Build", NULL, "; htcx06ht build", 16, NULL, false, NULL, NULL, 0},
    {"; {0,2}(001HT|X06HT) Build", NULL, "", 0, "001ht\nx06ht", false, NULL, NULL, 0},
    {"; {0,2}(201M) Build", NULL, "201m build", 10, NULL, false, NULL, NULL, 0},
    {"; {0,2}(ST\\d{4}.{0,200})Build/ST", NULL, "build/st", 8, NULL, false, NULL, NULL, 0},
    {"; {0,2}(ST\\d{4}.{0,200}?)(?: Build|\\) AppleWebKit)", NULL, "st", 2, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Sony ?Ericsson ?)([^;/]{1,100}) Build", NULL, "ericsson", 8, NULL, false, NULL, NULL, 0},
    {"; {0,2}((?:SK|ST|E|X|LT|MK|MT|WT)\\d{2}[a-z0-9]*(?:-o|)|R800i|U20i) Build", NULL, " build", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Xperia (?:A8|Arc|Acro|Active|Live with Walkman|Mini|Neo|Play|Pro|Ray|X\\d+)[^;/]{0,50}) Build", NULL, "xperia ", 7, NULL, true, NULL, NULL, 0},
    {"; Sony (Tablet[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "; sony ", 7, NULL, false, NULL, NULL, 0},
    {"; Sony ([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "; sony ", 7, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Sony)([A-Za-z0-9\\-]+)(?: Build|\\) AppleWebKit)", NULL, "sony", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Xperia [^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "xperia ", 7, NULL, false, NULL, NULL, 0},
    {"; {0,2}(C(?:1[0-9]|2[0-9]|53|55|6[0-9])[0-9]{2}|D[25]\\d{3}|D6[56]\\d{2})(?: Build|\\) AppleWebKit)", NULL, "", 0, " build\n) applewebkit", false, NULL, NULL, 0},
    {"; {0,2}(SGP\\d{3}|SGPT\\d{2})(?: Build|\\) AppleWebKit)", NULL, "", 0, "sgp\nsgpt", false, NULL, NULL, 0},
    {"; {0,2}(NW-Z1000Series)(?: Build|\\) AppleWebKit)", NULL, "nw-z1000series", 14, NULL, false, NULL, NULL, 0},
    {"PLAYSTATION 3", NULL, "playstation 3", 13, NULL, false, NULL, NULL, 0},
    {"(PlayStation (?:Portable|Vita|\\d+))", NULL, "playstation ", 12, NULL, false, NULL, NULL, 0},
    {"; {0,2}((?:CSL_Spice|Spice|SPICE|CSL)[ _\\-]?|)([Mm][Ii])([ _\\-]|)(\\d{3}[^;/]*)(?: Build|\\) AppleWebKit)", NULL, "mi", 2, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Sprint )(.{1,200}?) {0,2}(?:Build|[;/])", NULL, "sprint ", 7, NULL, false, NULL, NULL, 0},
    {"\\b(Sprint)[: ]([^;,/ ]+)", NULL, "sprint", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(TAGI[ ]?)(MID) ?([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "tagi", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Oyster500|Opal 800)(?: Build|\\) AppleWebKit)", NULL, "", 0, "oyster500\nopal 800", false, NULL, NULL, 0},
    {"; {0,2}(TECNO[ _])([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "tecno", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}Android for (Telechips|Techvision) ([^ ]+) ", NULL, "", 0, "telechips\ntechvision", true, NULL, NULL, 0},
    {"; {0,2}(T-Hub2)(?: Build|\\) AppleWebKit)", NULL, "t-hub2", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(PAD) ?(100[12])(?: Build|\\) AppleWebKit)", NULL, "pad", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(T[BM]-\\d{3}[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "", 0, " build\n) applewebkit", false, NULL, NULL, 0},
    {"; {0,2}(tolino [^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "tolino ", 7, NULL, false, NULL, NULL, 0},
    {"; {0,2}Build/.{0,200} (TOLINO_BROWSER)", NULL, " tolino_browser", 15, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:CJ[ -])?(ThL|THL)[ -]([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "thl", 3, NULL, false, NULL, NULL, 0},
    {"; {0,2}(T100|T200|T5|W100|W200|W8s)(?: Build|\\) AppleWebKit)", NULL, "", 0, "t100\nt200\nt5\nw100\nw200\nw8s", false, NULL, NULL, 0},
    {"; {0,2}(T-Mobile[ _]G2[ _]Touch) Build", NULL, "touch", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}(T-Mobile[ _]G2) Build", NULL, "t-mobile", 8, NULL, false, NULL, NULL, 0},
    {"; {0,2}(T-Mobile myTouch Q) Build", NULL, "t-mobile mytouch q build", 24, NULL, false, NULL, NULL, 0},
    {"; {0,2}(T-Mobile myTouch) Build", NULL, "t-mobile mytouch build", 22, NULL, false, NULL, NULL, 0},
    {"; {0,2}(T-Mobile_Espresso) Build", NULL, "t-mobile_espresso build", 23, NULL, false, NULL, NULL, 0},
    {"; {0,2}(T-Mobile G1) Build", NULL, "t-mobile g1 build", 17, NULL, false, NULL, NULL, 0},
    {"\\b(T-Mobile ?|)(myTouch)[ _]?([34]G)[ _]?([^\\/]*) (?:Mozilla|Build)", NULL, "mytouch", 7, NULL, false, NULL, NULL, 0},
    {"\\b(T-Mobile)_([^_]+)_(.{0,200}) Build", NULL, "t-mobile_", 9, NULL, false, NULL, NULL, 0},
    {"\\b(T-Mobile)[_ ]?(.{0,200}?)Build", NULL, "t-mobile", 8, NULL, false, NULL, NULL, 0},
    {" (ATP[0-9]{4})(?: Build|\\) AppleWebKit)", NULL, "atp", 3, NULL, false, NULL, NULL, 0},
    {" ?(TOOKY)[ _\\-]([^;/]{1,100}) ?(?:Build|;)", NULL, "tooky", 5, NULL, true, NULL, NULL, 0},
    {"\\b(TOSHIBA_AC_AND_AZ|TOSHIBA_FOLIO_AND_A|FOLIO_AND_A)", NULL, "", 0, "toshiba_ac_and_az\ntoshiba_folio_and_a\nfolio_and_a", false, NULL, NULL, 0},
    {"; {0,2}([Ff]olio ?100)(?: Build|\\) AppleWebKit)", NULL, "folio", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}(AT[0-9]{2,3}(?:\\-A|LE\\-A|PE\\-A|SE|a|)|AT7-A|AT1S0|Hikari-iFrame/WDPF-[^;/]{1,100}|THRiVE|Thrive)(?: Build|\\) AppleWebKit)", NULL, "", 0, "at\nat7-a\nat1s0\nhikari-iframe/wdpf-\nthrive", false, NULL, NULL, 0},
    {"; {0,2}(TM-MID\\d+[^;/]{1,50}|TOUCHMATE|MID-750)(?: Build|\\) AppleWebKit)", NULL, "", 0, "tm-mid\ntouchmate\nmid-750", false, NULL, NULL, 0},
    {"; {0,2}(TM-SM\\d+[^;/]{1,50}?)(?: Build|\\) AppleWebKit)", NULL, "tm-sm", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}(A10 [Bb]asic2?)(?: Build|\\) AppleWebKit)", NULL, "a10 basic", 9, NULL, false, NULL, NULL, 0},
    {"; {0,2}(TREQ[ _\\-])([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "treq", 4, NULL, true, NULL, NULL, 0},
    {"; {0,2}(X-?5|X-?3)(?: Build|\\) AppleWebKit)", NULL, "", 0, " build\n) applewebkit", false, NULL, NULL, 0},
    {"; {0,2}(A502\\+?|A936|A603|X1|X2)(?: Build|\\) AppleWebKit)", NULL, "", 0, "a502\na936\na603\nx1\nx2", false, NULL, NULL, 0},
    {"; thor Build/", NULL, "; thor build/", 13, NULL, false, NULL, NULL, 0},
    {"; Thor (E)? Build/", NULL, "; thor ", 7, NULL, false, NULL, NULL, 0},
    {"; Apollo Lite Build/", NULL, "; apollo lite build/", 20, NULL, false, NULL, NULL, 0},
    {"(TOUCH(?:TAB|PAD).{1,200}?)(?: Build|\\) AppleWebKit)", NULL, "touch", 5, NULL, true, NULL, NULL, 0},
    {"(VERTU) ([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "vertu ", 6, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Videocon)[ _\\-]([^;/]{1,100}?) {0,2}(?:Build|;)", NULL, "videocon", 8, NULL, false, NULL, NULL, 0},
    {" (VT\\d{2}[A-Za-z]*)(?: Build|\\) AppleWebKit)", NULL, "vt", 2, NULL, false, NULL, NULL, 0},
    {"; {0,2}((?:ViewPad|ViewPhone|VSD)[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "", 0, "viewpad\nviewphone\nvsd", false, NULL, NULL, 0},
    {"; {0,2}(ViewSonic-)([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "viewsonic-", 10, NULL, false, NULL, NULL, 0},
    {"; {0,2}(GTablet.{0,200}?)(?: Build|\\) AppleWebKit)", NULL, "gtablet", 7, NULL, false, NULL, NULL, 0},
    {"; {0,2}([Vv]ivo)[ _]([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "vivo", 4, NULL, false, NULL, NULL, 0},
    {"(Vodafone) (.{0,200}?)(?: Build|\\) AppleWebKit)", NULL, "vodafone ", 9, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:Walton[ _\\-]|)(Primo[ _\\-][^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "primo", 5, NULL, true, NULL, NULL, 0},
    {"; {0,2}(?:WIKO[ \\-]|)(CINK\\+?|BARRY|BLOOM|DARKFULL|DARKMOON|DARKNIGHT|DARKSIDE|FIZZ|HIGHWAY|IGGY|OZZY|RAINBOW|STAIRWAY|SUBLIM|WAX|CINK [^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "", 0, "cink\nbarry\nbloom\ndarkfull\ndarkmoon\ndarknight\ndarkside\nfizz\nhighway\niggy\nozzy\nrainbow\nstairway\nsublim\nwax\ncink ", true, NULL, NULL, 0},
    {"; {0,2}WellcoM-([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "wellcom-", 8, NULL, false, NULL, NULL, 0},
    {"(?:(WeTab)-Browser|; (wetab) Build)", NULL, "", 0, "wetab-browser\n; wetab build", false, NULL, NULL, 0},
    {"; {0,2}(AT-AS[^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "at-as", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:Woxter|Wxt) ([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "", 0, "woxter\nwxt", false, NULL, NULL, 0},
    {"; {0,2}(?:Xenta |Luna |)(TAB[234][0-9]{2}|TAB0[78]-\\d{3}|TAB0?9-\\d{3}|TAB1[03]-\\d{3}|SMP\\d{2}-\\d{3})(?: Build|\\) AppleWebKit)", NULL, "", 0, "tab\ntab0\ntab1\nsmp", false, NULL, NULL, 0},
    {"; {0,2}([A-Z]{2,4})(M\\d{3,}[A-Z]{2})([^;\\)\\/]*)(?: Build|[;\\)])", NULL, "", 0, NULL, false, NULL, NULL, 0},
    {"; {0,2}((Mi|MI|HM|MI-ONE|Redmi)[ -](NOTE |Note |)[^;/]*) (Build|MIUI)/", NULL, "", 0, "mi\nhm\nmi-one\nredmi", false, NULL, NULL, 0},
    {"; {0,2}((Mi|MI|HM|MI-ONE|Redmi)[ -](NOTE |Note |)[^;/\\)]*)", NULL, "", 0, "mi\nhm\nmi-one\nredmi", false, NULL, NULL, 0},
    {"; {0,2}(MIX) (Build|MIUI)/", NULL, "mix ", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}((MIX) ([^;/]*)) (Build|MIUI)/", NULL, "mix ", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}XOLO[ _]([^;/]{0,30}tab.{0,30})(?: Build|\\) AppleWebKit)", NULL, "xolo", 4, NULL, true, NULL, NULL, 0},
    {"; {0,2}XOLO[ _]([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "xolo", 4, NULL, true, NULL, NULL, 0},
    {"; {0,2}(q\\d0{2,3}[a-z]?)(?: Build|\\) AppleWebKit)", NULL, "", 0, " build\n) applewebkit", true, NULL, NULL, 0},
    {"; {0,2}(PAD ?[79]\\d+[^;/]{0,50}|TelePAD\\d+[^;/])(?: Build|\\) AppleWebKit)", NULL, "", 0, "pad\ntelepad", false, NULL, NULL, 0},
    {"; {0,2}(?:(?:ZOPO|Zopo)[ _]([^;/]{1,100}?)|(ZP ?(?:\\d{2}[^;/]{1,100}|C2))|(C[2379]))(?: Build|\\) AppleWebKit)", NULL, "", 0, " build\n) applewebkit", false, NULL, NULL, 0},
    {"; {0,2}(ZiiLABS) (Zii[^;/]*)(?: Build|\\) AppleWebKit)", NULL, "ziilabs ", 8, NULL, false, NULL, NULL, 0},
    {"; {0,2}(Zii)_([^;/]*)(?: Build|\\) AppleWebKit)", NULL, "zii_", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}(ARIZONA|(?:ATLAS|Atlas) W|D930|Grand (?:[SX][^;]{0,200}?|Era|Memo[^;]{0,200}?)|JOE|(?:Kis|KIS)\\b[^;]{0,200}?|Libra|Light [^;]{0,200}?|N8[056][01]|N850L|N8000|N9[15]\\d{2}|N9810|NX501|Optik|(?:Vip )Racer[^;]{0,200}?|RacerII|RACERII|San Francisco[^;]{0,200}?|V9[AC]|V55|V881|Z[679][0-9]{2}[A-z]?)(?: Build|\\) AppleWebKit)", NULL, "", 0, " build\n) applewebkit", false, NULL, NULL, 0},
    {"; {0,2}([A-Z]\\d+)_USA_[^;]{0,200}(?: Build|\\) AppleWebKit)", NULL, "_usa_", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}(SmartTab\\d+)[^;]{0,50}(?: Build|\\) AppleWebKit)", NULL, "smarttab", 8, NULL, false, NULL, NULL, 0},
    {"; {0,2}(?:Blade|BLADE|ZTE-BLADE)([^;/]*)(?: Build|\\) AppleWebKit)", NULL, "", 0, "blade\nzte-blade", false, NULL, NULL, 0},
    {"; {0,2}(?:Skate|SKATE|ZTE-SKATE)([^;/]*)(?: Build|\\) AppleWebKit)", NULL, "", 0, "skate\nzte-skate", false, NULL, NULL, 0},
    {"; {0,2}(Orange |Optimus )(Monte Carlo|San Francisco)(?: Build|\\) AppleWebKit)", NULL, "", 0, "monte carlo\nsan francisco", false, NULL, NULL, 0},
    {"; {0,2}(?:ZXY-ZTE_|ZTE\\-U |ZTE[\\- _]|ZTE-C[_ ])([^;/]{1,100}?)(?: Build|\\) AppleWebKit)", NULL, "", 0, "zxy-zte_\nzte-u \nzte\nzte-c", false, NULL, NULL, 0},
    {"; (BASE) (lutea|Lutea 2|Tab[^;]{0,200}?)(?: Build|\\) AppleWebKit)", NULL, "; base ", 7, NULL, false, NULL, NULL, 0},
    {"; (Avea inTouch 2|soft stone|tmn smart a7|Movistar[ _]Link)(?: Build|\\) AppleWebKit)", NULL, "", 0, "avea intouch 2\nsoft stone\ntmn smart a7\nmovistar", true, NULL, NULL, 0},
    {"; {0,2}(vp9plus)\\)", NULL, "vp9plus)", 8, NULL, false, NULL, NULL, 0},
    {"; ?(Cloud[ _]Z5|z1000|Z99 2G|z99|z930|z999|z990|z909|Z919|z900)(?: Build|\\) AppleWebKit)", NULL, "", 0, "cloud\nz1000\nz99 2g\nz99\nz930\nz999\nz990\nz909\nz919\nz900", false, NULL, NULL, 0},
    {"; ?(KFOT|Kindle Fire) Build\\b", NULL, "", 0, "kfot\nkindle fire", false, NULL, NULL, 0},
    {"; ?(KFOTE|Amazon Kindle Fire2) Build\\b", NULL, "", 0, "kfote\namazon kindle fire2", false, NULL, NULL, 0},
    {"; ?(KFTT) Build\\b", NULL, "kftt build", 10, NULL, false, NULL, NULL, 0},
    {"; ?(KFJWI) Build\\b", NULL, "kfjwi build", 11, NULL, false, NULL, NULL, 0},
    {"; ?(KFJWA) Build\\b", NULL, "kfjwa build", 11, NULL, false, NULL, NULL, 0},
    {"; ?(KFSOWI) Build\\b", NULL, "kfsowi build", 12, NULL, false, NULL, NULL, 0},
    {"; ?(KFTHWI) Build\\b", NULL, "kfthwi build", 12, NULL, false, NULL, NULL, 0},
    {"; ?(KFTHWA) Build\\b", NULL, "kfthwa build", 12, NULL, false, NULL, NULL, 0},
    {"; ?(KFAPWI) Build\\b", NULL, "kfapwi build", 12, NULL, false, NULL, NULL, 0},
    {"; ?(KFAPWA) Build\\b", NULL, "kfapwa build", 12, NULL, false, NULL, NULL, 0},
    {"; ?Amazon ([^;/]{1,100}) Build\\b", NULL, "amazon ", 7, NULL, false, NULL, NULL, 0},
    {"; ?(Kindle) Build\\b", NULL, "kindle build", 12, NULL, false, NULL, NULL, 0},
    {"; ?(Silk)/(\\d+)\\.(\\d+)(?:\\.([0-9\\-]+)|) Build\\b", NULL, "silk/", 5, NULL, false, NULL, NULL, 0},
    {" (Kindle)/(\\d+\\.\\d+)", NULL, " kindle/", 8, NULL, false, NULL, NULL, 0},
    {" (Silk|Kindle)/(\\d+)\\.", NULL, "", 0, "silk\nkindle", false, NULL, NULL, 0},
    {"(sprd)\\-([^/]{1,50})/", NULL, "sprd-", 5, NULL, false, NULL, NULL, 0},
    {"; {0,2}(H\\d{2}00\\+?) Build", NULL, "00", 2, NULL, false, NULL, NULL, 0},
    {"; {0,2}(iphone|iPhone5) Build/", NULL, " build/", 7, NULL, false, NULL, NULL, 0},
    {"; {0,2}(e\\d{4}[a-z]?_?v\\d+|v89_[^;/]{1,100})[^;/]{1,30} Build/", NULL, " build/", 7, NULL, false, NULL, NULL, 0},
    {"\\bUSCC[_\\-]?([^ ;/\\)]+)", NULL, "uscc", 4, NULL, false, NULL, NULL, 0},
    {"Windows Phone [^;]{1,30}; .{0,100}?IEMobile/[^;\\)]+[;\\)] ?(?:ARM; ?Touch; ?|Touch; ?|)(?:ALCATEL)[^;]{0,200}; {0,2}([^;,\\)]+)", NULL, "windows phone ", 14, NULL, false, NULL, NULL, 0},
    {"Windows Phone [^;]{1,30}; .{0,100}?IEMobile/[^;\\)]+[;\\)] ?(?:ARM; ?Touch; ?|Touch; ?|WpsLondonTest; ?|)(?:ASUS|Asus)[^;]{0,200}; {0,2}([^;,\\)]+)", NULL, "windows phone ", 14, NULL, false, NULL, NULL, 0},
    {"Windows Phone [^;]{1,30}; .{0,100}?IEMobile/[^;\\)]+[;\\)] ?(?:ARM; ?Touch; ?|Touch; ?|)(?:DELL|Dell)[^;]{0,200}; {0,2}([^;,\\)]+)", NULL, "windows phone ", 14, NULL, false, NULL, NULL, 0},
    {"Windows Phone [^;]{1,30}; .{0,100}?IEMobile/[^;\\)]+[;\\)] ?(?:ARM; ?Touch; ?|Touch; ?|WpsLondonTest; ?|)(?:HTC|Htc|HTC_blocked[^;]{0,200})[^;]{0,200}; {0,2}(?:HTC|)([^;,\\)]+)", NULL, "windows phone ", 14, NULL, false, NULL, NULL, 0},
    {"Windows Phone [^;]{1,30}; .{0,100}?IEMobile/[^;\\)]+[;\\)] ?(?:ARM; ?Touch; ?|Touch; ?|)(?:HUAWEI)[^;]{0,200}; {0,2}(?:HUAWEI |)([^;,\\)]+)", NULL, "windows phone ", 14, NULL, false, NULL, NULL, 0},
    {"Windows Phone [^;]{1,30}; .{0,100}?IEMobile/[^;\\)]+[;\\)] ?(?:ARM; ?Touch; ?|Touch; ?|)(?:LG|Lg)[^;]{0,200}; {0,2}(?:LG[ \\-]|)([^;,\\)]+)", NULL, "windows phone ", 14, NULL, false, NULL, NULL, 0},
    {"Windows Phone [^;]{1,30}; .{0,100}?IEMobile/[^;\\)]+[;\\)] ?(?:ARM; ?Touch; ?|Touch; ?|)(?:rv:11; |)(?:NOKIA|Nokia)[^;]{0,200}; {0,2}(?:NOKIA ?|Nokia ?|LUMIA ?|[Ll]umia ?|)(\\d{3,10}[^;\\)]*)", NULL, "windows phone ", 14, NULL, false, NULL, NULL, 0},
    {"Windows Phone [^;]{1,30}; .{0,100}?IEMobile/[^;\\)]+[;\\)] ?(?:ARM; ?Touch; ?|Touch; ?|)(?:NOKIA|Nokia)[^;]{0,200}; {0,2}(RM-\\d{3,})", NULL, "windows phone ", 14, NULL, false, NULL, NULL, 0},
    {"(?:Windows Phone [^;]{1,30}; .{0,100}?IEMobile/[^;\\)]+[;\\)]|WPDesktop;) ?(?:ARM; ?Touch; ?|Touch; ?|)(?:NOKIA|Nokia)[^;]{0,200}; {0,2}(?:NOKIA ?|Nokia ?|LUMIA ?|[Ll]umia ?|)([^;\\)]+)", NULL, "", 0, "windows phone \nwpdesktop;", false, NULL, NULL, 0},
    {"Windows Phone [^;]{1,30}; .{0,100}?IEMobile/[^;\\)]+[;\\)] ?(?:ARM; ?Touch; ?|Touch; ?|)(?:Microsoft(?: Corporation|))[^;]{0,200}; {0,2}([^;,\\)]+)", NULL, "windows phone ", 14, NULL, false, NULL, NULL, 0},
    {"Windows Phone [^;]{1,30}; .{0,100}?IEMobile/[^;\\)]+[;\\)] ?(?:ARM; ?Touch; ?|Touch; ?|WpsLondonTest; ?|)(?:SAMSUNG)[^;]{0,200}; {0,2}(?:SAMSUNG |)([^;,\\.\\)]+)", NULL, "windows phone ", 14, NULL, false, NULL, NULL, 0},
    {"Windows Phone [^;]{1,30}; .{0,100}?IEMobile/[^;\\)]+[;\\)] ?(?:ARM; ?Touch; ?|Touch; ?|WpsLondonTest; ?|)(?:TOSHIBA|FujitsuToshibaMobileCommun)[^;]{0,200}; {0,2}([^;,\\)]+)", NULL, "windows phone ", 14, NULL, false, NULL, NULL, 0},
    {"Windows Phone [^;]{1,30}; .{0,100}?IEMobile/[^;\\)]+[;\\)] ?(?:ARM; ?Touch; ?|Touch; ?|WpsLondonTest; ?|)([^;]{1,200}); {0,2}([^;,\\)]+)", NULL, "windows phone ", 14, NULL, false, NULL, NULL, 0},
    {"(?:^|; )SAMSUNG\\-([A-Za-z0-9\\-]{1,50}).{0,200} Bada/", NULL, "samsung-", 8, NULL, false, NULL, NULL, 0},
    {"\\(Mobile; ALCATEL ?(One|ONE) ?(Touch|TOUCH) ?([^;/]{1,100}?)(?:/[^;]{1,200}|); rv:[^\\)]{1,200}\\) Gecko/[^\\/]{1,200} Firefox/", NULL, "(mobile; alcatel", 16, NULL, false, NULL, NULL, 0},
    {"\\(Mobile; (?:ZTE([^;]{1,200})|(OpenC)); rv:[^\\)]{1,200}\\) Gecko/[^\\/]{1,200} Firefox/", NULL, "; rv:", 5, NULL, false, NULL, NULL, 0},
    {"\\(Mobile; ALCATEL([A-Za-z0-9\\-]+); rv:[^\\)]{1,200}\\) Gecko/[^\\/]{1,200} Firefox/[^\\/]{1,200} KaiOS/", NULL, "(mobile; alcatel", 16, NULL, false, NULL, NULL, 0},
    {"\\(Mobile; LYF\\/([A-Za-z0-9\\-]{1,100})\\/.{0,100};.{0,100}rv:[^\\)]{1,100}\\) Gecko/[^\\/]{1,100} Firefox/[^\\/]{1,100} KAIOS/", NULL, "(mobile; lyf/", 13, NULL, false, NULL, NULL, 0},
    {"\\(Mobile; Nokia_([A-Za-z0-9\\-]{1,100})_.{1,100}; rv:[^\\)]{1,100}\\) Gecko/[^\\/]{1,100} Firefox/[^\\/]{1,100} KAIOS/", NULL, "(mobile; nokia_", 15, NULL, false, NULL, NULL, 0},
    {"Nokia(N[0-9]+)([A-Za-z_\\-][A-Za-z0-9_\\-]*)", NULL, "nokia", 5, NULL, false, NULL, NULL, 0},
    {"(?:NOKIA|Nokia)(?:\\-| {0,2})(?:([A-Za-z0-9]+)\\-[0-9a-f]{32}|([A-Za-z0-9\\-]+)(?:UCBrowser)|([A-Za-z0-9\\-]+))", NULL, "nokia", 5, NULL, false, NULL, NULL, 0},
    {"Lumia ([A-Za-z0-9\\-]+)", NULL, "lumia ", 6, NULL, false, NULL, NULL, 0},
    {"\\(Symbian; U; S60 V5; [A-z]{2}\\-[A-z]{2}; (SonyEricsson|Samsung|Nokia|LG)([^;/]{1,100}?)\\)", NULL, "(symbian; u; s60 v5; ", 21, NULL, false, NULL, NULL, 0},
    {"\\(Symbian(?:/3|); U; ([^;]{1,200});", NULL, "(symbian", 8, NULL, false, NULL, NULL, 0},
    {"BB10; ([A-Za-z0-9\\- ]+)\\)", NULL, "bb10; ", 6, NULL, false, NULL, NULL, 0},
    {"Play[Bb]ook.{1,200}RIM Tablet OS", NULL, "playbook", 8, NULL, false, NULL, NULL, 0},
    {"Black[Bb]erry ([0-9]+);", NULL, "blackberry ", 11, NULL, false, NULL, NULL, 0},
    {"Black[Bb]erry([0-9]+)", NULL, "blackberry", 10, NULL, false, NULL, NULL, 0},
    {"Black[Bb]erry;", NULL, "blackberry;", 11, NULL, false, NULL, NULL, 0},
    {"(Pre|Pixi)/\\d+\\.\\d+", NULL, "", 0, "pre\npixi", false, NULL, NULL, 0},
    {"Palm([0-9]+)", NULL, "palm", 4, NULL, false, NULL, NULL, 0},
    {"Treo([A-Za-z0-9]+)", NULL, "treo", 4, NULL, false, NULL, NULL, 0},
    {"webOS.{0,200}(P160U(?:NA|))/(\\d+).(\\d+)", NULL, "p160u", 5, NULL, false, NULL, NULL, 0},
    {"(Touch[Pp]ad)/\\d+\\.\\d+", NULL, "touchpad/", 9, NULL, false, NULL, NULL, 0},
    {"HPiPAQ([A-Za-z0-9]{1,20})/\\d+\\.\\d+", NULL, "hpipaq", 6, NULL, false, NULL, NULL, 0},
    {"PDA; (PalmOS)/sony/model ([a-z]+)/Revision", NULL, "pda; palmos/sony/model ", 23, NULL, false, NULL, NULL, 0},
    {"(Apple\\s?TV)", NULL, "apple", 5, NULL, false, NULL, NULL, 0},
    {"(QtCarBrowser)", NULL, "qtcarbrowser", 12, NULL, false, NULL, NULL, 0},
    {"(iPhone|iPad|iPod)(\\d+,\\d+)", NULL, "", 0, "iphone\nipad\nipod", false, NULL, NULL, 0},
    {"(iPad)(?:;| Simulator;)", NULL, "ipad", 4, NULL, false, NULL, NULL, 0},
    {"(iPod)(?:;| touch;| Simulator;)", NULL, "ipod", 4, NULL, false, NULL, NULL, 0},
    {"(iPhone)(?:;| Simulator;)", NULL, "iphone", 6, NULL, false, NULL, NULL, 0},
    {"(Watch)(\\d+,\\d+)", NULL, "watch", 5, NULL, false, NULL, NULL, 0},
    {"(Apple Watch)(?:;| Simulator;)", NULL, "apple watch", 11, NULL, false, NULL, NULL, 0},
    {"(HomePod)(?:;| Simulator;)", NULL, "homepod", 7, NULL, false, NULL, NULL, 0},
    {"iPhone", NULL, "iphone", 6, NULL, false, NULL, NULL, 0},
    {"CFNetwork/.{0,100} Darwin/\\d.{0,100}\\(((?:Mac|iMac|PowerMac|PowerBook)[^\\d]*)(\\d+)(?:,|%2C)(\\d+)", NULL, "cfnetwork/", 10, NULL, false, NULL, NULL, 0},
    {"CFNetwork/.{0,100} Darwin/\\d+\\.\\d+\\.\\d+ \\(x86_64\\)", NULL, "cfnetwork/", 10, NULL, false, NULL, NULL, 0},
    {"CFNetwork/.{0,100} Darwin/\\d", NULL, "cfnetwork/", 10, NULL, false, NULL, NULL, 0},
    {"Outlook-(iOS)/\\d+\\.\\d+\\.prod\\.iphone", NULL, "outlook-ios/", 12, NULL, false, NULL, NULL, 0},
    {"acer_([A-Za-z0-9]+)_", NULL, "acer_", 5, NULL, false, NULL, NULL, 0},
    {"(?:ALCATEL|Alcatel)-([A-Za-z0-9\\-]+)", NULL, "alcatel", 7, NULL, false, NULL, NULL, 0},
    {"(?:Amoi|AMOI)\\-([A-Za-z0-9]+)", NULL, "amoi", 4, NULL, false, NULL, NULL, 0},
    {"(?:; |\\/|^)((?:Transformer (?:Pad|Prime) |Transformer |PadFone[ _]?)[A-Za-z0-9]*)", NULL, "", 0, "transformer \npadfone", false, NULL, NULL, 0},
    {"(?:asus.{0,200}?ASUS|Asus|ASUS|asus)[\\- ;]*((?:Transformer (?:Pad|Prime) |Transformer |Padfone |Nexus[ _]|)[A-Za-z0-9]+)", NULL, "asus", 4, NULL, false, NULL, NULL, 0},
    {"(?:ASUS)_([A-Za-z0-9\\-]+)", NULL, "asus_", 5, NULL, false, NULL, NULL, 0},
    {"\\bBIRD[ \\-\\.]([A-Za-z0-9]+)", NULL, "bird", 4, NULL, false, NULL, NULL, 0},
    {"\\bDell ([A-Za-z0-9]+)", NULL, "dell ", 5, NULL, false, NULL, NULL, 0},
    {"DoCoMo/2\\.0 ([A-Za-z0-9]+)", NULL, "docomo/2.0 ", 11, NULL, false, NULL, NULL, 0},
    {"^.{0,50}?([A-Za-z0-9]{1,30})_W;FOMA", NULL, "_w;foma", 7, NULL, false, NULL, NULL, 0},
    {"^.{0,50}?([A-Za-z0-9]{1,30});FOMA", NULL, ";foma", 5, NULL, false, NULL, NULL, 0},
    {"\\b(?:HTC/|HTC/[a-z0-9]{1,20}/|)HTC[ _\\-;]? {0,2}(.{0,200}?)(?:-?Mozilla|fingerPrint|[;/\\(\\)]|$)", NULL, "htc", 3, NULL, false, NULL, NULL, 0},
    {"Huawei([A-Za-z0-9]+)", NULL, "huawei", 6, NULL, false, NULL, NULL, 0},
    {"HUAWEI-([A-Za-z0-9]+)", NULL, "huawei-", 7, NULL, false, NULL, NULL, 0},
    {"HUAWEI ([A-Za-z0-9\\-]+)", NULL, "huawei ", 7, NULL, false, NULL, NULL, 0},
    {"vodafone([A-Za-z0-9]+)", NULL, "vodafone", 8, NULL, false, NULL, NULL, 0},
    {"i\\-mate ([A-Za-z0-9]+)", NULL, "i-mate ", 7, NULL, false, NULL, NULL, 0},
    {"Kyocera\\-([A-Za-z0-9]+)", NULL, "kyocera-", 8, NULL, false, NULL, NULL, 0},
    {"KWC\\-([A-Za-z0-9]+)", NULL, "kwc-", 4, NULL, false, NULL, NULL, 0},
    {"Lenovo[_\\-]([A-Za-z0-9]+)", NULL, "lenovo", 6, NULL, false, NULL, NULL, 0},
    {"(HbbTV)/[0-9]+\\.[0-9]+\\.[0-9]+ \\( ?;(LG)E ?;([^;]{0,30})", NULL, "hbbtv/", 6, NULL, false, NULL, NULL, 0},
    {"(HbbTV)/1\\.1\\.1.{0,200}CE-HTML/1\\.\\d;(Vendor/|)(THOM[^;]{0,200}?)[;\\s].{0,30}(LF[^;]{1,200});?", NULL, "hbbtv/1.1.1", 11, NULL, false, NULL, NULL, 0},
    {"(HbbTV)(?:/1\\.1\\.1|) ?(?: \\(;;;;;\\)|); {0,2}CE-HTML(?:/1\\.\\d|); {0,2}([^ ]{1,30}) ([^;]{1,200});", NULL, "ce-html", 7, NULL, false, NULL, NULL, 0},
    {"(HbbTV)/1\\.1\\.1 \\(;;;;;\\) Maple_2011", NULL, "hbbtv/1.1.1 (;;;;;) maple_2011", 30, NULL, false, NULL, NULL, 0},
    {"(HbbTV)/[0-9]+\\.[0-9]+\\.[0-9]+ \\([^;]{0,30}; ?(?:CUS:([^;]{0,200})|([^;]{1,200})) ?; ?([^;]{0,30})", NULL, "hbbtv/", 6, NULL, false, NULL, NULL, 0},
    {"(HbbTV)/[0-9]+\\.[0-9]+\\.[0-9]+", NULL, "hbbtv/", 6, NULL, false, NULL, NULL, 0},
    {"LGE; (?:Media\\/|)([^;]{0,200});[^;]{0,200};[^;]{0,200};?\\); \"?LG NetCast(\\.TV|\\.Media|)-\\d+", NULL, "lg netcast", 10, NULL, false, NULL, NULL, 0},
    {"InettvBrowser/[0-9]{1,30}\\.[0-9A-Z]{1,30} \\([^;]{0,200};(Sony)([^;]{0,200});[^;]{0,200};[^\\)]{0,10}\\)", NULL, "inettvbrowser/", 14, NULL, false, NULL, NULL, 0},
    {"InettvBrowser/[0-9]{1,30}\\.[0-9A-Z]{1,30} \\([^;]{0,200};([^;]{0,200});[^;]{0,200};[^\\)]{0,10}\\)", NULL, "inettvbrowser/", 14, NULL, false, NULL, NULL, 0},
    {"(?:InettvBrowser|TSBNetTV|NETTV|HBBTV)", NULL, "", 0, "inettvbrowser\ntsbnettv\nnettv\nhbbtv", false, NULL, NULL, 0},
    {"Series60/\\d\\.\\d (LG)[\\-]?([A-Za-z0-9 \\-]+)", NULL, "series60/", 9, NULL, false, NULL, NULL, 0},
    {"\\b(?:LGE[ \\-]LG\\-(?:AX|)|LGE |LGE?-LG|LGE?[ \\-]|LG[ /\\-]|lg[\\-])([A-Za-z0-9]+)\\b", NULL, "", 0, "lge\nlge \n-lg\nlg", false, NULL, NULL, 0},
    {"(?:^LG[\\-]?|^LGE[\\-/]?)([A-Za-z]+[0-9]+[A-Za-z]*)", NULL, "", 0, "lg\nlge", false, NULL, NULL, 0},
    {"^LG([0-9]+[A-Za-z]*)", NULL, "lg", 2, NULL, false, NULL, NULL, 0},
    {"(KIN\\.[^ ]+) (\\d+)\\.(\\d+)", NULL, "kin.", 4, NULL, false, NULL, NULL, 0},
    {"(?:MSIE|XBMC).{0,200}\\b(Xbox)\\b", NULL, "xbox", 4, NULL, false, NULL, NULL, 0},
    {"; ARM; Trident/6\\.0; Touch[\\);]", NULL, "; arm; trident/6.0; touch", 25, NULL, false, NULL, NULL, 0},
    {"Motorola\\-([A-Za-z0-9]+)", NULL, "motorola-", 9, NULL, false, NULL, NULL, 0},
    {"MOTO\\-([A-Za-z0-9]+)", NULL, "moto-", 5, NULL, false, NULL, NULL, 0},
    {"MOT\\-([A-z0-9][A-z0-9\\-]*)", NULL, "mot-", 4, NULL, false, NULL, NULL, 0},
    {"; (moto[ a-zA-z0-9()]{0,50});((?: Build|.{0,50}\\) AppleWebKit))", NULL, "moto", 4, NULL, false, NULL, NULL, 0},
    {"; {0,2}(moto)(.{0,50})(?: Build|\\) AppleWebKit)", NULL, "moto", 4, NULL, false, NULL, NULL, 0},
    {"Nintendo WiiU", NULL, "nintendo wiiu", 13, NULL, false, NULL, NULL, 0},
    {"Nintendo (Switch|DS|3DS|DSi|Wii);", NULL, "nintendo ", 9, NULL, false, NULL, NULL, 0},
    {"(?:Pantech|PANTECH)[ _-]?([A-Za-z0-9\\-]+)", NULL, "pantech", 7, NULL, false, NULL, NULL, 0},
    {"Philips([A-Za-z0-9]+)", NULL, "philips", 7, NULL, false, NULL, NULL, 0},
    {"Philips ([A-Za-z0-9]+)", NULL, "philips ", 8, NULL, false, NULL, NULL, 0},
    {"(SMART-TV); .{0,200} Tizen ", NULL, "smart-tv; ", 10, NULL, false, NULL, NULL, 0},
    {"SymbianOS/9\\.\\d.{0,200} Samsung[/\\-]([A-Za-z0-9 \\-]+)", NULL, "symbianos/9.", 12, NULL, false, NULL, NULL, 0},
    {"(Samsung)(SGH)(i[0-9]+)", NULL, "samsungsgh", 10, NULL, false, NULL, NULL, 0},
    {"SAMSUNG-ANDROID-MMS/([^;/]{1,100})", NULL, "samsung-android-mms/", 20, NULL, false, NULL, NULL, 0},
    {"SAMSUNG(?:; |[ -/])([A-Za-z0-9\\-]+)", NULL, "samsung", 7, NULL, true, NULL, NULL, 0},
    {"(Dreamcast)", NULL, "dreamcast", 9, NULL, false, NULL, NULL, 0},
    {"^SIE-([A-Za-z0-9]+)", NULL, "sie-", 4, NULL, false, NULL, NULL, 0},
    {"Softbank/[12]\\.0/([A-Za-z0-9]+)", NULL, "softbank/", 9, NULL, false, NULL, NULL, 0},
    {"SonyEricsson ?([A-Za-z0-9\\-]+)", NULL, "sonyericsson", 12, NULL, false, NULL, NULL, 0},
    {"Android [^;]{1,200}; ([^ ]+) (Sony)/", NULL, " sony/", 6, NULL, false, NULL, NULL, 0},
    {"(Sony)(?:BDP\\/|\\/|)([^ /;\\)]+)[ /;\\)]", NULL, "sony", 4, NULL, false, NULL, NULL, 0},
    {"Puffin/[\\d\\.]+IT", NULL, "puffin/", 7, NULL, false, NULL, NULL, 0},
    {"Puffin/[\\d\\.]+IP", NULL, "puffin/", 7, NULL, false, NULL, NULL, 0},
    {"Puffin/[\\d\\.]+AT", NULL, "puffin/", 7, NULL, false, NULL, NULL, 0},
    {"Puffin/[\\d\\.]+AP", NULL, "puffin/", 7, NULL, false, NULL, NULL, 0},
    {"Android[\\- ][\\d]+\\.[\\d]+; [A-Za-z]{2}\\-[A-Za-z]{0,2}; WOWMobile (.{1,200})( Build[/ ]|\\))", NULL, "; wowmobile ", 12, NULL, false, NULL, NULL, 0},
    {"Android[\\- ][\\d]+\\.[\\d]+\\-update1; [A-Za-z]{2}\\-[A-Za-z]{0,2} {0,2}; {0,2}(.{1,200}?)( Build[/ ]|\\))", NULL, "-update1; ", 10, NULL, false, NULL, NULL, 0},
    {"Android[\\- ][\\d]+(?:\\.[\\d]+)(?:\\.[\\d]+|); {0,2}[A-Za-z]{2}[_\\-][A-Za-z]{0,2}\\-? {0,2}; {0,2}(.{1,200}?)( Build[/ ]|\\))", NULL, "android", 7, NULL, false, NULL, NULL, 0},
    {"Android[\\- ][\\d]+(?:\\.[\\d]+)(?:\\.[\\d]+|); {0,2}[A-Za-z]{0,2}\\- {0,2}; {0,2}(.{1,200}?)( Build[/ ]|\\))", NULL, "android", 7, NULL, false, NULL, NULL, 0},
    {"Android[\\- ][\\d]+(?:\\.[\\d]+)(?:\\.[\\d]+|); {0,2}[a-z]{0,2}[_\\-]?[A-Za-z]{0,2};?( Build[/ ]|\\))", NULL, "android", 7, NULL, false, NULL, NULL, 0},
    {"Android[\\- ][\\d]+(?:\\.[\\d]+)(?:\\.[\\d]+|); {0,3}\\-?[A-Za-z]{2}; {0,2}(.{1,50}?)( Build[/ ]|\\))", NULL, "android", 7, NULL, false, NULL, NULL, 0},
    {"Android \\d+?(?:\\.\\d+|)(?:\\.\\d+|); ([^;]{1,100}?)(?: Build|\\) AppleWebKit).{1,200}? Mobile Safari", NULL, " mobile safari", 14, NULL, false, NULL, NULL, 0},
    {"Android \\d+?(?:\\.\\d+|)(?:\\.\\d+|); ([^;]{1,100}?)(?: Build|\\) AppleWebKit).{1,200}? Safari", NULL, "; ", 2, NULL, false, NULL, NULL, 0},
    {"Android \\d+?(?:\\.\\d+|)(?:\\.\\d+|); ([^;]{1,100}?)(?: Build|\\))", NULL, "; ", 2, NULL, false, NULL, NULL, 0},
    {"(GoogleTV)", NULL, "googletv", 8, NULL, false, NULL, NULL, 0},
    {"(WebTV)/\\d+.\\d+", NULL, "webtv/", 6, NULL, false, NULL, NULL, 0},
    {"^(Roku)/DVP-\\d+\\.\\d+", NULL, "roku/dvp-", 9, NULL, false, NULL, NULL, 0},
    {"(Android 3\\.\\d|Opera Tablet|Tablet; .{1,100}Firefox/|Android.{0,100}(?:Tab|Pad))", NULL, "", 0, "android 3.\nopera tablet\ntablet; \ntab\npad", true, NULL, NULL, 0},
    {"(Symbian|\\bS60(Version|V\\d)|\\bS60\\b|\\((Series 60|Windows Mobile|Palm OS|Bada); Opera Mini|Windows CE|Opera Mobi|BREW|Brew|Mobile; .{1,200}Firefox/|iPhone OS|Android|MobileSafari|Windows {0,2}Phone|\\(webOS/|PalmOS)", NULL, "", 0, "symbian\ns60\n; opera mini\nwindows ce\nopera mobi\nbrew\nmobile; \niphone os\nandroid\nmobilesafari\nphone\n(webos/\npalmos", false, NULL, NULL, 0},
    {"(hiptop|avantgo|plucker|xiino|blazer|elaine)", NULL, "", 0, "hiptop\navantgo\nplucker\nxiino\nblazer\nelaine", true, NULL, NULL, 0},
    {"^.{0,100}(bot|BUbiNG|zao|borg|DBot|oegp|silk|Xenu|zeal|^NING|CCBot|crawl|htdig|lycos|slurp|teoma|voila|yahoo|Sogou|CiBra|Nutch|^Java/|^JNLP/|Daumoa|Daum|Genieo|ichiro|larbin|pompos|Scrapy|snappy|speedy|spider|msnbot|msrbot|vortex|^vortex|crawler|favicon|indexer|Riddler|scooter|scraper|scrubby|WhatWeb|WinHTTP|bingbot|BingPreview|openbot|gigabot|furlbot|polybot|seekbot|^voyager|archiver|Icarus6j|mogimogi|Netvibes|blitzbot|altavista|charlotte|findlinks|Retreiver|TLSProber|WordPress|SeznamBot|ProoXiBot|wsr\\-agent|Squrl Java|EtaoSpider|PaperLiBot|SputnikBot|A6\\-Indexer|netresearch|searchsight|baiduspider|YisouSpider|ICC\\-Crawler|http%20client|Python-urllib|dataparksearch|converacrawler|Screaming Frog|AppEngine-Google|YahooCacheSystem|fast\\-webcrawler|Sogou Pic Spider|semanticdiscovery|Innovazion Crawler|facebookexternalhit|Google.{0,200}/\\+/web/snippet|Google-HTTP-Java-Client|BlogBridge|IlTrovatore-Setaccio|InternetArchive|GomezAgent|WebThumbnail|heritrix|NewsGator|PagePeeker|Reaper|ZooShot|holmes|NL-Crawler|Pingdom|StatusCake|WhatsApp|masscan|Google Web Preview|Qwantify|Yeti|OgScrper|RecipeRadar|GPTBot|Google-InspectionTool)", "Spider", "", 0, "bot\nbubing\nzao\nborg\ndbot\noegp\nsilk\nxenu\nzeal\nning\nccbot\ncrawl\nhtdig\nlycos\nslurp\nteoma\nvoila\nyahoo\nsogou\ncibra\nnutch\njava/\njnlp/\ndaumoa\ndaum\ngenieo\nichiro\nlarbin\npompos\nscrapy\nsnappy\nspeedy\nspider\nmsnbot\nmsrbot\nvortex\ncrawler\nfavicon\nindexer\nriddler\nscooter\nscraper\nscrubby\nwhatweb\nwinhttp\nbingbot\nbingpreview\nopenbot\ngigabot\nfurlbot\npolybot\nseekbot\nvoyager\narchiver\nicarus6j\nmogimogi\nnetvibes\nblitzbot\naltavista\ncharlotte\nfindlinks\nretreiver\ntlsprober\nwordpress\nseznambot\nprooxibot\nwsr-agent\nsqurl java\netaospider\npaperlibot\nsputnikbot\na6-indexer\nnetresearch\nsearchsight\nbaiduspider\nyisouspider\nicc-crawler\nhttp%20client\npython-urllib\ndataparksearch\nconveracrawler\nscreaming frog\nappengine-google\nyahoocachesystem\nfast-webcrawler\nsogou pic spider\nsemanticdiscovery\ninnovazion crawler\nfacebookexternalhit\n/+/web/snippet\ngoogle-http-java-client\nblogbridge\niltrovatore-setaccio\ninternetarchive\ngomezagent\nwebthumbnail\nheritrix\nnewsgator\npagepeeker\nreaper\nzooshot\nholmes\nnl-crawler\npingdom\nstatuscake\nwhatsapp\nmasscan\ngoogle web preview\nqwantify\nyeti\nogscrper\nreciperadar\ngptbot\ngoogle-inspectiontool", true, NULL, NULL, 0}
};

static inline uint16_t bigram_idx(uint8_t c0, uint8_t c1) {
    return (uint16_t)((((uint32_t)c0 * 131U) ^ (uint32_t)c1) & 4095U);
}
static void init_rule_slices(struct Arena* arena, struct UaRule* rule) {
    if (rule->hint_len >= 2) {
        struct HintSlice* arr = (struct HintSlice*)arena_alloc(arena, sizeof(struct HintSlice));
        int32_t hl = (int32_t)rule->hint_len;
        arr[0].ptr = rule->hint;
        arr[0].len = hl;
        arr[0].bg0 = bigram_idx((uint8_t)rule->hint[0], (uint8_t)rule->hint[1]);
        arr[0].bg1 = bigram_idx((uint8_t)rule->hint[hl - 2], (uint8_t)rule->hint[hl - 1]);
        rule->slices = arr;
        rule->n_slices = 1;
        return;
    }
    const char* s = rule->any_hints;
    if (s == NULL) {
        rule->n_slices = -1;
        return;
    }
    int32_t count = 1;
    const char* p = s;
    while (*p != '\0') {
        if (*p == '\n') {
            count += 1;
        }
        p += 1;
    }
    struct HintSlice* arr = (struct HintSlice*)arena_alloc(arena, (size_t)count * sizeof(struct HintSlice));
    int32_t idx = 0;
    const char* cur = s;
    while (true) {
        const char* nl = strchr(cur, '\n');
        int32_t wlen = (nl == NULL ? (int32_t)strlen(cur) : (int32_t)(nl - cur));
        arr[idx].ptr = cur;
        arr[idx].len = wlen;
        if (wlen >= 2) {
            arr[idx].bg0 = bigram_idx((uint8_t)cur[0], (uint8_t)cur[1]);
            arr[idx].bg1 = bigram_idx((uint8_t)cur[wlen - 2], (uint8_t)cur[wlen - 1]);
        } else {
            arr[idx].bg0 = 0;
            arr[idx].bg1 = 0;
        }
        idx += 1;
        if (nl == NULL) {
            break;
        }
        cur = nl + 1;
    }
    rule->slices = arr;
    rule->n_slices = idx;
}
static inline bool contains_hint(const char* hay, int32_t hlen, const char* needle, int32_t nlen, bool icase) {
    if (nlen == 0) {
        return true;
    }
    if (hlen < nlen) {
        return false;
    }
    if (!icase) {
        if (nlen == 1) {
            return memchr(hay, needle[0], (size_t)hlen) != NULL;
        }
        char first = needle[0];
        const char* p = hay;
        int32_t rem = hlen - nlen + 1;
        while (rem > 0) {
            const char* m = (const char*)memchr(p, first, (size_t)rem);
            if (m == NULL) {
                return false;
            }
            if (memcmp(m, needle, (size_t)nlen) == 0) {
                return true;
            }
            int32_t adv = (int32_t)(m - p) + 1;
            p += adv;
            rem -= adv;
        }
        return false;
    }
    // Case-insensitive substring search
    uint8_t f_lo = (uint8_t)tolower((uint8_t)needle[0]);
    int32_t limit = hlen - nlen + 1;
    for (int32_t i = 0; i < limit; i++) {
        if ((uint8_t)tolower((uint8_t)hay[i]) == f_lo) {
            bool ok = true;
            for (int32_t j = 1; j < nlen; j++) {
                if ((uint8_t)tolower((uint8_t)hay[i + j]) != (uint8_t)tolower((uint8_t)needle[j])) {
                    ok = false;
                    break;
                }
            }
            if (ok) {
                return true;
            }
        }
    }
    return false;
}
static inline bool rule_hint_ok(struct Arena* arena, struct UaRule* rule, const char* ua_low, int32_t ulen, uint64_t* bg) {
    if (rule->n_slices == 0) {
        init_rule_slices(arena, rule);
    }
    if (rule->n_slices < 0) {
        return true;
    }
    for (int32_t si = 0; si < rule->n_slices; si++) {
        struct HintSlice sl = rule->slices[si];
        if ((bg[sl.bg0 >> 6] & ((uint64_t)1 << (sl.bg0 & 63))) == 0) {
            continue;
        }
        if ((bg[sl.bg1 >> 6] & ((uint64_t)1 << (sl.bg1 & 63))) == 0) {
            continue;
        }
        if (contains_hint(ua_low, ulen, sl.ptr, sl.len, false)) {
            return true;
        }
    }
    return false;
}
static uint32_t apply_rep(const char* rep, const char* ua, int32_t s1, int32_t e1, char* out, int32_t out_cap) {
    if (rep == NULL) {
        if (s1 >= 0 && e1 >= s1) {
            int32_t n = e1 - s1;
            if (n >= out_cap) {
                n = out_cap - 1;
            }
            memcpy(out, ua + s1, (size_t)n);
            out[n] = '\0';
            return (uint32_t)n;
        }
        memcpy(out, "Other", 6);
        return 5;
    }
    const char* dollar = strstr(rep, "$1");
    if (dollar == NULL) {
        int32_t n = (int32_t)strlen(rep);
        if (n >= out_cap) {
            n = out_cap - 1;
        }
        memcpy(out, rep, (size_t)n);
        out[n] = '\0';
        return (uint32_t)n;
    }
    int32_t pre = (int32_t)(dollar - rep);
    int32_t g1 = ((s1 >= 0 && e1 >= s1) ? (e1 - s1) : 0);
    int32_t post = (int32_t)strlen(dollar + 2);
    int32_t pos = 0;
    for (int32_t i = 0; i < pre; i++) {
        if (pos + 1 < out_cap) {
            out[pos] = rep[i];
            pos += 1;
        }
    }
    for (int32_t i = 0; i < g1; i++) {
        if (pos + 1 < out_cap) {
            out[pos] = ua[s1 + i];
            pos += 1;
        }
    }
    for (int32_t i = 0; i < post; i++) {
        if (pos + 1 < out_cap) {
            out[pos] = dollar[2 + i];
            pos += 1;
        }
    }
    out[pos] = '\0';
    return (uint32_t)pos;
}
static bool is_extra_bot(const char* browser, uint32_t blen) {
    const char* extra_bots[13] = {"Amazonbot", "Applebot", "Bytespider", "FacebookBot", "Twitterbot", "FriendlyCrawler", "ISSCyberRiskCrawler", "YisouSpider", "Go-http-client", "http.rb", "scalaj-http", "Python aiohttp", "Python Requests" };
    for (int32_t i = 0; i < 13; i++) {
        if (strlen(extra_bots[i]) == (size_t)blen && memcmp(browser, extra_bots[i], (size_t)blen) == 0) {
            return true;
        }
    }
    return false;
}
struct UaCacheEntry {
    uint64_t hash;
    const char* ua;
    uint32_t ua_len;
    const char* browser;
    uint32_t browser_len;
    const char* os;
    uint32_t os_len;
    bool is_bot;
};
struct UaCache {
    uint32_t* buckets;
    size_t mask;
    struct UaCacheEntry* entries;
    uint32_t count;
    uint32_t cap;
    struct Arena* arena;
    struct StrInterner* intern;
};
static void uacache_init(struct UaCache* c, struct Arena* arena, struct StrInterner* intern) {
    c->arena = arena;
    c->intern = intern;
    c->mask = 65536 - 1;
    c->buckets = (uint32_t*)calloc(65536, sizeof(uint32_t));
    c->cap = 8192;
    c->count = 0;
    c->entries = (struct UaCacheEntry*)malloc((size_t)c->cap * sizeof(struct UaCacheEntry));
}
static void uacache_free(struct UaCache* c) {
    free(c->buckets);
    free(c->entries);
}
static void uacache_rehash(struct UaCache* c) {
    size_t new_n = (c->mask + 1) * 2;
    uint32_t* nb = (uint32_t*)calloc(new_n, sizeof(uint32_t));
    size_t nmask = new_n - 1;
    for (uint32_t idx = 0; idx < c->count; idx++) {
        size_t slot = (size_t)c->entries[idx].hash & nmask;
        while (nb[slot] != 0) {
            slot = (slot + 1) & nmask;
        }
        nb[slot] = idx + 1;
    }
    free(c->buckets);
    c->buckets = nb;
    c->mask = nmask;
}
static inline struct UaCacheEntry* uacache_get(struct UaCache* c, const char* ua, uint32_t ulen) {
    uint64_t h = hash_bytes(ua, (size_t)ulen);
    size_t slot = (size_t)h & c->mask;
    while (c->buckets[slot] != 0) {
        uint32_t idx = c->buckets[slot] - 1;
        if (c->entries[idx].hash == h && c->entries[idx].ua_len == ulen && (ulen == 0 || memcmp(c->entries[idx].ua, ua, (size_t)ulen) == 0)) {
            return &c->entries[idx];
        }
        slot = (slot + 1) & c->mask;
    }
    // Parse UA on cache miss — lowercase once and build 4096-bit bigram filter
    char ua_low_buf[2048];
    int32_t ulen_i = (int32_t)ulen;
    if (ulen_i > 2047) {
        ulen_i = 2047;
    }
    for (int32_t k = 0; k < ulen_i; k++) {
        uint8_t ch = (uint8_t)ua[k];
        if (ch >= 'A' && ch <= 'Z') {
            ua_low_buf[k] = (char)(ch + 32);
        } else {
            ua_low_buf[k] = (char)ch;
        }
    }
    ua_low_buf[ulen_i] = '\0';

    uint64_t bg[64];
    memset(bg, 0, sizeof(bg));
    for (int32_t k = 0; k < ulen_i - 1; k++) {
        uint16_t b_idx = bigram_idx((uint8_t)ua_low_buf[k], (uint8_t)ua_low_buf[k + 1]);
        bg[b_idx >> 6] |= ((uint64_t)1 << (b_idx & 63));
    }
    char b_buf[256];
    uint32_t b_len = 5;
    memcpy(b_buf, "Other", 6);
    int32_t n_ua = (int32_t)(sizeof(UA_RULES) / sizeof(struct UaRule));
    for (int32_t i = 0; i < n_ua; i++) {
        struct UaRule* rule = &UA_RULES[i];
        if (!rule_hint_ok(c->arena, rule, ua_low_buf, ulen_i, bg)) {
            continue;
        }
        if (rule->prog == NULL) {
            rule->prog = compile_regex(c->arena, rule->pattern, rule->icase);
        }
        int32_t s1 = -1;
        int32_t e1 = -1;
        if (vm_exec(rule->prog, ua, (int32_t)ulen, &s1, &e1)) {
            b_len = apply_rep(rule->rep, ua, s1, e1, b_buf, 256);
            break;
        }
    }
    bool is_bot = is_extra_bot(b_buf, b_len);
    if (!is_bot) {
        int32_t n_dev = (int32_t)(sizeof(DEV_RULES) / sizeof(struct UaRule));
        bool decided = false;
        for (int32_t i = 0; i < 6; i++) {
            struct UaRule* rule = &DEV_RULES[i];
            if (!rule_hint_ok(c->arena, rule, ua_low_buf, ulen_i, bg)) {
                continue;
            }
            if (rule->prog == NULL) {
                rule->prog = compile_regex(c->arena, rule->pattern, rule->icase);
            }
            int32_t s1 = -1;
            int32_t e1 = -1;
            if (vm_exec(rule->prog, ua, (int32_t)ulen, &s1, &e1)) {
                is_bot = true;
                decided = true;
                break;
            }
        }
        if (!decided && n_dev > 6) {
            struct UaRule* sp_rule = &DEV_RULES[n_dev - 1];
            if (rule_hint_ok(c->arena, sp_rule, ua_low_buf, ulen_i, bg)) {
                if (sp_rule->prog == NULL) {
                    sp_rule->prog = compile_regex(c->arena, sp_rule->pattern, sp_rule->icase);
                }
                int32_t s1 = -1;
                int32_t e1 = -1;
                if (vm_exec(sp_rule->prog, ua, (int32_t)ulen, &s1, &e1)) {
                    bool shadowed = false;
                    for (int32_t i = 6; i < n_dev - 1; i++) {
                        struct UaRule* rule = &DEV_RULES[i];
                        if (!rule_hint_ok(c->arena, rule, ua_low_buf, ulen_i, bg)) {
                            continue;
                        }
                        if (rule->prog == NULL) {
                            rule->prog = compile_regex(c->arena, rule->pattern, rule->icase);
                        }
                        if (vm_exec(rule->prog, ua, (int32_t)ulen, &s1, &e1)) {
                            shadowed = true;
                            break;
                        }
                    }
                    if (!shadowed) {
                        is_bot = true;
                    }
                }
            }
        }
    }
    char o_buf[256];
    uint32_t o_len = 5;
    memcpy(o_buf, "Other", 6);
    if (!is_bot) {
        int32_t n_os = (int32_t)(sizeof(OS_RULES) / sizeof(struct UaRule));
        for (int32_t i = 0; i < n_os; i++) {
            struct UaRule* rule = &OS_RULES[i];
            if (!rule_hint_ok(c->arena, rule, ua_low_buf, ulen_i, bg)) {
                continue;
            }
            if (rule->prog == NULL) {
                rule->prog = compile_regex(c->arena, rule->pattern, rule->icase);
            }
            int32_t s1 = -1;
            int32_t e1 = -1;
            if (vm_exec(rule->prog, ua, (int32_t)ulen, &s1, &e1)) {
                o_len = apply_rep(rule->rep, ua, s1, e1, o_buf, 256);
                break;
            }
        }
    }
    if ((size_t)(c->count + 1) * 10 >= (c->mask + 1) * 7) {
        uacache_rehash(c);
        slot = (size_t)h & c->mask;
        while (c->buckets[slot] != 0) {
            slot = (slot + 1) & c->mask;
        }
    }
    if (c->count == c->cap) {
        c->cap *= 2;
        c->entries = (struct UaCacheEntry*)realloc(c->entries, (size_t)c->cap * sizeof(struct UaCacheEntry));
    }
    struct StrInterner* intern = c->intern;
    uint32_t bid = intern_str(intern, b_buf, b_len);
    uint32_t oid = intern_str(intern, o_buf, o_len);
    uint32_t id = c->count;
    c->count += 1;
    c->entries[id].hash = h;
    c->entries[id].ua = arena_strdup(c->arena, ua, (size_t)ulen);
    c->entries[id].ua_len = ulen;
    c->entries[id].browser = intern->entries[bid].s;
    c->entries[id].browser_len = b_len;
    c->entries[id].os = intern->entries[oid].s;
    c->entries[id].os_len = o_len;
    c->entries[id].is_bot = is_bot;
    c->buckets[slot] = id + 1;
    return &c->entries[id];
}

// -------------------------------------------------------------------------
// Referrer URL & Hostname Extraction + Skip Cache
// -------------------------------------------------------------------------

struct RefCacheEntry {
    uint64_t hash;
    const char* raw;
    uint32_t raw_len;
    const char* link;
    uint32_t link_len;
    bool skip;
};
struct RefCache {
    uint32_t* buckets;
    size_t mask;
    struct RefCacheEntry* entries;
    uint32_t count;
    uint32_t cap;
    struct Arena* arena;
    const char** skips;
    int32_t n_skips;
};
static void refcache_init(struct RefCache* c, struct Arena* arena, const char** skips, int32_t n_skips) {
    c->arena = arena;
    c->skips = skips;
    c->n_skips = n_skips;
    c->mask = 65536 - 1;
    c->buckets = (uint32_t*)calloc(65536, sizeof(uint32_t));
    c->cap = 8192;
    c->count = 0;
    c->entries = (struct RefCacheEntry*)malloc((size_t)c->cap * sizeof(struct RefCacheEntry));
}
static void refcache_free(struct RefCache* c) {
    free(c->buckets);
    free(c->entries);
}
static void refcache_rehash(struct RefCache* c) {
    size_t new_n = (c->mask + 1) * 2;
    uint32_t* nb = (uint32_t*)calloc(new_n, sizeof(uint32_t));
    size_t nmask = new_n - 1;
    for (uint32_t idx = 0; idx < c->count; idx++) {
        size_t slot = (size_t)c->entries[idx].hash & nmask;
        while (nb[slot] != 0) {
            slot = (slot + 1) & nmask;
        }
        nb[slot] = idx + 1;
    }
    free(c->buckets);
    c->buckets = nb;
    c->mask = nmask;
}
static inline bool is_scheme_char(char ch) {
    return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '+' || ch == '-' || ch == '.';
}
static void parse_ref_link_and_host(const char* low, int32_t len, char* link_out, uint32_t* link_len_out, char* host_out, uint32_t* host_len_out) {
    // Mimic urllib.parse.urlparse + tldextract-style hostname normalization
    const char* netloc = "";
    int32_t nlen = 0;
    const char* rest = low;
    int32_t rlen = len;
    bool has_scheme = false;
    bool uses_params = true;

    if (len > 0 && low[0] >= 'a' && low[0] <= 'z') {
        int32_t i = 1;
        while (i < len && is_scheme_char(low[i])) {
            i += 1;
        }
        if (i < len && low[i] == ':') {
            has_scheme = true;
            if (i == 11 && memcmp(low, "android-app", 11) == 0) {
                uses_params = false;
            }
            if (i + 2 < len && low[i + 1] == '/' && low[i + 2] == '/') {
                const char* after = low + i + 3;
                int32_t alen = len - (i + 3);
                int32_t end = 0;
                while (end < alen && after[end] != '/' && after[end] != '?' && after[end] != '#') {
                    end += 1;
                }
                netloc = after;
                nlen = end;
                rest = after + end;
                rlen = alen - end;
            } else {
                rest = low + i + 1;
                rlen = len - (i + 1);
            }
        }
    }
    // Strip ?query, #fragment, and ;params (only after last '/' per urllib.parse._splitparams)
    int32_t path_len = 0;
    int32_t last_slash = -1;
    while (path_len < rlen) {
        char ch = rest[path_len];
        if (ch == '?' || ch == '#') {
            break;
        }
        if (ch == '/') {
            last_slash = path_len;
        }
        path_len += 1;
    }
    if (uses_params) {
        int32_t scan_start = (last_slash >= 0 ? (last_slash + 1) : 0);
        for (int32_t si = scan_start; si < path_len; si++) {
            if (rest[si] == ';') {
                path_len = si;
                break;
            }
        }
    }
    if (path_len > 0 && rest[path_len - 1] == '/') {
        path_len -= 1;
    }
    // Strip leading www. from netloc
    int32_t nl_off = 0;
    if (nlen >= 4 && memcmp(netloc, "www.", 4) == 0) {
        nl_off = 4;
    }
    int32_t nl_final = nlen - nl_off;
    if (nl_final + path_len > 2040) {
        path_len = 2040 - nl_final;
        if (path_len < 0) {
            path_len = 0;
        }
    }
    if (nl_final > 0) {
        memcpy(link_out, netloc + nl_off, (size_t)nl_final);
    }
    if (path_len > 0) {
        memcpy(link_out + nl_final, rest, (size_t)path_len);
    }
    link_out[nl_final + path_len] = '\0';
    *link_len_out = (uint32_t)(nl_final + path_len);

    // Hostname for --skip check
    const char* h_src = (nlen > 0 ? netloc : rest);
    int32_t h_max = (nlen > 0 ? nlen : path_len);
    int32_t h_end = 0;
    while (h_end < h_max && h_src[h_end] != '/' && h_src[h_end] != ':' && h_src[h_end] != '?' && h_src[h_end] != '#') {
        h_end += 1;
    }
    if (!has_scheme && h_end == 0) {
        h_end = 0;
    }
    int32_t h_off = 0;
    if (h_end >= 4 && memcmp(h_src, "www.", 4) == 0) {
        // Strip www. when another dot follows
        bool has_dot = false;
        for (int32_t k = 4; k < h_end; k++) {
            if (h_src[k] == '.') {
                has_dot = true;
                break;
            }
        }
        if (has_dot) {
            h_off = 4;
        }
    }
    int32_t hl = h_end - h_off;
    if (hl > 255) {
        hl = 255;
    }
    if (hl > 0) {
        memcpy(host_out, h_src + h_off, (size_t)hl);
    }
    host_out[hl] = '\0';
    *host_len_out = (uint32_t)hl;
}
static inline bool skip_pattern_matches(const char* pattern, const char* host, uint32_t host_len) {
    // Lowercase copies
    char ph[260];
    char hh[260];
    size_t pi = 0;
    size_t hi = 0;
    while (pattern[pi] != '\0' && pi < 255) {
        uint8_t ch = (uint8_t)pattern[pi];
        if (ch >= 'A' && ch <= 'Z') {
            ch = (uint8_t)(ch + 32);
        }
        ph[pi] = (char)ch;
        pi += 1;
    }
    ph[pi] = '\0';
    while (hi < (size_t)host_len && hi < 255) {
        uint8_t ch = (uint8_t)host[hi];
        if (ch >= 'A' && ch <= 'Z') {
            ch = (uint8_t)(ch + 32);
        }
        hh[hi] = (char)ch;
        hi += 1;
    }
    hh[hi] = '\0';

    // Detect wildcard prefix
    const char* base = ph;
    bool wildcard = false;
    if (ph[0] == '*' && ph[1] == '.') {
        base = ph + 2;
        wildcard = true;
    } else if (ph[0] == '.') {
        base = ph + 1;
        wildcard = true;
    } else if (ph[0] == '*') {
        while (base[0] == '*' || base[0] == '.') {
            base += 1;
        }
        wildcard = true;
    }
    if (base[0] == '\0') {
        return false;
    }
    size_t blen = strlen(base);
    size_t hlen = strlen(hh);
    if (!wildcard) {
        return hlen == blen && memcmp(hh, base, blen) == 0;
    }
    // Wildcard matches subdomains only, not the bare domain itself.
    if (hlen > blen && hh[hlen - blen - 1] == '.' && memcmp(hh + hlen - blen, base, blen) == 0) {
        return true;
    }
    return false;
}
static inline struct RefCacheEntry* refcache_get(struct RefCache* c, const char* raw, uint32_t rlen) {
    uint64_t h = hash_bytes(raw, (size_t)rlen);
    size_t slot = (size_t)h & c->mask;
    while (c->buckets[slot] != 0) {
        uint32_t idx = c->buckets[slot] - 1;
        if (c->entries[idx].hash == h && c->entries[idx].raw_len == rlen && (rlen == 0 || memcmp(c->entries[idx].raw, raw, (size_t)rlen) == 0)) {
            return &c->entries[idx];
        }
        slot = (slot + 1) & c->mask;
    }
    // Lowercase raw into scratch buffer
    char low[2048];
    int32_t clen = (int32_t)rlen;
    if (clen > 2047) {
        clen = 2047;
    }
    for (int32_t i = 0; i < clen; i++) {
        uint8_t ch = (uint8_t)raw[i];
        if (ch >= 'A' && ch <= 'Z') {
            low[i] = (char)(ch + 32);
        } else {
            low[i] = (char)ch;
        }
    }
    low[clen] = '\0';

    char link_buf[2048];
    uint32_t link_len = 0;
    char host_buf[260];
    uint32_t host_len = 0;
    parse_ref_link_and_host(low, clen, link_buf, &link_len, host_buf, &host_len);

    bool should_skip = false;
    for (int32_t i = 0; i < c->n_skips; i++) {
        if (skip_pattern_matches(c->skips[i], host_buf, host_len)) {
            should_skip = true;
            break;
        }
    }
    if ((size_t)(c->count + 1) * 10 >= (c->mask + 1) * 7) {
        refcache_rehash(c);
        slot = (size_t)h & c->mask;
        while (c->buckets[slot] != 0) {
            slot = (slot + 1) & c->mask;
        }
    }
    if (c->count == c->cap) {
        c->cap *= 2;
        c->entries = (struct RefCacheEntry*)realloc(c->entries, (size_t)c->cap * sizeof(struct RefCacheEntry));
    }
    uint32_t id = c->count;
    c->count += 1;
    c->entries[id].hash = h;
    c->entries[id].raw = arena_strdup(c->arena, raw, (size_t)rlen);
    c->entries[id].raw_len = rlen;
    c->entries[id].link = arena_strdup(c->arena, link_buf, (size_t)link_len);
    c->entries[id].link_len = link_len;
    c->entries[id].skip = should_skip;
    c->buckets[slot] = id + 1;
    return &c->entries[id];
}

// -------------------------------------------------------------------------
// Fast Date Parser & Cache (01/Jan/2022 -> 2022-01-01 Saturday)
// -------------------------------------------------------------------------

struct DateCacheEntry {
    char raw[12];
    char day_str[24];
    uint32_t day_len;
    bool valid;
};
static struct DateCacheEntry g_date_cache[256];

static int32_t parse_month(const char* m) {
    if (m[0] == 'J') {
        if (m[1] == 'a' && m[2] == 'n') {
            return 1;
        }
        if (m[1] == 'u' && m[2] == 'n') {
            return 6;
        }
        if (m[1] == 'u' && m[2] == 'l') {
            return 7;
        }
    } else if (m[0] == 'F') {
        if (m[1] == 'e' && m[2] == 'b') {
            return 2;
        }
    } else if (m[0] == 'M') {
        if (m[1] == 'a' && m[2] == 'r') {
            return 3;
        }
        if (m[1] == 'a' && m[2] == 'y') {
            return 5;
        }
    } else if (m[0] == 'A') {
        if (m[1] == 'p' && m[2] == 'r') {
            return 4;
        }
        if (m[1] == 'u' && m[2] == 'g') {
            return 8;
        }
    } else if (m[0] == 'S' && m[1] == 'e' && m[2] == 'p') {
        return 9;
    } else if (m[0] == 'O' && m[1] == 'c' && m[2] == 't') {
        return 10;
    } else if (m[0] == 'N' && m[1] == 'o' && m[2] == 'v') {
        return 11;
    } else if (m[0] == 'D' && m[1] == 'e' && m[2] == 'c') {
        return 12;
    }
    return 0;
}
static inline int32_t day_of_week(int32_t y, int32_t m, int32_t d) {
    int32_t t[12] = {0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4};
    if (m < 3) {
        y -= 1;
    }
    return (y + y / 4 - y / 100 + y / 400 + t[m - 1] + d) % 7;
}
static inline const char* format_day(const char* date_part, uint32_t* out_len) {
    uint32_t h = (uint32_t)(uint8_t)date_part[0] * 31 + (uint32_t)(uint8_t)date_part[1] * 17 + (uint32_t)(uint8_t)date_part[3] * 7 + (uint32_t)(uint8_t)date_part[4] * 13 + (uint32_t)(uint8_t)date_part[10];
    size_t slot = (size_t)h & 255;
    struct DateCacheEntry* ent = &g_date_cache[slot];
    if (ent->valid && memcmp(ent->raw, date_part, 11) == 0) {
        *out_len = ent->day_len;
        return ent->day_str;
    }
    int32_t dd = (date_part[0] - '0') * 10 + (date_part[1] - '0');
    int32_t mm = parse_month(date_part + 3);
    int32_t yyyy = (date_part[7] - '0') * 1000 + (date_part[8] - '0') * 100 + (date_part[9] - '0') * 10 + (date_part[10] - '0');
    const char* wdays[7] = {"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"};
    int32_t wd = day_of_week(yyyy, mm, dd);
    memcpy(ent->raw, date_part, 11);
    ent->raw[11] = '\0';
    int32_t n = snprintf(ent->day_str, sizeof(ent->day_str), "%04d-%02d-%02d %s", yyyy, mm, dd, wdays[wd]);
    ent->day_len = (uint32_t)n;
    ent->valid = true;
    *out_len = ent->day_len;
    return ent->day_str;
}

// -------------------------------------------------------------------------
// Combined & Common Log Line Scanner
// -------------------------------------------------------------------------

static inline bool parse_log_line(const char* line, int32_t len, const char** ip_out, uint32_t* ip_len_out, const char** date_out, const char** ref_out, uint32_t* ref_len_out, const char** ua_out, uint32_t* ua_len_out) {
    const char* p = line;
    const char* end = line + len;

    // Field 1: IP (`h`)
    const char* sp = (const char*)memchr(p, ' ', (size_t)(end - p));
    if (sp == NULL) {
        return false;
    }
    const char* ip = p;
    uint32_t ip_len = (uint32_t)(sp - p);
    p = sp + 1;

    // Field 2: `l`
    sp = (const char*)memchr(p, ' ', (size_t)(end - p));
    if (sp == NULL) {
        return false;
    }
    p = sp + 1;

    // Field 3: `u`
    sp = (const char*)memchr(p, ' ', (size_t)(end - p));
    if (sp == NULL) {
        return false;
    }
    p = sp + 1;

    // Field 4: `[t]`
    if (p >= end || p[0] != '[') {
        return false;
    }
    const char* rb = (const char*)(memchr(p + 1, ']', (size_t)(end - (p + 1))));
    if (rb == NULL || rb + 1 >= end || rb[1] != ' ') {
        return false;
    }
    if (rb - (p + 1) < 11) {
        return false;
    }
    const char* date_part = p + 1;
    p = rb + 2;

    // Field 5: `"r"`
    if (p >= end || p[0] != '"') {
        return false;
    }
    const char* rq = (const char*)memchr(p + 1, '"', (size_t)(end - (p + 1)));
    if (rq == NULL || rq + 1 >= end || rq[1] != ' ') {
        return false;
    }
    p = rq + 2;

    // Field 6: `s`
    sp = (const char*)memchr(p, ' ', (size_t)(end - p));
    if (sp == NULL) {
        return false;
    }
    p = sp + 1;

    // Field 7: `b` (followed by space for Combined, or end-of-field for Common)
    sp = (const char*)memchr(p, ' ', (size_t)(end - p));
    if (sp != NULL && sp + 1 < end && sp[1] == '"') {
        p = sp + 2;
        const char* ref_q = (const char*)memchr(p, '"', (size_t)(end - p));
        if (ref_q != NULL && ref_q + 2 < end && ref_q[1] == ' ' && ref_q[2] == '"') {
            const char* ua_start = ref_q + 3;
            const char* ua_q = (const char*)memchr(ua_start, '"', (size_t)(end - ua_start));
            if (ua_q != NULL) {
                *ip_out = ip;
                *ip_len_out = ip_len;
                *date_out = date_part;
                *ref_out = p;
                *ref_len_out = (uint32_t)(ref_q - p);
                *ua_out = ua_start;
                *ua_len_out = (uint32_t)(ua_q - ua_start);
                return true;
            }
        }
    }
    // Common Log Format fallback (empty Referer and Useragent)
    *ip_out = ip;
    *ip_len_out = ip_len;
    *date_out = date_part;
    *ref_out = "";
    *ref_len_out = 0;
    *ua_out = "";
    *ua_len_out = 0;
    return true;
}

// -------------------------------------------------------------------------
// Sorting & Output (Console and HTML)
// -------------------------------------------------------------------------

static int32_t cmp_key_asc(const void* a, const void* b) {
    const struct CatEntry* ea = (const struct CatEntry*)a;
    const struct CatEntry* eb = (const struct CatEntry*)b;
    return strcmp(ea->key, eb->key);
}
static int32_t cmp_key_desc(const void* a, const void* b) {
    const struct CatEntry* ea = (const struct CatEntry*)a;
    const struct CatEntry* eb = (const struct CatEntry*)b;
    return strcmp(eb->key, ea->key);
}
static int32_t cmp_count_asc(const void* a, const void* b) {
    const struct CatEntry* ea = (const struct CatEntry*)a;
    const struct CatEntry* eb = (const struct CatEntry*)b;
    if (ea->count < eb->count) {
        return -1;
    }
    if (ea->count > eb->count) {
        return 1;
    }
    if (ea->order < eb->order) {
        return -1;
    }
    if (ea->order > eb->order) {
        return 1;
    }
    return 0;
}
static int32_t cmp_count_desc(const void* a, const void* b) {
    const struct CatEntry* ea = (const struct CatEntry*)a;
    const struct CatEntry* eb = (const struct CatEntry*)b;
    if (ea->count > eb->count) {
        return -1;
    }
    if (ea->count < eb->count) {
        return 1;
    }
    if (ea->order > eb->order) {
        return -1;
    }
    if (ea->order < eb->order) {
        return 1;
    }
    return 0;
}
static void console_print(struct CatMap* days, struct CatMap* browsers, struct CatMap* systems, struct CatMap* bots, struct CatMap* refs, uint32_t hide) {
    uint32_t max_val = 0;
    struct CatMap* maps[4] = {days, browsers, systems, refs};
    for (int32_t m_i = 0; m_i < 4; m_i++) {
        struct CatMap* m = maps[m_i];
        for (uint32_t i = 0; i < m->count; i++) {
            if (m->entries[i].count > max_val) {
                max_val = m->entries[i].count;
            }
        }
    }
    int32_t tabs = 1;
    uint32_t tmp = max_val;
    while (tmp >= 10) {
        tmp /= 10;
        tabs += 1;
    }
    char padding[32];
    if (tabs > 31) {
        tabs = 31;
    }
    memset(padding, '-', (size_t)tabs);
    padding[tabs] = '\0';

    qsort(days->entries, (size_t)days->count, sizeof(struct CatEntry), cmp_key_asc);
    qsort(browsers->entries, (size_t)browsers->count, sizeof(struct CatEntry), cmp_count_asc);
    qsort(systems->entries, (size_t)systems->count, sizeof(struct CatEntry), cmp_count_asc);
    qsort(bots->entries, (size_t)bots->count, sizeof(struct CatEntry), cmp_count_asc);
    qsort(refs->entries, (size_t)refs->count, sizeof(struct CatEntry), cmp_count_asc);

    const char* titles[5] = {"Days", "Browsers", "Operating Systems", "Bots", "Referrers"};
    struct CatMap* all_maps[5] = {days, browsers, systems, bots, refs};
    for (int32_t s_i = 0; s_i < 5; s_i++) {
        if (s_i > 0) {
            putchar('\n');
        }
        printf("%s %s\n", padding, titles[s_i]);
        struct CatMap* m = all_maps[s_i];
        for (uint32_t i = 0; i < m->count; i++) {
            if (m->entries[i].count > hide) {
                printf("%*u %s\n", tabs, m->entries[i].count, m->entries[i].key);
            }
        }
    }
}
static void fputs_striptags(const char* s, FILE* fp) {
    bool in_tag = false;
    const char* p = s;
    while (*p != '\0') {
        if (*p == '<') {
            in_tag = true;
        } else if (*p == '>') {
            in_tag = false;
        } else if (!in_tag) {
            fputc(*p, fp);
        }
        p += 1;
    }
}
static void generate_html(struct CatMap* days, struct CatMap* browsers, struct CatMap* systems, struct CatMap* bots, struct CatMap* refs, uint32_t hide, const char* html_path) {
    printf("Generating html... %s\n", html_path);
    FILE* fp = fopen(html_path, "w");
    if (fp == NULL) {
        fprintf(stderr, "logparser error: cannot open '%s' for writing\n", html_path);
        exit(1);
    }
    qsort(days->entries, (size_t)days->count, sizeof(struct CatEntry), cmp_key_desc);
    qsort(browsers->entries, (size_t)browsers->count, sizeof(struct CatEntry), cmp_count_desc);
    qsort(systems->entries, (size_t)systems->count, sizeof(struct CatEntry), cmp_count_desc);
    qsort(bots->entries, (size_t)bots->count, sizeof(struct CatEntry), cmp_count_desc);
    qsort(refs->entries, (size_t)refs->count, sizeof(struct CatEntry), cmp_count_desc);

    fputs("<!doctype html>\n<html>\n<head>\n    <title>Logparser</title>\n    <meta charset=\"utf-8\">\n    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n    <style>\n        html { --black: black; --whitesmoke: #f0f0f0; --black: black; }\n        @media (prefers-color-scheme: dark) {\n            html { --white: black; --whitesmoke: #202020; --black: white; }\n        }\n        * { margin: 0; padding: 0; }\n        body {\n            background-color: var(--white);\n            color: var(--black);\n            font-family: Tahoma, Ubuntu, Cantarell, Oxygen, sans-serif;\n            font-size: 13px;\n            line-height: 20px;\n        }\n        sup { line-height: 0; }\n        h3 sup { font-size: 11px; margin-left: 1px; }\n        .section {\n            margin: 0 auto;\n            max-width: 480px;\n            padding: 0 10px;\n            padding-top: 10px;\n        }\n        .section:last-child { padding-bottom: 20px; }\n        .section p {\n            overflow: hidden;\n            text-overflow: ellipsis;\n            white-space: nowrap;\n        }\n        .section span {\n            float: left;\n            margin-right: 10px;\n            text-align: right;\n            width: 20%;\n        }\n        .section .even {\n            background-color: var(--whitesmoke); border-radius: 5px;\n        }\n    </style>\n</head>\n<body>\n", fp);

    const char* titles[5] = {"Days", "Browsers", "Operating Systems", "Bots", "Referrers"};
    struct CatMap* all_maps[5] = {days, browsers, systems, bots, refs};
    for (int32_t s_i = 0; s_i < 5; s_i++) {
        struct CatMap* m = all_maps[s_i];
        fprintf(fp, "    <div class=\"section\">\n        <h3>%s<sup>%u</sup></h3>\n", titles[s_i], m->count);
        uint32_t row = 0;
        for (uint32_t i = 0; i < m->count; i++) {
            if (m->entries[i].count > hide) {
                const char* cls = ((row % 2 == 0) ? "odd" : "even");
                row += 1;
                fprintf(fp, "                <p class=\"%s\">\n                    <span>%u</span> ", cls, m->entries[i].count);
                if (s_i == 4) {
                    fputs_striptags(m->entries[i].key, fp);
                } else {
                    fputs(m->entries[i].key, fp);
                }
                fputs("\n                </p>\n", fp);
            }
        }
        fputs("    </div>\n", fp);
    }
    fputs("</body>\n</html>\n", fp);
    fclose(fp);
}

// -------------------------------------------------------------------------
// CLI Entry Point & Gzip Stream Processing
// -------------------------------------------------------------------------

static void print_usage(const char* prog) {
    printf("Usage: %s [options] <gz_path...>\n", prog);
    printf("  --hide <N>     Hide rows with <= N items\n");
    printf("  --html <file>  Write HTML report to file\n");
    printf("  --skip <list>  Comma-separated hostnames to skip from referrers\n");
    printf("  --drop <days>  Drop logs older than N days and rebuild log file\n");
}
int main(int argc, char** argv) {
    uint32_t hide = 0;
    const char* html_path = "";
    const char* skip_arg = "";
    int32_t drop_days = 0;

    const char** gz_paths = (const char**)malloc((size_t)argc * sizeof(const char*));
    int32_t n_paths = 0;

    int32_t i = 1;
    while (i < argc) {
        const char* arg = argv[i];
        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            print_usage(argv[0]);
            free(gz_paths);
            return 0;
        } else if (strcmp(arg, "--hide") == 0 && i + 1 < argc) {
            hide = (uint32_t)atoi(argv[i + 1]);
            i += 2;
        } else if (strncmp(arg, "--hide=", 7) == 0) {
            hide = (uint32_t)atoi(arg + 7);
            i += 1;
        } else if (strcmp(arg, "--html") == 0 && i + 1 < argc) {
            html_path = argv[i + 1];
            i += 2;
        } else if (strncmp(arg, "--html=", 7) == 0) {
            html_path = arg + 7;
            i += 1;
        } else if (strcmp(arg, "--skip") == 0 && i + 1 < argc) {
            skip_arg = argv[i + 1];
            i += 2;
        } else if (strncmp(arg, "--skip=", 7) == 0) {
            skip_arg = arg + 7;
            i += 1;
        } else if (strcmp(arg, "--drop") == 0 && i + 1 < argc) {
            drop_days = atoi(argv[i + 1]);
            i += 2;
        } else if (strncmp(arg, "--drop=", 7) == 0) {
            drop_days = atoi(arg + 7);
            i += 1;
        } else {
            gz_paths[n_paths] = arg;
            n_paths += 1;
            i += 1;
        }
    }
    if (n_paths == 0) {
        print_usage(argv[0]);
        free(gz_paths);
        return 1;
    }
    struct ZlibApi zlib;
    if (!zlib_load(&zlib)) {
        free(gz_paths);
        return 1;
    }
    struct Arena arena;
    arena_init(&arena, 1 << 20);

    // Parse --skip comma-separated hostnames
    const char* skips[128];
    int32_t n_skips = 0;
    if (skip_arg[0] != '\0') {
        const char* sp = skip_arg;
        while (*sp != '\0' && n_skips < 128) {
            const char* comma = strchr(sp, ',');
            size_t slen = (comma == NULL ? strlen(sp) : (size_t)(comma - sp));
            if (slen > 0) {
                char* low_s = arena_strdup(&arena, sp, slen);
                for (size_t k = 0; k < slen; k++) {
                    if (low_s[k] >= 'A' && low_s[k] <= 'Z') {
                        low_s[k] += 32;
                    }
                }
                skips[n_skips] = low_s;
                n_skips += 1;
            }
            if (comma == NULL) {
                break;
            }
            sp = comma + 1;
        }
    }
    char cutoff[16];
    cutoff[0] = '\0';
    if (drop_days > 0) {
        time_t now_t = time(NULL) - (time_t)drop_days * 86400;
        struct tm* tm_info = localtime(&now_t);
        snprintf(cutoff, sizeof(cutoff), "%04d-%02d-%02d", tm_info->tm_year + 1900, tm_info->tm_mon + 1, tm_info->tm_mday);
    }
    struct StrInterner intern;
    intern_init(&intern, &arena, 65536);

    struct UaCache uacache;
    uacache_init(&uacache, &arena, &intern);

    struct RefCache refcache;
    refcache_init(&refcache, &arena, skips, n_skips);

    struct CatMap days;
    struct CatMap browsers;
    struct CatMap systems;
    struct CatMap bots;
    struct CatMap refs;
    cat_init(&days, &arena, 512, 65536);
    cat_init(&browsers, &arena, 1024, 65536);
    cat_init(&systems, &arena, 512, 65536);
    cat_init(&bots, &arena, 2048, 65536);
    cat_init(&refs, &arena, 65536, 131072);

    size_t chunk_cap = 1 << 20;
    char* buf = (char*)malloc(chunk_cap + 1);
    struct ByteBuf kept;
    buf_init(&kept, 4096);

    for (int32_t fi = 0; fi < n_paths; fi++) {
        const char* gz_path = gz_paths[fi];
        void* gz = zlib.open(gz_path, "rb");
        if (gz == NULL) {
            fprintf(stderr, "logparser error: cannot open '%s'\n", gz_path);
            continue;
        }
        if (zlib.buffer != NULL) {
            zlib.buffer(gz, 1 << 20);
        }
        kept.len = 0;
        bool dropped = false;
        size_t carry = 0;

        while (true) {
            if (carry >= chunk_cap) {
                chunk_cap *= 2;
                buf = (char*)realloc(buf, chunk_cap + 1);
            }
            int32_t n_read = zlib.read(gz, buf + carry, (uint32_t)(chunk_cap - carry));
            if (n_read < 0) {
                fprintf(stderr, "logparser error: failed reading '%s'\n", gz_path);
                break;
            }
            size_t total = carry + (size_t)n_read;
            if (total == 0) {
                break;
            }
            size_t pos = 0;
            while (pos < total) {
                char* nl = (char*)memchr(buf + pos, '\n', total - pos);
                size_t line_end = total;
                bool has_nl = false;
                if (nl != NULL) {
                    line_end = (size_t)(nl - buf);
                    has_nl = true;
                } else if (n_read > 0) {
                    break;
                }
                int32_t line_len = (int32_t)(line_end - pos);
                size_t nl_extra = (has_nl ? 1 : 0);
                size_t raw_len = (size_t)line_len + nl_extra;
                if (line_len > 0 && buf[pos + (size_t)line_len - 1] == '\r') {
                    line_len -= 1;
                }
                const char* ip = NULL;
                uint32_t ip_len = 0;
                const char* date_part = NULL;
                const char* raw_ref = NULL;
                uint32_t raw_ref_len = 0;
                const char* raw_ua = NULL;
                uint32_t raw_ua_len = 0;
                if (parse_log_line(buf + pos, line_len, &ip, &ip_len, &date_part, &raw_ref, &raw_ref_len, &raw_ua, &raw_ua_len)) {
                    uint32_t day_len = 0;
                    const char* day = format_day(date_part, &day_len);
                    bool skip_line = false;
                    if (drop_days > 0) {
                        if (strncmp(day, cutoff, 10) < 0) {
                            dropped = true;
                            skip_line = true;
                        } else {
                            buf_append(&kept, buf + pos, raw_len);
                        }
                    }
                    if (!skip_line) {
                        uint32_t ip_id = intern_str(&intern, ip, ip_len);
                        struct UaCacheEntry* ua_ent = uacache_get(&uacache, raw_ua, raw_ua_len);
                        if (ua_ent->is_bot) {
                            cat_add(&bots, ua_ent->browser, ua_ent->browser_len, ip_id);
                        } else {
                            cat_add(&days, day, day_len, ip_id);
                            cat_add(&browsers, ua_ent->browser, ua_ent->browser_len, ip_id);
                            cat_add(&systems, ua_ent->os, ua_ent->os_len, ip_id);
                            struct RefCacheEntry* ref_ent = refcache_get(&refcache, raw_ref, raw_ref_len);
                            if (!ref_ent->skip) {
                                cat_add(&refs, ref_ent->link, ref_ent->link_len, ip_id);
                            }
                        }
                    }
                }
                pos += raw_len;
            }
            carry = total - pos;
            if (carry > 0 && pos > 0) {
                memmove(buf, buf + pos, carry);
            }
            if (n_read == 0) {
                break;
            }
        }
        zlib.close(gz);

        if (dropped) {
            void* gz_out = zlib.open(gz_path, "wb");
            if (gz_out != NULL) {
                size_t written = 0;
                while (written < kept.len) {
                    size_t rem = kept.len - written;
                    uint32_t chunk = (rem > (size_t)(1 << 20) ? (uint32_t)(1 << 20) : (uint32_t)rem);
                    zlib.write(gz_out, kept.data + written, chunk);
                    written += (size_t)chunk;
                }
                zlib.close(gz_out);
            }
        }
    }
    if (html_path[0] != '\0') {
        generate_html(&days, &browsers, &systems, &bots, &refs, hide, html_path);
    } else {
        console_print(&days, &browsers, &systems, &bots, &refs, hide);
    }
    free(buf);
    buf_free(&kept);
    cat_free(&days);
    cat_free(&browsers);
    cat_free(&systems);
    cat_free(&bots);
    cat_free(&refs);
    refcache_free(&refcache);
    uacache_free(&uacache);
    intern_free(&intern);
    arena_free(&arena);
    free(g_vm.curr);
    free(g_vm.next);
    free(g_vm.gen);
    free(gz_paths);
    return 0;
}
