// LD_PRELOAD hook for llama-server: appends to $SIGIL_LAB_RECORDING what each llama_process() call
// received, and every change to the memory that a later call can reuse. recording.py reads it.
//
// llama_batch_ext is a private llama.cpp type, so this file must be compiled against the source
// tree of the exact revision it runs with.
#include "llama-batch.h"
#include "llama.h"

#include <dlfcn.h>
#include <fcntl.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <map>
#include <mutex>
#include <string>

static std::mutex mutex;
static int        fd     = -1;
static long       number = 0;

// A lost event would make the recording wrong, so the server must not go on without it.
static void fail(const char * what) {
    fprintf(stderr, "sigil hook: %s\n", what);
    abort();
}

static void write_event(const std::string & kind, const std::string & fields = "") {
    if (fd < 0) return;
    // Ollama passes the hook on to processes that never use a model. They must not start a recording.
    if (number == 0 && kind != "hook_start") write_event("hook_start");
    const std::string line = "{\"e\":\"" + kind + "\",\"n\":" + std::to_string(number++) + fields + "}\n";
    if (write(fd, line.data(), line.size()) != (ssize_t) line.size()) fail("cannot write the recording");
}

static void emit(const std::string & kind, llama_memory_t mem, const std::string & fields) {
    const std::lock_guard<std::mutex> lock(mutex);
    static std::map<llama_memory_t, size_t> ids;
    const size_t id = ids.emplace(mem, ids.size()).first->second;
    write_event(kind, ",\"mem\":" + std::to_string(id) + fields);
}

__attribute__((constructor)) static void start() {
    const char * path = getenv("SIGIL_LAB_RECORDING");
    if (!path) return;
    fd = open(path, O_WRONLY | O_APPEND | O_CLOEXEC);
    if (fd < 0) fail("cannot open the recording");
}

__attribute__((destructor)) static void stop() {
    if (number > 0) write_event("hook_end");
}

template <typename F> static F * real(F *, const char * name) {
    void * symbol = dlsym(RTLD_NEXT, name);
    if (!symbol) fail(name);
    return (F *) symbol;
}
#define REAL(name) static const auto next = real(&name, #name)

extern "C" int32_t llama_process(llama_context * ctx, enum llama_process_type type, llama_batch_ext * batch) {
    REAL(llama_process);
    std::string tokens;
    for (const auto & token : batch->tokens) {
        std::string seqs;
        for (const auto seq : token.seq_ids) seqs += (seqs.empty() ? "" : ",") + std::to_string(seq);
        tokens += (tokens.empty() ? "[" : ",[") + std::to_string(token.id) + "," + std::to_string(token.pos[0]) +
                  ",[" + seqs + "]," + (token.output ? "1]" : "0]");
    }
    const int32_t ret = next(ctx, type, batch);
    emit("process", llama_get_memory(ctx),
         std::string(",\"type\":\"") + (type == LLAMA_PROCESS_TYPE_DECODE ? "decode" : "encode") +
             "\",\"ret\":" + std::to_string(ret) + ",\"tokens\":[" + tokens + "]");
    return ret;
}

static void emit_remove(llama_memory_t mem, llama_seq_id seq, llama_pos p0, llama_pos p1, bool ok) {
    emit("remove", mem,
         ",\"seq\":" + std::to_string(seq) + ",\"p0\":" + std::to_string(p0) + ",\"p1\":" + std::to_string(p1) +
             ",\"ok\":" + (ok ? "true" : "false"));
}

extern "C" bool llama_memory_seq_rm(llama_memory_t mem, llama_seq_id seq, llama_pos p0, llama_pos p1) {
    REAL(llama_memory_seq_rm);
    const bool ok = next(mem, seq, p0, p1);
    emit_remove(mem, seq, p0, p1, ok);
    return ok;
}

extern "C" void llama_memory_clear(llama_memory_t mem, bool data) {
    REAL(llama_memory_clear);
    next(mem, data);
    emit_remove(mem, -1, -1, -1, true);
}

// The other functions that change the memory. Their effect is not recorded, only that they ran:
// from then on, nothing is known about the positions the memory holds.
#define FORGET(result, name, mem, params, args)                     \
    extern "C" result name params {                                 \
        REAL(name);                                                 \
        emit("forget", mem, ",\"op\":\"" #name "\"");               \
        return next args;                                           \
    }

FORGET(void, llama_memory_seq_cp, mem,
       (llama_memory_t mem, llama_seq_id src, llama_seq_id dst, llama_pos p0, llama_pos p1), (mem, src, dst, p0, p1))
FORGET(void, llama_memory_seq_keep, mem, (llama_memory_t mem, llama_seq_id seq), (mem, seq))
FORGET(void, llama_memory_seq_add, mem,
       (llama_memory_t mem, llama_seq_id seq, llama_pos p0, llama_pos p1, llama_pos delta), (mem, seq, p0, p1, delta))
FORGET(void, llama_memory_seq_div, mem,
       (llama_memory_t mem, llama_seq_id seq, llama_pos p0, llama_pos p1, int d), (mem, seq, p0, p1, d))
FORGET(size_t, llama_state_set_data, llama_get_memory(ctx),
       (llama_context * ctx, const uint8_t * src, size_t size), (ctx, src, size))
FORGET(bool, llama_state_load_file, llama_get_memory(ctx),
       (llama_context * ctx, const char * path, llama_token * tokens, size_t capacity, size_t * count),
       (ctx, path, tokens, capacity, count))
FORGET(size_t, llama_state_seq_set_data, llama_get_memory(ctx),
       (llama_context * ctx, const uint8_t * src, size_t size, llama_seq_id seq), (ctx, src, size, seq))
FORGET(size_t, llama_state_seq_load_file, llama_get_memory(ctx),
       (llama_context * ctx, const char * path, llama_seq_id seq, llama_token * tokens, size_t capacity, size_t * count),
       (ctx, path, seq, tokens, capacity, count))
FORGET(size_t, llama_state_seq_set_data_ext, llama_get_memory(ctx),
       (llama_context * ctx, const uint8_t * src, size_t size, llama_seq_id seq, llama_state_seq_flags flags),
       (ctx, src, size, seq, flags))
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
FORGET(int32_t, llama_encode, llama_get_memory(ctx), (llama_context * ctx, llama_batch batch), (ctx, batch))
FORGET(int32_t, llama_decode, llama_get_memory(ctx), (llama_context * ctx, llama_batch batch), (ctx, batch))
