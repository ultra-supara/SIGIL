// LD_PRELOAD hook for llama.cpp: records, as text, the tokens that reach llama_process().
//
// llama.cpp is not modified or rebuilt, but llama_batch_ext is a private type, so this file is
// compiled against the source tree of the exact revision it runs with (see run.sh).
#include "llama-batch.h"
#include "llama.h"

#include <dlfcn.h>

#include <cstdio>
#include <cstdlib>
#include <string>

using process_fn = int32_t (*)(llama_context *, enum llama_process_type, llama_batch_ext *);

extern "C" int32_t llama_process(llama_context * ctx, enum llama_process_type type, llama_batch_ext * batch) {
    static const auto real = (process_fn) dlsym(RTLD_NEXT, "llama_process");
    static const char * path = getenv("HOOK_OUT");
    static FILE * out = path ? fopen(path, "w") : nullptr;

    if (out) {
        const llama_vocab * vocab = llama_model_get_vocab(llama_get_model(ctx));
        std::string text;
        for (const auto & token : batch->tokens) {
            if (token.id < 0) continue;
            char piece[256];
            const int n = llama_token_to_piece(vocab, token.id, piece, sizeof piece, 0, /*special=*/true);
            if (n > 0) text.append(piece, n);
        }
        // One batch per line.
        for (const char c : text) {
            if (c == '\n') fputs("\\n", out); else fputc(c, out);
        }
        fputc('\n', out);
        fflush(out);
    }
    return real(ctx, type, batch);
}
