// Tokenizes with a GGUF file's vocabulary. Reads one JSON request from stdin and writes JSON:
//   {"texts": [[text, parse_control_tokens], ...]}  ->  [[id, ...], ...]
//   {"ids": [id, ...]}                              ->  [text, ...]
#include "llama.h"

#include <nlohmann/json.hpp>

#include <cstdio>
#include <iostream>
#include <string>
#include <vector>

using nlohmann::json;

int main(int argc, char ** argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: tokenize MODEL < REQUEST\n");
        return 2;
    }
    llama_log_set([](ggml_log_level level, const char * text, void *) {
        if (level == GGML_LOG_LEVEL_ERROR) fputs(text, stderr);
    }, nullptr);
    llama_model_params params = llama_model_default_params();
    params.vocab_only = true;
    llama_model * model = llama_model_load_from_file(argv[1], params);
    if (!model) return 1;
    const llama_vocab * vocab = llama_model_get_vocab(model);

    const json request = json::parse(std::cin);
    json reply = json::array();
    for (const auto & item : request.value("texts", json::array())) {
        const std::string text = item.at(0);
        const bool parse = item.at(1);
        std::vector<llama_token> ids(text.size() + 1);
        const int n = llama_tokenize(vocab, text.data(), text.size(), ids.data(), ids.size(), /*add_special=*/false, parse);
        if (n < 0) {
            fprintf(stderr, "llama_tokenize needs %d tokens for %zu bytes\n", -n, text.size());
            return 1;
        }
        ids.resize(n);
        reply.push_back(ids);
    }
    for (const llama_token id : request.value("ids", std::vector<llama_token>())) {
        std::string piece(512, '\0');
        const int n = llama_token_to_piece(vocab, id, piece.data(), piece.size(), 0, /*special=*/true);
        piece.resize(n > 0 ? n : 0);
        reply.push_back(piece);
    }
    std::cout << reply.dump(-1, ' ', false, json::error_handler_t::replace) << "\n";
    llama_model_free(model);
}
