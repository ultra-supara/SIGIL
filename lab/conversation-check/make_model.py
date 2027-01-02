"""Write small GGUF models with random weights, whose replies are meaningless."""
import sys
from pathlib import Path

EMBD, HEADS, FF = 32, 2, 64
PARAMS = {
    "llama.embedding_length": EMBD,
    "llama.block_count": 1,
    "llama.feed_forward_length": FF,
    "llama.attention.head_count": HEADS,
    "llama.attention.head_count_kv": HEADS,
    "llama.rope.dimension_count": EMBD // HEADS,
    "llama.context_length": 4096,
}
SKIP = {"general.architecture", "general.file_type", "tokenizer.chat_template"}


def write(llama_cpp, path, template):
    """Write a one-layer model with llama.cpp's Llama 3 vocabulary and the given chat template."""
    sys.path.insert(0, str(Path(llama_cpp, "gguf-py")))
    import numpy as np
    from gguf import GGUFReader, GGUFValueType, GGUFWriter

    writer, vocab_size, seen = GGUFWriter(path, "llama"), 0, set()
    for key, field in GGUFReader(Path(llama_cpp, "models/ggml-vocab-llama-bpe.gguf")).fields.items():
        if key.startswith("GGUF.") or key in SKIP:
            continue
        value, kind = field.contents(), field.types[0]
        if key == "tokenizer.ggml.tokens":
            vocab_size = len(value)
        if key in PARAMS:
            value = PARAMS[key]
            seen.add(key)
        writer.add_key_value(key, value, kind, field.types[-1] if kind == GGUFValueType.ARRAY else None)
    for key in PARAMS.keys() - seen:
        writer.add_uint32(key, PARAMS[key])
    writer.add_chat_template(template)

    rng = np.random.default_rng(0)
    shapes = {"token_embd": (vocab_size, EMBD), "output": (vocab_size, EMBD), "output_norm": None,
              "blk.0.attn_norm": None, "blk.0.ffn_norm": None,
              **{f"blk.0.attn_{name}": (EMBD, EMBD) for name in ("q", "k", "v", "output")},
              "blk.0.ffn_gate": (FF, EMBD), "blk.0.ffn_up": (FF, EMBD), "blk.0.ffn_down": (EMBD, FF)}
    for name, shape in shapes.items():
        data = np.ones(EMBD) if shape is None else rng.standard_normal(shape) * 0.05
        writer.add_tensor(f"{name}.weight", data.astype(np.float32))
    writer.write_header_to_file()
    writer.write_kv_data_to_file()
    writer.write_tensors_to_file()
    writer.close()
