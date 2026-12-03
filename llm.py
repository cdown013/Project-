"""Thin wrapper around a local GGUF model served with llama.cpp.

The model, quantization, runtime and decoding settings are frozen in
config.LLM.  Every call records latency and token counts so cost can be
compared between the baseline and the agent.

To rerun with a bigger checkpoint (e.g. Qwen2.5-7B-Instruct on a GPU machine)
change config.LLM["file"] / ["hf_repo"] and pass n_gpu_layers.
"""
import json
import time

from .config import LLM, MODELS

FAMILY_ENUM = ["BENIGN", "DoS", "DDoS", "PortScan", "BruteForce", "WebAttack", "Bot"]
LEVEL_ENUM = ["very_low", "low", "typical", "high", "very_high"]

ANSWER_SCHEMA = {
    "type": "object",
    "properties": {
        "classification": {"type": "string", "enum": ["benign", "malicious"]},
        "attack_family": {"type": "string", "enum": FAMILY_ENUM},
        "attack_technique": {"type": "string"},
        "confidence": {"type": "number"},
        "evidence": {"type": "array", "maxItems": 4, "items": {
            "type": "object",
            "properties": {"feature": {"type": "string"},
                           "level": {"type": "string", "enum": LEVEL_ENUM}},
            "required": ["feature", "level"]}},
        "explanation": {"type": "string"},
    },
    "required": ["classification", "attack_family", "attack_technique", "confidence",
                 "evidence", "explanation"],
}

CANDIDATE_SCHEMA = {
    "type": "object",
    "properties": {
        "candidates": {"type": "array", "minItems": 2, "maxItems": 3,
                       "items": {"type": "string", "enum": FAMILY_ENUM}},
        "search_terms": {"type": "string"},
    },
    "required": ["candidates", "search_terms"],
}


class LocalLLM:
    def __init__(self, model_path=None, n_gpu_layers=0):
        from llama_cpp import Llama
        self.path = str(model_path or MODELS / LLM["file"])
        self.llm = Llama(model_path=self.path, n_ctx=LLM["n_ctx"], n_threads=LLM["n_threads"],
                         seed=LLM["seed"], n_gpu_layers=n_gpu_layers, verbose=False)

    def chat(self, system: str, user: str, schema: dict, max_tokens: int) -> dict:
        t0 = time.perf_counter()
        r = self.llm.create_chat_completion(
            messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
            temperature=LLM["temperature"], max_tokens=max_tokens, seed=LLM["seed"],
            response_format={"type": "json_object", "schema": schema})
        latency = time.perf_counter() - t0
        text = r["choices"][0]["message"]["content"]
        try:
            parsed, err = json.loads(text), None
        except json.JSONDecodeError as e:          # logged, never silently repaired
            parsed, err = None, f"JSONDecodeError: {e}"
        return {"text": text, "parsed": parsed, "parse_error": err, "latency_s": round(latency, 2),
                "prompt_tokens": r["usage"]["prompt_tokens"],
                "completion_tokens": r["usage"]["completion_tokens"],
                "finish_reason": r["choices"][0].get("finish_reason")}
