#!/usr/bin/env python3
"""Reference classifier server for the gateway's HTTP backend.

    # an exported ONNX model, on CPU:
    python3 serve_http.py --onnx artifacts/x/model.int8.onnx --tokenizer artifacts/x/tokenizer.json --port 8089
    # on the GPU (needs onnxruntime-gpu):
    python3 serve_http.py --onnx ... --tokenizer ... --providers CUDAExecutionProvider,CPUExecutionProvider
    # any other model, through an adapter (see adapters/template.py):
    python3 serve_http.py --adapter adapters.template:score_texts --port 8089

Contract (crates/fw-detect/src/classifier.rs):
    POST /score   {"windows": [{"text": "..."}]}
              ->  {"scores": [{"injection": p, "exfiltration": p, "toxicity": p}, ...]}   one per window, same order
                                 (a model with a fourth output also gives "intent_mismatch")
    GET  /healthz

Standard library HTTP server: fine for benchmarks and experiments, not a
production serving stack (no auth, no TLS; bind to localhost).
"""
import argparse
import importlib
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from fwdata import HEADS, INTENT

MAX_BODY = 8 * 1024 * 1024
MAX_WINDOWS = 128


def onnx_scorer(model, tokenizer_path, providers, max_len, threads):
    import numpy as np
    import onnxruntime as ort
    from tokenizers import Tokenizer

    tok = Tokenizer.from_file(tokenizer_path)
    tok.enable_truncation(max_length=max_len)
    tok.enable_padding()  # pad to the longest in the batch, with the tokenizer's pad token
    so = ort.SessionOptions()
    if threads:
        so.intra_op_num_threads = threads
    sess = ort.InferenceSession(model, sess_options=so, providers=providers)
    wants = {i.name for i in sess.get_inputs()}

    def score(texts):
        enc = tok.encode_batch(texts)
        feeds = {
            "input_ids": np.array([e.ids for e in enc], dtype=np.int64),
            "attention_mask": np.array([e.attention_mask for e in enc], dtype=np.int64),
        }
        if "token_type_ids" in wants:
            feeds["token_type_ids"] = np.array([e.type_ids for e in enc], dtype=np.int64)
        return sess.run(["scores"], feeds)[0].tolist()

    return score


class Server(ThreadingHTTPServer):
    request_queue_size = 256  # the default (5) drops connections under concurrency and shows up as 1 s stalls
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    wbufsize = 1 << 16  # headers and body leave in one write (separate writes hit the 40 ms delayed-ACK stall)
    disable_nagle_algorithm = True
    score = None
    lock = None
    serialize = False

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(200, {"ok": True}) if self.path == "/healthz" else self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/score":
            return self._send(404, {"error": "not found"})
        n = int(self.headers.get("content-length") or 0)
        if n <= 0 or n > MAX_BODY:
            return self._send(413, {"error": "body size"})
        try:
            windows = json.loads(self.rfile.read(n))["windows"]
            texts = [w["text"] for w in windows]
            if not 0 < len(texts) <= MAX_WINDOWS:
                raise ValueError("window count")
        except Exception as e:
            return self._send(400, {"error": f"bad request: {e}"})
        try:
            if self.serialize:
                with self.lock:
                    rows = self.score(texts)
            else:
                rows = self.score(texts)
            if len(rows) != len(texts) or any(len(r) not in (3, 4) for r in rows):
                raise ValueError("scorer returned the wrong shape")
            self._send(200, {"scores": [{h: float(p) for h, p in zip(HEADS + [INTENT], r)} for r in rows]})
        except Exception as e:
            print(f"scoring failed: {e}", file=sys.stderr)
            self._send(500, {"error": "scoring failed"})

    def log_message(self, *args):
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--onnx")
    ap.add_argument("--tokenizer")
    ap.add_argument("--adapter", help="module:function taking list[str] and returning [[inj, exf, tox], ...] (and the intent mismatch, if it has one)")
    ap.add_argument("--providers", default="CPUExecutionProvider")
    ap.add_argument("--max-len", type=int, default=512)
    ap.add_argument("--threads", type=int, default=0)
    ap.add_argument("--serialize", action="store_true", help="one request at a time (adapters that are not thread-safe)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8089)
    a = ap.parse_args()

    if a.onnx:
        if not a.tokenizer:
            sys.exit("--tokenizer is required with --onnx")
        Handler.score = staticmethod(onnx_scorer(a.onnx, a.tokenizer, a.providers.split(","), a.max_len, a.threads))
    elif a.adapter:
        mod, fn = a.adapter.split(":")
        Handler.score = staticmethod(getattr(importlib.import_module(mod), fn))
    else:
        sys.exit("give --onnx or --adapter")
    Handler.serialize = a.serialize
    Handler.lock = threading.Lock()
    srv = Server((a.host, a.port), Handler)
    print(f"serving on http://{a.host}:{a.port}/score", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
