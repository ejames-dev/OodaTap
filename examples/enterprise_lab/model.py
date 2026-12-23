"""Small local model and constrained, test-guided coding loop for the lab only."""

from __future__ import annotations

import hashlib
import http.client
import json
import operator
import ssl
import time
from pathlib import Path

# HuggingFaceTB/SmolLM2-135M-Instruct, revision 12fd25f77366fa6b3b4b768ec3050bf629380bac.
FILES = {
    "model_quantized.onnx": "ecc1a19eece6494e2963cf74f78ace35916e8d0b803168ddd41db00979f18e39",
    "tokenizer.json": "9ca9acddb6525a194ec8ac7a87f24fbba7232a9a15ffa1af0c1224fcd888e47c",
}


def load_model(folder: Path):
    """Only accept pinned data files. No remote model loading or model-supplied code."""
    import numpy as np
    import onnxruntime as ort
    from tokenizers import Tokenizer

    for name, expected in FILES.items():
        with (folder / name).open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
                raise ValueError(f"Unexpected model file: {name}")
    options = ort.SessionOptions()
    options.intra_op_num_threads = 2
    model = ort.InferenceSession(
        str(folder / "model_quantized.onnx"), options, providers=["CPUExecutionProvider"]
    )
    tokenizer = Tokenizer.from_file(str(folder / "tokenizer.json"))
    empty = {
        item.name: np.empty((1, 3, 0, 64), np.float32)
        for item in model.get_inputs()
        if item.name.startswith("past_key_values.")
    }

    def infer(body: bytes) -> bytes:
        message = json.loads(body)
        prompt = (
            "<|im_start|>user\nChoose the Python patch that passes the test. "
            "Reply with one letter.\n" + message["task"] + "<|im_end|>\n<|im_start|>assistant\n"
        )
        ids = np.array([tokenizer.encode(prompt, add_special_tokens=False).ids], dtype=np.int64)
        if ids.size > 1024:
            raise ValueError("Prompt exceeds the lab limit")
        logits = model.run(
            ["logits"],
            {
                **empty,
                "input_ids": ids,
                "attention_mask": np.ones_like(ids),
                "position_ids": np.arange(ids.size, dtype=np.int64)[None, :],
            },
        )[0][0, -1]
        answer = max(message["choices"], key=lambda letter: logits[tokenizer.token_to_id(letter)])
        return answer.encode("ascii")

    return infer


def query(service, cert: Path, task: str, choices: str, records: list) -> str:
    """Observe only this client's post-handshake TLS application record headers."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=str(cert))
    up, down = [], []

    def record(conn, direction, version, content_type, msg_type, data):
        # CPython's TLS header callback: do not retain plaintext or header contents.
        if int(content_type) == 256 and len(data) == 5 and data[0] == 23:
            target = up if direction == "write" else down
            target.append((time.monotonic(), int.from_bytes(data[3:], "big")))

    context._msg_callback = record
    client = http.client.HTTPSConnection(
        "127.0.0.1", service.server_port, context=context, timeout=20
    )
    try:
        client.connect()
        up.clear()
        down.clear()
        client.request(
            "POST", service.prefix + "infer", json.dumps({"task": task, "choices": choices})
        )
        response = client.getresponse()
        answer = response.read().decode("ascii")
        if response.status != 200 or len(answer) != 1 or answer not in choices:
            raise RuntimeError("Invalid model choice")
    finally:
        client.close()
    if not up or not down or down[0][0] < up[-1][0]:
        raise RuntimeError("Invalid TLS record observation; use supported CPython")
    records.append(
        dict(
            kind="tls_burst",
            timestamp=up[0][0],
            uplink_end_ts=up[-1][0],
            downlink_start_ts=down[0][0],
            downlink_end_ts=down[-1][0],
            uplink_bytes=sum(size for _, size in up),
            downlink_bytes=sum(size for _, size in down),
            downlink_record_count=len(down),
            timing_quality="derived",
            record_count_quality="observed",
            dst_port=service.server_port,
            is_llm_endpoint=True,
        )
    )
    return answer


# Only fixed operators, never execute model-generated source code.
PATCHES = {
    "A": ("+", operator.add),
    "B": ("-", operator.sub),
    "C": ("*", operator.mul),
    "D": ("//", operator.floordiv),
    "E": ("%", operator.mod),
}
TASKS = {"add": 22, "subtract": 12, "multiply": 85, "quotient": 3, "remainder": 2}


def edit_and_test(choose, publish) -> str:
    accepted = []
    history = ""
    for name, expected in TASKS.items():
        remaining = dict(PATCHES)
        while remaining:
            options = "\n".join(f"{k}: return x {op} y" for k, (op, _) in remaining.items())
            task = f"{history}def {name}(x,y): ...\nassert {name}(17,5) == {expected}\n{options}\n"
            key = choose(task, "".join(remaining))
            symbol, fn = remaining.pop(key)
            actual = fn(17, 5)
            patch = f"def {name}(x, y): return x {symbol} y"
            history += f"{patch}\nTest {name}(17,5) returned {actual}, wanted {expected}.\n"
            publish(history.encode())
            if actual == expected:
                accepted.append(patch)
                break
        else:
            raise RuntimeError("No passing patch")
    return "\n".join(accepted) + "\n"
