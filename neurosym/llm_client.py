"""Minimal OpenAI-compatible chat client with an on-disk response cache.

Configuration comes from environment variables, optionally loaded from
<repo>/.env (git-ignored, never commit keys):

  LLM_BASE_URL   e.g. https://<soclaas-gateway>/v1   ("dryrun" = offline stub)
  LLM_API_KEY    API key (Bearer token)
  LLM_MODEL      model id as listed by the provider
  LLM_JSON_MODE  1 to send response_format={"type": "json_object"} (if supported)
  LLM_MAX_CONCURRENCY  parallel requests (default 4)

Every response is cached under results/raw/llm_cache/<model>/ keyed by the full
request (model, messages, temperature, max_tokens, json mode) plus a `sample`
index, so repeated runs (sample=0,1,2) are distinct entries while re-running
the pipeline is free and reproducible without an API key. The cache is meant to
be committed as part of the artifact.
"""
from __future__ import annotations

import concurrent.futures as cf
import hashlib
import json
import os
import pathlib
import re
import threading
import time
import urllib.error
import urllib.request

REPO = pathlib.Path(__file__).resolve().parent.parent
CACHE_ROOT = REPO / "results/raw/llm_cache"


def load_dotenv(path=REPO / ".env"):
    if not path.exists():
        return
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


load_dotenv()


class LLMError(RuntimeError):
    pass


def _slug(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s)


def extract_json(text: str):
    """Parse the first JSON object in a model reply (tolerates <think>, fences, prose)."""
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.S)
    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, flags=re.S)
    candidates = [m.group(1)] if m else []
    start = text.find("{")
    while start != -1:
        depth, in_str, esc = 0, False, False
        for i in range(start, len(text)):
            c = text[i]
            if in_str:
                if esc:
                    esc = False
                elif c == "\\":
                    esc = True
                elif c == '"':
                    in_str = False
                continue
            if c == '"':
                in_str = True
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    candidates.append(text[start:i + 1])
                    break
        start = text.find("{", start + 1) if not candidates else -1
    for c in candidates:
        try:
            return json.loads(c)
        except json.JSONDecodeError:
            continue
    raise ValueError("no JSON object in reply")


class LLMClient:
    def __init__(self, model=None, base_url=None, api_key=None, json_mode=None,
                 timeout=300, max_retries=6):
        self.base_url = (base_url or os.environ.get("LLM_BASE_URL", "")).rstrip("/")
        self.api_key = api_key or os.environ.get("LLM_API_KEY", "")
        self.model = model or os.environ.get("LLM_MODEL", "")
        if json_mode is None:
            json_mode = os.environ.get("LLM_JSON_MODE", "0") == "1"
        self.json_mode = json_mode
        self.timeout = timeout
        self.max_retries = max_retries
        self.dry_run = self.base_url == "dryrun"
        if not self.base_url:
            raise LLMError("LLM_BASE_URL not set (put it in .env, or use LLM_BASE_URL=dryrun)")
        if not self.model:
            self.model = "dryrun-model" if self.dry_run else ""
        if not self.model:
            raise LLMError("LLM_MODEL not set")
        self.cache_dir = CACHE_ROOT / _slug(self.model)
        self._lock = threading.Lock()
        self.stats = {"calls": 0, "cache_hits": 0, "prompt_tokens": 0,
                      "completion_tokens": 0, "latency_s": 0.0, "errors": 0}

    # ------------------------------------------------------------------ cache
    def _key(self, payload, sample):
        blob = json.dumps({"p": payload, "sample": sample}, sort_keys=True)
        return hashlib.sha256(blob.encode()).hexdigest()

    def _cache_path(self, key):
        return self.cache_dir / key[:2] / f"{key}.json"

    # ------------------------------------------------------------------- call
    def chat(self, messages, *, temperature=0.0, max_tokens=2048, sample=0, tag=""):
        """Return dict(content, usage, latency_s, cached, model)."""
        payload = {"model": self.model, "messages": messages,
                   "temperature": temperature, "max_tokens": max_tokens}
        if self.json_mode:
            payload["response_format"] = {"type": "json_object"}
        key = self._key(payload, sample)
        path = self._cache_path(key)
        if path.exists():
            rec = json.loads(path.read_text())
            with self._lock:
                self.stats["cache_hits"] += 1
                self._account(rec)
            rec["cached"] = True
            return rec

        if self.dry_run:
            rec = {"content": json.dumps({"dry_run": True}), "usage": {},
                   "latency_s": 0.0, "model": self.model}
        else:
            rec = self._post(payload)
        rec.update({"tag": tag, "sample": sample, "request": payload,
                    "created": time.strftime("%Y-%m-%dT%H:%M:%S")})
        if not self.dry_run:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps(rec, indent=1))
            tmp.replace(path)
        with self._lock:
            self.stats["calls"] += 1
            self._account(rec)
        rec["cached"] = False
        return rec

    def _account(self, rec):
        u = rec.get("usage") or {}
        self.stats["prompt_tokens"] += u.get("prompt_tokens", 0) or 0
        self.stats["completion_tokens"] += u.get("completion_tokens", 0) or 0
        self.stats["latency_s"] += rec.get("latency_s", 0.0) or 0.0

    def _post(self, payload):
        url = f"{self.base_url}/chat/completions"
        data = json.dumps(payload).encode()
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        delay = 2.0
        for attempt in range(self.max_retries):
            t0 = time.time()
            try:
                req = urllib.request.Request(url, data=data, headers=headers, method="POST")
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    body = json.loads(resp.read().decode())
                choice = body["choices"][0]["message"]
                content = choice.get("content") or ""
                return {"content": content,
                        "reasoning": choice.get("reasoning_content") or choice.get("reasoning"),
                        "usage": body.get("usage", {}),
                        "latency_s": round(time.time() - t0, 3),
                        "model": body.get("model", self.model)}
            except urllib.error.HTTPError as e:
                msg = e.read().decode(errors="replace")[:500]
                retry = e.code in (408, 409, 429) or e.code >= 500
                if not retry or attempt == self.max_retries - 1:
                    with self._lock:
                        self.stats["errors"] += 1
                    raise LLMError(f"HTTP {e.code}: {msg}") from e
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                if attempt == self.max_retries - 1:
                    with self._lock:
                        self.stats["errors"] += 1
                    raise LLMError(f"network error: {e}") from e
            time.sleep(delay)
            delay = min(delay * 2, 60)
        raise LLMError("unreachable")

    def chat_json(self, messages, **kw):
        """chat() + JSON parsing; on parse failure, one repair turn (also cached)."""
        rec = self.chat(messages, **kw)
        try:
            return extract_json(rec["content"]), rec
        except ValueError:
            repair = messages + [
                {"role": "assistant", "content": rec["content"]},
                {"role": "user", "content": "Your reply was not valid JSON. Reply again with ONLY "
                                            "the JSON object, no prose, no code fences."}]
            rec2 = self.chat(repair, **{**kw, "tag": kw.get("tag", "") + ":repair"})
            try:
                return extract_json(rec2["content"]), rec2
            except ValueError:
                return None, rec2


def map_concurrent(fn, items, max_workers=None, progress_every=25, label=""):
    """Run fn over items with a thread pool, preserving order; prints coarse progress."""
    max_workers = max_workers or int(os.environ.get("LLM_MAX_CONCURRENCY", "4"))
    results = [None] * len(items)
    done = 0
    with cf.ThreadPoolExecutor(max_workers=max_workers) as ex:
        futs = {ex.submit(fn, it): i for i, it in enumerate(items)}
        for fut in cf.as_completed(futs):
            i = futs[fut]
            try:
                results[i] = fut.result()
            except Exception as e:  # keep going; caller records the failure
                results[i] = {"error": f"{type(e).__name__}: {e}"}
            done += 1
            if progress_every and done % progress_every == 0:
                print(f"    {label} {done}/{len(items)}", flush=True)
    return results
