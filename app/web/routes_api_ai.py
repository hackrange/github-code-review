"""Asking this installation's AI model from another tool, over the token API.

Another tool (a security dashboard, say) can use the model set up on the AI
page instead of needing a key of its own.  It is off until an administrator
ticks "Share with API tokens" on the AI page, and only an administrator's
token with the ai scope can use it.  Both are checked on every call, because
a token outlives the setting it was made under.

The question goes to the model as it came and the answer comes straight back.
Nothing is stored except the usage row every question writes, under
api:<purpose>, so the AI usage page shows what other tools spent.  A request
that fails says so in one plain sentence; the reason the provider gave stays
in the log, since it can name how the provider is reached.

Mounted under /api/v1 by routes_api_v1, so it shares that router's token
handling and its place in the API reference.
"""

from __future__ import annotations

import collections
import logging
import re
import threading
import time

from fastapi import APIRouter, Depends, HTTPException, Request
from starlette.concurrency import run_in_threadpool

from app.core.db import session_scope

log = logging.getLogger("gcr.api.ai")

api = APIRouter()

MAX_PROMPT_CHARS = 400_000     # a few hundred kilobytes: a big context, not a file dump
MAX_SYSTEM_CHARS = 20_000
MAX_ANSWER_TOKENS = 32_000
# At most this many API questions wait on the model at once.  Each holds a
# thread from the pool every page shares, for as long as the provider takes,
# so without this a slow provider could leave the pages with none.
MAX_AT_ONCE = 4
API_TIMEOUT = 180   # seconds; a caller has long given up by then
_PURPOSE = re.compile(r"^[a-z][a-z0-9_]{0,27}$")

# In memory on purpose, like the page rate limiter: one process, and a limiter
# that needs the database fails open when the database is the problem.
_sent: collections.deque = collections.deque()
_lock = threading.Lock()
_busy = threading.BoundedSemaphore(MAX_AT_ONCE)
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _plain(text) -> str:
    """For the log: no line breaks or other control characters from outside."""
    return _CONTROL.sub(" ", str(text or ""))[:200]


def _slot(per_minute: int) -> bool:
    """True when one more question fits in the last minute, and counts it."""
    now = time.monotonic()
    with _lock:
        while _sent and now - _sent[0] > 60:
            _sent.popleft()
        if len(_sent) >= max(1, per_minute):
            return False
        _sent.append(now)
        return True


def _caller():
    from app.web.routes_api_v1 import caller_for

    return caller_for("ai")


async def _body(request: Request) -> dict:
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Send a JSON body.")
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="Send a JSON object.")
    extra = set(body) - {"prompt", "system", "max_tokens", "purpose"}
    if extra:
        raise HTTPException(status_code=400,
                            detail=f"Unknown field: {sorted(extra)[0][:40]}.")
    prompt, system = body.get("prompt"), body.get("system", "")
    if not isinstance(prompt, str) or not prompt.strip():
        raise HTTPException(status_code=400, detail="Send the question as prompt.")
    if len(prompt) > MAX_PROMPT_CHARS:
        raise HTTPException(status_code=413,
                            detail=f"The prompt is over {MAX_PROMPT_CHARS} characters.")
    if not isinstance(system, str) or len(system) > MAX_SYSTEM_CHARS:
        raise HTTPException(status_code=400,
                            detail=f"system is text up to {MAX_SYSTEM_CHARS} characters.")
    raw = body.get("max_tokens")
    if raw is not None and type(raw) is not int:   # not true, 3.9 or a number too big for an int
        raise HTTPException(status_code=400, detail="max_tokens is a whole number.")
    max_tokens = 4000 if raw is None else raw
    if not 1 <= max_tokens <= MAX_ANSWER_TOKENS:
        raise HTTPException(status_code=400,
                            detail=f"max_tokens is 1 to {MAX_ANSWER_TOKENS}.")
    purpose = str(body.get("purpose") or "other")
    if not _PURPOSE.match(purpose):
        raise HTTPException(status_code=400,
                            detail="purpose is a short lowercase word, like hunt.")
    return {"prompt": prompt, "system": system, "max_tokens": max_tokens,
            "purpose": purpose}


@api.post("/ai/complete")
async def ai_complete(request: Request, caller=Depends(_caller())):
    """One question to the model on the AI page, one answer back."""
    from app.core import ai, rbac
    from app.web.routes_api_v1 import _me

    asked = await _body(request)
    with session_scope() as db:
        me = _me(db, caller)
        if not rbac.can(me, "settings.write"):
            raise HTTPException(status_code=403,
                                detail="Only an administrator's token can ask the AI.")
        username = me.username
        cfg = ai.config(db)
    if not ai.enabled(cfg) or not cfg.get("ai.api_share"):
        raise HTTPException(status_code=409,
                            detail=("This installation's AI is not shared with API "
                                    "tokens.  An administrator can share it on the "
                                    "AI page."))
    if not _slot(int(cfg.get("ai.api_per_minute") or 20)):
        raise HTTPException(status_code=429,
                            detail="Too many questions this minute.  Try again shortly.",
                            headers={"Retry-After": "60"})
    if not _busy.acquire(blocking=False):
        raise HTTPException(status_code=429,
                            detail="Too many questions waiting on the AI.  Try again shortly.",
                            headers={"Retry-After": "30"})
    try:
        max_tokens = min(asked["max_tokens"], int(cfg.get("ai.max_tokens") or 16000))
        timeout = min(float(cfg.get("ai.timeout") or API_TIMEOUT), API_TIMEOUT)
        out = await run_in_threadpool(
            ai.complete, cfg, asked["system"], asked["prompt"], max_tokens=max_tokens,
            timeout=timeout, purpose=f"api:{asked['purpose']}")
    finally:
        _busy.release()
    log.info("api ai %s for %s (token %s): ok=%s in=%s out=%s %sms",
             asked["purpose"], _plain(username), _plain(getattr(caller.token, "name", "?")),
             out.get("ok"), out.get("input_tokens"), out.get("output_tokens"),
             out.get("duration_ms"))
    if not out.get("ok"):
        log.warning("api ai %s failed: %s", asked["purpose"], _plain(out.get("error")))
        raise HTTPException(status_code=502,
                            detail=("The AI did not answer.  An administrator can "
                                    "see why on the AI usage page and in the log."))
    return {"text": out["text"], "provider": out.get("provider"),
            "model": out.get("model"), "input_tokens": out.get("input_tokens"),
            "output_tokens": out.get("output_tokens"), "cut_off": bool(out.get("cut_off"))}
