"""Asking a language model one question, whichever one is configured.

Three ways to reach one, picked on the AI page, and only one in use at a time:

  anthropic  Claude, through Anthropic's own SDK.
  openai     OpenAI's chat completions, or anything that speaks the same shape:
             a gateway, a self hosted server, a proxy in front of either.
  custom     Whatever an organization's own inference service wants, described
             the way curl would send it.  An administrator pastes the -H lines
             and the --data-raw body, and the word SAMPLE in the body is where
             the question goes.  This is the shape internal AI gateways tend to
             have, with an application id in one header, a secret in another,
             and a body nobody else uses.

Everything here answers in the same shape, a dict with ok, text and error,
because the one caller should not have to know which of three wire formats it
was talking to.

Nothing here decides what to send.  analysis.py builds the question; this
carries it.
"""

from __future__ import annotations

import json
import logging
import re
import time
from urllib.parse import urlparse

import httpx

log = logging.getLogger("gcr.ai")

PROVIDERS = ("disabled", "anthropic", "openai", "custom")
EFFORTS = ("low", "medium", "high", "xhigh", "max")

ANTHROPIC_DEFAULT_BASE = "https://api.anthropic.com"
ANTHROPIC_DEFAULT_MODEL = "claude-opus-5-5"
OPENAI_DEFAULT_URL = "https://api.openai.com/v1/chat/completions"

# The settings this reads, in the same shape as settings_store.DEFAULTS, which
# takes them from here.  key: (default, is_secret, what it is)
#
# Off until an administrator picks a provider, because turning it on sends what
# a finding is about, and usually the lines of code around it, to a service
# outside this installation.  That is a decision about where an organization's
# source code may go, and a default is not the place to make it.
SETTINGS = {
    "ai.provider":             ("disabled", False,
                                "disabled, anthropic, openai, or custom."),
    "ai.anthropic_base_url":   (ANTHROPIC_DEFAULT_BASE, False,
                                "The Claude API. Change it only for a gateway in front of it."),
    "ai.anthropic_key":        ("", True, "A Claude API key. Stored encrypted."),
    "ai.anthropic_model":      (ANTHROPIC_DEFAULT_MODEL, False, "The Claude model to ask."),
    "ai.anthropic_effort":     ("high", False,
                                "How hard Claude works at it: low, medium, high, xhigh "
                                "or max. Empty sends nothing, for a model that does not "
                                "take the setting."),
    "ai.openai_url":           (OPENAI_DEFAULT_URL, False,
                                "An OpenAI chat completions endpoint, or anything that "
                                "speaks the same shape."),
    "ai.openai_key":           ("", True, "An OpenAI API key. Stored encrypted."),
    "ai.openai_model":         ("", False, "The model to ask."),
    "ai.openai_temperature":   ("", False,
                                "Empty sends none, which is what the reasoning models "
                                "want. 0 to 2 otherwise."),
    "ai.custom_url":           ("", False, "Where the request goes."),
    "ai.custom_template":      ("", False,
                                "Headers and a body, the way curl writes them. The "
                                "word SAMPLE in the body is replaced with the question."),
    "ai.custom_secret_header_name":  ("x-app-secret", False,
                                      "The header the secret below is sent in."),
    "ai.custom_secret_header_value": ("", True,
                                      "The secret header's value. Stored encrypted."),
    "ai.custom_response_path": ("", False,
                                "Where the answer is in the reply, as a dotted path "
                                "such as output_text or choices.0.message.content. "
                                "Empty tries the common shapes."),
    # Optional web search through the same gateway, for API callers that ask
    # for it.  Uses the custom headers above, so there is no second secret.
    "ai.search_url":           ("", False,
                                "A web search endpoint the gateway offers. Empty "
                                "for none."),
    "ai.search_template":      ("", False,
                                "The search request body, as JSON or a curl "
                                "--data-raw line. {query} is replaced with the "
                                "search."),
    "ai.search_response_path": ("", False,
                                "Where the result text is in the reply, as a "
                                "dotted path. Empty tries result_text and the "
                                "common shapes."),
    "ai.max_tokens":           (16000, False, "The longest answer to accept."),
    "ai.timeout":              (300, False, "Seconds to wait for an answer."),
    # What the service itself will write in one answer, thinking included.
    # The custom path never sends ai.max_tokens, so the service's own limit is
    # the one that bites, and nothing here can read it.  Long jobs such as the
    # security report plan each answer to fit well inside this.
    "ai.max_output_tokens":    (26000, False,
                                "The most the service writes in one answer, "
                                "reasoning included."),
    # The service's limit on one request, what is sent and what comes back
    # together.  Long jobs size every question to fit under it and split the
    # work into more questions rather than send one that would not fit.
    "ai.max_request_tokens":   (86000, False,
                                "The most one request may use, sent and answered "
                                "together."),
    "ai.tokens_per_minute":    (40000, False,
                                "Tokens a long job may use in a minute, in and out "
                                "together. 0 for no limit."),
    "ai.send_code":            (True, False,
                                "Send the lines around a finding, and the places a "
                                "vulnerable package is used, along with it. Never for "
                                "a credential."),
    "ai.context_lines":        (40, False, "Lines either side of a finding to send."),
    "ai.fetch_advisories":     (True, False,
                                "Read the advisory text from osv.dev for a dependency "
                                "finding. Only the advisory id is sent."),
    # Off by default for the same reason the provider is.  On, every finding
    # a scan turns up for the first time is read without anybody asking.
    "ai.auto_review":          (False, False,
                                "Have the model read every new finding a scan turns up."),
    "ai.auto_review_per_minute": (6, False,
                                  "Most questions the automatic review sends in a "
                                  "minute."),
    "ai.auto_review_max":      (200, False,
                                "Most new findings one scan hands to the automatic "
                                "review, worst first. 0 for no limit."),
    # Off by default for the same reason.  On, the handlers that read the
    # request and touch stored data are read after every scan, a few at a
    # time, for access checks a pattern cannot judge.
    "ai.code_reasoning":       (False, False,
                                "After a scan, ask the model about request handlers for "
                                "missing access checks and similar logic mistakes."),
    "ai.code_reasoning_monthly_tokens": (1_000_000, False,
                                         "Most tokens the code reasoning pass may "
                                         "use in a calendar month, in and out "
                                         "together."),
    "ai.code_reasoning_per_repo": (25, False,
                                   "Most handlers not read before that are asked "
                                   "about in one repository per scan, the likeliest "
                                   "first.  The rest wait for the next scan."),
    "ai.code_reasoning_siblings": (True, False,
                                   "Also ask about handlers that leave off a guard the "
                                   "handlers beside them apply.  At most 25 a repository, "
                                   "each once."),
    "ai.code_reasoning_exposure": (True, False,
                                   "Also ask about handlers that look a record up from "
                                   "the request and return it whole, C# and Java "
                                   "included.  At most 15 a repository, each once."),
    # Off by default for the same reason as the provider.  On, an
    # administrator's API token with the ai scope can ask the model questions
    # from another tool (a security dashboard, say) without its own key.
    "ai.api_share":            (False, False,
                                "Let administrators' API tokens with the ai scope ask "
                                "this model questions."),
    "ai.api_per_minute":       (20, False,
                                "Most questions API tokens may send in a minute, all "
                                "tokens together."),
    # What the custom service charges, per million tokens, for the cost page.
    # Kept as text so 0.10 stays 0.10.  Empty is not counted.
    "ai.price_input":          ("", False, "Price per million input tokens."),
    "ai.price_output":         ("", False, "Price per million output tokens."),
    "ai.price_cache_read":     ("", False, "Price per million tokens read from cache."),
    "ai.price_cache_write":    ("", False, "Price per million tokens written to cache."),
    "ai.price_currency":       ("$", False, "Put in front of every amount."),
}

PRICE_KEYS = ("ai.price_input", "ai.price_output", "ai.price_cache_read",
              "ai.price_cache_write")

SECRET_KEYS = tuple(key for key, (_d, secret, _w) in SETTINGS.items() if secret)


def read_form(form, text, number, url, checked) -> dict:
    """The AI page's form, checked.  -> {key: value} for every non secret

    The web layer hands over its own checkers, so a bad value fails the same
    way it does on every other page, and this module stays free of anything
    that knows about requests.  Secrets are not in the answer: a secret left
    empty keeps the stored one, which is the caller's to decide.  Raises
    ValueError with a sentence for anything that is wrong here rather than in
    the checkers.
    """
    provider = str(form.get("ai.provider", "disabled")).strip().lower()
    if provider not in PROVIDERS:
        raise ValueError("Pick a provider.")
    effort = str(form.get("ai.anthropic_effort", "")).strip().lower()
    if effort and effort not in EFFORTS:
        raise ValueError("Effort is low, medium, high, xhigh or max.")
    temperature = str(form.get("ai.openai_temperature", "")).strip()
    if temperature:
        try:
            if not 0 <= float(temperature) <= 2:
                raise ValueError
        except ValueError:
            raise ValueError("Temperature is a number from 0 to 2, or empty.")

    template = str(form.get("ai.custom_template", ""))
    if len(template) > 20_000:
        raise ValueError("The template is too long.")
    header_name = text(form.get("ai.custom_secret_header_name"),
                       "Secret header name", 100)
    if header_name and not re.fullmatch(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+", header_name):
        raise ValueError("A header name is letters, digits and dashes.")
    response_path = text(form.get("ai.custom_response_path"), "Answer path", 200)
    if response_path and not re.fullmatch(r"[A-Za-z0-9_.-]+", response_path):
        raise ValueError("The answer path is field names and numbers separated by dots.")
    search_template = str(form.get("ai.search_template", "")).replace("\r\n", "\n").strip()
    problem = _search_template_problem(search_template)
    if problem:
        raise ValueError(problem)
    search_path = text(form.get("ai.search_response_path"), "Search result path", 200)
    if search_path and not re.fullmatch(r"[A-Za-z0-9_.-]+", search_path):
        raise ValueError("The search result path is field names and numbers "
                         "separated by dots.")
    search_url = url(form.get("ai.search_url"), "Web search address")
    if search_url and not search_template:
        raise ValueError("Give the web search request template, or leave the "
                         "web search address empty.")

    # Every one of these is an address this server will send source code to,
    # which is exactly what the url checker is for.
    return {
        "ai.provider": provider,
        "ai.anthropic_base_url": (url(form.get("ai.anthropic_base_url"), "Claude API address")
                                  or ANTHROPIC_DEFAULT_BASE).rstrip("/"),
        "ai.anthropic_model": text(form.get("ai.anthropic_model"), "Claude model", 120)
                              or ANTHROPIC_DEFAULT_MODEL,
        "ai.anthropic_effort": effort,
        "ai.openai_url": url(form.get("ai.openai_url"), "OpenAI address")
                         or OPENAI_DEFAULT_URL,
        "ai.openai_model": text(form.get("ai.openai_model"), "OpenAI model", 120),
        "ai.openai_temperature": temperature,
        "ai.custom_url": url(form.get("ai.custom_url"), "Custom address"),
        "ai.custom_template": template.replace("\r\n", "\n").strip(),
        "ai.custom_secret_header_name": header_name,
        "ai.custom_response_path": response_path,
        "ai.search_url": search_url,
        "ai.search_template": search_template,
        "ai.search_response_path": search_path,
        "ai.max_tokens": number(form.get("ai.max_tokens") or 16000,
                                "Answer length", 1000, 128000),
        "ai.timeout": number(form.get("ai.timeout") or 300, "Time limit", 30, 1800),
        "ai.max_output_tokens": number(form.get("ai.max_output_tokens") or 26000,
                                       "Service answer limit", 1000, 200000),
        "ai.max_request_tokens": number(form.get("ai.max_request_tokens") or 86000,
                                        "Request limit", 8000, 2_000_000),
        "ai.tokens_per_minute": number(form.get("ai.tokens_per_minute") or 0,
                                       "Tokens per minute", 0, 10_000_000),
        "ai.context_lines": number(form.get("ai.context_lines") or 40,
                                   "Lines of context", 5, 200),
        "ai.send_code": checked("ai.send_code"),
        "ai.fetch_advisories": checked("ai.fetch_advisories"),
        "ai.auto_review": checked("ai.auto_review"),
        "ai.auto_review_per_minute": number(form.get("ai.auto_review_per_minute") or 6,
                                            "Questions per minute", 1, 600),
        "ai.auto_review_max": number(form.get("ai.auto_review_max") or 200,
                                     "New findings per scan", 0, 100_000),
        "ai.code_reasoning": checked("ai.code_reasoning"),
        "ai.api_share": checked("ai.api_share"),
        "ai.api_per_minute": number(form.get("ai.api_per_minute") or 20,
                                    "API questions per minute", 1, 600),
        "ai.code_reasoning_monthly_tokens": number(
            form.get("ai.code_reasoning_monthly_tokens") or 0,
            "Monthly token limit", 0, 2_000_000_000),
        "ai.code_reasoning_per_repo": number(form.get("ai.code_reasoning_per_repo") or 25,
                                             "Handlers per repository", 1, 500),
        "ai.code_reasoning_siblings": checked("ai.code_reasoning_siblings"),
        "ai.code_reasoning_exposure": checked("ai.code_reasoning_exposure"),
    }


def read_prices(form) -> dict:
    """The cost tab's form, checked.  -> {key: value}

    A price is a plain number such as 0.10, or empty for one that is not
    charged.  Kept as the text that was typed, tidied, so a price does not
    come back as 0.1000000001.
    """
    out = {}
    for key in PRICE_KEYS:
        typed = str(form.get(key, "")).strip().lstrip("$").strip()
        if not typed:
            out[key] = ""
            continue
        if not re.fullmatch(r"\d{1,6}(\.\d{1,6})?|\.\d{1,6}", typed):
            raise ValueError("A price is a number such as 0.10, or empty.")
        out[key] = typed if not typed.startswith(".") else "0" + typed
    currency = str(form.get("ai.price_currency", "")).strip()
    if len(currency) > 4 or any(c in currency for c in "<>&\"'\r\n"):
        raise ValueError("The currency is a short symbol, such as $.")
    out["ai.price_currency"] = currency
    return out

# The models that take the server side fallback.  On these a request the
# model's safety classifiers decline is run again on another model, inside the
# same call, rather than coming back empty.  Security analysis of exploitable
# code is exactly what those classifiers look at hardest, so without this a
# perfectly ordinary question about an open redirect can come back as a
# refusal.  Sent only to Anthropic's own API: a gateway in front of it may not
# pass the parameter through.
_FALLBACK_MODELS = {"claude-fable-5-1", "claude-opus-5-5", "claude-opus-5",
                    "claude-sonnet-5-5"}
_FALLBACK_BETA = "server-side-fallback-2026-07-01"

# The example shown in an empty template box.  Only headers and a body: the
# address comes from its own field.
CUSTOM_EXAMPLE = """\
-H 'Content-Type: application/json'
-H 'x-app-id: your-app-id'
-H 'x-user-name: firstname.lastname@example.com'
--data-raw '{"model_class":"strong-fast","input_text":"SAMPLE"}'"""

_HEADER = re.compile(r"""(?:-H|--header)\s+'([^'\r\n]+)'|(?:-H|--header)\s+"([^"\r\n]+)\"""")
# The body is one single quoted argument, wherever it sits among the headers.
# Inside it, curl's way of writing a literal quote is '\'' and that is
# understood; anything else ends the argument.
_BODY = re.compile(r"""(?:--data-raw|--data-binary|--data|-d)\s+'((?:[^']|'\\'')*)'""")


def config(session) -> dict:
    """Every ai.* setting, secrets decrypted.  For this module only."""
    from app.core import settings_store as store

    return {key: store.get(session, key) for key in store.DEFAULTS
            if key.startswith("ai.")}


def enabled(cfg: dict) -> bool:
    return (cfg.get("ai.provider") or "disabled") in PROVIDERS[1:]


def missing(cfg: dict) -> str:
    """What is still needed before a question can go.  Empty when nothing is."""
    provider = cfg.get("ai.provider") or "disabled"
    if provider == "anthropic":
        if not cfg.get("ai.anthropic_key"):
            return "Paste a Claude API key on the AI page."
        if not cfg.get("ai.anthropic_model"):
            return "Name the Claude model to ask on the AI page."
    elif provider == "openai":
        if not cfg.get("ai.openai_key"):
            return "Paste an OpenAI API key on the AI page."
        if not cfg.get("ai.openai_model"):
            return "Name the model to ask on the AI page."
        if not cfg.get("ai.openai_url"):
            return "Give the chat completions address on the AI page."
    elif provider == "custom":
        if not cfg.get("ai.custom_url"):
            return "Give the address requests go to on the AI page."
        if not _BODY.search(cfg.get("ai.custom_template") or ""):
            return ("The template on the AI page has no --data-raw '...' body "
                    "for the question to go into.")
        if "SAMPLE" not in (cfg.get("ai.custom_template") or ""):
            return ("The template's body has no SAMPLE in it, so there is "
                    "nowhere for the question to go.")
    else:
        return "AI analysis is switched off on the AI page."
    return ""


def describe_model(cfg: dict) -> str:
    """The model a question would go to, for a page to say before it goes."""
    provider = cfg.get("ai.provider") or "disabled"
    if provider == "anthropic":
        return cfg.get("ai.anthropic_model") or ""
    if provider == "openai":
        return cfg.get("ai.openai_model") or ""
    if provider == "custom":
        host = urlparse(cfg.get("ai.custom_url") or "").hostname or ""
        return f"the service at {host}" if host else "the custom service"
    return ""


def low_effort(cfg: dict) -> dict:
    """A copy of the settings asking for the least effort the provider allows.

    Only a provider with an effort setting is changed, and only when one is
    set, because an empty one means the model does not take it.
    """
    out = dict(cfg)
    if out.get("ai.anthropic_effort"):
        out["ai.anthropic_effort"] = "low"
    return out


def complete(cfg: dict, system: str, prompt: str, *, max_tokens: int = None,
             timeout: float = None, purpose: str = "other",
             record: bool = True) -> dict:
    """Ask once.  -> {ok, text, error, provider, model, input_tokens,
    output_tokens, cache_read_tokens, cache_write_tokens, finish, cut_off,
    duration_ms}

    Never raises for anything the far end does.  A refused key, a timeout or a
    reply in the wrong shape all come back as ok False with a sentence, because
    the caller is a page and a stack trace is not something to show on one.

    Every call that actually went out is written to the usage table, under
    purpose, good or bad, unless record is False.  The admin question box
    passes False because it must never write to the database; it logs instead.
    """
    provider = cfg.get("ai.provider") or "disabled"
    out = {"ok": False, "text": "", "error": "", "provider": provider,
           "model": "", "input_tokens": 0, "output_tokens": 0,
           "cache_read_tokens": 0, "cache_write_tokens": 0,
           "finish": "", "cut_off": False, "duration_ms": 0}

    problem = missing(cfg)
    if problem:
        out["error"] = problem
        return out

    max_tokens = int(max_tokens or cfg.get("ai.max_tokens") or 16000)
    timeout = float(timeout or cfg.get("ai.timeout") or 300)
    started = time.monotonic()
    try:
        if provider == "anthropic":
            out.update(_anthropic(cfg, system, prompt, max_tokens, timeout))
        elif provider == "openai":
            out.update(_openai(cfg, system, prompt, max_tokens, timeout))
        else:
            out.update(_custom(cfg, system, prompt, timeout))
    except Exception as exc:  # pragma: no cover - the last line of defense
        log.exception("AI request to %s failed", provider)
        out["ok"] = False
        out["error"] = f"The request failed: {type(exc).__name__}."
    out["duration_ms"] = int((time.monotonic() - started) * 1000)
    if out["ok"] and not (out.get("text") or "").strip():
        out["ok"] = False
        out["error"] = "The model answered with nothing."
    if record:
        _record(out, purpose)
    else:
        log.info("AI %s: %s %s ok=%s in=%s out=%s %sms", purpose, provider,
                 out.get("model") or "", out["ok"], out.get("input_tokens"),
                 out.get("output_tokens"), out["duration_ms"])
    return out


def _record(out: dict, purpose: str) -> None:
    """One row in the usage table.  Never lets a bookkeeping problem fail a call."""
    try:
        from app.core.db import session_scope
        from app.core.models import AIUsage

        with session_scope() as db:
            db.add(AIUsage(
                purpose=(purpose or "other")[:32],
                provider=(out.get("provider") or "")[:32],
                model=str(out.get("model") or "")[:120],
                ok=bool(out.get("ok")),
                finish=str(out.get("finish") or "")[:32],
                input_tokens=int(out.get("input_tokens") or 0),
                output_tokens=int(out.get("output_tokens") or 0),
                cache_read_tokens=int(out.get("cache_read_tokens") or 0),
                cache_write_tokens=int(out.get("cache_write_tokens") or 0),
                duration_ms=int(out.get("duration_ms") or 0)))
    except Exception:
        log.warning("could not record AI usage", exc_info=True)


def test(cfg: dict) -> dict:
    """One tiny question, to prove the wiring before a real one costs money."""
    return complete(cfg, "Answer in as few words as possible.",
                    'Reply with exactly the words "Connection works" and '
                    "nothing else.", max_tokens=2000, timeout=60, purpose="test")


# ---------------------------------------------------------------- anthropic

def _anthropic_client(cfg: dict, timeout: float):
    import anthropic

    base = (cfg.get("ai.anthropic_base_url") or ANTHROPIC_DEFAULT_BASE).rstrip("/")
    # No redirects.  The address was checked as https and not link-local when
    # it was saved; following a redirect would let wherever it points send the
    # request, key and all, somewhere that check never saw.  The SDK follows
    # them by default, which the OpenAI and custom paths here already do not.
    return anthropic.Anthropic(
        api_key=cfg.get("ai.anthropic_key"), base_url=base, timeout=timeout,
        max_retries=2,
        http_client=anthropic.DefaultHttpxClient(follow_redirects=False))


def _is_anthropic_itself(cfg: dict) -> bool:
    base = (cfg.get("ai.anthropic_base_url") or ANTHROPIC_DEFAULT_BASE).rstrip("/")
    return base == ANTHROPIC_DEFAULT_BASE


def _anthropic(cfg: dict, system: str, prompt: str, max_tokens: int,
               timeout: float) -> dict:
    import anthropic

    model = cfg.get("ai.anthropic_model") or "claude-opus-5-5"
    effort = (cfg.get("ai.anthropic_effort") or "").strip().lower()

    params = {
        "model": model,
        "max_tokens": max_tokens,
        "system": system,
        "messages": [{"role": "user", "content": prompt}],
    }
    # Thinking is left to the model's own default, which on the current models
    # is adaptive: it thinks as hard as the question needs.  Effort is the
    # dial, and it is sent explicitly because the defaults differ by model.
    if effort in EFFORTS:
        params["output_config"] = {"effort": effort}
    if model in _FALLBACK_MODELS and _is_anthropic_itself(cfg):
        params["betas"] = [_FALLBACK_BETA]
        params["fallbacks"] = "default"

    client = _anthropic_client(cfg, timeout)
    try:
        response = client.beta.messages.create(**params)
    except anthropic.AuthenticationError:
        return {"ok": False, "error": "Anthropic refused the API key."}
    except anthropic.PermissionDeniedError:
        return {"ok": False,
                "error": "The API key is not allowed to use that model."}
    except anthropic.NotFoundError:
        return {"ok": False,
                "error": f"Anthropic does not know a model called {model}."}
    except anthropic.RateLimitError:
        return {"ok": False,
                "error": "Anthropic is rate limiting this key. Try again in a minute."}
    except anthropic.BadRequestError as exc:
        return {"ok": False, "error": "Anthropic turned the request down: "
                                      + _short(getattr(exc, "message", "") or str(exc))}
    except anthropic.APIStatusError as exc:
        return {"ok": False,
                "error": f"Anthropic answered {exc.status_code}. Try again later."}
    except anthropic.APITimeoutError:
        return {"ok": False, "error": "Anthropic took too long to answer."}
    except anthropic.APIConnectionError:
        return {"ok": False, "error": "Could not reach Anthropic from here."}

    usage = getattr(response, "usage", None)
    out = {"model": getattr(response, "model", "") or model,
           "input_tokens": int(getattr(usage, "input_tokens", 0) or 0),
           "output_tokens": int(getattr(usage, "output_tokens", 0) or 0),
           "cache_read_tokens": int(getattr(usage, "cache_read_input_tokens", 0) or 0),
           "cache_write_tokens": int(getattr(usage, "cache_creation_input_tokens", 0) or 0),
           "finish": str(response.stop_reason or ""),
           "cut_off": response.stop_reason == "max_tokens"}

    # Checked before the content, because a declined request carries none.
    if response.stop_reason == "refusal":
        details = getattr(response, "stop_details", None)
        category = getattr(details, "category", None) if details else None
        out.update(ok=False, error="The model declined to answer"
                   + (f" ({category})." if category else "."))
        return out

    text = "".join(block.text for block in response.content
                   if getattr(block, "type", "") == "text")
    if response.stop_reason == "max_tokens":
        text += ("\n\n[Cut off at the answer length limit. Raise it on the "
                 "AI page for a complete answer.]")
    out.update(ok=True, text=text.strip())
    return out


# ------------------------------------------------------------------- openai

def _openai(cfg: dict, system: str, prompt: str, max_tokens: int,
            timeout: float) -> dict:
    url = cfg.get("ai.openai_url")
    model = cfg.get("ai.openai_model")
    payload = {
        "model": model,
        "messages": [{"role": "system", "content": system},
                     {"role": "user", "content": prompt}],
    }
    # OpenAI's own API wants the newer name and its reasoning models refuse
    # the old one.  Everything else that copies the shape still mostly reads
    # the old one, so it is chosen by who is on the other end.
    if (urlparse(url).hostname or "").endswith("openai.com"):
        payload["max_completion_tokens"] = max_tokens
    else:
        payload["max_tokens"] = max_tokens
    temperature = str(cfg.get("ai.openai_temperature") or "").strip()
    if temperature:
        try:
            payload["temperature"] = max(0.0, min(2.0, float(temperature)))
        except ValueError:
            pass

    headers = {"Authorization": "Bearer " + cfg.get("ai.openai_key"),
               "Content-Type": "application/json",
               "Accept": "application/json"}
    reply = _post(url, headers, json.dumps(payload), timeout, "OpenAI")
    if not reply["ok"]:
        return reply
    data = reply["data"]
    choice = ((data.get("choices") or [{}])[0]) if isinstance(data, dict) else {}
    text = ((choice.get("message") or {}).get("content")) or ""
    if choice.get("finish_reason") == "length":
        text += ("\n\n[Cut off at the answer length limit. Raise it on the "
                 "AI page for a complete answer.]")
    usage = data.get("usage") or {}
    # OpenAI counts cached tokens inside prompt_tokens, so they come out of it
    # here, the same way Anthropic and the custom path report them.
    cached = int(((usage.get("prompt_tokens_details") or {}).get("cached_tokens")) or 0)
    return {"ok": True, "text": str(text).strip(),
            "model": data.get("model") or model,
            "input_tokens": max(0, int(usage.get("prompt_tokens") or 0) - cached),
            "output_tokens": int(usage.get("completion_tokens") or 0),
            "cache_read_tokens": cached,
            "finish": str(choice.get("finish_reason") or ""),
            "cut_off": choice.get("finish_reason") == "length"}


# ------------------------------------------------------------------- custom

def parse_template(template: str) -> tuple:
    """-> (headers as a list of (name, value), body template or "")."""
    headers = []
    for single, double in _HEADER.findall(template or ""):
        line = single or double
        name, sep, value = line.partition(":")
        if not sep or not name.strip():
            continue
        headers.append((name.strip(), value.strip()))
    match = _BODY.search(template or "")
    body = match.group(1).replace("'\\''", "'") if match else ""
    return headers, body


def _custom_headers(cfg: dict) -> dict:
    """The template's headers with the stored secret spliced in.

    The secret lives in its own encrypted setting rather than in the template,
    so the template can be shown on the page, copied and sent to somebody
    without it.  A header of the same name in the template is replaced, so a
    placeholder left there does not go out beside the real one.
    """
    headers, _body = parse_template(cfg.get("ai.custom_template") or "")
    name = (cfg.get("ai.custom_secret_header_name") or "").strip()
    value = cfg.get("ai.custom_secret_header_value") or ""
    if name and value:
        headers = [(k, v) for k, v in headers if k.lower() != name.lower()]
        headers.append((name, value))
    out = {}
    for key, val in headers:
        out[key] = val
    if not any(k.lower() == "content-type" for k in out):
        out["Content-Type"] = "application/json"
    return out


def _custom(cfg: dict, system: str, prompt: str, timeout: float) -> dict:
    _headers, body_template = parse_template(cfg.get("ai.custom_template") or "")
    # One string, because a body with one slot has room for one.  The system
    # half is marked so a service that does have a notion of one is not left
    # guessing which part is the instructions.
    flat = f"[System]\n{system}\n\n{prompt}"
    escaped = json.dumps(flat, ensure_ascii=False)[1:-1]
    body = body_template.replace("SAMPLE", escaped)

    reply = _post(cfg.get("ai.custom_url"), _custom_headers(cfg), body, timeout,
                  "The custom service")
    if not reply["ok"]:
        return reply
    data = reply["data"]
    text = _pluck(data, cfg.get("ai.custom_response_path") or "")
    if text is None:
        return {"ok": False,
                "error": "The custom service answered, but not where the answer "
                         "was expected. Set where the answer is on the AI page."}
    usage = data.get("usage") if isinstance(data, dict) else None
    usage = usage if isinstance(usage, dict) else {}
    found = _custom_counts(data, usage)
    # A service that stopped the answer at its own limit says so in one of a
    # few ways.  The answer is still handed back, marked, because a cut off
    # explanation is still worth reading; a caller that needs the whole thing,
    # such as JSON, checks cut_off and says why.
    if found["cut_off"]:
        text = (str(text).rstrip() + f"\n\n[Cut off by the service after "
                f"{found['output_tokens']} output tokens.]")
    return {"ok": True, "text": str(text).strip(),
            "model": str((data.get("model") or data.get("selected_model")
                          if isinstance(data, dict) else "")
                         or describe_model(cfg)),
            **found}


def _custom_counts(data, usage: dict) -> dict:
    """Tokens, cache use and how the answer ended, from whatever shape came back."""
    def number(*names):
        for name in names:
            try:
                value = int(usage.get(name) or 0)
            except (TypeError, ValueError):
                continue
            if value:
                return value
        return 0

    cache_read = number("cache_read_input_tokens", "cache_read_tokens")
    cache_write = number("cache_creation_input_tokens", "cache_write_tokens")
    # Some services count cached tokens inside input_tokens and say how many
    # were not; that one is what is billed at the full input price.
    if "uncached_input_tokens" in usage:
        input_tokens = number("uncached_input_tokens")
    else:
        input_tokens = number("input_tokens", "prompt_tokens")

    finish = ""
    if isinstance(data, dict):
        choice = (data.get("choices") or [{}])[0] if isinstance(data.get("choices"), list) else {}
        finish = (data.get("finish_reason") or data.get("stop_reason")
                  or (choice.get("finish_reason") if isinstance(choice, dict) else "") or "")
    finish = str(finish)[:32]
    cropped = bool(data.get("response_cropped")) if isinstance(data, dict) else False
    return {"input_tokens": input_tokens,
            "output_tokens": number("output_tokens", "completion_tokens"),
            "cache_read_tokens": cache_read,
            "cache_write_tokens": cache_write,
            "finish": finish,
            "cut_off": cropped or finish.lower() in ("length", "max_tokens")}


def _pluck(data, path: str):
    """The answer out of a reply.  -> str, or None when it is not there.

    A path someone set wins.  Without one, the shapes in common use are tried
    in turn: a top level output_text, an OpenAI style choices list, an
    Anthropic style content list, and a handful of single field answers.
    """
    def walk(node, steps):
        for step in steps:
            if isinstance(node, list):
                if not step.isdigit() or int(step) >= len(node):
                    return None
                node = node[int(step)]
            elif isinstance(node, dict):
                if step not in node:
                    return None
                node = node[step]
            else:
                return None
        return node

    if path.strip():
        found = walk(data, [s for s in path.strip().split(".") if s])
        return found if isinstance(found, str) else None

    for candidate in ("output_text", "choices.0.message.content",
                      "content.0.text", "output", "response", "answer",
                      "text", "result"):
        found = walk(data, candidate.split("."))
        if isinstance(found, str) and found.strip():
            return found
    return None


# --------------------------------------------------------------- web search

SEARCH_EXAMPLE = '{"query": "{query}", "max_results": 8}'
SEARCH_TEST_QUERY = "CISA Known Exploited Vulnerabilities catalog"
MAX_SEARCH_QUERY = 400
MAX_SEARCH_TEXT = 20_000
MAX_SOURCES = 8
_SOURCE = re.compile(r"https://[^\s<>\"'`()\[\]{}|\\^]+")


def _search_body(template: str) -> str:
    """The body of the search template: a curl --data-raw line or bare JSON."""
    template = (template or "").strip()
    match = _BODY.search(template)
    if match:
        return match.group(1).replace("'\\''", "'")
    return template if template.startswith("{") else ""


def _search_template_problem(template: str) -> str:
    """Why a search template cannot be used.  Empty when it can, or is empty."""
    if not template:
        return ""
    if len(template) > 20_000:
        return "The web search template is too long."
    body = _search_body(template)
    if not body:
        return ("The web search template is a JSON body, or a curl "
                "--data-raw '...' line.")
    if "{query}" not in body:
        return "The web search template has no {query} for the search to go into."
    try:
        json.loads(body.replace("{query}", "x"))
    except ValueError:
        return ("The web search body is not JSON once {query} is filled in.  "
                "Put {query} inside quotes.")
    return ""


def search_missing(cfg: dict) -> str:
    """What is still needed before a web search can go.  Empty when nothing is."""
    if (cfg.get("ai.provider") or "") != "custom":
        return "Web search works with the custom provider only."
    if not cfg.get("ai.search_url"):
        return "No web search address is set on the AI page."
    template = cfg.get("ai.search_template") or ""
    if not template:
        return "No web search request template is set on the AI page."
    return _search_template_problem(template)


def search_ready(cfg: dict) -> bool:
    return not search_missing(cfg)


def search_sources(text: str, limit: int = MAX_SOURCES) -> list:
    """The distinct https links in search result text, first seen first."""
    found = []
    for match in _SOURCE.finditer(text or ""):
        link = match.group(0).rstrip(".,;:!?*'\"")
        if len(link) > 500 or not urlparse(link).hostname or link in found:
            continue
        found.append(link)
        if len(found) >= limit:
            break
    return found


def web_search(cfg: dict, query: str, *, timeout: float = 60.0,
               purpose: str = "search", record: bool = True) -> dict:
    """One search through the gateway.  -> {ok, text, count, safe, obfuscated,
    error, duration_ms}

    Only the result text and a few flags are kept.  The gateway's safety
    debug fields can quote the sensitive part of a query, so they are dropped.
    """
    out = {"ok": False, "text": "", "count": 0, "safe": True,
           "obfuscated": False, "error": "", "duration_ms": 0}
    problem = search_missing(cfg)
    query = " ".join(str(query or "").split())[:MAX_SEARCH_QUERY]
    if problem or not query:
        out["error"] = problem or "There is nothing to search for."
        return out

    template = cfg.get("ai.search_template") or ""
    headers = _custom_headers(cfg)
    # Template headers may add to the gateway's, never replace the stored secret.
    secret = (cfg.get("ai.custom_secret_header_name") or "").strip().lower()
    for name, value in parse_template(template)[0]:
        if name.lower() != secret:
            headers[name] = value
    body = _search_body(template).replace(
        "{query}", json.dumps(query, ensure_ascii=False)[1:-1])

    started = time.monotonic()
    reply = _post(cfg.get("ai.search_url"), headers, body, timeout,
                  "The web search", guard=True)
    out["duration_ms"] = int((time.monotonic() - started) * 1000)
    data = reply.get("data") if reply["ok"] else None
    if not reply["ok"]:
        out["error"] = reply["error"]
    elif not isinstance(data, dict):
        out["error"] = "The web search answered, but not with a JSON object."
    else:
        path = cfg.get("ai.search_response_path") or ""
        text = (_pluck(data, path) if path
                else _pluck(data, "result_text") or _pluck(data, ""))
        try:
            count = max(0, int(data.get("result_count") or 0))
        except (TypeError, ValueError):
            count = 0
        out.update(ok=True, text=str(text or "").strip()[:MAX_SEARCH_TEXT],
                   count=count,
                   safe=data.get("is_safe") is not False and not data.get("confidential"),
                   obfuscated=bool(data.get("obfuscated")))
    if record:
        _record({"ok": out["ok"], "provider": "search", "model": "web search",
                 "duration_ms": out["duration_ms"]}, purpose)
    return out


def test_search(cfg: dict) -> dict:
    """One fixed, harmless search, to prove the wiring."""
    return web_search(cfg, SEARCH_TEST_QUERY, timeout=60, purpose="test:search")


# Cloud metadata addresses that are not in the link-local range.
_METADATA = {"100.100.100.200", "fd00:ec2::254"}


def _allowed_ip(text: str) -> bool:
    """Private gateways are fine, as for the AI addresses; metadata and loopback are not."""
    import ipaddress

    try:
        address = ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        return False
    if address.version == 6 and address.ipv4_mapped:
        address = address.ipv4_mapped
    return not (address.is_link_local or address.is_loopback or address.is_multicast
                or address.is_unspecified or address.is_reserved
                or str(address) in _METADATA)


def _resolve(host: str, port: int) -> list:
    import ipaddress
    import socket

    try:
        return [str(ipaddress.ip_address(host))]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return []
    return sorted({info[4][0] for info in infos}, key=lambda ip: (":" in ip, ip))


def _guarded_transport():
    """A transport that connects only to the address it just checked.

    Checking a name and letting the client resolve it again leaves room for a
    rebinding trick, so the check and the connection are one step.  TLS still
    verifies the certificate against the host name in the URL.
    """
    try:
        import httpcore
    except ImportError:
        return None

    class _Checked(httpcore.SyncBackend):
        def connect_tcp(self, host, port, timeout=None, local_address=None,
                        socket_options=None):
            ips = _resolve(host, port)
            if not ips or not all(_allowed_ip(ip) for ip in ips):
                raise httpcore.ConnectError("address not allowed")
            last = None
            for ip in ips:     # every one was checked; IPv4 first
                try:
                    return super().connect_tcp(ip, port, timeout=timeout,
                                               local_address=local_address,
                                               socket_options=socket_options)
                except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                    last = exc
            raise last

    transport = httpx.HTTPTransport()
    pool = getattr(transport, "_pool", None)
    if pool is None or not hasattr(pool, "_network_backend"):
        return None
    pool._network_backend = _Checked()
    return transport


def _guard_kwargs(url: str) -> dict:
    """Client arguments that hold a request to checked addresses.  Raises
    ValueError when the address is not allowed or cannot be held."""
    import os

    parsed = urlparse(url or "")
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("the address is not https")
    ips = _resolve(parsed.hostname, parsed.port or 443)
    if not ips or not all(_allowed_ip(ip) for ip in ips):
        raise ValueError("the address resolves somewhere not allowed")
    # Through a proxy the proxy resolves the name, so the check above is what there is.
    if any(os.environ.get(k) for k in ("https_proxy", "HTTPS_PROXY", "all_proxy",
                                       "ALL_PROXY")):
        return {}
    transport = _guarded_transport()
    if transport is None:
        raise ValueError("this httpx cannot pin an address")
    return {"transport": transport}


# ------------------------------------------------------------------- shared

def _post(url: str, headers: dict, body: str, timeout: float, who: str,
          guard: bool = False) -> dict:
    """POST and read JSON back.  -> {ok, data} or {ok False, error}.

    guard holds the connection to an address checked as it opens.
    """
    try:
        extra = _guard_kwargs(url) if guard else {}
    except ValueError as exc:
        return {"ok": False, "error": f"{who} was not sent: {exc}."}
    try:
        with httpx.Client(timeout=httpx.Timeout(timeout, connect=10.0),
                          follow_redirects=False, **extra) as client:
            response = client.post(url, headers=headers,
                                   content=body.encode("utf-8"))
    except httpx.TimeoutException:
        return {"ok": False, "error": f"{who} took too long to answer."}
    except httpx.HTTPError as exc:
        # "the custom service" mid sentence, "OpenAI" either way.
        named = "t" + who[1:] if who.startswith("The ") else who
        return {"ok": False,
                "error": f"Could not reach {named}: {type(exc).__name__}."}
    except ValueError as exc:
        # httpx refuses a header with a newline in it, among other things.
        return {"ok": False, "error": f"The request could not be built: {_short(str(exc))}"}

    if response.status_code != 200:
        detail = ""
        try:
            parsed = response.json()
            if isinstance(parsed, dict):
                err = parsed.get("error")
                detail = (err.get("message") if isinstance(err, dict) else err) \
                    or parsed.get("detail") or parsed.get("message") or ""
        except ValueError:
            detail = _cloudflare(response) or response.text
        message = f"{who} answered {response.status_code}"
        if detail:
            message += ": " + _short(str(detail))
        return {"ok": False, "error": message}

    try:
        return {"ok": True, "data": response.json()}
    except ValueError:
        return {"ok": False, "error": f"{who} answered, but not with JSON."}


# Cloudflare's own error codes for a request it refused before it reached the
# service.  The page around them is mostly script, which is no use to anyone.
_CLOUDFLARE_CODE = re.compile(r"error ?code(?:<[^>]*>|\W)*(\d{4})", re.I)
_CLOUDFLARE_MEANS = {
    "1006": "this server's IP address is banned there",
    "1007": "this server's IP address is banned there",
    "1008": "this server's IP address is banned there",
    "1009": "this server's country is blocked there",
    "1010": "the request's browser signature is blocked there",
    "1020": "a firewall rule there blocks this request",
}


def _cloudflare(response) -> str:
    """One sentence for a Cloudflare refusal.  -> "" when it is not one."""
    if "cloudflare" not in (response.headers.get("server") or "").lower():
        return ""
    match = _CLOUDFLARE_CODE.search(response.text or "")
    code = match.group(1) if match else ""
    means = _CLOUDFLARE_MEANS.get(code, "it never reached the service")
    ray = (response.headers.get("cf-ray") or "").strip()
    return (f"Cloudflare refused it{f' (error {code})' if code else ''}: "
            f"{means}. Ask whoever runs {urlparse(str(response.url)).hostname} "
            f"to allow this server's address."
            + (f" Ray ID {ray}." if ray else ""))


def _short(text: str, limit: int = 300) -> str:
    text = re.sub(r"<(script|style)\b.*?</\1\s*>", " ", text or "",
                  flags=re.I | re.S)
    text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", text)).strip()
    return text if len(text) <= limit else text[:limit] + "..."


def list_models(cfg: dict, provider: str) -> dict:
    """The models a provider offers this key.  -> {ok, models, error}

    Asked of whichever provider the page is showing, from the saved key, so
    the list follows the panel somebody is editing.  The custom service has no
    agreed way to ask, so it does not.
    """
    if provider == "anthropic":
        if not cfg.get("ai.anthropic_key"):
            return {"ok": False, "models": [],
                    "error": "Save a Claude API key first."}
        import anthropic
        try:
            client = _anthropic_client(cfg, 20)
            models = [{"id": m.id, "name": getattr(m, "display_name", "") or m.id}
                      for m in client.models.list(limit=100)]
        except anthropic.AuthenticationError:
            return {"ok": False, "models": [], "error": "Anthropic refused the API key."}
        except anthropic.APIError as exc:
            return {"ok": False, "models": [],
                    "error": "Could not list models: " + _short(str(exc), 200)}
        return {"ok": bool(models), "models": models,
                "error": "" if models else "Anthropic listed no models."}

    if provider == "openai":
        url, key = cfg.get("ai.openai_url") or "", cfg.get("ai.openai_key") or ""
        if not (url and key):
            return {"ok": False, "models": [],
                    "error": "Save the address and an API key first."}
        models_url = re.sub(r"/chat/completions/?$", "/models", url)
        if models_url == url:
            models_url = url.rstrip("/") + "/models"
        try:
            with httpx.Client(timeout=20, follow_redirects=False) as client:
                response = client.get(models_url, headers={
                    "Authorization": "Bearer " + key, "Accept": "application/json"})
        except httpx.HTTPError as exc:
            return {"ok": False, "models": [],
                    "error": f"Could not reach it: {type(exc).__name__}."}
        if response.status_code != 200:
            return {"ok": False, "models": [],
                    "error": f"Listing models answered {response.status_code}."}
        try:
            data = response.json()
        except ValueError:
            return {"ok": False, "models": [], "error": "The list was not JSON."}
        rows = data.get("data", []) if isinstance(data, dict) else data
        models, seen = [], set()
        for row in rows or []:
            ident = row.get("id") if isinstance(row, dict) else row
            if isinstance(ident, str) and ident and ident not in seen:
                seen.add(ident)
                models.append({"id": ident, "name": ident})
        models.sort(key=lambda m: m["id"].lower())
        return {"ok": bool(models), "models": models,
                "error": "" if models else "It listed no models."}

    return {"ok": False, "models": [],
            "error": "There is no standard way to ask a custom service for its models."}
