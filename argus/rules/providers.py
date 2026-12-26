"""Provider adapters for the two LLM features, built on the standard library only.

:mod:`argus.rules.generate` sends the operator's own prompt plus the rule schema.
``argus review`` sends scanned components, redacted by :mod:`argus.review.payload`.
``argus scan`` never imports this module.

Argus is a security tool, so its dependency surface is part of its threat model.
Adding the official SDKs for four providers would pull a large transitive tree in
for what is, per provider, a single JSON POST. ``urllib.request`` covers it.

Two shapes are needed, not four:

* **OpenAI-compatible** — OpenAI, Moonshot (Kimi), DeepSeek and OpenRouter all
  expose ``POST /chat/completions`` with the same body and a bearer token.
  OpenRouter is a router rather than a model host: its model ids are
  vendor-prefixed slugs (``anthropic/claude-sonnet-4``), not the bare names the
  other three take, and its catalogue changes without notice, so pass ``--model``
  rather than relying on the default outliving this release.
* **Anthropic** — ``POST /v1/messages``, with ``x-api-key`` and a version header,
  and ``system`` as a top-level field rather than a message role.

API keys are read from environment variables only. They are never accepted from
``argus.yaml``, because that is a file Argus itself scans and reports on.
"""

from __future__ import annotations

import http.client
import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass, field

USER_AGENT = "argus-auditor/1.0 (+https://github.com/vivashu27/Argus)"


class LLMError(RuntimeError):
    """A provider call failed. Never fatal — the scan continues without review."""


@dataclass(frozen=True)
class LLMResponse:
    text: str
    model: str
    provider: str
    prompt_tokens: int | None = None
    completion_tokens: int | None = None


@dataclass(frozen=True)
class ProviderSpec:
    name: str
    endpoint: str
    default_model: str
    key_env: str
    style: str  # "openai" | "anthropic"
    #: Data-residency note surfaced to the operator before a prompt is sent.
    jurisdiction: str = ""


#: Every provider the operator can select. ``jurisdiction`` is shown in the consent
#: line, because "which country processes my agent configuration" is a real
#: compliance question and silence on it would be a disservice.
SPECS: dict[str, ProviderSpec] = {
    "openai": ProviderSpec(
        name="openai",
        endpoint="https://api.openai.com/v1/chat/completions",
        default_model="gpt-4o-mini",
        key_env="OPENAI_API_KEY",
        style="openai",
        jurisdiction="United States",
    ),
    "anthropic": ProviderSpec(
        name="anthropic",
        endpoint="https://api.anthropic.com/v1/messages",
        default_model="claude-sonnet-4-5",
        key_env="ANTHROPIC_API_KEY",
        style="anthropic",
        jurisdiction="United States",
    ),
    "moonshot": ProviderSpec(
        name="moonshot",
        endpoint="https://api.moonshot.cn/v1/chat/completions",
        default_model="moonshot-v1-32k",
        key_env="MOONSHOT_API_KEY",
        style="openai",
        jurisdiction="China (PRC)",
    ),
    "deepseek": ProviderSpec(
        name="deepseek",
        endpoint="https://api.deepseek.com/chat/completions",
        default_model="deepseek-chat",
        key_env="DEEPSEEK_API_KEY",
        style="openai",
        jurisdiction="China (PRC)",
    ),
    "openrouter": ProviderSpec(
        name="openrouter",
        endpoint="https://openrouter.ai/api/v1/chat/completions",
        default_model="anthropic/claude-sonnet-4",
        key_env="OPENROUTER_API_KEY",
        style="openai",
        # OpenRouter forwards to whichever upstream serves the chosen model, so no
        # single country is true here. The consent line is where the operator
        # decides whether to allow the transfer; naming a jurisdiction Argus cannot
        # vouch for would be worse than admitting it does not know.
        jurisdiction=(
            "varies — OpenRouter forwards to an upstream provider whose location "
            "depends on the model"
        ),
    ),
}


@dataclass
class Provider:
    spec: ProviderSpec
    api_key: str
    model: str
    timeout: int = 60
    max_output_tokens: int = 2000
    #: Cleared after a model rejects temperature=0, so later calls skip the retry.
    send_temperature: bool = True
    #: Injected in tests so the suite never touches the network.
    transport: object | None = field(default=None, repr=False)

    @property
    def name(self) -> str:
        return self.spec.name

    def _body(self, system: str, user: str) -> dict:
        if self.spec.style == "anthropic":
            return {
                "model": self.model,
                "max_tokens": self.max_output_tokens,
                "system": system,
                "messages": [{"role": "user", "content": user}],
            }
        body: dict = {
            "model": self.model,
            "max_tokens": self.max_output_tokens,
            "temperature": 0,  # a security verdict should not vary run to run
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        if self.name == "openai":
            # OpenAI deprecated max_tokens and newer models reject it; the
            # OpenAI-compatible providers do not all accept the replacement.
            body["max_completion_tokens"] = body.pop("max_tokens")
        if not self.send_temperature:
            del body["temperature"]
        return body

    def _headers(self) -> dict[str, str]:
        common = {"content-type": "application/json", "user-agent": USER_AGENT}
        if self.spec.style == "anthropic":
            return {**common, "x-api-key": self.api_key, "anthropic-version": "2023-06-01"}
        return {**common, "authorization": f"Bearer {self.api_key}"}

    def _parse(self, payload: dict) -> LLMResponse:
        try:
            if self.spec.style == "anthropic":
                blocks = payload.get("content") or []
                text = "".join(b.get("text", "") for b in blocks if isinstance(b, dict))
                usage = payload.get("usage") or {}
                return LLMResponse(
                    text=text,
                    model=str(payload.get("model") or self.model),
                    provider=self.name,
                    prompt_tokens=usage.get("input_tokens"),
                    completion_tokens=usage.get("output_tokens"),
                )
            choices = payload.get("choices") or []
            if not choices:
                raise LLMError(f"{self.name}: response contained no choices")
            text = (choices[0].get("message") or {}).get("content") or ""
            usage = payload.get("usage") or {}
            return LLMResponse(
                text=text,
                model=str(payload.get("model") or self.model),
                provider=self.name,
                prompt_tokens=usage.get("prompt_tokens"),
                completion_tokens=usage.get("completion_tokens"),
            )
        except LLMError:
            raise
        except Exception as exc:
            raise LLMError(f"{self.name}: could not parse response: {exc}") from exc

    def complete(self, system: str, user: str) -> LLMResponse:
        """Issue one completion. Raises :class:`LLMError` on any failure."""
        # Read before sending: reviews share a provider across threads, so by the time
        # this request fails another may already have cleared the flag.
        sent_temperature = self.send_temperature
        try:
            return self._send(system, user)
        except LLMError as exc:
            message = str(exc).lower()
            if not (sent_temperature and "temperature" in message
                    and "unsupported" in message):
                raise
        # Reasoning models (OpenAI o-series, gpt-5) accept only their default
        # temperature; names change too often to list them, so ask once and adapt.
        self.send_temperature = False
        return self._send(system, user)

    def _send(self, system: str, user: str) -> LLMResponse:
        raw = json.dumps(self._body(system, user)).encode("utf-8")

        if self.transport is not None:  # test seam
            return self._parse(self.transport(self.spec, raw))  # type: ignore[operator]

        request = urllib.request.Request(  # noqa: S310 — fixed https endpoints from SPECS
            self.spec.endpoint, data=raw, headers=self._headers(), method="POST"
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:  # noqa: S310
                payload = json.loads(response.read().decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:300]
            raise LLMError(f"{self.name}: HTTP {exc.code} — {detail}") from exc
        except urllib.error.URLError as exc:
            raise LLMError(f"{self.name}: network error — {exc.reason}") from exc
        except json.JSONDecodeError as exc:
            raise LLMError(f"{self.name}: response was not valid JSON") from exc
        except TimeoutError as exc:
            raise LLMError(f"{self.name}: timed out after {self.timeout}s") from exc
        except (OSError, http.client.HTTPException) as exc:
            # urllib wraps failures from sending the request, but not one that happens
            # while reading the response: a connection dropped mid-reply surfaces as
            # http.client.RemoteDisconnected and escapes every handler above it. Left
            # uncaught it reaches the user as a traceback rather than an error.
            raise LLMError(
                f"{self.name}: connection failed — {type(exc).__name__}: {exc}. "
                "This is usually transient; try again."
            ) from exc
        return self._parse(payload)


def build_provider(
    name: str,
    *,
    model: str | None = None,
    timeout: int = 60,
    api_key: str | None = None,
    transport: object | None = None,
) -> Provider:
    """Resolve a provider by name, reading its key from the environment."""
    key = name.strip().lower()
    if key not in SPECS:
        raise LLMError(
            f"unknown provider '{name}'. Choose from: {', '.join(sorted(SPECS))}"
        )
    spec = SPECS[key]

    resolved = api_key or os.environ.get(spec.key_env, "")
    if not resolved and transport is None:
        raise LLMError(
            f"{spec.key_env} is not set. Export it to use --provider {key}; "
            "Argus never reads API keys from argus.yaml."
        )

    return Provider(
        spec=spec,
        api_key=resolved,
        model=model or spec.default_model,
        timeout=timeout,
        transport=transport,
    )


def consent_line(provider: Provider) -> str:
    """One-line disclosure printed before a prompt is sent."""
    return (
        f"Sending your prompt to {provider.name} ({provider.model}), processed in "
        f"{provider.spec.jurisdiction}. No scanned configuration is transmitted."
    )
