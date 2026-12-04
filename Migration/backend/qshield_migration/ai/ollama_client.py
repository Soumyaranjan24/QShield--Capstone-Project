"""Optional local Ollama AI assistant for context explanation and manual-review guidance."""

from __future__ import annotations

import json
import urllib.error
import urllib.request

from qshield_migration.schemas import CryptoFinding


class LocalOllamaAssistant:
    """Strictly optional, non-authoritative local Ollama helper.

    Never executes or overrides deterministic migration recipes. Requires explicit
    opt-in (`enabled=True` and `disclosure_accepted=True`) before sending code snippets
    to the local Ollama endpoint.
    """

    def __init__(self, base_url: str = "http://localhost:11434", model: str = "llama3.2") -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model

    def explain_manual_review(
        self,
        finding: CryptoFinding,
        *,
        enabled: bool,
        disclosure_accepted: bool,
    ) -> str | None:
        if not enabled or not disclosure_accepted:
            return None

        prompt = (
            "You are a cryptography migration advisor. Explain briefly (max 3 sentences) why the following "
            "cryptographic finding requires manual review and suggest a safe remediation direction. "
            "Do NOT claim the code was automatically modified.\n\n"
            f"Language: {finding.language.value}\n"
            f"Algorithm: {finding.algorithm}\n"
            f"Operation: {finding.operation.value}\n"
            f"API: {finding.api}\n"
            f"Evidence: {finding.evidence}\n"
        )
        payload = json.dumps({"model": self.model, "prompt": prompt, "stream": False}).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/api/generate",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=4) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return (data.get("response") or "").strip() or None
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
            return None
