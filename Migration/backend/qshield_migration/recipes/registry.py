"""Versioned Migration Recipe Registry and automatic finding-to-recipe matcher."""

from __future__ import annotations

from pathlib import Path

import yaml

from qshield_migration.schemas import (
    CryptoFinding,
    CryptoOperation,
    Language,
    RecipeSpec,
    RecipeStatus,
)

DEFAULT_CATALOG_PATH = Path(__file__).parent / "catalog" / "recipes.yaml"


class RecipeRegistry:
    """Loads, validates, queries, and matches versioned cryptographic migration recipes."""

    def __init__(self, catalog_path: Path = DEFAULT_CATALOG_PATH) -> None:
        self.catalog_path = Path(catalog_path)
        self._recipes: dict[str, RecipeSpec] = {}
        self.reload()

    def reload(self) -> None:
        data = yaml.safe_load(self.catalog_path.read_text(encoding="utf-8")) or {}
        self._recipes.clear()
        for raw in data.get("recipes", []):
            spec = RecipeSpec.model_validate(raw)
            self._recipes[spec.recipe_id] = spec

    def list_recipes(
        self,
        language: Language | None = None,
        status: RecipeStatus | None = None,
    ) -> list[RecipeSpec]:
        items = list(self._recipes.values())
        if language is not None:
            items = [r for r in items if r.language == language]
        if status is not None:
            items = [r for r in items if r.status == status]
        return items

    def get(self, recipe_id: str) -> RecipeSpec | None:
        return self._recipes.get(recipe_id)

    def match_finding(self, finding: CryptoFinding) -> tuple[RecipeSpec | None, str | None]:
        """Automatically select the best READY recipe for a finding or return a manual-review reason."""
        if not finding.is_insecure:
            return None, None

        if finding.operation == CryptoOperation.KEY_MANAGEMENT or finding.algorithm == "HARDCODED_KEY":
            return None, (
                "Hardcoded cryptographic key/secret detected. Automatic key replacement is prohibited "
                "because production secrets, deployment config, and existing encrypted data depend on it. "
                "Provision via environment variable or secret manager (Vault/KMS) and plan key rotation."
            )

        if finding.operation == CryptoOperation.UNKNOWN:
            return None, (
                f"Cryptographic purpose for {finding.algorithm} ({finding.api}) could not be determined "
                "unambiguously from AST context. Manual review is required to avoid breaking compatibility "
                "or choosing the wrong replacement (e.g., password hashing vs integrity checksum)."
            )

        if finding.operation == CryptoOperation.TLS_CONFIGURATION:
            return None, (
                f"TLS/protocol configuration issue ({finding.algorithm}) depends on peer/client compatibility "
                "and requires manual verification."
            )

        alg = finding.algorithm.upper()
        op = finding.operation
        lang = finding.language

        # Language + Operation + Algorithm deterministic matching
        if lang == Language.PYTHON:
            if op in (CryptoOperation.PASSWORD_HASHING, CryptoOperation.PASSWORD_VERIFICATION) and alg in ("MD5", "SHA-1"):
                return self._ready("PY-PASSWORD-MD5-001")
            if op == CryptoOperation.GENERAL_HASHING and alg in ("MD5", "SHA-1"):
                return self._ready("PY-HASH-SHA256-001")
            if op in (CryptoOperation.DATA_ENCRYPTION, CryptoOperation.DATA_DECRYPTION) and any(
                k in alg for k in ("DES", "3DES", "ECB")
            ):
                return self._ready("PY-CIPHER-AESGCM-001")
            if op == CryptoOperation.RANDOM_GENERATION and "RANDOM" in alg:
                return self._ready("PY-RANDOM-SECRETS-001")

        elif lang == Language.JAVA:
            if op in (CryptoOperation.PASSWORD_HASHING, CryptoOperation.PASSWORD_VERIFICATION) and alg in ("MD5", "SHA-1"):
                return self._ready("JAVA-PASSWORD-PBKDF2-001")
            if op == CryptoOperation.GENERAL_HASHING and alg in ("MD5", "SHA-1"):
                return self._ready("JAVA-HASH-SHA256-001")
            if op in (CryptoOperation.DATA_ENCRYPTION, CryptoOperation.DATA_DECRYPTION) and any(
                k in alg for k in ("DES", "3DES", "ECB")
            ):
                return self._ready("JAVA-CIPHER-AESGCM-001")
            if op == CryptoOperation.RANDOM_GENERATION and "RANDOM" in alg:
                return self._ready("JAVA-RANDOM-SECURE-001")
            if op in (CryptoOperation.DIGITAL_SIGNATURE, CryptoOperation.SIGNATURE_VERIFICATION) and (
                "SHA1" in alg or "MD5" in alg
            ):
                return self._ready("JAVA-SIGN-SHA256-001")

        elif lang == Language.C:
            if op in (CryptoOperation.PASSWORD_HASHING, CryptoOperation.PASSWORD_VERIFICATION) and alg in ("MD5", "SHA-1"):
                return self._ready("C-PASSWORD-PBKDF2-001")
            if op == CryptoOperation.GENERAL_HASHING and alg in ("MD5", "SHA-1"):
                return self._ready("C-HASH-EVP-SHA256-001")
            if op in (CryptoOperation.DATA_ENCRYPTION, CryptoOperation.DATA_DECRYPTION) and any(
                k in alg for k in ("DES", "3DES", "ECB")
            ):
                return self._ready("C-CIPHER-AESGCM-001")
            if op == CryptoOperation.RANDOM_GENERATION and "RAND" in alg:
                return self._ready("C-RANDOM-OPENSSL-001")

        elif lang == Language.CPP:
            if op in (CryptoOperation.PASSWORD_HASHING, CryptoOperation.PASSWORD_VERIFICATION) and alg in ("MD5", "SHA-1"):
                return self._ready("CPP-PASSWORD-PBKDF2-001")
            if op == CryptoOperation.GENERAL_HASHING and alg in ("MD5", "SHA-1"):
                return self._ready("CPP-HASH-EVP-SHA256-001")
            if op in (CryptoOperation.DATA_ENCRYPTION, CryptoOperation.DATA_DECRYPTION) and any(
                k in alg for k in ("DES", "3DES", "ECB")
            ):
                return self._ready("CPP-CIPHER-AESGCM-001")
            if op == CryptoOperation.RANDOM_GENERATION and "RAND" in alg:
                return self._ready("CPP-RANDOM-OPENSSL-001")

        return None, (
            f"No production-ready migration recipe matches ({lang.value}, {op.value}, {finding.algorithm}, {finding.api}). "
            "Isolated for manual review."
        )

    def _ready(self, recipe_id: str) -> tuple[RecipeSpec | None, str | None]:
        spec = self._recipes.get(recipe_id)
        if spec is None or spec.status != RecipeStatus.READY:
            return None, f"Recipe {recipe_id} is not in READY state."
        return spec, None
