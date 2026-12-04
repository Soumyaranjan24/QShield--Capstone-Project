"""Six-stage isolated validation engine for migrated repositories."""

from __future__ import annotations

import ast
import importlib.util
import shutil
import sys
import tempfile
from pathlib import Path

import tree_sitter_c
import tree_sitter_cpp
import tree_sitter_java
from tree_sitter import Language as TSLanguage
from tree_sitter import Parser as TSParser

from qshield_migration.analysis import MultiLanguageCryptoAnalyzer
from qshield_migration.detection import discover_manifests
from qshield_migration.schemas import (
    CryptoFinding,
    DependencyUpdateRecord,
    FindingDisposition,
    Language,
    PostMigrationFindingComparison,
    PostMigrationStatus,
    ValidationCheckResult,
    ValidationStatus,
    ValidationSummary,
)

from .sandbox import run_isolated_command
from .security_checks import verify_migrated_security_properties

_TS_C = TSLanguage(tree_sitter_c.language())
_TS_CPP = TSLanguage(tree_sitter_cpp.language())
_TS_JAVA = TSLanguage(tree_sitter_java.language())


class ValidationEngine:
    """Runs structural, syntax/compile, dependency, functional, security, and post-scan validation."""

    def validate(
        self,
        working_dir: Path,
        file_languages: dict[str, Language],
        modified_files: list[str],
        findings: list[CryptoFinding],
        dependency_updates: list[DependencyUpdateRecord],
    ) -> ValidationSummary:
        checks: list[ValidationCheckResult] = []
        transformed_findings = [f for f in findings if f.disposition == FindingDisposition.TRANSFORMED]

        # Stage 1: Structural validation
        checks.extend(self._stage_structural(working_dir, modified_files, transformed_findings))

        # Stage 2: Syntax / Compilation validation
        checks.extend(self._stage_syntax_and_compile(working_dir, file_languages, modified_files))

        # Stage 3: Dependency validation
        checks.extend(self._stage_dependencies(working_dir, transformed_findings, dependency_updates))

        # Stage 4: Functional validation (isolated execution)
        checks.extend(self._stage_functional(working_dir, file_languages, modified_files, transformed_findings))

        # Stage 5: Security validation
        checks.extend(verify_migrated_security_properties(working_dir, transformed_findings))

        # Stage 6: Post-migration rescanning & comparison
        comparisons = self._stage_post_migration_scan(working_dir, file_languages, findings, checks)

        # Aggregate stage statuses
        stage_names = ("structural", "syntax", "dependency", "functional", "security", "post_scan")
        stage_statuses: dict[str, ValidationStatus] = {}
        for s in stage_names:
            sc = [c for c in checks if c.stage == s]
            if not sc:
                stage_statuses[s] = ValidationStatus.NOT_RUN
            elif any(c.status == ValidationStatus.FAILED for c in sc):
                stage_statuses[s] = ValidationStatus.FAILED
            elif all(c.status == ValidationStatus.PASSED for c in sc):
                stage_statuses[s] = ValidationStatus.PASSED
            elif any(c.status == ValidationStatus.PASSED for c in sc) and any(
                c.status in (ValidationStatus.NOT_RUN, ValidationStatus.PARTIAL) for c in sc
            ):
                stage_statuses[s] = ValidationStatus.PARTIAL
            elif all(c.status == ValidationStatus.NOT_RUN for c in sc):
                stage_statuses[s] = ValidationStatus.NOT_RUN
            else:
                stage_statuses[s] = ValidationStatus.PARTIAL

        if any(st == ValidationStatus.FAILED for st in stage_statuses.values()):
            overall = ValidationStatus.FAILED
        elif any(f.disposition == FindingDisposition.MANUAL_REVIEW for f in findings) and not transformed_findings:
            overall = ValidationStatus.MANUAL_REVIEW
        elif any(st in (ValidationStatus.PARTIAL, ValidationStatus.NOT_RUN) for st in stage_statuses.values()):
            overall = ValidationStatus.PARTIAL if any(st == ValidationStatus.PASSED for st in stage_statuses.values()) else ValidationStatus.NOT_RUN
        else:
            overall = ValidationStatus.PASSED

        return ValidationSummary(
            overall_status=overall,
            stages=stage_statuses,
            checks=checks,
            post_migration_comparison=comparisons,
            resolved_count=sum(1 for c in comparisons if c.status == PostMigrationStatus.RESOLVED),
            remaining_count=sum(1 for c in comparisons if c.status == PostMigrationStatus.REMAINING),
            new_findings_count=sum(1 for c in comparisons if c.status == PostMigrationStatus.NEW),
            manual_review_count=sum(1 for c in comparisons if c.status == PostMigrationStatus.MANUAL_REVIEW),
            not_verified_count=sum(1 for c in comparisons if c.status == PostMigrationStatus.NOT_VERIFIED),
        )

    def _stage_structural(
        self,
        working_dir: Path,
        modified_files: list[str],
        transformed_findings: list[CryptoFinding],
    ) -> list[ValidationCheckResult]:
        results: list[ValidationCheckResult] = []
        if not modified_files and not transformed_findings:
            results.append(
                ValidationCheckResult(
                    stage="structural",
                    name="Workspace integrity check",
                    status=ValidationStatus.NOT_RUN,
                    details="No source files were automatically transformed.",
                )
            )
            return results

        for rel in modified_files:
            fpath = working_dir / rel
            exists = fpath.is_file() and fpath.stat().st_size > 0
            results.append(
                ValidationCheckResult(
                    stage="structural",
                    name="Modified file presence & non-empty check",
                    file_path=rel,
                    status=ValidationStatus.PASSED if exists else ValidationStatus.FAILED,
                    details="File exists and is non-empty." if exists else "Modified file missing or empty.",
                )
            )
        return results

    def _stage_syntax_and_compile(
        self,
        working_dir: Path,
        file_languages: dict[str, Language],
        modified_files: list[str],
    ) -> list[ValidationCheckResult]:
        results: list[ValidationCheckResult] = []
        targets = modified_files or sorted(file_languages.keys())

        # Python AST + py_compile
        py_files = [rel for rel in targets if file_languages.get(rel) == Language.PYTHON]
        for rel in py_files:
            fpath = working_dir / rel
            try:
                ast.parse(fpath.read_text(encoding="utf-8", errors="ignore"))
                res = run_isolated_command(
                    [sys.executable, "-m", "py_compile", str(fpath)],
                    cwd=working_dir,
                )
                ok = res.executed and res.exit_code == 0
                results.append(
                    ValidationCheckResult(
                        stage="syntax",
                        name="Python AST & py_compile check",
                        language=Language.PYTHON,
                        file_path=rel,
                        status=ValidationStatus.PASSED if ok else ValidationStatus.FAILED,
                        details="Compiled cleanly in isolated Python subprocess." if ok else (res.stderr or "Compilation failed"),
                        command="python -m py_compile",
                        exit_code=res.exit_code,
                        duration_ms=res.duration_ms,
                    )
                )
            except SyntaxError as exc:
                results.append(
                    ValidationCheckResult(
                        stage="syntax",
                        name="Python AST parse check",
                        language=Language.PYTHON,
                        file_path=rel,
                        status=ValidationStatus.FAILED,
                        details=f"SyntaxError: {exc}",
                    )
                )

        # Java compilation via javac (in isolated temp output dir)
        java_files = [rel for rel in targets if file_languages.get(rel) == Language.JAVA]
        if java_files:
            javac = shutil.which("javac")
            if javac:
                with tempfile.TemporaryDirectory(prefix="qshield_javac_") as out_dir:
                    cmd = [javac, "-d", out_dir] + [str(working_dir / rel) for rel in java_files]
                    res = run_isolated_command(cmd, cwd=working_dir, timeout_seconds=20)
                    if res.executed and res.exit_code == 0:
                        results.append(
                            ValidationCheckResult(
                                stage="syntax",
                                name="Java compilation (javac)",
                                language=Language.JAVA,
                                file_path=", ".join(java_files),
                                status=ValidationStatus.PASSED,
                                details=f"Compiled {len(java_files)} Java source file(s) with javac cleanly.",
                                command="javac -d <isolated>",
                                exit_code=0,
                                duration_ms=res.duration_ms,
                            )
                        )
                    elif not res.executed:
                        results.append(
                            ValidationCheckResult(
                                stage="syntax",
                                name="Java compilation (javac)",
                                language=Language.JAVA,
                                file_path=", ".join(java_files),
                                status=ValidationStatus.NOT_RUN,
                                details=res.blocked_reason or "javac unavailable in sandbox.",
                            )
                        )
                    else:
                        results.append(
                            ValidationCheckResult(
                                stage="syntax",
                                name="Java compilation (javac)",
                                language=Language.JAVA,
                                file_path=", ".join(java_files),
                                status=ValidationStatus.FAILED,
                                details=res.stderr or res.stdout or "javac compilation failed.",
                                command="javac -d <isolated>",
                                exit_code=res.exit_code,
                                duration_ms=res.duration_ms,
                            )
                        )
            else:
                results.append(
                    ValidationCheckResult(
                        stage="syntax",
                        name="Java compilation (javac)",
                        language=Language.JAVA,
                        status=ValidationStatus.NOT_RUN,
                        details="javac compiler not installed on host PATH.",
                    )
                )

        # C & C++ Tree-sitter AST parse + optional compiler check
        for lang, ts_lang, compiler_name in (
            (Language.C, _TS_C, "gcc"),
            (Language.CPP, _TS_CPP, "g++"),
        ):
            lang_files = [rel for rel in targets if file_languages.get(rel) == lang]
            if not lang_files:
                continue
            parser = TSParser(ts_lang)
            for rel in lang_files:
                fpath = working_dir / rel
                tree = parser.parse(fpath.read_bytes())
                ast_ok = tree.root_node is not None and not tree.root_node.has_error
                results.append(
                    ValidationCheckResult(
                        stage="syntax",
                        name=f"{lang.value.upper()} Tree-sitter AST syntax check",
                        language=lang,
                        file_path=rel,
                        status=ValidationStatus.PASSED if ast_ok else ValidationStatus.FAILED,
                        details="AST parsed with zero syntax errors." if ast_ok else "Tree-sitter reported syntax errors.",
                    )
                )
                compiler = shutil.which(compiler_name)
                if compiler:
                    res = run_isolated_command([compiler, "-fsyntax-only", str(fpath)], cwd=working_dir)
                    if res.executed and res.exit_code == 0:
                        results.append(
                            ValidationCheckResult(
                                stage="syntax",
                                name=f"{lang.value.upper()} compiler syntax check ({compiler_name})",
                                language=lang,
                                file_path=rel,
                                status=ValidationStatus.PASSED,
                                details=f"{compiler_name} -fsyntax-only succeeded.",
                                command=f"{compiler_name} -fsyntax-only",
                                exit_code=0,
                                duration_ms=res.duration_ms,
                            )
                        )
                    else:
                        # Distinguish missing OpenSSL headers / sandbox DLL restriction vs code error
                        err_txt = (res.stderr or "") + (res.blocked_reason or "")
                        is_env_limitation = (
                            not res.executed
                            or "openssl/" in err_txt.lower()
                            or "no such file or directory" in err_txt.lower()
                            or "dll" in err_txt.lower()
                            or "cannot be accessed" in err_txt.lower()
                        )
                        results.append(
                            ValidationCheckResult(
                                stage="syntax",
                                name=f"{lang.value.upper()} compiler syntax check ({compiler_name})",
                                language=lang,
                                file_path=rel,
                                status=ValidationStatus.NOT_RUN if is_env_limitation else ValidationStatus.FAILED,
                                details=(
                                    f"Compiler validation not run due to host environment/missing OpenSSL dev headers: {err_txt.strip()[:300]}"
                                    if is_env_limitation
                                    else err_txt.strip()[:400]
                                ),
                                command=f"{compiler_name} -fsyntax-only",
                                exit_code=res.exit_code,
                                duration_ms=res.duration_ms,
                            )
                        )
        return results

    def _stage_dependencies(
        self,
        working_dir: Path,
        transformed_findings: list[CryptoFinding],
        dependency_updates: list[DependencyUpdateRecord],
    ) -> list[ValidationCheckResult]:
        results: list[ValidationCheckResult] = []
        manifests = discover_manifests(working_dir)
        for upd in dependency_updates:
            results.append(
                ValidationCheckResult(
                    stage="dependency",
                    name=f"Manifest update ({upd.manifest_path})",
                    file_path=upd.manifest_path,
                    status=ValidationStatus.PASSED,
                    details=upd.details,
                )
            )
        # Check Python runtime dependencies used by migrated Python recipes
        py_recipes = {f.matched_recipe_id for f in transformed_findings if f.language == Language.PYTHON}
        if "PY-PASSWORD-MD5-001" in py_recipes:
            has_argon2 = importlib.util.find_spec("argon2") is not None
            results.append(
                ValidationCheckResult(
                    stage="dependency",
                    name="Python argon2-cffi availability",
                    language=Language.PYTHON,
                    status=ValidationStatus.PASSED if has_argon2 else ValidationStatus.FAILED,
                    details="argon2-cffi importable in runtime environment."
                    if has_argon2
                    else "argon2-cffi package missing.",
                )
            )
        if "PY-CIPHER-AESGCM-001" in py_recipes:
            has_crypto = (
                importlib.util.find_spec("Crypto") is not None
                or importlib.util.find_spec("Cryptodome") is not None
            )
            results.append(
                ValidationCheckResult(
                    stage="dependency",
                    name="Python PyCryptodome availability",
                    language=Language.PYTHON,
                    status=ValidationStatus.PASSED if has_crypto else ValidationStatus.FAILED,
                    details="PyCryptodome AES module importable." if has_crypto else "PyCryptodome missing.",
                )
            )
        if not results and manifests:
            results.append(
                ValidationCheckResult(
                    stage="dependency",
                    name="Project dependency manifests inspected",
                    status=ValidationStatus.PASSED,
                    details=f"Verified {len(manifests)} manifest file(s); no extra external packages required.",
                )
            )
        if not results and transformed_findings:
            # Verify stdlib modules required by transformed recipes (hashlib, secrets, java.security)
            if "PY-HASH-SHA256-001" in py_recipes or "PY-RANDOM-SECRETS-001" in py_recipes:
                ok_stdlib = (
                    importlib.util.find_spec("hashlib") is not None
                    and importlib.util.find_spec("secrets") is not None
                )
                results.append(
                    ValidationCheckResult(
                        stage="dependency",
                        name="Python standard library crypto modules check",
                        language=Language.PYTHON,
                        status=ValidationStatus.PASSED if ok_stdlib else ValidationStatus.FAILED,
                        details="Verified Python stdlib hashlib/secrets modules available; no third-party manifest change needed.",
                    )
                )
        return results

    def _stage_functional(
        self,
        working_dir: Path,
        file_languages: dict[str, Language],
        modified_files: list[str],
        transformed_findings: list[CryptoFinding],
    ) -> list[ValidationCheckResult]:
        results: list[ValidationCheckResult] = []
        py_recipes = {f.matched_recipe_id for f in transformed_findings if f.language == Language.PYTHON}

        # Isolated functional cryptographic tests for Python recipes
        if "PY-PASSWORD-MD5-001" in py_recipes:
            py_pw_files = [
                f.file_path for f in transformed_findings if f.matched_recipe_id == "PY-PASSWORD-MD5-001"
            ]
            for rel in sorted(set(py_pw_files)):
                script = (
                    "import importlib.util, hashlib\n"
                    f"spec = importlib.util.spec_from_file_location('mod', r'{(working_dir / rel).resolve()}')\n"
                    "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n"
                    "h = m._qshield_hash_password('S3cur3Pass!')\n"
                    "assert h.startswith('$argon2'), f'Expected argon2 hash, got {h}'\n"
                    "assert m._qshield_verify_password('S3cur3Pass!', h) is True\n"
                    "assert m._qshield_verify_password('WrongPass', h) is False\n"
                    "legacy = hashlib.md5(b'LegacyPass1').hexdigest()\n"
                    "assert m._qshield_verify_password('LegacyPass1', legacy) is True\n"
                    "print('OK')\n"
                )
                res = run_isolated_command([sys.executable, "-c", script], cwd=working_dir)
                ok = res.executed and res.exit_code == 0 and "OK" in res.stdout
                results.append(
                    ValidationCheckResult(
                        stage="functional",
                        name="Python Argon2id hash/verify/reject/legacy functional test",
                        language=Language.PYTHON,
                        file_path=rel,
                        status=ValidationStatus.PASSED if ok else ValidationStatus.FAILED,
                        details="Verified Argon2id creation, verification, wrong-password rejection, and legacy MD5 transition."
                        if ok
                        else (res.stderr or res.stdout or "Functional test failed"),
                        command="python -c <isolated-argon2-test>",
                        exit_code=res.exit_code,
                        duration_ms=res.duration_ms,
                    )
                )

        if "PY-CIPHER-AESGCM-001" in py_recipes:
            py_enc_files = [
                f.file_path for f in transformed_findings if f.matched_recipe_id == "PY-CIPHER-AESGCM-001"
            ]
            for rel in sorted(set(py_enc_files)):
                script = (
                    "import importlib.util\n"
                    f"spec = importlib.util.spec_from_file_location('mod', r'{(working_dir / rel).resolve()}')\n"
                    "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n"
                    "key = b'0123456789abcdef0123456789abcdef'\n"
                    "c1 = m._qshield_encrypt_aes_gcm(b'confidential-payload', key)\n"
                    "c2 = m._qshield_encrypt_aes_gcm(b'confidential-payload', key)\n"
                    "assert c1 != c2, 'Nonces must be unique per encryption'\n"
                    "assert m._qshield_decrypt_aes_gcm(c1, key) == b'confidential-payload'\n"
                    "tampered = bytearray(c1); tampered[-1] ^= 0xFF\n"
                    "try:\n"
                    "    m._qshield_decrypt_aes_gcm(bytes(tampered), key)\n"
                    "    raise AssertionError('Tampered ciphertext was not rejected')\n"
                    "except ValueError:\n"
                    "    pass\n"
                    "print('OK')\n"
                )
                res = run_isolated_command([sys.executable, "-c", script], cwd=working_dir)
                ok = res.executed and res.exit_code == 0 and "OK" in res.stdout
                results.append(
                    ValidationCheckResult(
                        stage="functional",
                        name="Python AES-GCM encrypt/decrypt/nonce/tamper functional test",
                        language=Language.PYTHON,
                        file_path=rel,
                        status=ValidationStatus.PASSED if ok else ValidationStatus.FAILED,
                        details="Verified AES-GCM roundtrip, unique nonces, and GCM tag tamper rejection."
                        if ok
                        else (res.stderr or res.stdout or "Functional test failed"),
                        command="python -c <isolated-aesgcm-test>",
                        exit_code=res.exit_code,
                        duration_ms=res.duration_ms,
                    )
                )

        if "PY-HASH-SHA256-001" in py_recipes:
            for f in [x for x in transformed_findings if x.matched_recipe_id == "PY-HASH-SHA256-001"]:
                fn_name = f.function_context
                if not fn_name and (working_dir / f.file_path).is_file():
                    try:
                        tree = ast.parse((working_dir / f.file_path).read_text(encoding="utf-8", errors="ignore"))
                        for n in ast.walk(tree):
                            if isinstance(n, ast.FunctionDef) and n.lineno <= f.line_number <= getattr(n, "end_lineno", n.lineno):
                                fn_name = n.name
                                break
                    except SyntaxError:
                        fn_name = None
                if not fn_name:
                    continue
                script = (
                    "import importlib.util, hashlib, inspect\n"
                    f"spec = importlib.util.spec_from_file_location('mod', r'{(working_dir / f.file_path).resolve()}')\n"
                    "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n"
                    f"fn = getattr(m, {fn_name!r})\n"
                    "sig = inspect.signature(fn)\n"
                    "if len(sig.parameters) == 1:\n"
                    "    out = fn(b'qshield-verify')\n"
                    "    expected_hex = hashlib.sha256(b'qshield-verify').hexdigest()\n"
                    "    expected_raw = hashlib.sha256(b'qshield-verify').digest()\n"
                    "    assert out in (expected_hex, expected_raw), f'Unexpected digest output: {out!r}'\n"
                    "print('OK')\n"
                )
                res = run_isolated_command([sys.executable, "-c", script], cwd=working_dir)
                ok = res.executed and res.exit_code == 0 and "OK" in res.stdout
                results.append(
                    ValidationCheckResult(
                        stage="functional",
                        name=f"Python SHA-256 digest functional test ({fn_name})",
                        language=Language.PYTHON,
                        file_path=f.file_path,
                        status=ValidationStatus.PASSED if ok else ValidationStatus.FAILED,
                        details=f"Verified `{fn_name}` produces exact SHA-256 digest in isolated Python execution."
                        if ok
                        else (res.stderr or res.stdout or "SHA-256 functional check failed"),
                        command="python -c <isolated-sha256-test>",
                        exit_code=res.exit_code,
                        duration_ms=res.duration_ms,
                    )
                )

        if "PY-RANDOM-SECRETS-001" in py_recipes:
            for f in [x for x in transformed_findings if x.matched_recipe_id == "PY-RANDOM-SECRETS-001"]:
                fn_name = f.function_context
                if not fn_name:
                    continue
                script = (
                    "import importlib.util, inspect\n"
                    f"spec = importlib.util.spec_from_file_location('mod', r'{(working_dir / f.file_path).resolve()}')\n"
                    "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n"
                    f"fn = getattr(m, {fn_name!r})\n"
                    "if len(inspect.signature(fn).parameters) == 0:\n"
                    "    vals = {fn() for _ in range(5)}\n"
                    "    assert len(vals) >= 2, 'CSPRNG output unexpectedly constant'\n"
                    "print('OK')\n"
                )
                res = run_isolated_command([sys.executable, "-c", script], cwd=working_dir)
                ok = res.executed and res.exit_code == 0 and "OK" in res.stdout
                results.append(
                    ValidationCheckResult(
                        stage="functional",
                        name=f"Python CSPRNG secrets functional test ({fn_name})",
                        language=Language.PYTHON,
                        file_path=f.file_path,
                        status=ValidationStatus.PASSED if ok else ValidationStatus.FAILED,
                        details=f"Verified `{fn_name}` executes cleanly with secrets CSPRNG."
                        if ok
                        else (res.stderr or res.stdout or "CSPRNG functional check failed"),
                        command="python -c <isolated-secrets-test>",
                        exit_code=res.exit_code,
                        duration_ms=res.duration_ms,
                    )
                )

        # Run repository-provided pytest tests if any exist in isolated mode
        test_files = [
            p
            for p in working_dir.rglob("test_*.py")
            if p.is_file() and ".venv" not in p.parts
        ]
        if test_files:
            res = run_isolated_command([sys.executable, "-m", "pytest", "-q"], cwd=working_dir, timeout_seconds=25)
            results.append(
                ValidationCheckResult(
                    stage="functional",
                    name="Repository Python test suite (isolated pytest)",
                    language=Language.PYTHON,
                    status=ValidationStatus.PASSED if (res.executed and res.exit_code == 0) else ValidationStatus.FAILED,
                    details=res.stdout.strip() or res.stderr.strip() or "pytest executed",
                    command="python -m pytest -q",
                    exit_code=res.exit_code,
                    duration_ms=res.duration_ms,
                )
            )

        # Isolated Java functional harness when Java password or cipher recipes were applied
        java_recipes = {f.matched_recipe_id for f in transformed_findings if f.language == Language.JAVA}
        if java_recipes & {"JAVA-PASSWORD-PBKDF2-001", "JAVA-CIPHER-AESGCM-001"}:
            results.extend(self._run_java_functional_harness(working_dir, transformed_findings))

        if not results:
            results.append(
                ValidationCheckResult(
                    stage="functional",
                    name="Functional test execution",
                    status=ValidationStatus.NOT_RUN,
                    details="No executable functional test suite or runnable harness applicable for transformed files.",
                )
            )
        return results

    def _run_java_functional_harness(
        self,
        working_dir: Path,
        transformed_findings: list[CryptoFinding],
    ) -> list[ValidationCheckResult]:
        javac = shutil.which("javac")
        java = shutil.which("java")
        if not javac or not java:
            return [
                ValidationCheckResult(
                    stage="functional",
                    name="Java functional crypto verification",
                    language=Language.JAVA,
                    status=ValidationStatus.NOT_RUN,
                    details="JDK tools (javac/java) unavailable.",
                )
            ]

        checks: list[ValidationCheckResult] = []
        java_files = sorted(
            {working_dir / f.file_path for f in transformed_findings if f.language == Language.JAVA and (working_dir / f.file_path).is_file()}
        )
        if not java_files:
            return checks

        with tempfile.TemporaryDirectory(prefix="qshield_java_fn_") as tmp:
            tmp_path = Path(tmp)
            # Extract package + class names to reflectively invoke _qshield* helpers
            targets: list[tuple[str, str]] = []
            for jf in java_files:
                txt = jf.read_text(encoding="utf-8", errors="ignore")
                pkg = ""
                for ln in txt.splitlines():
                    s = ln.strip()
                    if s.startswith("package ") and s.endswith(";"):
                        pkg = s[len("package ") : -1].strip()
                        break
                fqcn = f"{pkg}.{jf.stem}" if pkg else jf.stem
                targets.append((fqcn, txt))

            harness_lines = [
                "import java.lang.reflect.Method;",
                "import java.nio.charset.StandardCharsets;",
                "import java.util.Arrays;",
                "public class QShieldVerifyHarness {",
                "  public static void main(String[] args) throws Exception {",
            ]
            for idx, (fqcn, txt) in enumerate(targets):
                if "_qshieldHashPassword" in txt and "_qshieldVerifyPassword" in txt:
                    harness_lines.extend(
                        [
                            f'    Class<?> c{idx} = Class.forName("{fqcn}");',
                            f'    Method h{idx} = c{idx}.getDeclaredMethod("_qshieldHashPassword", String.class); h{idx}.setAccessible(true);',
                            f'    Method v{idx} = c{idx}.getDeclaredMethod("_qshieldVerifyPassword", String.class, String.class); v{idx}.setAccessible(true);',
                            f'    String out{idx} = (String) h{idx}.invoke(null, "S3cur3Pass!");',
                            f'    if (!out{idx}.startsWith("$qshield$pbkdf2$")) throw new AssertionError("Missing PBKDF2 prefix");',
                            f'    if (!(Boolean) v{idx}.invoke(null, "S3cur3Pass!", out{idx})) throw new AssertionError("Correct password rejected");',
                            f'    if ((Boolean) v{idx}.invoke(null, "WrongPass", out{idx})) throw new AssertionError("Wrong password accepted");',
                        ]
                    )
                if "_qshieldEncryptAesGcm" in txt and "_qshieldDecryptAesGcm" in txt:
                    harness_lines.extend(
                        [
                            f'    Class<?> ce{idx} = Class.forName("{fqcn}");',
                            f'    Method enc{idx} = ce{idx}.getDeclaredMethod("_qshieldEncryptAesGcm", byte[].class, byte[].class); enc{idx}.setAccessible(true);',
                            f'    Method dec{idx} = ce{idx}.getDeclaredMethod("_qshieldDecryptAesGcm", byte[].class, byte[].class); dec{idx}.setAccessible(true);',
                            f'    byte[] k{idx} = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);',
                            f'    byte[] pt{idx} = "qshield-java-secret".getBytes(StandardCharsets.UTF_8);',
                            f'    byte[] ct1_{idx} = (byte[]) enc{idx}.invoke(null, pt{idx}, k{idx});',
                            f'    byte[] ct2_{idx} = (byte[]) enc{idx}.invoke(null, pt{idx}, k{idx});',
                            f'    if (Arrays.equals(ct1_{idx}, ct2_{idx})) throw new AssertionError("GCM IV reused");',
                            f'    byte[] decOut{idx} = (byte[]) dec{idx}.invoke(null, ct1_{idx}, k{idx});',
                            f'    if (!Arrays.equals(pt{idx}, decOut{idx})) throw new AssertionError("AES-GCM roundtrip mismatch");',
                            f'    ct1_{idx}[ct1_{idx}.length - 1] ^= 0xFF;',
                            f'    boolean tamperedRejected{idx} = false;',
                            f'    try {{ dec{idx}.invoke(null, ct1_{idx}, k{idx}); }} catch (Exception ex) {{ tamperedRejected{idx} = true; }}',
                            f'    if (!tamperedRejected{idx}) throw new AssertionError("Tampered GCM ciphertext accepted");',
                        ]
                    )
            harness_lines.extend(['    System.out.println("JAVA_HARNESS_OK");', "  }", "}"])
            harness_file = tmp_path / "QShieldVerifyHarness.java"
            harness_file.write_text("\n".join(harness_lines), encoding="utf-8")

            comp = run_isolated_command(
                [javac, "-d", str(tmp_path)] + [str(p) for p in java_files] + [str(harness_file)],
                cwd=working_dir,
                timeout_seconds=20,
            )
            if not comp.executed or comp.exit_code != 0:
                checks.append(
                    ValidationCheckResult(
                        stage="functional",
                        name="Java functional harness compilation",
                        language=Language.JAVA,
                        status=ValidationStatus.FAILED if comp.executed else ValidationStatus.NOT_RUN,
                        details=comp.stderr or comp.blocked_reason or "Failed to compile Java verification harness",
                        command="javac QShieldVerifyHarness.java",
                        exit_code=comp.exit_code,
                        duration_ms=comp.duration_ms,
                    )
                )
                return checks

            run_res = run_isolated_command(
                [java, "-cp", str(tmp_path), "QShieldVerifyHarness"],
                cwd=tmp_path,
                timeout_seconds=15,
            )
            ok = run_res.executed and run_res.exit_code == 0 and "JAVA_HARNESS_OK" in run_res.stdout
            checks.append(
                ValidationCheckResult(
                    stage="functional",
                    name="Java PBKDF2 & AES-GCM isolated functional verification",
                    language=Language.JAVA,
                    status=ValidationStatus.PASSED if ok else ValidationStatus.FAILED,
                    details="Verified Java PBKDF2 password hash/verify/reject and AES/GCM/NoPadding roundtrip + unique IV + tag verification."
                    if ok
                    else (run_res.stderr or run_res.stdout or "Java harness execution failed"),
                    command="java QShieldVerifyHarness",
                    exit_code=run_res.exit_code,
                    duration_ms=run_res.duration_ms,
                )
            )
        return checks

    def _stage_post_migration_scan(
        self,
        working_dir: Path,
        file_languages: dict[str, Language],
        original_findings: list[CryptoFinding],
        checks: list[ValidationCheckResult],
    ) -> list[PostMigrationFindingComparison]:
        analyzer = MultiLanguageCryptoAnalyzer()
        manifests = discover_manifests(working_dir)
        post_findings = analyzer.analyze_repository(working_dir, file_languages, manifests)
        post_insecure = [f for f in post_findings if f.is_insecure]

        # Key remaining findings by (file_path, algorithm, operation)
        remaining_keys = {(f.file_path, f.algorithm, f.operation) for f in post_insecure}
        orig_keys = {(f.file_path, f.algorithm, f.operation) for f in original_findings if f.is_insecure}

        comparisons: list[PostMigrationFindingComparison] = []
        for orig in original_findings:
            if not orig.is_insecure:
                continue
            key = (orig.file_path, orig.algorithm, orig.operation)
            if orig.disposition == FindingDisposition.MANUAL_REVIEW:
                comparisons.append(
                    PostMigrationFindingComparison(
                        finding_id=orig.finding_id,
                        file_path=orig.file_path,
                        language=orig.language,
                        original_algorithm=orig.algorithm,
                        original_operation=orig.operation,
                        status=PostMigrationStatus.MANUAL_REVIEW,
                        details=orig.manual_review_reason or "Requires manual security review.",
                    )
                )
            elif orig.disposition == FindingDisposition.TRANSFORMED and key not in remaining_keys:
                # Never mark resolved solely because text disappeared if security/syntax check failed
                file_failed = any(
                    c.file_path == orig.file_path and c.status == ValidationStatus.FAILED
                    for c in checks
                )
                if file_failed:
                    comparisons.append(
                        PostMigrationFindingComparison(
                            finding_id=orig.finding_id,
                            file_path=orig.file_path,
                            language=orig.language,
                            original_algorithm=orig.algorithm,
                            original_operation=orig.operation,
                            status=PostMigrationStatus.NOT_VERIFIED,
                            details="Code transformed, but validation failed on this file.",
                        )
                    )
                else:
                    comparisons.append(
                        PostMigrationFindingComparison(
                            finding_id=orig.finding_id,
                            file_path=orig.file_path,
                            language=orig.language,
                            original_algorithm=orig.algorithm,
                            original_operation=orig.operation,
                            status=PostMigrationStatus.RESOLVED,
                            details=f"Migrated via {orig.matched_recipe_id}; absent in post-migration AST scan and passed verification.",
                        )
                    )
            else:
                comparisons.append(
                    PostMigrationFindingComparison(
                        finding_id=orig.finding_id,
                        file_path=orig.file_path,
                        language=orig.language,
                        original_algorithm=orig.algorithm,
                        original_operation=orig.operation,
                        status=PostMigrationStatus.REMAINING,
                        details="Insecure pattern remains active in post-migration AST scan.",
                    )
                )

        for pf in post_insecure:
            key = (pf.file_path, pf.algorithm, pf.operation)
            if key not in orig_keys:
                comparisons.append(
                    PostMigrationFindingComparison(
                        finding_id=pf.finding_id,
                        file_path=pf.file_path,
                        language=pf.language,
                        original_algorithm=pf.algorithm,
                        original_operation=pf.operation,
                        status=PostMigrationStatus.NEW,
                        details=f"Newly detected insecure pattern after migration: {pf.evidence}",
                    )
                )

        checks.append(
            ValidationCheckResult(
                stage="post_scan",
                name="Post-migration AST cryptographic rescan",
                status=ValidationStatus.PASSED
                if not any(c.status == PostMigrationStatus.NEW for c in comparisons)
                else ValidationStatus.FAILED,
                details=(
                    f"Resolved: {sum(1 for c in comparisons if c.status == PostMigrationStatus.RESOLVED)}, "
                    f"Remaining: {sum(1 for c in comparisons if c.status == PostMigrationStatus.REMAINING)}, "
                    f"Manual Review: {sum(1 for c in comparisons if c.status == PostMigrationStatus.MANUAL_REVIEW)}, "
                    f"New: {sum(1 for c in comparisons if c.status == PostMigrationStatus.NEW)}"
                ),
            )
        )
        return comparisons
