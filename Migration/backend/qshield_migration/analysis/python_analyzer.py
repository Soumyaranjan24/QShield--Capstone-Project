"""Python AST-based cryptographic context analyzer."""

from __future__ import annotations

import ast
import hashlib
import re
from pathlib import Path

from qshield_migration.detection import ManifestInfo
from qshield_migration.schemas import CryptoFinding, CryptoOperation, Language

from .base import CryptoAnalyzer
from .context_classifier import (
    classify_cipher_operation,
    classify_hash_operation,
    classify_random_operation,
    is_hardcoded_key_var,
)


def _make_finding_id(rel_path: str, line: int, api: str) -> str:
    raw = f"python:{rel_path}:{line}:{api}".encode("utf-8")
    return "FND-" + hashlib.sha1(raw).hexdigest()[:12].upper()


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    if isinstance(node, ast.Call):
        return _dotted_name(node.func)
    return ""


class _PythonCryptoVisitor(ast.NodeVisitor):
    def __init__(
        self,
        rel_path: str,
        source: str,
        lines: list[str],
        lib_versions: dict[str, str | None],
    ) -> None:
        self.rel_path = rel_path
        self.source = source
        self.lines = lines
        self.lib_versions = lib_versions
        self.imports: list[str] = []
        self.aliases: dict[str, str] = {}
        self.class_stack: list[str] = []
        self.func_stack: list[str] = []
        self.assigned_literals: dict[str, ast.AST] = {}
        self.findings: list[CryptoFinding] = []

    def _snippet(self, start_line: int, end_line: int | None = None) -> str:
        s = max(0, start_line - 2)
        e = min(len(self.lines), (end_line or start_line) + 2)
        return "\n".join(self.lines[s:e])

    def _resolve_symbol(self, dotted: str) -> str:
        if not dotted:
            return ""
        parts = dotted.split(".")
        head = parts[0]
        if head in self.aliases:
            resolved_head = self.aliases[head]
            return ".".join([resolved_head] + parts[1:])
        return dotted

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self.imports.append(alias.name)
            as_name = alias.asname or alias.name.split(".")[0]
            self.aliases[as_name] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for alias in node.names:
            full = f"{mod}.{alias.name}" if mod else alias.name
            self.imports.append(full)
            as_name = alias.asname or alias.name
            self.aliases[as_name] = full
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.class_stack.append(node.name)
        self.generic_visit(node)
        self.class_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.func_stack.append(node.name)
        self.generic_visit(node)
        self.func_stack.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.func_stack.append(node.name)
        self.generic_visit(node)
        self.func_stack.pop()

    def visit_Assign(self, node: ast.Assign) -> None:
        target_names = [t.id for t in node.targets if isinstance(t, ast.Name)]
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, (str, bytes)):
            for tname in target_names:
                self.assigned_literals[tname] = node.value
                if is_hardcoded_key_var(tname) and len(node.value.value) >= 4:
                    self._add_hardcoded_key_finding(node.lineno, node.col_offset, tname)
        self._inspect_expr_with_targets(node.value, " ".join(target_names))
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        tname = node.target.id if isinstance(node.target, ast.Name) else ""
        if node.value is not None:
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, (str, bytes)):
                if tname:
                    self.assigned_literals[tname] = node.value
                    if is_hardcoded_key_var(tname) and len(node.value.value) >= 4:
                        self._add_hardcoded_key_finding(node.lineno, node.col_offset, tname)
            self._inspect_expr_with_targets(node.value, tname)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        self._inspect_call(node, target_names="")
        self.generic_visit(node)

    def _add_hardcoded_key_finding(self, line: int, col: int, var_name: str) -> None:
        self.findings.append(
            CryptoFinding(
                finding_id=_make_finding_id(self.rel_path, line, f"hardcoded:{var_name}"),
                file_path=self.rel_path,
                language=Language.PYTHON,
                algorithm="HARDCODED_KEY",
                library="python-source",
                api=var_name,
                line_number=line,
                column_number=col,
                operation=CryptoOperation.KEY_MANAGEMENT,
                evidence=f"Literal cryptographic key/secret assigned to `{var_name}`.",
                confidence=0.88,
                imports=list(dict.fromkeys(self.imports)),
                function_context=self.func_stack[-1] if self.func_stack else None,
                class_context=self.class_stack[-1] if self.class_stack else None,
                parameters={"variable": var_name, "snippet": self._snippet(line)},
                category="hardcoded_keys",
            )
        )

    def _inspect_expr_with_targets(self, expr: ast.AST, target_names: str) -> None:
        if isinstance(expr, ast.Call):
            self._inspect_call(expr, target_names=target_names, from_assign=True)

    def _inspect_call(self, node: ast.Call, target_names: str = "", from_assign: bool = False) -> None:
        raw_name = _dotted_name(node.func)
        resolved = self._resolve_symbol(raw_name)
        if not resolved:
            return

        # Deduplicate when visited from both Assign and Call
        if not from_assign:
            # Check if already captured at exact same line/col/api
            fid = _make_finding_id(self.rel_path, node.lineno, resolved)
            if any(f.finding_id == fid for f in self.findings):
                return

        fn_ctx = self.func_stack[-1] if self.func_stack else None
        cls_ctx = self.class_stack[-1] if self.class_stack else None
        snippet = self._snippet(node.lineno, getattr(node, "end_lineno", node.lineno))

        # 1. hashlib weak hashes (md5, sha1)
        hash_algo: str | None = None
        if resolved in ("hashlib.md5", "hashlib.sha1"):
            hash_algo = "MD5" if resolved.endswith("md5") else "SHA-1"
        elif resolved == "hashlib.new" and node.args:
            first = node.args[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                alg = first.value.lower()
                if alg in ("md5", "sha1", "sha-1"):
                    hash_algo = "MD5" if alg == "md5" else "SHA-1"

        if hash_algo:
            op, conf, reason = classify_hash_operation(
                function_name=fn_ctx,
                class_name=cls_ctx,
                target_names=target_names,
                surrounding_code=snippet,
            )
            is_insecure = op != CryptoOperation.NON_SECURITY_CHECKSUM
            self.findings.append(
                CryptoFinding(
                    finding_id=_make_finding_id(self.rel_path, node.lineno, resolved),
                    file_path=self.rel_path,
                    language=Language.PYTHON,
                    algorithm=hash_algo,
                    library="hashlib",
                    library_version=self.lib_versions.get("hashlib"),
                    api=resolved,
                    line_number=node.lineno,
                    column_number=node.col_offset,
                    end_line=getattr(node, "end_lineno", node.lineno),
                    operation=op,
                    evidence=f"{reason} (call: {raw_name})",
                    confidence=conf,
                    imports=list(dict.fromkeys(self.imports)),
                    function_context=fn_ctx,
                    class_context=cls_ctx,
                    parameters={"raw_call": raw_name, "snippet": snippet},
                    is_insecure=is_insecure,
                    category="weak_password_storage"
                    if op in (CryptoOperation.PASSWORD_HASHING, CryptoOperation.PASSWORD_VERIFICATION)
                    else "weak_hashing",
                )
            )
            return

        # 2. PyCryptodome / PyCrypto weak encryption or ECB mode
        if re.match(r"^(?:Crypto|Cryptodome)\.Cipher\.(DES|DES3|AES)\.new$", resolved):
            cipher_name = resolved.split(".")[-2]
            mode_arg = ""
            if len(node.args) >= 2:
                mode_arg = self._resolve_symbol(_dotted_name(node.args[1]))
            for kw in node.keywords:
                if kw.arg == "mode":
                    mode_arg = self._resolve_symbol(_dotted_name(kw.value))
            is_ecb = "MODE_ECB" in mode_arg
            is_weak_algo = cipher_name in ("DES", "DES3")
            if is_weak_algo or is_ecb:
                lib_pkg = "pycryptodome" if resolved.startswith("Cryptodome") else "pycryptodome"
                algo_label = f"{cipher_name}-ECB" if is_ecb else cipher_name
                if cipher_name == "DES3":
                    algo_label = "3DES-ECB" if is_ecb else "3DES"
                op = classify_cipher_operation(function_name=fn_ctx, surrounding_code=snippet)
                # Detect hardcoded literal key argument
                hardcoded_key = False
                if node.args:
                    k = node.args[0]
                    if isinstance(k, ast.Constant) and isinstance(k.value, (bytes, str)):
                        hardcoded_key = True
                    elif isinstance(k, ast.Name) and k.id in self.assigned_literals:
                        hardcoded_key = True
                self.findings.append(
                    CryptoFinding(
                        finding_id=_make_finding_id(self.rel_path, node.lineno, resolved),
                        file_path=self.rel_path,
                        language=Language.PYTHON,
                        algorithm=algo_label,
                        library=resolved.split(".")[0] + ".Cipher",
                        library_version=self.lib_versions.get(lib_pkg) or self.lib_versions.get("pycrypto"),
                        api=resolved,
                        line_number=node.lineno,
                        column_number=node.col_offset,
                        end_line=getattr(node, "end_lineno", node.lineno),
                        operation=op,
                        evidence=f"Detected {algo_label} via {resolved} in {fn_ctx or 'module scope'}.",
                        confidence=0.93,
                        imports=list(dict.fromkeys(self.imports)),
                        function_context=fn_ctx,
                        class_context=cls_ctx,
                        parameters={
                            "cipher": cipher_name,
                            "mode": mode_arg or "unspecified",
                            "hardcoded_key_arg": hardcoded_key,
                            "snippet": snippet,
                        },
                        category="insecure_encryption_mode" if cipher_name == "AES" and is_ecb else "weak_encryption",
                    )
                )
            return

        # 3. cryptography.hazmat ECB mode or TripleDES/Blowfish
        if resolved == "cryptography.hazmat.primitives.ciphers.modes.ECB":
            self.findings.append(
                CryptoFinding(
                    finding_id=_make_finding_id(self.rel_path, node.lineno, resolved),
                    file_path=self.rel_path,
                    language=Language.PYTHON,
                    algorithm="AES-ECB",
                    library="cryptography",
                    library_version=self.lib_versions.get("cryptography"),
                    api=resolved,
                    line_number=node.lineno,
                    column_number=node.col_offset,
                    operation=classify_cipher_operation(function_name=fn_ctx, surrounding_code=snippet),
                    evidence="Detected modes.ECB() in cryptography Cipher construction.",
                    confidence=0.92,
                    imports=list(dict.fromkeys(self.imports)),
                    function_context=fn_ctx,
                    class_context=cls_ctx,
                    parameters={"snippet": snippet},
                    category="insecure_encryption_mode",
                )
            )
            return

        # 4. Python random module usage
        if resolved in (
            "random.randint",
            "random.randrange",
            "random.choice",
            "random.choices",
            "random.random",
            "random.getrandbits",
            "random.randbytes",
        ):
            op, conf, reason = classify_random_operation(
                function_name=fn_ctx,
                class_name=cls_ctx,
                target_names=target_names,
                surrounding_code=snippet,
            )
            is_insecure = op == CryptoOperation.RANDOM_GENERATION
            self.findings.append(
                CryptoFinding(
                    finding_id=_make_finding_id(self.rel_path, node.lineno, resolved),
                    file_path=self.rel_path,
                    language=Language.PYTHON,
                    algorithm="PRNG (random)",
                    library="random",
                    api=resolved,
                    line_number=node.lineno,
                    column_number=node.col_offset,
                    end_line=getattr(node, "end_lineno", node.lineno),
                    operation=op,
                    evidence=reason,
                    confidence=conf,
                    imports=list(dict.fromkeys(self.imports)),
                    function_context=fn_ctx,
                    class_context=cls_ctx,
                    parameters={"raw_call": raw_name, "snippet": snippet},
                    is_insecure=is_insecure,
                    category="weak_random",
                )
            )


class PythonCryptoAnalyzer(CryptoAnalyzer):
    language = Language.PYTHON

    def analyze_file(
        self,
        file_path: Path,
        rel_path: str,
        manifests: list[ManifestInfo] | None = None,
    ) -> list[CryptoFinding]:
        source = file_path.read_text(encoding="utf-8", errors="ignore")
        try:
            tree = ast.parse(source)
        except SyntaxError:
            return []

        lib_versions: dict[str, str | None] = {}
        for m in manifests or []:
            if m.language_hint == Language.PYTHON:
                lib_versions.update(m.dependencies)

        visitor = _PythonCryptoVisitor(
            rel_path=rel_path,
            source=source,
            lines=source.splitlines(),
            lib_versions=lib_versions,
        )
        visitor.visit(tree)
        return visitor.findings
