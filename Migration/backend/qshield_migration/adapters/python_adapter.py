"""Python AST-anchored cryptographic source transformation adapter."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from qshield_migration.schemas import CryptoFinding, CryptoOperation, Language, RecipeSpec

from .base import BaseLanguageAdapter, ByteSpanEdit, FileTransformationResult, apply_byte_edits

_ARGON2_HELPERS = '''
_QSHIELD_PH = PasswordHasher()


def _qshield_hash_password(password: str) -> str:
    return _QSHIELD_PH.hash(password)


def _qshield_verify_password(password: str, stored_hash: str) -> bool:
    if stored_hash.startswith("$argon2"):
        try:
            return _QSHIELD_PH.verify(stored_hash, password)
        except Exception:
            return False
    # Legacy transition compatibility for unsalted MD5/SHA-1 hashes during rollout
    if len(stored_hash) == 32:
        return hmac.compare_digest(hashlib.md5(password.encode("utf-8")).hexdigest(), stored_hash)
    if len(stored_hash) == 40:
        return hmac.compare_digest(hashlib.sha1(password.encode("utf-8")).hexdigest(), stored_hash)
    return False
'''.lstrip("\n")

_AES_GCM_HELPERS = '''
_QSHIELD_GCM_MAGIC = b"QSH1"


def _qshield_aes_key(key: bytes) -> bytes:
    if len(key) in (16, 24, 32):
        return key
    return hashlib.sha256(key).digest()


def _qshield_encrypt_aes_gcm(plaintext: bytes, key: bytes) -> bytes:
    aes_key = _qshield_aes_key(key)
    nonce = secrets.token_bytes(12)
    cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return _QSHIELD_GCM_MAGIC + nonce + tag + ciphertext


def _qshield_decrypt_aes_gcm(payload: bytes, key: bytes) -> bytes:
    if not payload.startswith(_QSHIELD_GCM_MAGIC) or len(payload) < 32:
        raise ValueError("Unsupported or unauthenticated ciphertext format; legacy re-encryption required.")
    aes_key = _qshield_aes_key(key)
    nonce = payload[4:16]
    tag = payload[16:32]
    ciphertext = payload[32:]
    cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)
'''.lstrip("\n")


def _line_col_to_byte(text: str, line: int, col: int) -> int:
    lines = text.splitlines(keepends=True)
    prefix = "".join(lines[: line - 1])
    line_str = lines[line - 1] if line - 1 < len(lines) else ""
    prefix_bytes = len(prefix.encode("utf-8"))
    # AST col_offset is UTF-8 byte offset within the line in CPython!
    return prefix_bytes + min(col, len(line_str.encode("utf-8")))


def _node_byte_span(text: str, node: ast.AST) -> tuple[int, int]:
    start = _line_col_to_byte(text, node.lineno, node.col_offset)
    end = _line_col_to_byte(text, node.end_lineno, node.end_col_offset)  # type: ignore[arg-type]
    return start, end


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        p = _dotted(node.value)
        return f"{p}.{node.attr}" if p else node.attr
    return ""


class PythonAdapter(BaseLanguageAdapter):
    """Transforms Python source files using AST span analysis and deterministic recipes."""

    language = Language.PYTHON

    def transform_file(
        self,
        file_path: Path,
        rel_path: str,
        findings_with_recipes: list[tuple[CryptoFinding, RecipeSpec]],
    ) -> FileTransformationResult:
        original = file_path.read_text(encoding="utf-8", errors="ignore")
        try:
            tree = ast.parse(original)
        except SyntaxError as exc:
            return FileTransformationResult(
                file_path=rel_path,
                language=Language.PYTHON,
                changed=False,
                original_content=original,
                migrated_content=original,
                failed_findings=[(f.finding_id, f"Python syntax error: {exc}") for f, _ in findings_with_recipes],
            )

        # Build alias & node lookup tables
        aliases: dict[str, str] = {}
        func_defs: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
        calls: list[ast.Call] = []
        imports_end_line = 0

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports_end_line = max(imports_end_line, getattr(node, "end_lineno", node.lineno))
                for al in node.names:
                    aliases[al.asname or al.name.split(".")[0]] = al.name
            elif isinstance(node, ast.ImportFrom):
                imports_end_line = max(imports_end_line, getattr(node, "end_lineno", node.lineno))
                mod = node.module or ""
                for al in node.names:
                    aliases[al.asname or al.name] = f"{mod}.{al.name}" if mod else al.name
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                func_defs.append(node)
            elif isinstance(node, ast.Call):
                calls.append(node)

        def resolve(name: str) -> str:
            if not name:
                return ""
            parts = name.split(".")
            if parts[0] in aliases:
                return ".".join([aliases[parts[0]]] + parts[1:])
            return name

        def enclosing_func(line: int) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
            matches = [
                fn
                for fn in func_defs
                if fn.lineno <= line <= (getattr(fn, "end_lineno", fn.lineno))
            ]
            return sorted(matches, key=lambda fn: fn.lineno, reverse=True)[0] if matches else None

        src_bytes = original.encode("utf-8")
        edits: list[ByteSpanEdit] = []
        needed_imports: list[str] = []
        needed_helpers: list[str] = []
        notes: list[str] = []
        handled_funcs: set[tuple[str, int]] = set()
        failed: list[tuple[str, str]] = []

        for finding, recipe in findings_with_recipes:
            if recipe.recipe_id == "PY-HASH-SHA256-001":
                matched_call = self._find_call_at_line(calls, finding.line_number, resolve, ("hashlib.md5", "hashlib.sha1", "hashlib.new"))
                if matched_call is None:
                    failed.append((finding.finding_id, "Could not locate matching hashlib AST call node."))
                    continue
                s_b, e_b = _node_byte_span(original, matched_call)
                args_txt = ", ".join(ast.get_source_segment(original, a) or "" for a in matched_call.args)
                resolved_fn = resolve(_dotted(matched_call.func))
                if resolved_fn == "hashlib.new" and len(matched_call.args) >= 1:
                    rest_args = ", ".join(ast.get_source_segment(original, a) or "" for a in matched_call.args[1:])
                    repl = f"hashlib.sha256({rest_args})"
                else:
                    repl = f"hashlib.sha256({args_txt})"
                if "hashlib" not in aliases.values():
                    needed_imports.append("import hashlib")
                edits.append(ByteSpanEdit(s_b, e_b, repl, finding.finding_id, recipe.recipe_id))

            elif recipe.recipe_id == "PY-RANDOM-SECRETS-001":
                matched_call = self._find_call_at_line(
                    calls,
                    finding.line_number,
                    resolve,
                    (
                        "random.randint",
                        "random.randrange",
                        "random.choice",
                        "random.choices",
                        "random.random",
                        "random.getrandbits",
                        "random.randbytes",
                    ),
                )
                if matched_call is None:
                    failed.append((finding.finding_id, "Could not locate matching random AST call node."))
                    continue
                resolved_fn = resolve(_dotted(matched_call.func))
                repl = self._transform_random_call(original, matched_call, resolved_fn)
                if repl is None:
                    failed.append((finding.finding_id, f"Unsupported random call form: {resolved_fn}"))
                    continue
                s_b, e_b = _node_byte_span(original, matched_call)
                needed_imports.append("import secrets")
                edits.append(ByteSpanEdit(s_b, e_b, repl, finding.finding_id, recipe.recipe_id))

            elif recipe.recipe_id == "PY-PASSWORD-MD5-001":
                fn = enclosing_func(finding.line_number)
                if fn is None:
                    failed.append((finding.finding_id, "Password hashing call is not inside a function; requires manual refactoring."))
                    continue
                fkey = ("pw", fn.lineno)
                if fkey in handled_funcs:
                    # Covered by function-level transformation already queued
                    edits_for_func = [e for e in edits if e.recipe_id == recipe.recipe_id]
                    if edits_for_func:
                        notes.append(f"Finding {finding.finding_id} covered by function-level Argon2id migration of `{fn.name}`.")
                    continue
                handled_funcs.add(fkey)
                fn_edit = self._rewrite_password_function(original, fn, finding, recipe)
                if fn_edit is None:
                    failed.append((finding.finding_id, f"Could not safely rewrite password function `{fn.name}`."))
                    continue
                needed_imports.extend(["import hashlib", "import hmac", "from argon2 import PasswordHasher"])
                needed_helpers.append(_ARGON2_HELPERS)
                edits.append(fn_edit)

            elif recipe.recipe_id == "PY-CIPHER-AESGCM-001":
                fn = enclosing_func(finding.line_number)
                if fn is None:
                    failed.append((finding.finding_id, "Weak cipher call is outside a function; requires manual refactoring."))
                    continue
                fkey = ("cipher", fn.lineno)
                if fkey in handled_funcs:
                    continue
                handled_funcs.add(fkey)
                fn_edit = self._rewrite_cipher_function(original, fn, finding, recipe)
                if fn_edit is None:
                    failed.append((finding.finding_id, f"Could not safely rewrite cipher function `{fn.name}`."))
                    continue
                # Determine whether original imports Crypto or Cryptodome
                pkg_prefix = "Cryptodome" if any(k.startswith("Cryptodome") for k in aliases.values()) else "Crypto"
                needed_imports.extend(["import hashlib", "import secrets", f"from {pkg_prefix}.Cipher import AES"])
                needed_helpers.append(_AES_GCM_HELPERS.replace("Crypto.Cipher", f"{pkg_prefix}.Cipher"))
                edits.append(fn_edit)

        migrated_text, accepted, conflicts = apply_byte_edits(src_bytes, edits)
        failed.extend(conflicts)

        if not accepted:
            return FileTransformationResult(
                file_path=rel_path,
                language=Language.PYTHON,
                changed=False,
                original_content=original,
                migrated_content=original,
                failed_findings=failed,
                notes=notes,
            )

        migrated_text = self._inject_imports_and_helpers(migrated_text, needed_imports, needed_helpers)
        # Validate Python syntax after transformation
        try:
            ast.parse(migrated_text)
        except SyntaxError as exc:
            return FileTransformationResult(
                file_path=rel_path,
                language=Language.PYTHON,
                changed=False,
                original_content=original,
                migrated_content=original,
                failed_findings=[(f.finding_id, f"Transformed code failed AST syntax check: {exc}") for f, _ in findings_with_recipes],
            )

        applied_recipes = list(dict.fromkeys(e.recipe_id for e in accepted))
        transformed_ids = list(dict.fromkeys(e.finding_id for e in accepted))
        # Also mark secondary findings in rewritten functions as transformed
        for f, r in findings_with_recipes:
            if f.finding_id not in transformed_ids and not any(fid == f.finding_id for fid, _ in failed):
                if r.recipe_id in applied_recipes:
                    transformed_ids.append(f.finding_id)

        return FileTransformationResult(
            file_path=rel_path,
            language=Language.PYTHON,
            changed=migrated_text != original,
            original_content=original,
            migrated_content=migrated_text,
            applied_recipes=applied_recipes,
            transformed_finding_ids=transformed_ids,
            failed_findings=failed,
            notes=notes,
        )

    @staticmethod
    def _find_call_at_line(
        calls: list[ast.Call],
        line: int,
        resolve,
        targets: tuple[str, ...],
    ) -> ast.Call | None:
        for c in calls:
            if c.lineno == line and resolve(_dotted(c.func)) in targets:
                return c
        return None

    @staticmethod
    def _transform_random_call(source: str, call: ast.Call, resolved_fn: str) -> str | None:
        args = [ast.get_source_segment(source, a) or "" for a in call.args]
        kw = {k.arg: ast.get_source_segment(source, k.value) or "" for k in call.keywords if k.arg}
        if resolved_fn == "random.randint" and len(args) == 2:
            return f"({args[0]} + secrets.randbelow(({args[1]}) - ({args[0]}) + 1))"
        if resolved_fn == "random.randrange" and len(args) == 1:
            return f"secrets.randbelow({args[0]})"
        if resolved_fn == "random.choice" and len(args) == 1:
            return f"secrets.choice({args[0]})"
        if resolved_fn == "random.choices" and len(args) >= 1:
            k_val = kw.get("k") or (args[1] if len(args) > 1 else "1")
            return f"[secrets.choice({args[0]}) for _ in range({k_val})]"
        if resolved_fn == "random.getrandbits" and len(args) == 1:
            return f"secrets.randbits({args[0]})"
        if resolved_fn == "random.randbytes" and len(args) == 1:
            return f"secrets.token_bytes({args[0]})"
        if resolved_fn == "random.random" and not args:
            return "(secrets.randbits(53) / (1 << 53))"
        return None

    @staticmethod
    def _rewrite_password_function(
        source: str,
        fn: ast.FunctionDef | ast.AsyncFunctionDef,
        finding: CryptoFinding,
        recipe: RecipeSpec,
    ) -> ByteSpanEdit | None:
        args = [a.arg for a in fn.args.args if a.arg not in ("self", "cls")]
        if not args:
            return None
        s_b, e_b = _node_byte_span(source, fn)
        fn_src = source.encode("utf-8")[s_b:e_b].decode("utf-8")
        indent_match = re.match(r"^([ \t]*)", source.splitlines()[fn.lineno - 1])
        base_indent = indent_match.group(1) if indent_match else ""
        body_indent = base_indent + "    "
        sig_header = fn_src.splitlines()[0]

        is_verify = finding.operation == CryptoOperation.PASSWORD_VERIFICATION or len(args) >= 2
        if is_verify and len(args) >= 2:
            pw_arg, hash_arg = args[0], args[1]
            # Preserve parameter order if first param looks like stored hash
            if "hash" in args[0].lower() and "hash" not in args[1].lower():
                hash_arg, pw_arg = args[0], args[1]
            new_body = f"{sig_header}\n{body_indent}return _qshield_verify_password({pw_arg}, {hash_arg})"
        else:
            pw_arg = args[0]
            new_body = f"{sig_header}\n{body_indent}return _qshield_hash_password({pw_arg})"

        return ByteSpanEdit(s_b, e_b, new_body, finding.finding_id, recipe.recipe_id)

    @staticmethod
    def _rewrite_cipher_function(
        source: str,
        fn: ast.FunctionDef | ast.AsyncFunctionDef,
        finding: CryptoFinding,
        recipe: RecipeSpec,
    ) -> ByteSpanEdit | None:
        args = [a.arg for a in fn.args.args if a.arg not in ("self", "cls")]
        if len(args) < 2:
            return None
        s_b, e_b = _node_byte_span(source, fn)
        fn_src = source.encode("utf-8")[s_b:e_b].decode("utf-8")
        indent_match = re.match(r"^([ \t]*)", source.splitlines()[fn.lineno - 1])
        base_indent = indent_match.group(1) if indent_match else ""
        body_indent = base_indent + "    "
        sig_header = fn_src.splitlines()[0]

        data_arg, key_arg = args[0], args[1]
        if "key" in args[0].lower() and "key" not in args[1].lower():
            key_arg, data_arg = args[0], args[1]

        if finding.operation == CryptoOperation.DATA_DECRYPTION:
            new_body = f"{sig_header}\n{body_indent}return _qshield_decrypt_aes_gcm({data_arg}, {key_arg})"
        else:
            new_body = f"{sig_header}\n{body_indent}return _qshield_encrypt_aes_gcm({data_arg}, {key_arg})"

        return ByteSpanEdit(s_b, e_b, new_body, finding.finding_id, recipe.recipe_id)

    @staticmethod
    def _inject_imports_and_helpers(
        source: str,
        imports_to_add: list[str],
        helpers_to_add: list[str],
    ) -> str:
        lines = source.splitlines(keepends=True)
        existing_lines = {ln.strip() for ln in lines}

        unique_imports = [imp for imp in dict.fromkeys(imports_to_add) if imp.strip() not in existing_lines]
        unique_helpers = [h for h in dict.fromkeys(helpers_to_add) if h.splitlines()[0].strip() not in source]

        # Find insertion index after module docstring and existing imports
        insert_idx = 0
        try:
            tree = ast.parse(source)
            for idx, stmt in enumerate(tree.body):
                if idx == 0 and isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                    insert_idx = getattr(stmt, "end_lineno", stmt.lineno)
                elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
                    insert_idx = getattr(stmt, "end_lineno", stmt.lineno)
                else:
                    break
        except SyntaxError:
            insert_idx = 0

        injected_block = ""
        if unique_imports:
            injected_block += "\n".join(unique_imports) + "\n"
        if unique_helpers:
            injected_block += "\n" + "\n".join(unique_helpers) + "\n"

        if not injected_block:
            return source

        before = "".join(lines[:insert_idx])
        after = "".join(lines[insert_idx:])
        sep = "\n" if before and not before.endswith("\n") else ""
        return before + sep + injected_block + after
