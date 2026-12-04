"""C and C++ Tree-sitter AST-based cryptographic context analyzers."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

import tree_sitter_c
import tree_sitter_cpp
from tree_sitter import Language as TSLanguage
from tree_sitter import Node
from tree_sitter import Parser as TSParser

from qshield_migration.detection import ManifestInfo
from qshield_migration.schemas import CryptoFinding, CryptoOperation, Language

from .base import CryptoAnalyzer
from .context_classifier import (
    classify_cipher_operation,
    classify_hash_operation,
    classify_random_operation,
    is_hardcoded_key_var,
)

_C_LANG = TSLanguage(tree_sitter_c.language())
_CPP_LANG = TSLanguage(tree_sitter_cpp.language())


def _make_finding_id(lang: Language, rel_path: str, line: int, api: str) -> str:
    raw = f"{lang.value}:{rel_path}:{line}:{api}".encode("utf-8")
    return "FND-" + hashlib.sha1(raw).hexdigest()[:12].upper()


def _walk(node: Node):
    yield node
    for child in node.children:
        yield from _walk(child)


def _node_text(node: Node, src: bytes) -> str:
    return src[node.start_byte : node.end_byte].decode("utf-8", errors="ignore")


def _enclosing_context(node: Node, src: bytes) -> tuple[str | None, str | None, str]:
    func_name: str | None = None
    class_name: str | None = None
    body_text = ""
    cur = node.parent
    while cur is not None:
        if cur.type == "function_definition" and func_name is None:
            decl = cur.child_by_field_name("declarator")
            if decl is not None:
                m = re.search(r"([A-Za-z_][A-Za-z0-9_:]*)\s*\(", _node_text(decl, src))
                if m:
                    func_name = m.group(1)
            body_text = _node_text(cur, src)
        elif cur.type in ("class_specifier", "struct_specifier") and class_name is None:
            name_n = cur.child_by_field_name("name")
            if name_n is not None:
                class_name = _node_text(name_n, src)
        cur = cur.parent
    return func_name, class_name, body_text


def _assignment_target(node: Node, src: bytes) -> str:
    cur = node.parent
    while cur is not None:
        if cur.type == "init_declarator":
            decl = cur.child_by_field_name("declarator")
            return _node_text(decl, src) if decl else ""
        if cur.type == "assignment_expression":
            left = cur.child_by_field_name("left")
            return _node_text(left, src) if left else ""
        if cur.type in ("compound_statement", "function_definition"):
            break
        cur = cur.parent
    return ""


class _TreeSitterCLikeAnalyzer(CryptoAnalyzer):
    def __init__(self, lang: Language, ts_lang: TSLanguage) -> None:
        self.language = lang
        self._ts_lang = ts_lang

    def analyze_file(
        self,
        file_path: Path,
        rel_path: str,
        manifests: list[ManifestInfo] | None = None,
    ) -> list[CryptoFinding]:
        text = file_path.read_text(encoding="utf-8", errors="ignore")
        src = text.encode("utf-8")
        lines = text.splitlines()
        parser = TSParser(self._ts_lang)
        tree = parser.parse(src)
        root = tree.root_node

        includes: list[str] = []
        for node in _walk(root):
            if node.type == "preproc_include":
                includes.append(_node_text(node, src).strip())

        lib_versions: dict[str, str | None] = {}
        for m in manifests or []:
            if m.language_hint in (self.language, Language.C, Language.CPP):
                lib_versions.update(m.dependencies)

        findings: list[CryptoFinding] = []
        seen_ids: set[str] = set()

        def snippet(line: int) -> str:
            s = max(0, line - 2)
            e = min(len(lines), line + 3)
            return "\n".join(lines[s:e])

        for node in _walk(root):
            line = node.start_point[0] + 1
            col = node.start_point[1]

            if node.type == "call_expression":
                func_node = node.child_by_field_name("function")
                if func_node is None:
                    continue
                call_name = _node_text(func_node, src).strip()
                base_call = call_name.split("::")[-1].split("->")[-1].split(".")[-1]
                fn_ctx, cls_ctx, body_ctx = _enclosing_context(node, src)
                target = _assignment_target(node, src)

                # 1. Weak OpenSSL Hash calls: MD5, MD5_Init, SHA1, SHA1_Init, EVP_md5, EVP_sha1
                if base_call in ("MD5", "MD5_Init", "SHA1", "SHA1_Init", "EVP_md5", "EVP_sha1"):
                    algo = "MD5" if "MD5" in base_call or "md5" in base_call else "SHA-1"
                    op, conf, reason = classify_hash_operation(
                        function_name=fn_ctx,
                        class_name=cls_ctx,
                        target_names=target,
                        surrounding_code=body_ctx or snippet(line),
                    )
                    fid = _make_finding_id(self.language, rel_path, line, base_call)
                    if fid not in seen_ids:
                        seen_ids.add(fid)
                        findings.append(
                            CryptoFinding(
                                finding_id=fid,
                                file_path=rel_path,
                                language=self.language,
                                algorithm=algo,
                                library="openssl",
                                library_version=lib_versions.get("OpenSSL"),
                                api=base_call,
                                line_number=line,
                                column_number=col,
                                operation=op,
                                evidence=f"{reason} (call: {base_call})",
                                confidence=conf,
                                imports=includes,
                                function_context=fn_ctx,
                                class_context=cls_ctx,
                                parameters={"call": call_name, "snippet": snippet(line)},
                                is_insecure=op != CryptoOperation.NON_SECURITY_CHECKSUM,
                                category="weak_password_storage"
                                if op in (CryptoOperation.PASSWORD_HASHING, CryptoOperation.PASSWORD_VERIFICATION)
                                else "weak_hashing",
                            )
                        )

                # 2. Weak OpenSSL ciphers / ECB modes
                elif base_call in (
                    "EVP_des_ecb",
                    "EVP_des_cbc",
                    "EVP_des_ede3_cbc",
                    "EVP_des_ede3_ecb",
                    "EVP_aes_128_ecb",
                    "EVP_aes_192_ecb",
                    "EVP_aes_256_ecb",
                    "DES_ecb_encrypt",
                    "DES_ncbc_encrypt",
                    "AES_ecb_encrypt",
                ):
                    if "aes" in base_call.lower():
                        algo = "AES-ECB"
                        cat = "insecure_encryption_mode"
                    elif "ede3" in base_call.lower():
                        algo = "3DES"
                        cat = "weak_encryption"
                    else:
                        algo = "DES"
                        cat = "weak_encryption"
                    op = classify_cipher_operation(
                        function_name=fn_ctx,
                        surrounding_code=body_ctx or snippet(line),
                    )
                    fid = _make_finding_id(self.language, rel_path, line, base_call)
                    if fid not in seen_ids:
                        seen_ids.add(fid)
                        findings.append(
                            CryptoFinding(
                                finding_id=fid,
                                file_path=rel_path,
                                language=self.language,
                                algorithm=algo,
                                library="openssl",
                                library_version=lib_versions.get("OpenSSL"),
                                api=base_call,
                                line_number=line,
                                column_number=col,
                                operation=op,
                                evidence=f"Insecure cipher API {base_call}() used in {fn_ctx or 'scope'}.",
                                confidence=0.94,
                                imports=includes,
                                function_context=fn_ctx,
                                class_context=cls_ctx,
                                parameters={"call": call_name, "snippet": snippet(line)},
                                category=cat,
                            )
                        )

                # 3. Weak PRNG: rand()
                elif base_call == "rand":
                    op, conf, reason = classify_random_operation(
                        function_name=fn_ctx,
                        class_name=cls_ctx,
                        target_names=target,
                        surrounding_code=body_ctx or snippet(line),
                    )
                    fid = _make_finding_id(self.language, rel_path, line, "rand")
                    if fid not in seen_ids:
                        seen_ids.add(fid)
                        findings.append(
                            CryptoFinding(
                                finding_id=fid,
                                file_path=rel_path,
                                language=self.language,
                                algorithm="PRNG (rand)",
                                library="libc-stdlib",
                                api="rand",
                                line_number=line,
                                column_number=col,
                                operation=op,
                                evidence=reason,
                                confidence=conf,
                                imports=includes,
                                function_context=fn_ctx,
                                class_context=cls_ctx,
                                parameters={"call": call_name, "snippet": snippet(line)},
                                is_insecure=op == CryptoOperation.RANDOM_GENERATION,
                                category="weak_random",
                            )
                        )

            # 4. Hardcoded key literals
            elif node.type == "init_declarator":
                decl_n = node.child_by_field_name("declarator")
                val_n = node.child_by_field_name("value")
                if decl_n and val_n and val_n.type == "string_literal":
                    vname = _node_text(decl_n, src)
                    if is_hardcoded_key_var(vname):
                        fn_ctx, cls_ctx, _ = _enclosing_context(node, src)
                        fid = _make_finding_id(self.language, rel_path, line, f"hardcoded:{vname}")
                        if fid not in seen_ids:
                            seen_ids.add(fid)
                            findings.append(
                                CryptoFinding(
                                    finding_id=fid,
                                    file_path=rel_path,
                                    language=self.language,
                                    algorithm="HARDCODED_KEY",
                                    library="c-cpp-source",
                                    api=vname.strip(),
                                    line_number=line,
                                    column_number=col,
                                    operation=CryptoOperation.KEY_MANAGEMENT,
                                    evidence=f"Hardcoded cryptographic key literal assigned to `{vname.strip()}`.",
                                    confidence=0.87,
                                    imports=includes,
                                    function_context=fn_ctx,
                                    class_context=cls_ctx,
                                    parameters={"variable": vname.strip(), "snippet": snippet(line)},
                                    category="hardcoded_keys",
                                )
                            )

        return findings


class CCryptoAnalyzer(_TreeSitterCLikeAnalyzer):
    def __init__(self) -> None:
        super().__init__(Language.C, _C_LANG)


class CppCryptoAnalyzer(_TreeSitterCLikeAnalyzer):
    def __init__(self) -> None:
        super().__init__(Language.CPP, _CPP_LANG)
