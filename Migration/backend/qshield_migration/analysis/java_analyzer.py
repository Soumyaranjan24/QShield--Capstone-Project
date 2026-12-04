"""Java Tree-sitter AST-based cryptographic context analyzer."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

import tree_sitter_java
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

_JAVA_LANG = TSLanguage(tree_sitter_java.language())


def _make_finding_id(rel_path: str, line: int, api: str) -> str:
    raw = f"java:{rel_path}:{line}:{api}".encode("utf-8")
    return "FND-" + hashlib.sha1(raw).hexdigest()[:12].upper()


def _walk(node: Node):
    yield node
    for child in node.children:
        yield from _walk(child)


def _node_text(node: Node, src: bytes) -> str:
    return src[node.start_byte : node.end_byte].decode("utf-8", errors="ignore")


def _enclosing_context(node: Node, src: bytes) -> tuple[str | None, str | None]:
    method_name: str | None = None
    class_name: str | None = None
    cur = node.parent
    while cur is not None:
        if cur.type == "method_declaration" and method_name is None:
            ident = cur.child_by_field_name("name")
            if ident is not None:
                method_name = _node_text(ident, src)
        elif cur.type == "class_declaration" and class_name is None:
            ident = cur.child_by_field_name("name")
            if ident is not None:
                class_name = _node_text(ident, src)
        cur = cur.parent
    return method_name, class_name


def _enclosing_method_body(node: Node, src: bytes) -> str:
    cur = node.parent
    while cur is not None:
        if cur.type == "method_declaration":
            return _node_text(cur, src)
        cur = cur.parent
    return ""


def _assignment_target(node: Node, src: bytes) -> str:
    cur = node.parent
    while cur is not None:
        if cur.type == "variable_declarator":
            name_node = cur.child_by_field_name("name")
            return _node_text(name_node, src) if name_node else ""
        if cur.type == "assignment_expression":
            left = cur.child_by_field_name("left")
            return _node_text(left, src) if left else ""
        if cur.type in ("block", "method_declaration", "class_declaration"):
            break
        cur = cur.parent
    return ""


class JavaCryptoAnalyzer(CryptoAnalyzer):
    language = Language.JAVA

    def analyze_file(
        self,
        file_path: Path,
        rel_path: str,
        manifests: list[ManifestInfo] | None = None,
    ) -> list[CryptoFinding]:
        text = file_path.read_text(encoding="utf-8", errors="ignore")
        src = text.encode("utf-8")
        lines = text.splitlines()
        parser = TSParser(_JAVA_LANG)
        tree = parser.parse(src)
        root = tree.root_node

        imports: list[str] = []
        for node in _walk(root):
            if node.type == "import_declaration":
                imp = _node_text(node, src).replace("import", "").replace(";", "").strip()
                imports.append(imp)

        lib_versions: dict[str, str | None] = {}
        for m in manifests or []:
            if m.language_hint == Language.JAVA:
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

            # 1. Method invocations: MessageDigest.getInstance, Cipher.getInstance, Signature.getInstance
            if node.type == "method_invocation":
                obj_node = node.child_by_field_name("object")
                name_node = node.child_by_field_name("name")
                args_node = node.child_by_field_name("arguments")
                obj_txt = _node_text(obj_node, src) if obj_node else ""
                m_name = _node_text(name_node, src) if name_node else ""
                args_txt = _node_text(args_node, src) if args_node else ""

                method_ctx, class_ctx = _enclosing_context(node, src)
                target_var = _assignment_target(node, src)
                body_ctx = _enclosing_method_body(node, src)

                if obj_txt.endswith("MessageDigest") and m_name == "getInstance":
                    lit_match = re.search(r'"([^"]+)"', args_txt)
                    if lit_match:
                        alg = lit_match.group(1).upper()
                        if alg in ("MD5", "SHA-1", "SHA1"):
                            norm_alg = "MD5" if alg == "MD5" else "SHA-1"
                            op, conf, reason = classify_hash_operation(
                                function_name=method_ctx,
                                class_name=class_ctx,
                                target_names=target_var,
                                surrounding_code=body_ctx or snippet(line),
                            )
                            fid = _make_finding_id(rel_path, line, f"MessageDigest.getInstance:{norm_alg}")
                            if fid not in seen_ids:
                                seen_ids.add(fid)
                                findings.append(
                                    CryptoFinding(
                                        finding_id=fid,
                                        file_path=rel_path,
                                        language=Language.JAVA,
                                        algorithm=norm_alg,
                                        library="java.security.MessageDigest",
                                        api="MessageDigest.getInstance",
                                        line_number=line,
                                        column_number=col,
                                        operation=op,
                                        evidence=f"{reason} (MessageDigest.getInstance(\"{lit_match.group(1)}\"))",
                                        confidence=conf,
                                        imports=imports,
                                        function_context=method_ctx,
                                        class_context=class_ctx,
                                        parameters={"transformation": lit_match.group(1), "snippet": snippet(line)},
                                        is_insecure=op != CryptoOperation.NON_SECURITY_CHECKSUM,
                                        category="weak_password_storage"
                                        if op in (CryptoOperation.PASSWORD_HASHING, CryptoOperation.PASSWORD_VERIFICATION)
                                        else "weak_hashing",
                                    )
                                )

                elif obj_txt.endswith("Cipher") and m_name == "getInstance":
                    lit_match = re.search(r'"([^"]+)"', args_txt)
                    if lit_match:
                        spec = lit_match.group(1)
                        upper = spec.upper()
                        is_des = upper.startswith("DES/") or upper == "DES" or upper.startswith("DESEDE")
                        is_ecb = "/ECB/" in upper or upper == "AES"
                        if is_des or is_ecb:
                            op = classify_cipher_operation(
                                function_name=method_ctx,
                                surrounding_code=body_ctx or snippet(line),
                            )
                            algo_label = (
                                "3DES"
                                if upper.startswith("DESEDE")
                                else ("DES" if upper.startswith("DES") else "AES-ECB")
                            )
                            fid = _make_finding_id(rel_path, line, f"Cipher.getInstance:{spec}")
                            if fid not in seen_ids:
                                seen_ids.add(fid)
                                findings.append(
                                    CryptoFinding(
                                        finding_id=fid,
                                        file_path=rel_path,
                                        language=Language.JAVA,
                                        algorithm=algo_label,
                                        library="javax.crypto.Cipher",
                                        api="Cipher.getInstance",
                                        line_number=line,
                                        column_number=col,
                                        operation=op,
                                        evidence=f"Insecure JCA cipher transformation \"{spec}\" in {method_ctx or 'method'}.",
                                        confidence=0.94,
                                        imports=imports,
                                        function_context=method_ctx,
                                        class_context=class_ctx,
                                        parameters={"cipher_spec": spec, "snippet": snippet(line)},
                                        category="insecure_encryption_mode"
                                        if algo_label == "AES-ECB"
                                        else "weak_encryption",
                                    )
                                )

                elif obj_txt.endswith("Signature") and m_name == "getInstance":
                    lit_match = re.search(r'"([^"]+)"', args_txt)
                    if lit_match and re.match(r"^(?:MD5|SHA1)with", lit_match.group(1), re.I):
                        spec = lit_match.group(1)
                        fid = _make_finding_id(rel_path, line, f"Signature.getInstance:{spec}")
                        if fid not in seen_ids:
                            seen_ids.add(fid)
                            findings.append(
                                CryptoFinding(
                                    finding_id=fid,
                                    file_path=rel_path,
                                    language=Language.JAVA,
                                    algorithm=spec,
                                    library="java.security.Signature",
                                    api="Signature.getInstance",
                                    line_number=line,
                                    column_number=col,
                                    operation=CryptoOperation.DIGITAL_SIGNATURE,
                                    evidence=f"Weak signature algorithm \"{spec}\".",
                                    confidence=0.91,
                                    imports=imports,
                                    function_context=method_ctx,
                                    class_context=class_ctx,
                                    parameters={"signature_spec": spec, "snippet": snippet(line)},
                                    category="weak_hashing",
                                )
                            )

            # 2. Object creations: new Random(...) or new SecretKeySpec("...".getBytes(...), ...)
            elif node.type == "object_creation_expression":
                type_node = node.child_by_field_name("type")
                args_node = node.child_by_field_name("arguments")
                type_txt = _node_text(type_node, src) if type_node else ""
                args_txt = _node_text(args_node, src) if args_node else ""
                method_ctx, class_ctx = _enclosing_context(node, src)
                target_var = _assignment_target(node, src)
                body_ctx = _enclosing_method_body(node, src)

                if type_txt in ("Random", "java.util.Random"):
                    # Ensure java.util.Random is imported or qualified (and not SecureRandom)
                    if any("java.util.Random" in imp or "java.util.*" in imp for imp in imports) or type_txt == "java.util.Random":
                        op, conf, reason = classify_random_operation(
                            function_name=method_ctx,
                            class_name=class_ctx,
                            target_names=target_var,
                            surrounding_code=body_ctx or snippet(line),
                        )
                        fid = _make_finding_id(rel_path, line, "new Random")
                        if fid not in seen_ids:
                            seen_ids.add(fid)
                            findings.append(
                                CryptoFinding(
                                    finding_id=fid,
                                    file_path=rel_path,
                                    language=Language.JAVA,
                                    algorithm="PRNG (java.util.Random)",
                                    library="java.util.Random",
                                    api="java.util.Random",
                                    line_number=line,
                                    column_number=col,
                                    operation=op,
                                    evidence=reason,
                                    confidence=conf,
                                    imports=imports,
                                    function_context=method_ctx,
                                    class_context=class_ctx,
                                    parameters={"target_var": target_var, "snippet": snippet(line)},
                                    is_insecure=op == CryptoOperation.RANDOM_GENERATION,
                                    category="weak_random",
                                )
                            )

                elif type_txt in ("SecretKeySpec", "javax.crypto.spec.SecretKeySpec"):
                    if re.search(r'"[^"]{4,}"\.getBytes', args_txt):
                        fid = _make_finding_id(rel_path, line, "SecretKeySpec:hardcoded")
                        if fid not in seen_ids:
                            seen_ids.add(fid)
                            findings.append(
                                CryptoFinding(
                                    finding_id=fid,
                                    file_path=rel_path,
                                    language=Language.JAVA,
                                    algorithm="HARDCODED_KEY",
                                    library="javax.crypto.spec.SecretKeySpec",
                                    api="SecretKeySpec",
                                    line_number=line,
                                    column_number=col,
                                    operation=CryptoOperation.KEY_MANAGEMENT,
                                    evidence="Hardcoded string literal used to construct SecretKeySpec.",
                                    confidence=0.92,
                                    imports=imports,
                                    function_context=method_ctx,
                                    class_context=class_ctx,
                                    parameters={"snippet": snippet(line)},
                                    category="hardcoded_keys",
                                )
                            )

            # 3. Hardcoded key field/variable declarations
            elif node.type == "variable_declarator":
                name_node = node.child_by_field_name("name")
                val_node = node.child_by_field_name("value")
                if name_node and val_node and val_node.type == "string_literal":
                    vname = _node_text(name_node, src)
                    if is_hardcoded_key_var(vname):
                        method_ctx, class_ctx = _enclosing_context(node, src)
                        fid = _make_finding_id(rel_path, line, f"hardcoded:{vname}")
                        if fid not in seen_ids:
                            seen_ids.add(fid)
                            findings.append(
                                CryptoFinding(
                                    finding_id=fid,
                                    file_path=rel_path,
                                    language=Language.JAVA,
                                    algorithm="HARDCODED_KEY",
                                    library="java-source",
                                    api=vname,
                                    line_number=line,
                                    column_number=col,
                                    operation=CryptoOperation.KEY_MANAGEMENT,
                                    evidence=f"Hardcoded cryptographic key literal assigned to `{vname}`.",
                                    confidence=0.88,
                                    imports=imports,
                                    function_context=method_ctx,
                                    class_context=class_ctx,
                                    parameters={"variable": vname, "snippet": snippet(line)},
                                    category="hardcoded_keys",
                                )
                            )

        return findings
