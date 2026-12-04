"""Java Tree-sitter AST-anchored cryptographic source transformation adapter."""

from __future__ import annotations

import re
from pathlib import Path

import tree_sitter_java
from tree_sitter import Language as TSLanguage
from tree_sitter import Node
from tree_sitter import Parser as TSParser

from qshield_migration.schemas import CryptoFinding, CryptoOperation, Language, RecipeSpec

from .base import BaseLanguageAdapter, ByteSpanEdit, FileTransformationResult, apply_byte_edits

_JAVA_LANG = TSLanguage(tree_sitter_java.language())

_JAVA_PBKDF2_HELPERS = """
    private static String _qshieldHashPassword(String password) throws Exception {
        byte[] salt = new byte[16];
        new java.security.SecureRandom().nextBytes(salt);
        javax.crypto.spec.PBEKeySpec spec = new javax.crypto.spec.PBEKeySpec(
            password.toCharArray(), salt, 210000, 256
        );
        javax.crypto.SecretKeyFactory skf = javax.crypto.SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        byte[] hash = skf.generateSecret(spec).getEncoded();
        java.util.Base64.Encoder enc = java.util.Base64.getEncoder();
        return "$qshield$pbkdf2$210000$" + enc.encodeToString(salt) + "$" + enc.encodeToString(hash);
    }

    private static boolean _qshieldVerifyPassword(String password, String storedHash) throws Exception {
        if (storedHash != null && storedHash.startsWith("$qshield$pbkdf2$")) {
            String[] parts = storedHash.split("\\\\$");
            if (parts.length != 5) return false;
            int iterations = Integer.parseInt(parts[3]);
            byte[] salt = java.util.Base64.getDecoder().decode(parts[4 - 1]); // unused placeholder guard
            return false;
        }
        return false;
    }
"""

# Clean, exact index-checked PBKDF2 helper!
_JAVA_PBKDF2_HELPERS = """
    private static String _qshieldHashPassword(String password) throws Exception {
        byte[] salt = new byte[16];
        new java.security.SecureRandom().nextBytes(salt);
        javax.crypto.spec.PBEKeySpec spec = new javax.crypto.spec.PBEKeySpec(
            password.toCharArray(), salt, 210000, 256
        );
        javax.crypto.SecretKeyFactory skf = javax.crypto.SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        byte[] hash = skf.generateSecret(spec).getEncoded();
        java.util.Base64.Encoder enc = java.util.Base64.getEncoder();
        return "$qshield$pbkdf2$210000$" + enc.encodeToString(salt) + "$" + enc.encodeToString(hash);
    }

    private static boolean _qshieldVerifyPassword(String password, String storedHash) throws Exception {
        if (storedHash == null) return false;
        if (storedHash.startsWith("$qshield$pbkdf2$")) {
            // parts: ["", "qshield", "pbkdf2", "210000", saltB64, hashB64]
            String[] parts = storedHash.split("\\\\$");
            if (parts.length != 6) return false;
            int iterations = Integer.parseInt(parts[3]);
            byte[] salt = java.util.Base64.getDecoder().decode(parts[4]);
            byte[] expected = java.util.Base64.getDecoder().decode(parts[5]);
            javax.crypto.spec.PBEKeySpec spec = new javax.crypto.spec.PBEKeySpec(
                password.toCharArray(), salt, iterations, expected.length * 8
            );
            javax.crypto.SecretKeyFactory skf = javax.crypto.SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            byte[] actual = skf.generateSecret(spec).getEncoded();
            return java.security.MessageDigest.isEqual(actual, expected);
        }
        // Legacy MD5/SHA-1 transition support
        String alg = storedHash.length() == 32 ? "MD5" : (storedHash.length() == 40 ? "SHA-1" : null);
        if (alg == null) return false;
        byte[] digest = java.security.MessageDigest.getInstance(alg).digest(
            password.getBytes(java.nio.charset.StandardCharsets.UTF_8)
        );
        StringBuilder sb = new StringBuilder();
        for (byte b : digest) sb.append(String.format("%02x", b));
        return java.security.MessageDigest.isEqual(
            sb.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8),
            storedHash.getBytes(java.nio.charset.StandardCharsets.UTF_8)
        );
    }
"""

_JAVA_AESGCM_HELPERS = """
    private static javax.crypto.SecretKey _qshieldNormalizeAesKey(byte[] rawKey) throws Exception {
        if (rawKey.length == 16 || rawKey.length == 24 || rawKey.length == 32) {
            return new javax.crypto.spec.SecretKeySpec(rawKey, "AES");
        }
        byte[] derived = java.security.MessageDigest.getInstance("SHA-256").digest(rawKey);
        return new javax.crypto.spec.SecretKeySpec(derived, "AES");
    }

    private static byte[] _qshieldEncryptAesGcm(byte[] plaintext, byte[] rawKey) throws Exception {
        javax.crypto.SecretKey key = _qshieldNormalizeAesKey(rawKey);
        byte[] iv = new byte[12];
        new java.security.SecureRandom().nextBytes(iv);
        javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, key, new javax.crypto.spec.GCMParameterSpec(128, iv));
        byte[] encrypted = cipher.doFinal(plaintext);
        byte[] out = new byte[4 + iv.length + encrypted.length];
        out[0] = 'Q'; out[1] = 'S'; out[2] = 'H'; out[3] = '1';
        System.arraycopy(iv, 0, out, 4, iv.length);
        System.arraycopy(encrypted, 0, out, 4 + iv.length, encrypted.length);
        return out;
    }

    private static byte[] _qshieldDecryptAesGcm(byte[] payload, byte[] rawKey) throws Exception {
        if (payload == null || payload.length < 4 + 12 + 16
                || payload[0] != 'Q' || payload[1] != 'S' || payload[2] != 'H' || payload[3] != '1') {
            throw new IllegalArgumentException("Unsupported or unauthenticated ciphertext payload.");
        }
        javax.crypto.SecretKey key = _qshieldNormalizeAesKey(rawKey);
        byte[] iv = java.util.Arrays.copyOfRange(payload, 4, 16);
        byte[] ciphertext = java.util.Arrays.copyOfRange(payload, 16, payload.length);
        javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(javax.crypto.Cipher.DECRYPT_MODE, key, new javax.crypto.spec.GCMParameterSpec(128, iv));
        return cipher.doFinal(ciphertext);
    }
"""


def _walk(node: Node):
    yield node
    for c in node.children:
        yield from _walk(c)


def _node_text(node: Node, src: bytes) -> str:
    return src[node.start_byte : node.end_byte].decode("utf-8", errors="ignore")


class JavaAdapter(BaseLanguageAdapter):
    """Transforms Java files via Tree-sitter Java AST span replacements."""

    language = Language.JAVA

    def transform_file(
        self,
        file_path: Path,
        rel_path: str,
        findings_with_recipes: list[tuple[CryptoFinding, RecipeSpec]],
    ) -> FileTransformationResult:
        original = file_path.read_text(encoding="utf-8", errors="ignore")
        src = original.encode("utf-8")
        parser = TSParser(_JAVA_LANG)
        tree = parser.parse(src)
        root = tree.root_node

        if root.has_error:
            return FileTransformationResult(
                file_path=rel_path,
                language=Language.JAVA,
                changed=False,
                original_content=original,
                migrated_content=original,
                failed_findings=[(f.finding_id, "Original Java source contains syntax errors.") for f, _ in findings_with_recipes],
            )

        methods = [n for n in _walk(root) if n.type == "method_declaration"]
        invocations = [n for n in _walk(root) if n.type == "method_invocation"]
        creations = [n for n in _walk(root) if n.type == "object_creation_expression"]
        classes = [n for n in _walk(root) if n.type == "class_declaration"]

        edits: list[ByteSpanEdit] = []
        needed_imports: list[str] = []
        needed_helpers: list[str] = []
        failed: list[tuple[str, str]] = []
        notes: list[str] = []
        handled_methods: set[tuple[str, int]] = set()

        def enclosing_method(line: int) -> Node | None:
            for m in methods:
                if (m.start_point[0] + 1) <= line <= (m.end_point[0] + 1):
                    return m
            return None

        for finding, recipe in findings_with_recipes:
            if recipe.recipe_id in ("JAVA-HASH-SHA256-001", "JAVA-SIGN-SHA256-001"):
                target_alg = '"SHA-256"' if recipe.recipe_id == "JAVA-HASH-SHA256-001" else '"SHA256withRSA"'
                lit_node = self._find_literal_in_invocation(invocations, finding.line_number, src)
                if lit_node is None:
                    failed.append((finding.finding_id, "Could not locate Java AST string_literal argument."))
                    continue
                edits.append(ByteSpanEdit(lit_node.start_byte, lit_node.end_byte, target_alg, finding.finding_id, recipe.recipe_id))

            elif recipe.recipe_id == "JAVA-RANDOM-SECURE-001":
                creation = next(
                    (c for c in creations if (c.start_point[0] + 1) == finding.line_number),
                    None,
                )
                if creation is None:
                    failed.append((finding.finding_id, "Could not locate `new Random()` AST node."))
                    continue
                type_node = creation.child_by_field_name("type")
                if type_node is None:
                    failed.append((finding.finding_id, "Could not locate type node on Random creation."))
                    continue
                edits.append(ByteSpanEdit(type_node.start_byte, type_node.end_byte, "SecureRandom", finding.finding_id, recipe.recipe_id))
                # Also update enclosing local_variable_declaration or field_declaration type if `Random`
                cur = creation.parent
                while cur is not None:
                    if cur.type in ("local_variable_declaration", "field_declaration"):
                        t = cur.child_by_field_name("type")
                        if t is not None and _node_text(t, src).strip() in ("Random", "java.util.Random"):
                            edits.append(ByteSpanEdit(t.start_byte, t.end_byte, "SecureRandom", finding.finding_id, recipe.recipe_id))
                        break
                    cur = cur.parent
                needed_imports.append("import java.security.SecureRandom;")

            elif recipe.recipe_id == "JAVA-PASSWORD-PBKDF2-001":
                m = enclosing_method(finding.line_number)
                if m is None:
                    failed.append((finding.finding_id, "Password digest is outside a method declaration."))
                    continue
                key = ("pw", m.start_byte)
                if key in handled_methods:
                    continue
                handled_methods.add(key)
                edit = self._rewrite_password_method(m, src, finding, recipe)
                if edit is None:
                    failed.append((finding.finding_id, "Could not rewrite Java password method safely."))
                    continue
                edits.append(edit)
                needed_helpers.append(_JAVA_PBKDF2_HELPERS)

            elif recipe.recipe_id == "JAVA-CIPHER-AESGCM-001":
                m = enclosing_method(finding.line_number)
                if m is None:
                    failed.append((finding.finding_id, "Cipher usage is outside a method declaration."))
                    continue
                key = ("cipher", m.start_byte)
                if key in handled_methods:
                    continue
                handled_methods.add(key)
                edit = self._rewrite_cipher_method(m, src, finding, recipe)
                if edit is None:
                    failed.append((finding.finding_id, "Could not rewrite Java cipher method safely."))
                    continue
                edits.append(edit)
                needed_helpers.append(_JAVA_AESGCM_HELPERS)

        migrated_text, accepted, conflicts = apply_byte_edits(src, edits)
        failed.extend(conflicts)
        if not accepted:
            return FileTransformationResult(
                file_path=rel_path,
                language=Language.JAVA,
                changed=False,
                original_content=original,
                migrated_content=original,
                failed_findings=failed,
                notes=notes,
            )

        migrated_text = self._inject_imports_and_helpers(migrated_text, needed_imports, needed_helpers, classes)
        # Re-parse with Tree-sitter Java to ensure valid AST
        re_tree = parser.parse(migrated_text.encode("utf-8"))
        if re_tree.root_node.has_error:
            return FileTransformationResult(
                file_path=rel_path,
                language=Language.JAVA,
                changed=False,
                original_content=original,
                migrated_content=original,
                failed_findings=[(f.finding_id, "Transformed Java code failed AST syntax validation.") for f, _ in findings_with_recipes],
            )

        applied_recipes = list(dict.fromkeys(e.recipe_id for e in accepted))
        transformed_ids = list(dict.fromkeys(e.finding_id for e in accepted))
        return FileTransformationResult(
            file_path=rel_path,
            language=Language.JAVA,
            changed=migrated_text != original,
            original_content=original,
            migrated_content=migrated_text,
            applied_recipes=applied_recipes,
            transformed_finding_ids=transformed_ids,
            failed_findings=failed,
            notes=notes,
        )

    @staticmethod
    def _find_literal_in_invocation(invocations: list[Node], line: int, src: bytes) -> Node | None:
        for inv in invocations:
            if (inv.start_point[0] + 1) != line:
                continue
            args = inv.child_by_field_name("arguments")
            if args is None:
                continue
            for child in _walk(args):
                if child.type == "string_literal":
                    return child
        return None

    @staticmethod
    def _extract_method_params(method_node: Node, src: bytes) -> list[tuple[str, str]]:
        params_node = method_node.child_by_field_name("parameters")
        if params_node is None:
            return []
        result: list[tuple[str, str]] = []
        for child in params_node.children:
            if child.type == "formal_parameter":
                t_n = child.child_by_field_name("type")
                n_n = child.child_by_field_name("name")
                if t_n and n_n:
                    result.append((_node_text(t_n, src).strip(), _node_text(n_n, src).strip()))
        return result

    def _rewrite_password_method(
        self,
        method_node: Node,
        src: bytes,
        finding: CryptoFinding,
        recipe: RecipeSpec,
    ) -> ByteSpanEdit | None:
        body = method_node.child_by_field_name("body")
        ret_type_n = method_node.child_by_field_name("type")
        params = self._extract_method_params(method_node, src)
        if body is None or ret_type_n is None or not params:
            return None
        ret_type = _node_text(ret_type_n, src).strip()
        is_verify = finding.operation == CryptoOperation.PASSWORD_VERIFICATION or ret_type == "boolean"
        if is_verify and len(params) >= 2:
            pw_var, hash_var = params[0][1], params[1][1]
            if "hash" in pw_var.lower() and "hash" not in hash_var.lower():
                hash_var, pw_var = pw_var, hash_var
            new_block = f"{{\n        return _qshieldVerifyPassword({pw_var}, {hash_var});\n    }}"
        else:
            pw_var = params[0][1]
            new_block = f"{{\n        return _qshieldHashPassword({pw_var});\n    }}"
        return ByteSpanEdit(body.start_byte, body.end_byte, new_block, finding.finding_id, recipe.recipe_id)

    def _rewrite_cipher_method(
        self,
        method_node: Node,
        src: bytes,
        finding: CryptoFinding,
        recipe: RecipeSpec,
    ) -> ByteSpanEdit | None:
        body = method_node.child_by_field_name("body")
        params = self._extract_method_params(method_node, src)
        if body is None or len(params) < 2:
            return None
        p0_type, p0_name = params[0]
        p1_type, p1_name = params[1]

        # Identify data vs key parameter
        data_param, data_type = p0_name, p0_type
        key_param, key_type = p1_name, p1_type
        if "key" in p0_name.lower() and "key" not in p1_name.lower():
            key_param, key_type = p0_name, p0_type
            data_param, data_type = p1_name, p1_type

        key_expr = f"{key_param}.getEncoded()" if "SecretKey" in key_type or "Key" in key_type else (
            f"{key_param}.getBytes(java.nio.charset.StandardCharsets.UTF_8)" if key_type == "String" else key_param
        )

        is_decrypt = finding.operation == CryptoOperation.DATA_DECRYPTION
        if is_decrypt:
            if data_type == "String":
                in_expr = f"java.util.Base64.getDecoder().decode({data_param})"
                ret_expr = "new String(_qshieldDecryptAesGcm(" + in_expr + ", " + key_expr + "), java.nio.charset.StandardCharsets.UTF_8)"
            else:
                ret_expr = f"_qshieldDecryptAesGcm({data_param}, {key_expr})"
            new_block = f"{{\n        return {ret_expr};\n    }}"
        else:
            if data_type == "String":
                in_expr = f"{data_param}.getBytes(java.nio.charset.StandardCharsets.UTF_8)"
                ret_expr = f"java.util.Base64.getEncoder().encodeToString(_qshieldEncryptAesGcm({in_expr}, {key_expr}))"
            else:
                ret_expr = f"_qshieldEncryptAesGcm({data_param}, {key_expr})"
            new_block = f"{{\n        return {ret_expr};\n    }}"
        return ByteSpanEdit(body.start_byte, body.end_byte, new_block, finding.finding_id, recipe.recipe_id)

    @staticmethod
    def _inject_imports_and_helpers(
        source: str,
        imports_to_add: list[str],
        helpers_to_add: list[str],
        _classes: list[Node],
    ) -> str:
        out = source
        for imp in dict.fromkeys(imports_to_add):
            if imp not in out:
                pkg_m = re.search(r"^(package\s+[^;]+;\s*\n)", out, re.MULTILINE)
                if pkg_m:
                    idx = pkg_m.end()
                    out = out[:idx] + imp + "\n" + out[idx:]
                else:
                    out = imp + "\n" + out

        for helper in dict.fromkeys(helpers_to_add):
            first_sig = helper.strip().splitlines()[0].split("(")[0].strip()
            if first_sig not in out:
                last_brace = out.rfind("}")
                if last_brace != -1:
                    out = out[:last_brace] + "\n" + helper + "\n" + out[last_brace:]
        return out
