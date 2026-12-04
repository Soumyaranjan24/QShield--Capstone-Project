"""C and C++ Tree-sitter AST-anchored cryptographic source transformation adapters."""

from __future__ import annotations

import re
from pathlib import Path

import tree_sitter_c
import tree_sitter_cpp
from tree_sitter import Language as TSLanguage
from tree_sitter import Node
from tree_sitter import Parser as TSParser

from qshield_migration.schemas import CryptoFinding, CryptoOperation, Language, RecipeSpec

from .base import BaseLanguageAdapter, ByteSpanEdit, FileTransformationResult, apply_byte_edits

_C_LANG = TSLanguage(tree_sitter_c.language())
_CPP_LANG = TSLanguage(tree_sitter_cpp.language())

_C_RAND_HELPER = """
static int qshield_secure_rand_int(void) {
    unsigned int val = 0;
    if (RAND_bytes((unsigned char *)&val, sizeof(val)) != 1) {
        return -1;
    }
    return (int)(val & 0x7FFFFFFFU);
}
"""

_C_SHA256_ONESHOT_HELPER = """
static int qshield_sha256_digest(const unsigned char *data, size_t len, unsigned char *out_buf) {
    unsigned int out_len = 0;
    return EVP_Digest(data, len, out_buf, &out_len, EVP_sha256(), NULL);
}
"""

_C_PBKDF2_HELPER = """
static int qshield_hash_password_pbkdf2(const char *password, char *out_hex_buf, size_t out_buf_size) {
    unsigned char salt[16];
    unsigned char dk[32];
    if (!password || !out_hex_buf || out_buf_size < 110) return 0;
    if (RAND_bytes(salt, sizeof(salt)) != 1) return 0;
    if (PKCS5_PBKDF2_HMAC(password, (int)strlen(password), salt, sizeof(salt), 210000, EVP_sha256(), sizeof(dk), dk) != 1) {
        return 0;
    }
    /* Format: $pbkdf2-sha256$210000$<32-hex-salt>$<64-hex-dk> */
    int pos = snprintf(out_hex_buf, out_buf_size, "$pbkdf2-sha256$210000$");
    if (pos < 0) return 0;
    for (size_t i = 0; i < sizeof(salt) && (size_t)(pos + 2) < out_buf_size; ++i) {
        pos += snprintf(out_hex_buf + pos, out_buf_size - (size_t)pos, "%02x", salt[i]);
    }
    if ((size_t)(pos + 1) < out_buf_size) out_hex_buf[pos++] = '$';
    for (size_t i = 0; i < sizeof(dk) && (size_t)(pos + 2) < out_buf_size; ++i) {
        pos += snprintf(out_hex_buf + pos, out_buf_size - (size_t)pos, "%02x", dk[i]);
    }
    return 1;
}
"""

_C_AESGCM_HELPER = """
static int qshield_aes256_gcm_encrypt(
    const unsigned char *plaintext, int plaintext_len,
    const unsigned char *key,
    unsigned char *iv_out, unsigned char *ciphertext, unsigned char *tag_out
) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len = 0, ciphertext_len = 0;
    if (!ctx) return -1;
    if (RAND_bytes(iv_out, 12) != 1) { EVP_CIPHER_CTX_free(ctx); return -1; }
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1 ||
        EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv_out) != 1 ||
        EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, plaintext_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    ciphertext_len = len;
    if (EVP_EncryptFinal_ex(ctx, ciphertext + len, &len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    ciphertext_len += len;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag_out) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    EVP_CIPHER_CTX_free(ctx);
    return ciphertext_len;
}
"""

_CPP_RAND_HELPER = """
namespace qshield {
inline uint32_t secure_random_uint32() {
    uint32_t val = 0;
    if (RAND_bytes(reinterpret_cast<unsigned char*>(&val), sizeof(val)) != 1) {
        throw std::runtime_error("OpenSSL RAND_bytes failed");
    }
    return val;
}
} // namespace qshield
"""

_CPP_SHA256_HELPER = """
namespace qshield {
inline std::vector<unsigned char> sha256_digest_raii(const unsigned char* data, size_t len) {
    using MdCtxPtr = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
    MdCtxPtr ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!ctx) throw std::runtime_error("Failed to allocate EVP_MD_CTX");
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    unsigned int out_len = 0;
    if (EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1 ||
        EVP_DigestUpdate(ctx.get(), data, len) != 1 ||
        EVP_DigestFinal_ex(ctx.get(), out.data(), &out_len) != 1) {
        throw std::runtime_error("EVP SHA-256 digest failed");
    }
    out.resize(out_len);
    return out;
}
} // namespace qshield
"""

_CPP_PBKDF2_HELPER = """
namespace qshield {
inline std::string hash_password_pbkdf2(const std::string& password) {
    unsigned char salt[16];
    unsigned char dk[32];
    if (RAND_bytes(salt, sizeof(salt)) != 1) {
        throw std::runtime_error("RAND_bytes failed for password salt");
    }
    if (PKCS5_PBKDF2_HMAC(password.c_str(), static_cast<int>(password.size()),
                          salt, sizeof(salt), 210000, EVP_sha256(), sizeof(dk), dk) != 1) {
        throw std::runtime_error("PKCS5_PBKDF2_HMAC failed");
    }
    static const char hex[] = "0123456789abcdef";
    std::string res = "$pbkdf2-sha256$210000$";
    for (unsigned char b : salt) { res.push_back(hex[b >> 4]); res.push_back(hex[b & 0xf]); }
    res.push_back('$');
    for (unsigned char b : dk) { res.push_back(hex[b >> 4]); res.push_back(hex[b & 0xf]); }
    return res;
}
} // namespace qshield
"""

_CPP_AESGCM_HELPER = """
namespace qshield {
inline std::vector<unsigned char> aes256_gcm_encrypt_raii(
    const std::vector<unsigned char>& plaintext,
    const unsigned char* key32
) {
    using CipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
    CipherCtxPtr ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    if (!ctx) throw std::runtime_error("Failed to allocate EVP_CIPHER_CTX");
    unsigned char iv[12];
    if (RAND_bytes(iv, sizeof(iv)) != 1) throw std::runtime_error("RAND_bytes failed for GCM IV");
    std::vector<unsigned char> out(12 + plaintext.size() + 16);
    std::copy(iv, iv + 12, out.begin());
    int len = 0, total = 0;
    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) != 1 ||
        EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key32, iv) != 1 ||
        EVP_EncryptUpdate(ctx.get(), out.data() + 12, &len, plaintext.data(), static_cast<int>(plaintext.size())) != 1) {
        throw std::runtime_error("AES-256-GCM encryption failed");
    }
    total = len;
    if (EVP_EncryptFinal_ex(ctx.get(), out.data() + 12 + total, &len) != 1) {
        throw std::runtime_error("AES-256-GCM finalization failed");
    }
    total += len;
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, 16, out.data() + 12 + total) != 1) {
        throw std::runtime_error("AES-256-GCM tag extraction failed");
    }
    out.resize(12 + total + 16);
    return out;
}
} // namespace qshield
"""


def _walk(node: Node):
    yield node
    for c in node.children:
        yield from _walk(c)


def _node_text(node: Node, src: bytes) -> str:
    return src[node.start_byte : node.end_byte].decode("utf-8", errors="ignore")


class _BaseCLikeAdapter(BaseLanguageAdapter):
    def __init__(self, lang: Language, ts_lang: TSLanguage) -> None:
        self.language = lang
        self._ts_lang = ts_lang

    def transform_file(
        self,
        file_path: Path,
        rel_path: str,
        findings_with_recipes: list[tuple[CryptoFinding, RecipeSpec]],
    ) -> FileTransformationResult:
        original = file_path.read_text(encoding="utf-8", errors="ignore")
        src = original.encode("utf-8")
        parser = TSParser(self._ts_lang)
        tree = parser.parse(src)
        root = tree.root_node

        if root.has_error:
            return FileTransformationResult(
                file_path=rel_path,
                language=self.language,
                changed=False,
                original_content=original,
                migrated_content=original,
                failed_findings=[(f.finding_id, f"Original {self.language.value.upper()} source has syntax errors.") for f, _ in findings_with_recipes],
            )

        calls = [n for n in _walk(root) if n.type == "call_expression"]
        funcs = [n for n in _walk(root) if n.type == "function_definition"]

        edits: list[ByteSpanEdit] = []
        needed_includes: list[str] = []
        needed_helpers: list[str] = []
        failed: list[tuple[str, str]] = []
        notes: list[str] = []

        def enclosing_func(line: int) -> Node | None:
            for fn in funcs:
                if (fn.start_point[0] + 1) <= line <= (fn.end_point[0] + 1):
                    return fn
            return None

        for finding, recipe in findings_with_recipes:
            line_calls = [c for c in calls if (c.start_point[0] + 1) == finding.line_number]

            if recipe.recipe_id in ("C-HASH-EVP-SHA256-001", "CPP-HASH-EVP-SHA256-001"):
                evp_call = next(
                    (c for c in line_calls if _node_text(c.child_by_field_name("function"), src).strip() in ("EVP_md5", "EVP_sha1")),  # type: ignore[arg-type]
                    None,
                )
                if evp_call is not None:
                    edits.append(ByteSpanEdit(evp_call.start_byte, evp_call.end_byte, "EVP_sha256()", finding.finding_id, recipe.recipe_id))
                    needed_includes.append("#include <openssl/evp.h>")
                    continue

                oneshot = next(
                    (c for c in line_calls if _node_text(c.child_by_field_name("function"), src).strip() in ("MD5", "SHA1")),  # type: ignore[arg-type]
                    None,
                )
                if oneshot is not None:
                    args_n = oneshot.child_by_field_name("arguments")
                    arg_nodes = [c for c in (args_n.named_children if args_n else [])]
                    args_list = [_node_text(a, src).strip() for a in arg_nodes]
                    args_inner = ", ".join(args_list)
                    needed_includes.append("#include <openssl/evp.h>")
                    if self.language == Language.CPP:
                        needed_includes.extend(["#include <memory>", "#include <stdexcept>", "#include <vector>"])
                        needed_helpers.append(_CPP_SHA256_HELPER)
                        repl = (
                            f"EVP_Digest({args_list[0]}, {args_list[1]}, {args_list[2]}, nullptr, EVP_sha256(), nullptr)"
                            if len(args_list) >= 3
                            else None
                        )
                    else:
                        needed_helpers.append(_C_SHA256_ONESHOT_HELPER)
                        repl = f"qshield_sha256_digest({args_inner})" if len(args_list) >= 3 else None
                    if repl:
                        edits.append(ByteSpanEdit(oneshot.start_byte, oneshot.end_byte, repl, finding.finding_id, recipe.recipe_id))
                    else:
                        failed.append((finding.finding_id, "Unsupported MD5/SHA1 one-shot signature."))
                else:
                    failed.append((finding.finding_id, "Could not locate hash AST call expression."))

            elif recipe.recipe_id in ("C-RANDOM-OPENSSL-001", "CPP-RANDOM-OPENSSL-001"):
                rand_call = next(
                    (c for c in line_calls if _node_text(c.child_by_field_name("function"), src).strip().split("::")[-1] == "rand"),  # type: ignore[arg-type]
                    None,
                )
                if rand_call is None:
                    failed.append((finding.finding_id, "Could not locate `rand()` AST call expression."))
                    continue
                needed_includes.append("#include <openssl/rand.h>")
                if self.language == Language.CPP:
                    needed_includes.extend(["#include <cstdint>", "#include <stdexcept>"])
                    needed_helpers.append(_CPP_RAND_HELPER)
                    repl = "qshield::secure_random_uint32()"
                else:
                    needed_helpers.append(_C_RAND_HELPER)
                    repl = "qshield_secure_rand_int()"
                edits.append(ByteSpanEdit(rand_call.start_byte, rand_call.end_byte, repl, finding.finding_id, recipe.recipe_id))

            elif recipe.recipe_id in ("C-CIPHER-AESGCM-001", "CPP-CIPHER-AESGCM-001"):
                weak_cipher = next(
                    (
                        c
                        for c in line_calls
                        if _node_text(c.child_by_field_name("function"), src).strip()
                        in (
                            "EVP_des_ecb",
                            "EVP_des_cbc",
                            "EVP_des_ede3_cbc",
                            "EVP_des_ede3_ecb",
                            "EVP_aes_128_ecb",
                            "EVP_aes_192_ecb",
                            "EVP_aes_256_ecb",
                        )
                    ),
                    None,
                )
                if weak_cipher is None:
                    failed.append((finding.finding_id, "Cipher API not matched to supported EVP selector."))
                    continue
                needed_includes.extend(["#include <openssl/evp.h>", "#include <openssl/rand.h>"])
                if self.language == Language.CPP:
                    needed_includes.extend(["#include <algorithm>", "#include <memory>", "#include <stdexcept>", "#include <vector>"])
                    needed_helpers.append(_CPP_AESGCM_HELPER)
                else:
                    needed_helpers.append(_C_AESGCM_HELPER)
                edits.append(ByteSpanEdit(weak_cipher.start_byte, weak_cipher.end_byte, "EVP_aes_256_gcm()", finding.finding_id, recipe.recipe_id))
                notes.append(
                    f"Cipher upgraded to EVP_aes_256_gcm(); authenticated GCM helper "
                    f"({'qshield::aes256_gcm_encrypt_raii' if self.language == Language.CPP else 'qshield_aes256_gcm_encrypt'}) "
                    "injected. Ensure caller sets 12-byte IV via RAND_bytes and verifies 16-byte tag."
                )

            elif recipe.recipe_id in ("C-PASSWORD-PBKDF2-001", "CPP-PASSWORD-PBKDF2-001"):
                fn = enclosing_func(finding.line_number)
                if fn is None:
                    failed.append((finding.finding_id, "Password hash call is outside a function."))
                    continue
                needed_includes.extend(["#include <openssl/evp.h>", "#include <openssl/rand.h>"])
                if self.language == Language.CPP:
                    needed_includes.extend(["#include <stdexcept>", "#include <string>"])
                    needed_helpers.append(_CPP_PBKDF2_HELPER)
                    # Replace weak call or method body if single-parameter std::string password hash
                    body = fn.child_by_field_name("body")
                    params_txt = _node_text(fn.child_by_field_name("declarator"), src) if fn.child_by_field_name("declarator") else ""
                    m_param = re.search(r"(?:std::)?string\s*&?\s*([A-Za-z_][A-Za-z0-9_]*)", params_txt)
                    if body is not None and m_param and "std::string" in _node_text(fn, src).splitlines()[0]:
                        edits.append(
                            ByteSpanEdit(
                                body.start_byte,
                                body.end_byte,
                                f"{{\n    return qshield::hash_password_pbkdf2({m_param.group(1)});\n}}",
                                finding.finding_id,
                                recipe.recipe_id,
                            )
                        )
                    else:
                        # Upgrade EVP call in-place and include PBKDF2 helper
                        evp_call = next((c for c in line_calls if "EVP_" in _node_text(c, src)), None)
                        if evp_call is not None:
                            edits.append(ByteSpanEdit(evp_call.start_byte, evp_call.end_byte, "EVP_sha256()", finding.finding_id, recipe.recipe_id))
                        else:
                            failed.append((finding.finding_id, "C++ password signature requires manual integration with qshield::hash_password_pbkdf2."))
                else:
                    needed_includes.extend(["#include <stdio.h>", "#include <string.h>"])
                    needed_helpers.append(_C_PBKDF2_HELPER)
                    # If function takes (const char* password, char* out, ...) rewrite cleanly, else upgrade EVP/flag
                    body = fn.child_by_field_name("body")
                    decl_txt = _node_text(fn.child_by_field_name("declarator"), src) if fn.child_by_field_name("declarator") else ""
                    m_args = re.findall(r"(?:const\s+)?char\s*\*\s*([A-Za-z_][A-Za-z0-9_]*)", decl_txt)
                    if body is not None and len(m_args) >= 2:
                        edits.append(
                            ByteSpanEdit(
                                body.start_byte,
                                body.end_byte,
                                f"{{\n    return qshield_hash_password_pbkdf2({m_args[0]}, {m_args[1]}, 128);\n}}",
                                finding.finding_id,
                                recipe.recipe_id,
                            )
                        )
                    else:
                        evp_call = next((c for c in line_calls if "EVP_" in _node_text(c, src)), None)
                        if evp_call is not None:
                            edits.append(ByteSpanEdit(evp_call.start_byte, evp_call.end_byte, "EVP_sha256()", finding.finding_id, recipe.recipe_id))
                        else:
                            failed.append((finding.finding_id, "C password function buffer signature requires manual integration with qshield_hash_password_pbkdf2."))

        migrated_text, accepted, conflicts = apply_byte_edits(src, edits)
        failed.extend(conflicts)
        if not accepted:
            return FileTransformationResult(
                file_path=rel_path,
                language=self.language,
                changed=False,
                original_content=original,
                migrated_content=original,
                failed_findings=failed,
                notes=notes,
            )

        migrated_text = self._inject_includes_and_helpers(migrated_text, needed_includes, needed_helpers)
        re_tree = parser.parse(migrated_text.encode("utf-8"))
        if re_tree.root_node.has_error:
            return FileTransformationResult(
                file_path=rel_path,
                language=self.language,
                changed=False,
                original_content=original,
                migrated_content=original,
                failed_findings=[(f.finding_id, f"Transformed {self.language.value.upper()} code failed AST syntax validation.") for f, _ in findings_with_recipes],
            )

        return FileTransformationResult(
            file_path=rel_path,
            language=self.language,
            changed=migrated_text != original,
            original_content=original,
            migrated_content=migrated_text,
            applied_recipes=list(dict.fromkeys(e.recipe_id for e in accepted)),
            transformed_finding_ids=list(dict.fromkeys(e.finding_id for e in accepted)),
            failed_findings=failed,
            notes=notes,
        )

    @staticmethod
    def _inject_includes_and_helpers(
        source: str,
        includes_to_add: list[str],
        helpers_to_add: list[str],
    ) -> str:
        lines = source.splitlines(keepends=True)
        last_inc_idx = 0
        for idx, line in enumerate(lines):
            if line.lstrip().startswith("#include"):
                last_inc_idx = idx + 1

        existing_inc = {ln.strip() for ln in lines if ln.lstrip().startswith("#include")}
        new_incs = [inc for inc in dict.fromkeys(includes_to_add) if inc.strip() not in existing_inc]
        new_helpers = [h for h in dict.fromkeys(helpers_to_add) if h.strip().splitlines()[1 if h.strip().startswith("namespace") else 0].strip() not in source]

        block = ""
        if new_incs:
            block += "\n".join(new_incs) + "\n"
        if new_helpers:
            block += "\n" + "\n".join(new_helpers) + "\n"
        if not block:
            return source

        before = "".join(lines[:last_inc_idx])
        after = "".join(lines[last_inc_idx:])
        return before + block + after


class CAdapter(_BaseCLikeAdapter):
    def __init__(self) -> None:
        super().__init__(Language.C, _C_LANG)


class CppAdapter(_BaseCLikeAdapter):
    def __init__(self) -> None:
        super().__init__(Language.CPP, _CPP_LANG)
