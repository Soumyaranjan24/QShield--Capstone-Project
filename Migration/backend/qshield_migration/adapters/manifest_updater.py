"""Dependency and build manifest updater for Python, Java, C, and C++ projects."""

from __future__ import annotations

import re
from pathlib import Path

from qshield_migration.schemas import DependencyUpdateRecord, RecipeSpec


class ManifestUpdater:
    """Applies required dependency updates to requirements.txt and CMakeLists.txt safely."""

    def apply_updates(
        self,
        repo_root: Path,
        applied_recipes: list[RecipeSpec],
    ) -> list[DependencyUpdateRecord]:
        records: list[DependencyUpdateRecord] = []
        seen: set[tuple[str, str]] = set()

        for recipe in applied_recipes:
            for dep in recipe.dependency_modifications:
                key = (dep.manager, dep.package_name.lower())
                if key in seen:
                    continue
                seen.add(key)

                if dep.manager == "pip":
                    records.extend(self._update_python_requirements(repo_root, dep.package_name, dep.version_constraint, dep.action))
                elif dep.manager == "cmake":
                    records.extend(self._update_cmake(repo_root, dep.package_name, dep.action))

        return records

    def _update_python_requirements(
        self,
        repo_root: Path,
        package_name: str,
        version_constraint: str,
        action: str,
    ) -> list[DependencyUpdateRecord]:
        req_files = [p for p in repo_root.rglob("requirements*.txt") if p.is_file()]
        if not req_files:
            target = repo_root / "requirements.txt"
            target.write_text(f"{package_name}{version_constraint}\n", encoding="utf-8")
            return [
                DependencyUpdateRecord(
                    manager="pip",
                    manifest_path="requirements.txt",
                    package_name=package_name,
                    action="created_and_added",
                    version_constraint=version_constraint,
                    applied=True,
                    details=f"Created requirements.txt with {package_name}{version_constraint}.",
                )
            ]

        updates: list[DependencyUpdateRecord] = []
        target = sorted(req_files, key=lambda p: len(p.parts))[0]
        rel = target.relative_to(repo_root).as_posix()
        text = target.read_text(encoding="utf-8", errors="ignore")
        pkg_re = re.compile(rf"^\s*{re.escape(package_name)}(?:\s*[><=!~].*)?$", re.IGNORECASE | re.MULTILINE)
        if pkg_re.search(text):
            updates.append(
                DependencyUpdateRecord(
                    manager="pip",
                    manifest_path=rel,
                    package_name=package_name,
                    action="verified_present",
                    version_constraint=version_constraint,
                    applied=False,
                    details=f"{package_name} already declared in {rel}.",
                )
            )
        else:
            sep = "" if (not text or text.endswith("\n")) else "\n"
            new_text = f"{text}{sep}{package_name}{version_constraint}\n"
            target.write_text(new_text, encoding="utf-8")
            updates.append(
                DependencyUpdateRecord(
                    manager="pip",
                    manifest_path=rel,
                    package_name=package_name,
                    action=action,
                    version_constraint=version_constraint,
                    applied=True,
                    details=f"Added {package_name}{version_constraint} to {rel}.",
                )
            )
        return updates

    def _update_cmake(
        self,
        repo_root: Path,
        package_name: str,
        action: str,
    ) -> list[DependencyUpdateRecord]:
        cmake_files = [p for p in repo_root.rglob("CMakeLists.txt") if p.is_file()]
        if not cmake_files:
            return []
        target = sorted(cmake_files, key=lambda p: len(p.parts))[0]
        rel = target.relative_to(repo_root).as_posix()
        text = target.read_text(encoding="utf-8", errors="ignore")

        if package_name.lower() == "openssl":
            has_find = bool(re.search(r"find_package\s*\(\s*OpenSSL", text, re.I))
            has_link = bool(re.search(r"OpenSSL::Crypto", text, re.I))
            if has_find and has_link:
                return [
                    DependencyUpdateRecord(
                        manager="cmake",
                        manifest_path=rel,
                        package_name="OpenSSL",
                        action="verified_present",
                        applied=False,
                        details=f"OpenSSL package and OpenSSL::Crypto link already configured in {rel}.",
                    )
                ]
            updated = text
            if not has_find:
                updated = re.sub(
                    r"(project\s*\([^)]+\)\s*\n)",
                    r"\1find_package(OpenSSL REQUIRED)\n",
                    updated,
                    count=1,
                    flags=re.IGNORECASE,
                )
                if "find_package(OpenSSL" not in updated:
                    updated = "find_package(OpenSSL REQUIRED)\n" + updated
            if not has_link:
                # Add OpenSSL::Crypto to target_link_libraries or append guidance
                if re.search(r"target_link_libraries\s*\(", updated, re.I):
                    updated = re.sub(
                        r"(target_link_libraries\s*\([^)]+?)\)",
                        r"\1 OpenSSL::Crypto)",
                        updated,
                        flags=re.IGNORECASE,
                    )
                else:
                    updated += "\n# QShield: ensure targets link OpenSSL::Crypto\nlink_libraries(OpenSSL::Crypto)\n"
            target.write_text(updated, encoding="utf-8")
            return [
                DependencyUpdateRecord(
                    manager="cmake",
                    manifest_path=rel,
                    package_name="OpenSSL",
                    action=action,
                    applied=True,
                    details=f"Ensured find_package(OpenSSL REQUIRED) and OpenSSL::Crypto linking in {rel}.",
                )
            ]
        return []
