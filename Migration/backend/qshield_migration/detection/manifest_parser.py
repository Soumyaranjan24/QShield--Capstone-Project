"""Build and dependency manifest parser for Python, Java, C, and C++ projects."""

from __future__ import annotations

import json
import re
import tomllib
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

from qshield_migration.schemas import Language


@dataclass
class ManifestInfo:
    path: str
    language_hint: Language
    manager: str
    dependencies: dict[str, str | None] = field(default_factory=dict)
    raw_metadata: dict[str, str] = field(default_factory=dict)


_REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*([><=!~]=?.*?)?\s*(?:#.*)?$")
_GRADLE_DEP_RE = re.compile(
    r"""(?:implementation|api|compileOnly|runtimeOnly|testImplementation)\s*\(?\s*['"]([^:'"]+):([^:'"]+)(?::([^'"]+))?['"]\s*\)?"""
)
_CMAKE_FIND_RE = re.compile(r"find_package\s*\(\s*([A-Za-z0-9_]+)(?:\s+([0-9.]+))?", re.IGNORECASE)
_CMAKE_LINK_RE = re.compile(r"target_link_libraries\s*\(([^)]+)\)", re.IGNORECASE | re.DOTALL)


def parse_requirements_txt(path: Path, rel_path: str) -> ManifestInfo:
    deps: dict[str, str | None] = {}
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("-"):
            continue
        m = _REQ_LINE_RE.match(stripped)
        if m:
            pkg = m.group(1).lower()
            ver = (m.group(2) or "").strip() or None
            deps[pkg] = ver
    return ManifestInfo(path=rel_path, language_hint=Language.PYTHON, manager="pip", dependencies=deps)


def parse_pyproject_toml(path: Path, rel_path: str) -> ManifestInfo:
    deps: dict[str, str | None] = {}
    meta: dict[str, str] = {}
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return ManifestInfo(path=rel_path, language_hint=Language.PYTHON, manager="pip", dependencies=deps)

    project = data.get("project", {})
    if isinstance(project, dict):
        if "requires-python" in project:
            meta["requires-python"] = str(project["requires-python"])
        for item in project.get("dependencies", []) or []:
            if isinstance(item, str):
                m = _REQ_LINE_RE.match(item)
                if m:
                    deps[m.group(1).lower()] = (m.group(2) or "").strip() or None
    poetry_deps = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
    if isinstance(poetry_deps, dict):
        for k, v in poetry_deps.items():
            if k.lower() != "python":
                deps[k.lower()] = str(v) if v else None
    return ManifestInfo(
        path=rel_path,
        language_hint=Language.PYTHON,
        manager="pip",
        dependencies=deps,
        raw_metadata=meta,
    )


def parse_pom_xml(path: Path, rel_path: str) -> ManifestInfo:
    deps: dict[str, str | None] = {}
    meta: dict[str, str] = {}
    try:
        tree = ET.parse(path)
        root = tree.getroot()
        ns = ""
        if root.tag.startswith("{"):
            ns = root.tag.split("}", 1)[0] + "}"
        props = root.find(f"{ns}properties")
        if props is not None:
            for child in props:
                tag = child.tag.replace(ns, "")
                if tag in ("java.version", "maven.compiler.source", "maven.compiler.target") and child.text:
                    meta[tag] = child.text.strip()
        for dep in root.findall(f".//{ns}dependency"):
            gid = dep.findtext(f"{ns}groupId", "").strip()
            aid = dep.findtext(f"{ns}artifactId", "").strip()
            ver = dep.findtext(f"{ns}version", "").strip() or None
            if gid and aid:
                deps[f"{gid}:{aid}"] = ver
    except Exception:
        pass
    return ManifestInfo(
        path=rel_path,
        language_hint=Language.JAVA,
        manager="maven",
        dependencies=deps,
        raw_metadata=meta,
    )


def parse_gradle(path: Path, rel_path: str) -> ManifestInfo:
    deps: dict[str, str | None] = {}
    content = path.read_text(encoding="utf-8", errors="ignore")
    for m in _GRADLE_DEP_RE.finditer(content):
        deps[f"{m.group(1)}:{m.group(2)}"] = m.group(3)
    return ManifestInfo(path=rel_path, language_hint=Language.JAVA, manager="gradle", dependencies=deps)


def parse_cmake(path: Path, rel_path: str) -> ManifestInfo:
    deps: dict[str, str | None] = {}
    meta: dict[str, str] = {}
    content = path.read_text(encoding="utf-8", errors="ignore")
    for m in _CMAKE_FIND_RE.finditer(content):
        deps[m.group(1)] = m.group(2)
    for m in _CMAKE_LINK_RE.finditer(content):
        tokens = m.group(1).split()
        for tok in tokens:
            if "openssl" in tok.lower() or "crypto" in tok.lower() or "sodium" in tok.lower():
                deps.setdefault(tok, None)
    if re.search(r"CXX|CMAKE_CXX_STANDARD|add_executable\s*\([^)]*\.(?:cpp|cc|cxx)", content, re.I):
        meta["has_cxx"] = "true"
    if re.search(r"add_(?:executable|library)\s*\([^)]*\.c\b", content, re.I):
        meta["has_c"] = "true"
    lang = Language.CPP if meta.get("has_cxx") == "true" and meta.get("has_c") != "true" else Language.C
    return ManifestInfo(
        path=rel_path,
        language_hint=lang,
        manager="cmake",
        dependencies=deps,
        raw_metadata=meta,
    )


def parse_vcpkg_json(path: Path, rel_path: str) -> ManifestInfo:
    deps: dict[str, str | None] = {}
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        for item in data.get("dependencies", []) or []:
            if isinstance(item, str):
                deps[item] = None
            elif isinstance(item, dict) and "name" in item:
                deps[item["name"]] = item.get("version>=") or item.get("version")
    except Exception:
        pass
    return ManifestInfo(path=rel_path, language_hint=Language.CPP, manager="vcpkg", dependencies=deps)


def discover_manifests(repo_root: Path) -> list[ManifestInfo]:
    manifests: list[ManifestInfo] = []
    skip_dirs = {".git", "node_modules", ".venv", "venv", "__pycache__", "target", "build", "dist"}
    for path in repo_root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in skip_dirs for part in path.parts):
            continue
        rel = path.relative_to(repo_root).as_posix()
        name = path.name.lower()
        if name == "requirements.txt" or (name.startswith("requirements") and name.endswith(".txt")):
            manifests.append(parse_requirements_txt(path, rel))
        elif name == "pyproject.toml":
            manifests.append(parse_pyproject_toml(path, rel))
        elif name == "pom.xml":
            manifests.append(parse_pom_xml(path, rel))
        elif name in ("build.gradle", "build.gradle.kts"):
            manifests.append(parse_gradle(path, rel))
        elif name == "cmakelists.txt":
            manifests.append(parse_cmake(path, rel))
        elif name == "vcpkg.json":
            manifests.append(parse_vcpkg_json(path, rel))
    return manifests
