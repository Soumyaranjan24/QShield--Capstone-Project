"""Automatic language and dependency manifest detection."""

from .language_detector import LanguageDetector
from .manifest_parser import ManifestInfo, discover_manifests

__all__ = ["LanguageDetector", "ManifestInfo", "discover_manifests"]
