"""Versioned migration recipe specification schemas."""

from __future__ import annotations

from pydantic import BaseModel, Field

from .enums import CryptoOperation, Language, RecipeStatus


class DependencyChangeSpec(BaseModel):
    manager: str = Field(..., description="Package/build manager: pip, maven, gradle, cmake")
    package_name: str
    version_constraint: str = ""
    action: str = Field("add", description="add, upgrade, ensure, note")
    manifest_file: str = ""


class RecipeTestCaseSpec(BaseModel):
    name: str
    description: str
    kind: str = Field(..., description="transformation, syntax, functional, security, negative")


class RecipeSpec(BaseModel):
    recipe_id: str = Field(..., description="Unique stable recipe identifier, e.g. PY-PASSWORD-MD5-001")
    version: str = Field("1.0.0", description="Semantic recipe version")
    title: str
    language: Language
    library: str
    supported_library_versions: str = "*"
    original_api: str
    original_algorithm: str
    operation: CryptoOperation
    required_context: list[str] = Field(default_factory=list)
    replacement_api: str
    replacement_algorithm: str
    transformation_logic: str
    dependency_modifications: list[DependencyChangeSpec] = Field(default_factory=list)
    configuration_modifications: list[str] = Field(default_factory=list)
    validation_requirements: list[str] = Field(default_factory=list)
    compatibility_constraints: list[str] = Field(default_factory=list)
    rollback_strategy: str = "Restore pre-migration file snapshot from rollback archive."
    known_limitations: list[str] = Field(default_factory=list)
    test_cases: list[RecipeTestCaseSpec] = Field(default_factory=list)
    status: RecipeStatus = RecipeStatus.READY
    auto_applicable: bool = True
    category: str = ""
