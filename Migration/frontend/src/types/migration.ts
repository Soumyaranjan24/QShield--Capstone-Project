export type Language = "python" | "java" | "c" | "cpp" | "unknown";

export type MigrationLifecycle =
  | "PENDING"
  | "QUEUED"
  | "ANALYZING"
  | "TRANSFORMING"
  | "VALIDATING"
  | "PACKAGING"
  | "COMPLETED"
  | "PARTIAL"
  | "FAILED"
  | "CANCELLED"
  | "MANUAL_REVIEW";

export type ValidationStatus = "PASSED" | "FAILED" | "PARTIAL" | "NOT_RUN" | "MANUAL_REVIEW";

export type FindingDisposition =
  | "ELIGIBLE"
  | "TRANSFORMED"
  | "FAILED"
  | "MANUAL_REVIEW"
  | "SKIPPED"
  | "NOT_APPLICABLE";

export interface LanguageDetectionEvidence {
  language: Language;
  file_count: number;
  files: string[];
  confidence: number;
  signals: string[];
  manifests: string[];
  detected_libraries: Record<string, string | null>;
}

export interface CryptoFinding {
  finding_id: string;
  file_path: string;
  language: Language;
  algorithm: string;
  library: string;
  library_version?: string | null;
  api: string;
  line_number: number;
  column_number: number;
  operation: string;
  evidence: string;
  confidence: number;
  imports: string[];
  function_context?: string | null;
  class_context?: string | null;
  disposition: FindingDisposition;
  matched_recipe_id?: string | null;
  matched_recipe_version?: string | null;
  replacement_algorithm?: string | null;
  replacement_api?: string | null;
  manual_review_reason?: string | null;
  ai_assistance_note?: string | null;
  ai_generated: boolean;
  is_insecure: boolean;
  category: string;
}

export interface FileDiffRecord {
  file_path: string;
  language: string;
  original_content: string;
  migrated_content: string;
  unified_diff: string;
  applied_recipes: string[];
  finding_ids: string[];
  lines_added: number;
  lines_removed: number;
}

export interface DependencyUpdateRecord {
  manager: string;
  manifest_path: string;
  package_name: string;
  action: string;
  version_constraint: string;
  applied: boolean;
  details: string;
}

export interface ValidationCheckResult {
  stage: string;
  name: string;
  language?: Language | null;
  file_path?: string | null;
  status: ValidationStatus;
  details: string;
  command?: string | null;
  exit_code?: number | null;
  duration_ms?: number | null;
}

export interface PostMigrationFindingComparison {
  finding_id: string;
  file_path: string;
  language: Language;
  original_algorithm: string;
  original_operation: string;
  status: "RESOLVED" | "REMAINING" | "NEW" | "NOT_VERIFIED" | "MANUAL_REVIEW";
  details: string;
}

export interface ValidationSummary {
  overall_status: ValidationStatus;
  stages: Record<string, ValidationStatus>;
  checks: ValidationCheckResult[];
  post_migration_comparison: PostMigrationFindingComparison[];
  resolved_count: number;
  remaining_count: number;
  new_findings_count: number;
  manual_review_count: number;
  not_verified_count: number;
}

export interface MigrationAttemptRecord {
  attempt_id: string;
  migration_id: string;
  attempt_number: number;
  status: MigrationLifecycle;
  started_at: string;
  completed_at?: string | null;
  transformed_files_count: number;
  findings_total: number;
  findings_migrated: number;
  findings_manual_review: number;
  findings_failed: number;
  validation_status: ValidationStatus;
  error_message?: string | null;
  rollback_available: boolean;
}

export interface MigrationRecord {
  migration_id: string;
  assessment_id?: string | null;
  project_name: string;
  archive_filename: string;
  archive_sha256: string;
  status: MigrationLifecycle;
  current_stage: string;
  progress_detail: string;
  created_at: string;
  updated_at: string;
  started_at?: string | null;
  completed_at?: string | null;
  languages_detected: LanguageDetectionEvidence[];
  findings: CryptoFinding[];
  diffs: FileDiffRecord[];
  dependency_updates: DependencyUpdateRecord[];
  validation: ValidationSummary;
  attempts: MigrationAttemptRecord[];
  error_message?: string | null;
  migrated_zip_ready: boolean;
  report_ready: boolean;
  rollback_available: boolean;
  logs: string[];
}

export interface MigrationSummaryItem {
  migration_id: string;
  assessment_id?: string | null;
  project_name: string;
  archive_filename: string;
  status: MigrationLifecycle;
  current_stage: string;
  created_at: string;
  completed_at?: string | null;
  languages: Language[];
  findings_count: number;
  migrated_count: number;
  manual_review_count: number;
  validation_status: ValidationStatus;
}

export interface DashboardResponse {
  items: MigrationSummaryItem[];
  stats: {
    total: number;
    completed: number;
    partial: number;
    failed: number;
    manual_review: number;
    in_progress: number;
    supported_languages: string[];
  };
}

export interface RecipeSpec {
  recipe_id: string;
  version: string;
  title: string;
  language: Language;
  library: string;
  original_api: string;
  original_algorithm: string;
  operation: string;
  replacement_api: string;
  replacement_algorithm: string;
  status: string;
  category: string;
}
