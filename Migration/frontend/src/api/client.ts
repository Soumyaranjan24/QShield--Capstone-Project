import type {
  DashboardResponse,
  MigrationRecord,
  RecipeSpec,
} from "../types/migration";

const API_BASE = "/api";

async function jsonOrThrow<T>(res: Response): Promise<T> {
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const body = await res.json();
      detail = body.detail || detail;
    } catch {
      // ignore non-json error bodies
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export const apiClient = {
  async listMigrations(): Promise<DashboardResponse> {
    const res = await fetch(`${API_BASE}/migrations`);
    return jsonOrThrow<DashboardResponse>(res);
  },

  async getMigration(id: string): Promise<MigrationRecord> {
    const res = await fetch(`${API_BASE}/migrations/${encodeURIComponent(id)}`);
    return jsonOrThrow<MigrationRecord>(res);
  },

  uploadRepository(
    file: File,
    projectName: string,
    onProgress: (pct: number) => void
  ): Promise<MigrationRecord> {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open("POST", `${API_BASE}/migrations`);
      xhr.upload.onprogress = (ev) => {
        if (ev.lengthComputable) {
          onProgress(Math.round((ev.loaded / ev.total) * 100));
        }
      };
      xhr.onload = () => {
        if (xhr.status >= 200 && xhr.status < 300) {
          try {
            resolve(JSON.parse(xhr.responseText) as MigrationRecord);
          } catch (e) {
            reject(new Error("Invalid JSON response from server."));
          }
        } else {
          try {
            const err = JSON.parse(xhr.responseText);
            reject(new Error(err.detail || `Upload failed (${xhr.status})`));
          } catch {
            reject(new Error(`Upload failed (${xhr.status})`));
          }
        }
      };
      xhr.onerror = () => reject(new Error("Network error during upload."));
      const form = new FormData();
      form.append("file", file);
      if (projectName.trim()) {
        form.append("project_name", projectName.trim());
      }
      form.append("auto_start", "false");
      xhr.send(form);
    });
  },

  async startMigration(
    id: string,
    useAiAssistance: boolean,
    aiDisclosureAccepted: boolean
  ): Promise<MigrationRecord> {
    const params = new URLSearchParams({
      use_ai_assistance: String(useAiAssistance),
      ai_disclosure_accepted: String(aiDisclosureAccepted),
    });
    const res = await fetch(
      `${API_BASE}/migrations/${encodeURIComponent(id)}/start?${params.toString()}`,
      { method: "POST" }
    );
    return jsonOrThrow<MigrationRecord>(res);
  },

  async cancelMigration(id: string): Promise<MigrationRecord> {
    const res = await fetch(
      `${API_BASE}/migrations/${encodeURIComponent(id)}/cancel`,
      { method: "POST" }
    );
    return jsonOrThrow<MigrationRecord>(res);
  },

  async rollbackMigration(id: string): Promise<{ rolled_back: boolean; message: string }> {
    const res = await fetch(
      `${API_BASE}/migrations/${encodeURIComponent(id)}/rollback`,
      { method: "POST" }
    );
    return jsonOrThrow(res);
  },

  async listRecipes(): Promise<RecipeSpec[]> {
    const res = await fetch(`${API_BASE}/recipes`);
    return jsonOrThrow<RecipeSpec[]>(res);
  },

  downloadUrl(id: string, artifact: "zip" | "patch" | "report" | "report_md" | "validation"): string {
    return `${API_BASE}/migrations/${encodeURIComponent(id)}/download?artifact=${artifact}`;
  },
};
