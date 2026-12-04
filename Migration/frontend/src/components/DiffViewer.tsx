import React, { useState } from "react";
import type { FileDiffRecord } from "../types/migration";

interface Props {
  diff: FileDiffRecord;
}

export const DiffViewer: React.FC<Props> = ({ diff }) => {
  const [mode, setMode] = useState<"unified" | "side_by_side">("unified");
  const lines = (diff.unified_diff || "").split("\n");

  return (
    <div className="diff-container" style={{ marginBottom: 16 }}>
      <div className="diff-header">
        <div>
          <strong className="mono">{diff.file_path}</strong>
          <span style={{ marginLeft: 10, color: "#94a3b8" }}>
            ({diff.language}) +{diff.lines_added} / -{diff.lines_removed}
          </span>
          {diff.applied_recipes.length > 0 && (
            <span style={{ marginLeft: 10, color: "#93c5fd" }}>
              Recipes: {diff.applied_recipes.join(", ")}
            </span>
          )}
        </div>
        <div style={{ display: "flex", gap: 6 }}>
          <button
            className="btn"
            style={{ padding: "4px 10px", fontSize: 12 }}
            onClick={() => setMode(mode === "unified" ? "side_by_side" : "unified")}
          >
            {mode === "unified" ? "Side-by-Side" : "Unified Diff"}
          </button>
        </div>
      </div>

      {mode === "unified" ? (
        <pre className="diff-pre">
          {lines.map((line, i) => {
            let cls = "";
            if (line.startsWith("+") && !line.startsWith("+++")) cls = "diff-line-add";
            else if (line.startsWith("-") && !line.startsWith("---")) cls = "diff-line-del";
            else if (line.startsWith("@@")) cls = "diff-line-hunk";
            return (
              <span key={i} className={cls}>
                {line}
                {"\n"}
              </span>
            );
          })}
        </pre>
      ) : (
        <div className="grid-2" style={{ padding: 12, gap: 12, background: "#0f172a" }}>
          <div>
            <div style={{ fontSize: 11, color: "#fca5a5", marginBottom: 6, fontWeight: 600 }}>
              BEFORE (Original)
            </div>
            <pre className="diff-pre" style={{ background: "#111827", borderRadius: 6 }}>
              {diff.original_content}
            </pre>
          </div>
          <div>
            <div style={{ fontSize: 11, color: "#86efac", marginBottom: 6, fontWeight: 600 }}>
              AFTER (Migrated)
            </div>
            <pre className="diff-pre" style={{ background: "#111827", borderRadius: 6 }}>
              {diff.migrated_content}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
};
