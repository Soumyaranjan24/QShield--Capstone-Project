import React from "react";

interface Props {
  value: string;
}

export const StatusBadge: React.FC<Props> = ({ value }) => {
  const upper = value.toUpperCase();
  let cls = "badge-neutral";
  if (["COMPLETED", "PASSED", "RESOLVED", "TRANSFORMED", "READY"].includes(upper)) {
    cls = "badge-success";
  } else if (["PARTIAL", "MANUAL_REVIEW", "ELIGIBLE", "PENDING", "NOT_RUN"].includes(upper)) {
    cls = "badge-warning";
  } else if (["FAILED", "REMAINING", "NEW", "CANCELLED"].includes(upper)) {
    cls = "badge-danger";
  } else if (["QUEUED", "ANALYZING", "TRANSFORMING", "VALIDATING", "PACKAGING"].includes(upper)) {
    cls = "badge-info";
  }
  return <span className={`badge ${cls}`}>{value}</span>;
};
