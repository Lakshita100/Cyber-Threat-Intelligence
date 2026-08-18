import { severityColor } from "../api";

export function SeverityBadge({ severity }: { severity: string }) {
  return (
    <span
      className="sev-badge"
      style={{ background: severityColor(severity) }}
    >
      {severity}
    </span>
  );
}

export function StatusBadge({ status }: { status: string }) {
  const color =
    status === "NEW"
      ? "#dc2626"
      : status === "ACKNOWLEDGED"
        ? "#ca8a04"
        : status === "RESOLVED"
          ? "#16a34a"
          : status === "IN_PROGRESS"
            ? "#4f8cff"
            : status === "CLOSED"
              ? "#6b7280"
              : "#6b7280";
  return (
    <span className="status-badge" style={{ borderColor: color, color }}>
      {status}
    </span>
  );
}