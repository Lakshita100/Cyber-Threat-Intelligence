import { formatRelative, formatTime } from "../api";

export interface TimelineEvent {
  id: string | number;
  title: string;
  type?: "observation" | "enrichment" | "alert" | "note" | "action";
  timestamp: string | null | undefined;
  details?: string;
  source?: string;
  severity?: string;
  badge?: string;
}

interface TimelineProps {
  events: TimelineEvent[];
  emptyMessage?: string;
}

export default function Timeline({ events, emptyMessage = "No timeline events recorded." }: TimelineProps) {
  if (!events || events.length === 0) {
    return <div className="timeline-empty muted">{emptyMessage}</div>;
  }

  const sorted = [...events].sort((a, b) => {
    const da = a.timestamp ? new Date(a.timestamp).getTime() : 0;
    const db = b.timestamp ? new Date(b.timestamp).getTime() : 0;
    return db - da;
  });

  return (
    <div className="timeline">
      {sorted.map((evt) => (
        <div key={evt.id} className={`timeline-item timeline-${evt.type || "observation"}`}>
          <div className="timeline-dot" />
          <div className="timeline-content">
            <div className="timeline-header">
              <span className="timeline-title">{evt.title}</span>
              {evt.badge && <span className="chip timeline-badge">{evt.badge}</span>}
              <span className="timeline-time muted mono">
                {formatRelative(evt.timestamp)} ({formatTime(evt.timestamp)})
              </span>
            </div>
            {evt.details && <div className="timeline-details">{evt.details}</div>}
            {evt.source && <div className="timeline-meta muted">Source: {evt.source}</div>}
          </div>
        </div>
      ))}
    </div>
  );
}
