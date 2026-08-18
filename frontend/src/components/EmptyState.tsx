export default function EmptyState({
  icon = "•",
  title,
  detail,
}: {
  icon?: string;
  title: string;
  detail?: string;
}) {
  return (
    <div className="empty-state">
      <div className="empty-icon">{icon}</div>
      <h3>{title}</h3>
      {detail && <p>{detail}</p>}
    </div>
  );
}