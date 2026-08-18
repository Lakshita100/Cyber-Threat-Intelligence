import { FindingsQuery, SEVERITIES } from "../api";

interface Props {
  query: FindingsQuery;
  onQueryChange: (q: FindingsQuery) => void;
}

export default function FilterBar({ query, onQueryChange }: Props) {
  return (
    <section className="filter-bar">
      <label>
        Severity
        <select
          value={query.severity ?? ""}
          onChange={(e) =>
            onQueryChange({ ...query, severity: e.target.value || undefined, offset: 0 })
          }
        >
          <option value="">all</option>
          {SEVERITIES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
      </label>

      <label>
        Indicator type
        <select
          value={query.indicator_type ?? ""}
          onChange={(e) =>
            onQueryChange({
              ...query,
              indicator_type: e.target.value || undefined,
              offset: 0,
            })
          }
        >
          <option value="">all</option>
          {["cve", "ipv4", "ipv6", "domain", "email", "url", "onion", "md5", "sha1", "sha256"].map((t) => (
            <option key={t} value={t}>
              {t}
            </option>
          ))}
        </select>
      </label>
    </section>
  );
}