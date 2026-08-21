"""Check investigation details and finding distribution."""
import psycopg
from psycopg.rows import dict_row

dsn = "postgresql://cti:cti@localhost:5432/cti"
with psycopg.connect(dsn, row_factory=dict_row) as conn:
    # Show all investigations
    rows = conn.execute("SELECT * FROM investigations ORDER BY id").fetchall()
    print(f"All investigations ({len(rows)}):")
    for r in rows:
        print(f"  #{r['id']} title='{r['title']}' status='{r['status']}' risk={r.get('overall_risk')} conf={r.get('overall_confidence')} first={r.get('first_seen')} last={r.get('last_seen')}")
    
    # Show all findings
    rows = conn.execute("SELECT id, event_id, source_name, indicator_type, indicator_value, severity, risk_score, investigation_id, created_at FROM findings ORDER BY id").fetchall()
    print(f"\nAll findings ({len(rows)}):")
    for r in rows:
        print(f"  #{r['id']} event={r['event_id'][:12]}... src={r['source_name']} [{r['indicator_type']}] {r['indicator_value'][:40]} sev={r['severity']} risk={r.get('risk_score')} inv_id={r.get('investigation_id')}")
    
    # Check if there are findings in Neo4j that should be in PG
    # by looking at unique event_ids in findings
    pg_events = set()
    for r in rows:
        pg_events.add(r['event_id'])
    print(f"\nUnique event_ids in PG findings: {len(pg_events)}")
    for eid in sorted(pg_events):
        print(f"  {eid}")
