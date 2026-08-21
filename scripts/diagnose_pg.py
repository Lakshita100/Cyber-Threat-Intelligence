"""Quick PostgreSQL diagnostic for investigations table."""
import psycopg
from psycopg.rows import dict_row

dsn = "postgresql://cti:cti@localhost:5432/cti"
try:
    with psycopg.connect(dsn, row_factory=dict_row) as conn:
        r = conn.execute("SELECT EXISTS (SELECT FROM information_schema.tables WHERE table_name='investigations') AS e").fetchone()
        print(f"investigations table exists: {r['e']}")
        
        r = conn.execute("SELECT count(*) AS cnt FROM findings").fetchone()
        print(f"Total findings: {r['cnt']}")
        
        r = conn.execute("SELECT count(DISTINCT (event_id, source_name)) AS cnt FROM findings").fetchone()
        print(f"Unique events: {r['cnt']}")
        
        r = conn.execute("SELECT count(*) AS cnt FROM findings WHERE investigation_id IS NOT NULL").fetchone()
        print(f"Findings with investigation_id: {r['cnt']}")
        
        r = conn.execute("SELECT count(*) AS cnt FROM findings WHERE investigation_id IS NULL").fetchone()
        print(f"Findings WITHOUT investigation_id: {r['cnt']}")
        
        r = conn.execute("SELECT count(*) AS cnt FROM investigations").fetchone()
        print(f"Total investigations: {r['cnt']}")
        r = conn.execute("SELECT count(*) AS cnt FROM investigations WHERE status='ACTIVE'").fetchone()
        print(f"Active investigations: {r['cnt']}")
        
        r = conn.execute("SELECT count(*) AS cnt FROM investigation_entities").fetchone()
        print(f"Investigation entities: {r['cnt']}")
        
        r = conn.execute("SELECT count(*) AS cnt FROM investigation_events").fetchone()
        print(f"Investigation events: {r['cnt']}")
except Exception as e:
    print(f"PG error: {e}")
