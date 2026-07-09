import os
import json

try:
    import psycopg2
except ImportError:
    psycopg2 = None

from dotenv import load_dotenv

load_dotenv()

DATABASE_URL = os.environ.get("NEON_DATABASE_URL")


def save_report(alert_time, src_ip, signature, dns_lookups, tls_hostnames):
    if psycopg2 is None:
        print("  [!] psycopg2 not installed — skipping Neon write")
        return False

    if not DATABASE_URL:
        print("  [!] NEON_DATABASE_URL not set — skipping Neon write")
        return False

    try:
        conn = psycopg2.connect(DATABASE_URL)
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO spike_reports
                        (alert_time, src_ip, signature, dns_lookups, tls_hostnames)
                    VALUES (%s, %s, %s, %s, %s)
                    """,
                    (alert_time, src_ip, signature,
                     json.dumps(dns_lookups), json.dumps(tls_hostnames)),
                )
        conn.close()
        print("  [+] Saved report to Neon")
        return True
    except Exception as e:
        print(f"  [!] Failed to write to Neon: {e}")
        return False
