EVE_LOG_PATH = "/var/log/suricata/eve.json"

POLL_INTERVAL = 1              # seconds between checks for new log lines
LOOKBACK_SECONDS = 60          # how far back to look for DNS/TLS activity
                                # after a spike alert fires
EVENT_BUFFER_SIZE = 500        # max dns/tls events kept in memory per host

REPORTS_DIR = "reports"        # where correlated spike reports are saved
