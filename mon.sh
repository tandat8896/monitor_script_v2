#!/bin/bash
# ==============================================================================
# Script      : non-cdb/mon.sh
# Purpose     : Lightweight read-only Oracle RAC Lock & Long-TX Monitor
# Environment : Oracle 18c SE2 RAC — Non-CDB (CDB = NO), Linux (OL7/RHEL7+)
# Privileges  : OS user 'oracle' — STRICT isolated Oracle Wallet (/@MON_LOCK_RO)
#               with least-privilege read-only user 'mon_lock_ro' (fail-closed:
#               never falls back to OS privileged authentication).
# Usage       : Run every minute via crontab on ONE RAC node (override env vars
#               if needed without editing mon.sh):
#               * * * * * ORACLE_SID=ORCL1 bash /home/oracle/monitor_script/mon.sh >/dev/null 2>&1
# Output      : $LOG/lock_YYYYMMDD_HHMMSS.log (chmod 600), $LOG/monitor.log
# Safety      : No KILL SESSION, no SIGKILL (graceful timeout SIGTERM only),
#               flock -n -o anti-overlap, 0% ASH/Diagnostics Pack.
# ==============================================================================
umask 077

DIR="$(cd "$(dirname "$0")" && pwd)"

# --- Environment (override via crontab/environment without editing mon.sh) ---
export ORACLE_SID="${ORACLE_SID:-ORCL1}"
export ORACLE_HOME="${ORACLE_HOME:-/u01/app/oracle/product/18.0.0/dbhome_1}"
export PATH="$ORACLE_HOME/bin:/usr/bin:/bin"

# --- Configurable Thresholds (override via env vars or edit defaults below) ---
LOG="${LOG:-$DIR/logs}"
WAIT_SEC="${WAIT_SEC:-15}"                           # Lock wait threshold (seconds) -> probe.sql &1
LONG_TX_MIN="${LONG_TX_MIN:-2}"                      # Long uncommitted TX threshold (minutes) -> &2 / &1
LONG_TX_COOLDOWN_SEC="${LONG_TX_COOLDOWN_SEC:-180}"  # Cooldown (seconds) between standalone LONG_TX captures
CURSOR_LIMIT="${CURSOR_LIMIT:-30}"                   # Max open cursors per final blocker -> diag.sql &2
POLL_SEC="${POLL_SEC:-15}"                           # Polling interval (seconds); TICKS auto-computed per minute
PROBE_TIMEOUT_SEC="${PROBE_TIMEOUT_SEC:-10}"         # Graceful SIGTERM timeout for probe.sql
DIAG_TIMEOUT_SEC="${DIAG_TIMEOUT_SEC:-30}"           # Graceful SIGTERM timeout for diag.sql
RETENTION_DAYS="${RETENTION_DAYS:-7}"                # Auto-delete lock_*.log* older than RETENTION_DAYS
MON_LOG_MAX_BYTES="${MON_LOG_MAX_BYTES:-5242880}"    # Rotate monitor.log when > 5 MB

# Dynamic ticks per 60-second cron window based on POLL_SEC
if ! [[ "$POLL_SEC" =~ ^[0-9]+$ ]] || [ "$POLL_SEC" -lt 1 ]; then
    POLL_SEC=15
fi
TICKS=$((60 / POLL_SEC))
[ "$TICKS" -lt 1 ] && TICKS=1

mkdir -p "$LOG"

# Rotate monitor.log before any logging (including WALLET_FAIL)
if [ -f "$LOG/monitor.log" ] && [ "$(wc -c < "$LOG/monitor.log")" -gt "$MON_LOG_MAX_BYTES" ]; then
    mv -f "$LOG/monitor.log" "$LOG/monitor.log.1"
fi

# --- Strict Wallet-Only Mode (Fail-Closed: never fall back to privileged OS auth) ---
WALLET_DIR="${WALLET_DIR:-$DIR/wallet}"
WALLET_ALIAS="${WALLET_ALIAS:-MON_LOCK_RO}"
if [ ! -r "$WALLET_DIR/cwallet.sso" ] || [ ! -r "$WALLET_DIR/sqlnet.ora" ] || [ ! -r "$WALLET_DIR/tnsnames.ora" ]; then
    echo "$(date) WALLET_FAIL missing/unreadable wallet files in $WALLET_DIR (required: cwallet.sso, sqlnet.ora, tnsnames.ora)" >> "$LOG/monitor.log"
    echo "ERROR: Missing or unreadable Oracle Wallet files in $WALLET_DIR (required: cwallet.sso, sqlnet.ora, tnsnames.ora)" >&2
    exit 1
fi
export TNS_ADMIN="$WALLET_DIR"
CONN_STR="/@${WALLET_ALIAS}"

# Single-instance guard (never overlap cron runs)
if [ "${1:-}" != "--run" ]; then
    flock -n -o "$LOG/mon.lock" bash "$0" --run
    exit 0
fi

# Retention cleanup
find "$LOG" -name "lock_*.log*" -mtime +"$RETENTION_DAYS" -delete 2>/dev/null

run_diag() {
    local reason="$1"
    local cnt_info="$2"
    local out="$LOG/lock_$(date +%Y%m%d_%H%M%S).log"
    timeout "$DIAG_TIMEOUT_SEC" sqlplus -s -L "$CONN_STR" @"$DIR/diag.sql" "$LONG_TX_MIN" "$CURSOR_LIMIT" > "$out" 2>&1
    local rc_d=$?
    local has_end ora_cnt
    has_end=$(grep -c "^=== DIAG_COMPLETE ===" "$out" 2>/dev/null) || has_end=0
    ora_cnt=$(grep -cE "^(ORA-|SP2-)" "$out" 2>/dev/null) || ora_cnt=0
    if [ "$rc_d" -eq 0 ] && [ "$has_end" -gt 0 ] && [ "$ora_cnt" -eq 0 ]; then
        echo "$(date) OK reason=$reason $cnt_info file=$out" >> "$LOG/monitor.log"
        return 0
    elif [ "$has_end" -gt 0 ]; then
        echo "$(date) WARN_PARTIAL reason=$reason $cnt_info ora=$ora_cnt file=$out" >> "$LOG/monitor.log"
        return 0
    else
        mv -f "$out" "$out.err"
        echo "$(date) FAIL reason=$reason $cnt_info rc=$rc_d file=$out.err" >> "$LOG/monitor.log"
        return 1
    fi
}

for ((i = 1; i <= TICKS; i++)); do
    OUT_P=$(timeout "$PROBE_TIMEOUT_SEC" sqlplus -s -L "$CONN_STR" @"$DIR/probe.sql" "$WAIT_SEC" "$LONG_TX_MIN" 2>&1)
    RC=$?
    OUT_TRIM=$(echo "$OUT_P" | xargs)
    if [ "$RC" -ne 0 ] || ! [[ "$OUT_TRIM" =~ ^[0-9]+[[:space:]]+[0-9]+$ ]]; then
        echo "$(date) PROBE_FAIL rc=$RC out=$(echo "$OUT_P" | tr '\n' ' ')" >> "$LOG/monitor.log"
    else
        read -r LOCK_CNT LONGTX_CNT <<< "$OUT_TRIM"
        if [ "$LOCK_CNT" -gt 0 ]; then
            run_diag "LOCK" "lock=$LOCK_CNT longtx=$LONGTX_CNT"
        elif [ "$LONGTX_CNT" -gt 0 ]; then
            NOW_EPOCH=$(date +%s)
            LAST_EPOCH=0
            [ -f "$LOG/last_longtx" ] && LAST_EPOCH=$(cat "$LOG/last_longtx" 2>/dev/null || echo 0)
            if [ $((NOW_EPOCH - LAST_EPOCH)) -ge "$LONG_TX_COOLDOWN_SEC" ]; then
                if run_diag "LONG_TX" "lock=0 longtx=$LONGTX_CNT"; then
                    echo "$NOW_EPOCH" > "$LOG/last_longtx"
                fi
            fi
        fi
    fi
    if [ "$i" -lt "$TICKS" ]; then
        sleep "$POLL_SEC"
    fi
done
