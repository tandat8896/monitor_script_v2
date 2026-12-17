-- =============================================================================
-- Script      : non-cdb/probe.sql
-- Purpose     : Ultra-lightweight SGA probe for active blocking locks (>= &1 s)
--               and long-running uncommitted transactions (>= &2 min).
-- Environment : Oracle 18c SE2 RAC — Non-CDB (CDB = NO), 100% READ-ONLY.
-- Privileges  : Least-privilege read-only user 'mon_lock_ro' via Oracle Wallet
--               ('/@MON_LOCK_RO', SELECT on GV$SESSION, GV$TRANSACTION only).
-- Usage       : sqlplus -s -L "/@MON_LOCK_RO" @probe.sql <WAIT_SEC> <LONG_TX_MIN>
-- Output      : Single line "<LOCK_CNT> <LONGTX_CNT>"
-- =============================================================================
WHENEVER SQLERROR EXIT SQL.SQLCODE
WHENEVER OSERROR EXIT FAILURE
SET VERIFY OFF HEAD OFF FEED OFF PAGES 0
SELECT /* LOCKMON_0 */
       (SELECT COUNT(*)
        FROM gv$session
        WHERE state = 'WAITING'
          AND wait_time_micro >= (&1 * 1000000)
          AND (blocking_session IS NOT NULL
            OR event LIKE 'enq:%'
            OR event LIKE 'library cache%'
            OR event LIKE 'row cache%'
            OR event LIKE 'cursor: pin%'))
       || ' ' ||
       (SELECT COUNT(*)
        FROM gv$transaction
        WHERE start_date <= SYSDATE - (&2 / 1440))
FROM dual;
EXIT;
