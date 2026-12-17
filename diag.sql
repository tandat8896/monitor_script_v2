-- =============================================================================
-- Script      : non-cdb/diag.sql
-- Purpose     : Read-only 7-block RAC lock, row-ID, blocker cursor & long-TX
--               evidence collector dedicated for Non-CDB (CDB = NO).
-- Environment : Oracle 18c SE2 RAC Non-CDB (0% ASH / 0% Diagnostics Pack).
-- Privileges  : Least-privilege read-only user 'mon_lock_ro' via Oracle Wallet
--               ('/@MON_LOCK_RO', strict Wallet-only mode; no privileged fallback).
--               Reads GV$*, V$*, DBA_OBJECTS only (no CDB_OBJECTS, no SYS.*$).
-- Usage       : sqlplus -s -L "/@MON_LOCK_RO" @diag.sql <LONG_TX_MIN> <CURSOR_LIMIT>
-- Error Policy: WHENEVER SQLERROR CONTINUE so one section error never drops
--               subsequent diagnostic sections; ends with === DIAG_COMPLETE ===.
-- =============================================================================
WHENEVER SQLERROR CONTINUE
WHENEVER OSERROR EXIT FAILURE
SET VERIFY OFF LINES 340 PAGES 100 TRIMSPOOL ON TAB OFF TIMING ON

COL inst_id FORMAT 999
COL username FORMAT A14 TRUNC
COL oracle_username FORMAT A14 TRUNC
COL osuser FORMAT A10 TRUNC
COL machine FORMAT A18 TRUNC
COL program FORMAT A22 TRUNC
COL module FORMAT A20 TRUNC
COL action FORMAT A16 TRUNC
COL client_identifier FORMAT A16 TRUNC
COL process FORMAT A10 TRUNC
COL logon_t FORMAT A14
COL sql_start FORMAT A8
COL event FORMAT A30 TRUNC
COL wait_event_text FORMAT A30 TRUNC
COL locked_obj FORMAT A32 TRUNC
COL locked_rowid FORMAT A18
COL tx_flag FORMAT A8
COL cyc FORMAT A6
COL osid FORMAT A10
COL cursor_type FORMAT A22 TRUNC
COL last_active FORMAT A14
COL obj_match FORMAT A3
COL sql_text FORMAT A120

SELECT SYSTIMESTAMP, instance_name, host_name,
       (SELECT cdb FROM v$database) is_cdb
FROM v$instance;

PROMPT [1] SESSIONS
SELECT /* LOCKMON_1 */ s.inst_id, s.sid, s.serial#,
       s.blocking_instance bi, s.blocking_session bs,
       s.final_blocking_instance fbi, s.final_blocking_session fbs,
       s.username, s.status, s.last_call_et,
       TO_CHAR(s.logon_time, 'MM-DD HH24:MI:SS') logon_t,
       TO_CHAR(s.sql_exec_start, 'HH24:MI:SS') sql_start,
       s.osuser, s.process, s.machine, s.program, s.module, s.action, s.client_identifier,
       s.seconds_in_wait wsec, s.event, s.sql_id, s.prev_sql_id,
       s.row_wait_obj# rwo,
       CASE WHEN s.state = 'WAITING' AND s.event LIKE 'enq: TX%' AND s.row_wait_obj# > 0 THEN
         (SELECT o.owner || '.' || o.object_name FROM dba_objects o WHERE o.object_id = s.row_wait_obj# AND ROWNUM = 1)
       END locked_obj,
       CASE WHEN s.state = 'WAITING' AND s.event LIKE 'enq: TX - row lock%' AND s.row_wait_obj# > 0 AND s.row_wait_file# > 0 THEN
         (SELECT DBMS_ROWID.ROWID_CREATE(1, NVL(o.data_object_id, s.row_wait_obj#), s.row_wait_file#, s.row_wait_block#, s.row_wait_row#)
          FROM dba_objects o WHERE o.object_id = s.row_wait_obj# AND ROWNUM = 1)
       END locked_rowid
FROM (
  SELECT s.*, ROW_NUMBER() OVER (PARTITION BY s.inst_id, s.sid ORDER BY s.seconds_in_wait DESC) rn
  FROM (
    SELECT * FROM gv$session
    WHERE state = 'WAITING'
      AND (blocking_session IS NOT NULL
        OR event LIKE 'enq:%'
        OR event LIKE 'library cache%'
        OR event LIKE 'row cache%'
        OR event LIKE 'cursor: pin%')
    UNION ALL
    SELECT * FROM gv$session
    WHERE (inst_id, sid) IN (SELECT blocking_instance, blocking_session FROM gv$session WHERE blocking_session IS NOT NULL)
    UNION ALL
    SELECT * FROM gv$session
    WHERE (inst_id, sid) IN (SELECT final_blocking_instance, final_blocking_session FROM gv$session WHERE final_blocking_session IS NOT NULL)
    UNION ALL
    SELECT s.* FROM gv$session s, gv$transaction t
    WHERE t.inst_id = s.inst_id AND t.addr = s.taddr AND t.start_date <= SYSDATE - (&1 / 1440)
  ) s
) s
WHERE s.rn = 1;

PROMPT [2] LOCKS
SELECT /* LOCKMON_2 */ inst_id, sid, block, type, id1, id2, lmode, request, ctime
FROM gv$lock
WHERE (type, id1, id2) IN (SELECT type, id1, id2 FROM gv$lock WHERE request > 0);

PROMPT [3] LOCKED OBJECTS
SELECT /* LOCKMON_3 */ l.inst_id, l.session_id sid, l.oracle_username, l.locked_mode, l.object_id,
       (SELECT o.owner || '.' || o.object_name FROM dba_objects o WHERE o.object_id = l.object_id AND ROWNUM = 1) locked_obj
FROM (
  SELECT inst_id, session_id, oracle_username, locked_mode, object_id
  FROM gv$locked_object
  WHERE (inst_id, session_id) IN (
    SELECT inst_id, sid FROM gv$lock WHERE (type, id1, id2) IN (SELECT type, id1, id2 FROM gv$lock WHERE request > 0)
  )
  UNION
  SELECT l.inst_id, l.session_id, l.oracle_username, l.locked_mode, l.object_id
  FROM gv$locked_object l, gv$session s, gv$transaction t
  WHERE l.inst_id = s.inst_id AND l.session_id = s.sid
    AND t.inst_id = s.inst_id AND t.addr = s.taddr
    AND t.start_date <= SYSDATE - (&1 / 1440)
) l;

PROMPT [4] TRANSACTIONS (LOCK + LONG_TX >= &1 MIN)
SELECT /* LOCKMON_4 */ inst_id, sid, username, status, last_call_et,
       tx_min, start_time, used_ublk, used_urec,
       MIN(tx_flag) tx_flag, machine, module, sql_id, prev_sql_id
FROM (
  SELECT s.inst_id, s.sid, s.username, s.status, s.last_call_et,
         ROUND((SYSDATE - t.start_date) * 1440, 1) tx_min,
         t.start_time, t.used_ublk, t.used_urec, 'LOCK' tx_flag,
         s.machine, s.module, s.sql_id, s.prev_sql_id
  FROM gv$transaction t, gv$session s
  WHERE t.inst_id = s.inst_id
    AND t.addr = s.taddr
    AND (s.inst_id, s.sid) IN (SELECT inst_id, sid FROM gv$lock WHERE (type, id1, id2) IN (SELECT type, id1, id2 FROM gv$lock WHERE request > 0))
  UNION ALL
  SELECT s.inst_id, s.sid, s.username, s.status, s.last_call_et,
         ROUND((SYSDATE - t.start_date) * 1440, 1) tx_min,
         t.start_time, t.used_ublk, t.used_urec, 'LONG_TX' tx_flag,
         s.machine, s.module, s.sql_id, s.prev_sql_id
  FROM gv$transaction t, gv$session s
  WHERE t.inst_id = s.inst_id
    AND t.addr = s.taddr
    AND t.start_date <= SYSDATE - (&1 / 1440)
)
GROUP BY inst_id, sid, username, status, last_call_et, tx_min, start_time, used_ublk, used_urec, machine, module, sql_id, prev_sql_id
ORDER BY tx_min DESC;

PROMPT [5] BLOCKER OPEN CURSORS (TOP &2 PER BLOCKER, PER-BLOCKER OBJECT-MATCH + DML + RECENCY)
SELECT /* LOCKMON_5 */ inst_id, sid, sql_id, cursor_type, cmd_type, obj_match, last_active, sql_text
FROM (
  WITH locked_objs AS (
    SELECT /*+ INLINE */ DISTINCT l.inst_id, l.session_id sid,
           (SELECT o.object_name FROM dba_objects o WHERE o.object_id = l.object_id AND ROWNUM = 1) obj_name
    FROM gv$locked_object l
    WHERE (l.inst_id, l.session_id) IN (
            SELECT final_blocking_instance, final_blocking_session FROM gv$session WHERE final_blocking_session IS NOT NULL
            UNION
            SELECT s.inst_id, s.sid FROM gv$session s, gv$transaction t WHERE t.inst_id = s.inst_id AND t.addr = s.taddr AND t.start_date <= SYSDATE - (&1 / 1440)
          )
  ),
  oc_sql AS (
    SELECT oc.inst_id, oc.sid, oc.sql_id,
           MAX(oc.cursor_type) cursor_type,
           MAX(q.command_type) cmd_type,
           MAX(NVL(oc.last_sql_active_time, q.last_active_time)) last_act_dt,
           MAX(NVL(q.sql_text, oc.oc_text)) sql_text
    FROM (
      SELECT inst_id, sid, sql_id,
             MAX(cursor_type) cursor_type,
             MAX(last_sql_active_time) last_sql_active_time,
             MAX(sql_text) oc_text
      FROM gv$open_cursor
      WHERE (inst_id, sid) IN (
              SELECT final_blocking_instance, final_blocking_session FROM gv$session WHERE final_blocking_session IS NOT NULL
              UNION
              SELECT s.inst_id, s.sid FROM gv$session s, gv$transaction t WHERE t.inst_id = s.inst_id AND t.addr = s.taddr AND t.start_date <= SYSDATE - (&1 / 1440)
            )
        AND cursor_type NOT IN ('OPEN-RECURSIVE', 'DICTIONARY LOOKUP CURSOR CACHED', 'BUNDLE DICTIONARY LOOKUP CACHED')
      GROUP BY inst_id, sid, sql_id
    ) oc, gv$sql q
    WHERE oc.inst_id = q.inst_id(+)
      AND oc.sql_id  = q.sql_id(+)
    GROUP BY oc.inst_id, oc.sid, oc.sql_id
  )
  SELECT os.inst_id, os.sid, os.sql_id, os.cursor_type, os.cmd_type,
         CASE WHEN EXISTS (
                SELECT 1 FROM locked_objs lo
                WHERE lo.inst_id = os.inst_id AND lo.sid = os.sid
                  AND lo.obj_name IS NOT NULL
                  AND UPPER(os.sql_text) LIKE '%' || UPPER(lo.obj_name) || '%'
              ) THEN 'Y' ELSE 'N' END obj_match,
         TO_CHAR(os.last_act_dt, 'MM-DD HH24:MI:SS') last_active,
         os.sql_text,
         ROW_NUMBER() OVER (
           PARTITION BY os.inst_id, os.sid
           ORDER BY
             CASE WHEN EXISTS (
                    SELECT 1 FROM locked_objs lo
                    WHERE lo.inst_id = os.inst_id AND lo.sid = os.sid
                      AND lo.obj_name IS NOT NULL
                      AND UPPER(os.sql_text) LIKE '%' || UPPER(lo.obj_name) || '%'
                  )
                  AND (os.cmd_type IN (2, 6, 7, 26, 47, 189) OR UPPER(os.sql_text) LIKE '%FOR UPDATE%') THEN 1
                  WHEN os.cmd_type IN (2, 6, 7, 26, 47, 189) OR UPPER(os.sql_text) LIKE '%FOR UPDATE%' THEN 2
                  ELSE 3 END,
             os.last_act_dt DESC NULLS LAST,
             os.sql_id
         ) rn
  FROM oc_sql os
)
WHERE rn <= &2;

PROMPT [6] SQL TEXT (WAITERS + BLOCKERS + LONG_TX)
SELECT /* LOCKMON_6 */ s.inst_id, s.sid, q.sql_id, q.command_type cmd_type, q.sql_text
FROM (
  SELECT inst_id, sid, sql_id FROM gv$session WHERE blocking_session IS NOT NULL AND sql_id IS NOT NULL
  UNION
  SELECT inst_id, sid, prev_sql_id FROM gv$session WHERE blocking_session IS NOT NULL AND prev_sql_id IS NOT NULL
  UNION
  SELECT inst_id, sid, sql_id FROM gv$session
  WHERE sql_id IS NOT NULL AND (inst_id, sid) IN (SELECT blocking_instance, blocking_session FROM gv$session WHERE blocking_session IS NOT NULL)
  UNION
  SELECT inst_id, sid, prev_sql_id FROM gv$session
  WHERE prev_sql_id IS NOT NULL AND (inst_id, sid) IN (SELECT blocking_instance, blocking_session FROM gv$session WHERE blocking_session IS NOT NULL)
  UNION
  SELECT inst_id, sid, sql_id FROM gv$session
  WHERE sql_id IS NOT NULL AND (inst_id, sid) IN (SELECT final_blocking_instance, final_blocking_session FROM gv$session WHERE final_blocking_session IS NOT NULL)
  UNION
  SELECT inst_id, sid, prev_sql_id FROM gv$session
  WHERE prev_sql_id IS NOT NULL AND (inst_id, sid) IN (SELECT final_blocking_instance, final_blocking_session FROM gv$session WHERE final_blocking_session IS NOT NULL)
  UNION
  SELECT s.inst_id, s.sid, s.sql_id FROM gv$session s, gv$transaction t
  WHERE t.inst_id = s.inst_id AND t.addr = s.taddr AND t.start_date <= SYSDATE - (&1 / 1440) AND s.sql_id IS NOT NULL
  UNION
  SELECT s.inst_id, s.sid, s.prev_sql_id FROM gv$session s, gv$transaction t
  WHERE t.inst_id = s.inst_id AND t.addr = s.taddr AND t.start_date <= SYSDATE - (&1 / 1440) AND s.prev_sql_id IS NOT NULL
) s, gv$sql q
WHERE s.inst_id = q.inst_id
  AND s.sql_id = q.sql_id
GROUP BY s.inst_id, s.sid, q.sql_id, q.command_type, q.sql_text;

PROMPT [7] WAIT CHAINS
SELECT /* LOCKMON_7 */ chain_id, chain_is_cycle cyc, instance, sid, osid,
       blocker_instance bi, blocker_sid bs, num_waiters, in_wait_secs, wait_event_text
FROM v$wait_chains
WHERE num_waiters > 0 OR blocker_sid IS NOT NULL;

PROMPT === DIAG_COMPLETE ===
EXIT;
