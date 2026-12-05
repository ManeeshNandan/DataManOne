-- Run only against an authorised, frozen diagnostic snapshot/window. No raw SQL exported.
SET SESSION time_zone = '+00:00';
SELECT JSON_OBJECT(
  'event_time', DATE_FORMAT(event_time, '%Y-%m-%dT%H:%i:%s.%fZ'),
  'thread_id', CAST(thread_id AS CHAR),
  'operation', CASE
    WHEN command_type = 'Connect' THEN 'LOGIN'
    WHEN command_type = 'Quit' THEN 'LOGOUT'
    WHEN command_type = 'Query' THEN CASE
      WHEN REGEXP_LIKE(CONVERT(argument USING utf8mb4), '^[[:space:]]*SELECT([[:space:]]|$)', 'i') THEN 'SELECT'
      WHEN REGEXP_LIKE(CONVERT(argument USING utf8mb4), '^[[:space:]]*INSERT([[:space:]]|$)', 'i') THEN 'INSERT'
      WHEN REGEXP_LIKE(CONVERT(argument USING utf8mb4), '^[[:space:]]*UPDATE([[:space:]]|$)', 'i') THEN 'UPDATE'
      WHEN REGEXP_LIKE(CONVERT(argument USING utf8mb4), '^[[:space:]]*DELETE([[:space:]]|$)', 'i') THEN 'DELETE'
      ELSE 'UNKNOWN' END
    ELSE 'UNKNOWN' END
) FROM mysql.general_log
ORDER BY event_time, thread_id, command_type;
