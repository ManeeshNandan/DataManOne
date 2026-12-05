"""MariaDB community server_audit v1 file records with explicitly UTC host time.
Only unambiguous connection and table READ/WRITE records are supported.
QUERY records are ignored: their object field contains raw SQL.
"""
import re
from datetime import datetime, timezone

TABLE = re.compile(r'[A-Za-z0-9_$]{1,64}\Z')
UNSIGNED = re.compile(r'[0-9]{1,20}\Z')
STAMP = re.compile(r'[0-9]{8} [0-9]{2}:[0-9]{2}:[0-9]{2}\Z')


def parse_record(line, uid):
    from agent.parsers import ip
    line = line.rstrip('\r\n')
    if any(ord(c) < 32 or ord(c) == 127 for c in line):
        raise ValueError('Invalid audit record controls')
    prefix = line.split(',', 7)
    if len(prefix) != 8:
        raise ValueError('Incomplete MariaDB audit record')
    stamp, server, user, host, session, query, operation, rest = prefix
    if not STAMP.fullmatch(stamp) or not server or not UNSIGNED.fullmatch(session) or not UNSIGNED.fullmatch(query):
        raise ValueError('Invalid audit metadata')
    occurred = datetime.strptime(stamp, '%Y%m%d %H:%M:%S').replace(tzinfo=timezone.utc).isoformat()
    if operation not in ('CONNECT', 'FAILED_CONNECT', 'DISCONNECT', 'READ', 'WRITE'):
        return None
    fields = rest.split(',')
    if len(fields) != 3:
        raise ValueError('Ambiguous MariaDB audit record')
    database, obj, code = fields
    if database and not TABLE.fullmatch(database):
        raise ValueError('Unsupported database identifier')
    event = {'source_id': uid, 'occurred_at': occurred, 'database': database,
             'db_user': user, 'client_ip': ip(host), 'session': session,
             'operation': 'UNKNOWN', 'object_name': '', 'status': 'unknown'}
    if operation in ('READ', 'WRITE'):
        if not database or not TABLE.fullmatch(obj) or (code and not UNSIGNED.fullmatch(code)):
            raise ValueError('Unsupported table audit record')
        event.update(operation='SELECT' if operation == 'READ' else 'UNKNOWN', object_name=database + '.' + obj)
        # Access is not proof of execution success or commit. WRITE is not a SQL verb.
    else:
        if obj or not UNSIGNED.fullmatch(code):
            raise ValueError('Unsupported connection audit record')
        if (operation == 'FAILED_CONNECT') != (int(code) != 0):
            raise ValueError('Inconsistent connection result')
        event.update(operation='LOGOUT' if operation == 'DISCONNECT' else 'LOGIN',
                     status='failed' if operation == 'FAILED_CONNECT' else 'success')
    return event
