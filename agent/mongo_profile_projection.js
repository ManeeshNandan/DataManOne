// Authorized frozen diagnostic snapshot only; never enables profiling.
// This restricted export intentionally ignores commands and complex namespaces.
const rows = db.system.profile.aggregate([
  {$match: {op: {$in: ['query', 'insert', 'update', 'remove']}, ns: /^[A-Za-z0-9_]{1,63}\.[A-Za-z0-9_]{1,128}$/}},
  {$sort: {ts: 1}},
  {$limit: 5001},
  {$project: {_id: 0, event_time: {$dateToString: {date: '$ts', format: '%Y-%m-%dT%H:%M:%S.%LZ', timezone: 'UTC'}}, namespace: '$ns', operation: {$switch: {branches: [
    {case: {$eq: ['$op', 'query']}, then: 'SELECT'},
    {case: {$eq: ['$op', 'insert']}, then: 'INSERT'},
    {case: {$eq: ['$op', 'update']}, then: 'UPDATE'},
    {case: {$eq: ['$op', 'remove']}, then: 'DELETE'}
  ], default: 'UNKNOWN'}}}}
]).toArray();
if (rows.length > 5000) throw new Error('Snapshot exceeds bounded export; no rows emitted');
for (const row of rows) print(JSON.stringify(row));
