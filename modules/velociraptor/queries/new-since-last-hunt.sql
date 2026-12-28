-- SPDX-License-Identifier: Apache-2.0
-- What changed on each machine in the newest hunt, over endpoint_forensics.hunts. Read it as a
-- reader whose ceiling is red. :since bounds what is read (a UTC time, in three places; a machine
-- or a hunt older than it is not seen). No alert: a person asks.
--
-- A source (artifact and source) is compared, on each machine, with the last earlier hunt that had
-- rows of that machine and read that source fully (the hunt's "hunt-sent" row with its name).
--
-- change            what the row says
--   new             in the newest hunt and not in that earlier one (compared_with)
--   gone            in that earlier one and not in the newest, which read the source fully
--   first-look      no earlier hunt read the source fully on this machine: nothing to compare
--                   with; one row per machine and source, n_rows says how many rows the newest has
--   machine-missing the machine had rows before and none in the newest hunt; last_seen is the
--                   start of the last hunt that had it
--   first-hunt      the newest hunt is the only one that has the machine
-- Only a hunt the sender finished is read: one with its "hunt-sent" row (no artifact). A hunt
-- still being read or sent is not here at all. The newest hunt may hold no rows.
-- The table holds no row for a machine that answered with an error: the hunt cycle's status does
-- (hunt_clients).
WITH sent AS (
  SELECT hunt_id, max(time) AS time FROM hunts
  WHERE artifact = '' AND time >= :since GROUP BY hunt_id
),
ordered AS (
  SELECT hunt_id, time, row_number() OVER (ORDER BY time, hunt_id) AS n FROM sent
),
newest AS (SELECT hunt_id, time, n FROM ordered ORDER BY n DESC LIMIT 1),
looked AS (
  SELECT DISTINCT hunt_id, path AS part FROM hunts
  WHERE artifact = '' AND path <> '' AND time >= :since
),
seen AS (
  SELECT h.client_id, t.n, t.time, h.hunt_id, h.hostname, h.artifact, h.source, h.item, h.path,
         h.data,
         CASE WHEN h.source = '' THEN h.artifact ELSE h.artifact || '/' || h.source END AS part
  FROM hunts AS h JOIN ordered AS t ON t.hunt_id = h.hunt_id
  WHERE h.time >= :since AND h.artifact <> ''
),
current_rows AS (
  SELECT s.* FROM seen AS s JOIN newest AS w ON w.hunt_id = s.hunt_id
),
runs AS (SELECT DISTINCT client_id, hunt_id, time, n FROM seen),
last_read AS (
  SELECT r.client_id, l.part, max(r.n) AS n
  FROM runs AS r JOIN looked AS l ON l.hunt_id = r.hunt_id
  CROSS JOIN newest AS w
  WHERE r.n < w.n
  GROUP BY r.client_id, l.part
),
earlier AS (
  SELECT q.client_id, q.part, t.hunt_id FROM last_read AS q JOIN ordered AS t ON t.n = q.n
),
latest AS (
  SELECT client_id, hunt_id, time,
         row_number() OVER (PARTITION BY client_id ORDER BY n DESC) AS back
  FROM runs
)
SELECT DISTINCT 'new' AS change, c.client_id, c.hostname, c.artifact, c.source, c.path, c.data,
       c.hunt_id, e.hunt_id AS compared_with, c.time AS last_seen, 0 AS n_rows
FROM current_rows AS c
JOIN earlier AS e ON e.client_id = c.client_id AND e.part = c.part
LEFT JOIN seen AS o ON o.client_id = c.client_id AND o.hunt_id = e.hunt_id
  AND o.part = c.part AND o.item = c.item
WHERE o.item IS NULL
UNION ALL
SELECT DISTINCT 'gone', s.client_id, s.hostname, s.artifact, s.source, s.path, s.data,
       w.hunt_id, e.hunt_id, w.time, 0
FROM earlier AS e
CROSS JOIN newest AS w
JOIN looked AS l ON l.hunt_id = w.hunt_id AND l.part = e.part
JOIN (SELECT DISTINCT client_id FROM current_rows) AS p ON p.client_id = e.client_id
JOIN seen AS s ON s.client_id = e.client_id AND s.hunt_id = e.hunt_id AND s.part = e.part
LEFT JOIN current_rows AS c ON c.client_id = s.client_id AND c.part = s.part AND c.item = s.item
WHERE c.item IS NULL
UNION ALL
SELECT 'first-look', c.client_id, c.hostname, c.artifact, c.source, '', '',
       c.hunt_id, '', c.time, count(DISTINCT c.item)
FROM current_rows AS c
LEFT JOIN earlier AS e ON e.client_id = c.client_id AND e.part = c.part
WHERE e.part IS NULL
GROUP BY c.client_id, c.hostname, c.artifact, c.source, c.hunt_id, c.time
UNION ALL
SELECT DISTINCT 'machine-missing', s.client_id, s.hostname, '', '', '', '',
       r.hunt_id, '', r.time, 0
FROM latest AS r
JOIN seen AS s ON s.client_id = r.client_id AND s.hunt_id = r.hunt_id
CROSS JOIN newest AS w
WHERE r.back = 1 AND r.hunt_id <> w.hunt_id
UNION ALL
SELECT DISTINCT 'first-hunt', s.client_id, s.hostname, '', '', '', '', r.hunt_id, '', r.time, 0
FROM latest AS r
JOIN seen AS s ON s.client_id = r.client_id AND s.hunt_id = r.hunt_id
CROSS JOIN newest AS w
LEFT JOIN latest AS o ON o.client_id = r.client_id AND o.back = 2
WHERE r.back = 1 AND r.hunt_id = w.hunt_id AND o.client_id IS NULL
