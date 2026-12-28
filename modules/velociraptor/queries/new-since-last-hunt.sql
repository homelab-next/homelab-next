-- SPDX-License-Identifier: Apache-2.0
-- What changed on each machine since the hunt before, over endpoint_forensics.hunts. Read it as a
-- reader whose ceiling is red. :since bounds what is read (a UTC time; a machine or a hunt older
-- than it is not seen). No alert: a person asks.
--
-- change            what the row says
--   new             in the newest hunt of all and not in the machine's one before (compared_with)
--   gone            in the machine's one before and not in the newest hunt of all
--   machine-missing the machine had rows before and none in the newest hunt of all; last_seen is
--                   the start of the last hunt that had it
--   first-hunt      the newest hunt is the machine's only one: there is nothing to compare with
-- Only a hunt the sender finished is read: one with its "hunt-sent" row (no artifact). A hunt
-- still being read or sent is not here at all. The newest hunt may hold no rows.
-- "Before" is the last hunt in which that machine had any rows, never merely the hunt before.
-- A part that could not be read in one hunt shows as gone there and as new in the next one.
-- The table holds no row for a machine that answered with an error: the hunt cycle's status does
-- (hunt_clients).
WITH sent AS (
  SELECT hunt_id, max(time) AS time FROM hunts
  WHERE artifact = '' AND time >= :since GROUP BY hunt_id
),
seen AS (
  SELECT h.client_id, t.time, h.hunt_id, h.hostname, h.artifact, h.source, h.item, h.path, h.data
  FROM hunts AS h JOIN sent AS t ON t.hunt_id = h.hunt_id
  WHERE h.time >= :since AND h.artifact <> ''
),
runs AS (
  SELECT client_id, hunt_id, time,
         row_number() OVER (PARTITION BY client_id ORDER BY time DESC, hunt_id DESC) AS n
  FROM (SELECT DISTINCT client_id, hunt_id, time FROM seen) AS d
),
newest AS (SELECT hunt_id FROM sent ORDER BY time DESC, hunt_id DESC LIMIT 1),
pairs AS (
  SELECT cur.client_id, cur.hunt_id AS hunt_id, cur.time AS time,
         old.hunt_id AS compared_with, old.time AS compared_time
  FROM runs AS cur JOIN runs AS old ON old.client_id = cur.client_id AND old.n = 2
  CROSS JOIN newest
  WHERE cur.n = 1 AND cur.hunt_id = newest.hunt_id
)
SELECT DISTINCT 'new' AS change, s.client_id, s.hostname, s.artifact, s.source, s.path, s.data,
       p.hunt_id, p.compared_with, p.time AS last_seen
FROM pairs AS p
JOIN seen AS s ON s.client_id = p.client_id AND s.hunt_id = p.hunt_id
WHERE NOT EXISTS (
  SELECT 1 FROM seen AS o WHERE o.client_id = s.client_id AND o.hunt_id = p.compared_with
    AND o.artifact = s.artifact AND o.source = s.source AND o.item = s.item
)
UNION ALL
SELECT DISTINCT 'gone', s.client_id, s.hostname, s.artifact, s.source, s.path, s.data,
       p.hunt_id, p.compared_with, p.time
FROM pairs AS p
JOIN seen AS s ON s.client_id = p.client_id AND s.hunt_id = p.compared_with
WHERE NOT EXISTS (
  SELECT 1 FROM seen AS o WHERE o.client_id = s.client_id AND o.hunt_id = p.hunt_id
    AND o.artifact = s.artifact AND o.source = s.source AND o.item = s.item
)
UNION ALL
SELECT DISTINCT 'machine-missing', s.client_id, s.hostname, '', '', '', '',
       r.hunt_id, '', r.time
FROM runs AS r
JOIN seen AS s ON s.client_id = r.client_id AND s.hunt_id = r.hunt_id
CROSS JOIN newest
WHERE r.n = 1 AND r.hunt_id <> newest.hunt_id
UNION ALL
SELECT DISTINCT 'first-hunt', s.client_id, s.hostname, '', '', '', '', r.hunt_id, '', r.time
FROM runs AS r
JOIN seen AS s ON s.client_id = r.client_id AND s.hunt_id = r.hunt_id
CROSS JOIN newest
WHERE r.n = 1 AND r.hunt_id = newest.hunt_id
  AND NOT EXISTS (SELECT 1 FROM runs AS o WHERE o.client_id = r.client_id AND o.n = 2)
