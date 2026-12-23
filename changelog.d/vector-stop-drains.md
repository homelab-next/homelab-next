---
group: Fixed
---
vector: a restart of the sidecar no longer loses the events Vector had already handed over. It ended with lines still unread in its
socket, and Vector counts those as delivered, so they were missing in the lake. It now closes its socket, finishes what it holds and ends
within a few seconds, also when Vector is gone or reads nothing. Measured against Vector 0.46.1, eight restarts at 3,000 events a second:
629 events lost before, 127 now, all of them in Vector's own write buffer; at 200 a second 16 before, 8 now, one per restart.
