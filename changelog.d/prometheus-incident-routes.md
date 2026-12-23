---
group: Added
---
modules/prometheus: incident routes. With `prometheus_incident_routes` set, a sender of its own (`prometheus-incident-notify`, every minute) folds all alerts of one failed host into one notification that changes: "dropped out" (silent), "still down" after 15 minutes (rings once; at once for a host nothing restarts) and "back", only when the route's own expressions prove it twice in a row. The alert forwarder leaves those alerts off the alert topic only while that sender works; when it stops, cannot post or has not taken an alert, the forwarder posts it as before. Off by default. Ended incidents are logged for "third time in 7 days".
