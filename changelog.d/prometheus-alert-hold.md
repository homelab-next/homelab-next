---
group: Added
---
modules/prometheus: held alerts (`prometheus_alert_hold`, empty by default): a matching alert is posted to the alert topic only when it still fires after the set time, and one that ends before that posts nothing; alert routes and events still see it at once. `prometheus_alert_hold_textfile_dir` adds the gauge `hnx_alerts_held`. The forwarder script changes on the next apply even with no holds set.
