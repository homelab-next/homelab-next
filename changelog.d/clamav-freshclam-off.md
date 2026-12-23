---
group: Added
---
`clamav` takes `clamav_freshclam_enabled` (default `true`, unchanged). With `false`, for a guest that cannot reach a signature mirror, freshclam is installed but disabled and stopped on every run, and the health hook still judges the age of the signatures and says that they come from outside the guest.
