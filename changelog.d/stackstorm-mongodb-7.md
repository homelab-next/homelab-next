---
group: Breaking
---
`stackstorm` moves its database from MongoDB 4.4.30 (unsupported since 2024-02-29) to 7.0.50. A new install is on 7.0. **An installed site's normal install now stops** until it has run `upgrade.yml -e stackstorm_target_service=mongo -e stackstorm_target_image=<the 7.0 pin>` (module README, "Moving MongoDB from 4.4"), or it keeps the 4.4 pin in its own variables. The upgrade walks 4.4, 5.0, 6.0 and 7.0 in place after a checked cold copy; it needs free disk space and, on x86_64, a processor with AVX.
