---
group: Changed
---
The `lynis` role now masks the `lynis.timer` that Debian's package ships. The package's timer audited each host every day beside the
role's own `hnx-lynis.timer`, and nothing read that run; the role's timer, on the schedule set for it, is the one audit that counts.
A host where the package's timer is already masked, or does not exist, is left alone. The role has no removal path, so removing the
control leaves the mask; `systemctl unmask lynis.timer` and `systemctl enable --now lynis.timer` bring the package's timer back.
