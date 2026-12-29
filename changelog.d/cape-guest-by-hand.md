---
group: Fixed
---
modules/cape: an analysis guest the site defined itself (UEFI, for one) was not safe from the module, which could run `virsh define` with its own BIOS definition over it. Set `cape_analysis_domain_managed: false` for such a guest: it is then only read, a converge refuses one that is not defined or has no snapshot, and removal leaves it. With the default (true), a check-mode run now says when an existing guest would be redefined.
