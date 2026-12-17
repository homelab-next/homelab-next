---
group: Fixed
---
cape: the fixes of its first run on a guest. The QEMU and libvirt archives are checked against recorded checksums before they are built; the public signature set comes at one commit (through `cape_update_proxy` when there is one) and a set that did not arrive is a failure; the web database gets its tables; a second run changes nothing and needs no network; the README names the firewall rows the analysis machine needs (the pull request that adds this file)
- cape: the three API calls AssemblyLine's CAPE service makes besides submit, view and report (machine list, host status, delete) are on, behind the token; upstream ships them off. The package list is refreshed only when a package is missing, so a rerun on a sealed guest works (as in ghidra).
