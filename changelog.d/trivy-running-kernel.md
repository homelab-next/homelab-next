---
group: Fixed
---
role `trivy`: the nightly scan now reports the flaws of the running Debian kernel, unfixed ones included, as findings of the host under its `linux-image` package. The root filesystem scan never named one, because the installed package's source is `linux-signed-<arch>` and the flaw list's is `linux`. A flaw that an installed, newer kernel already fixes says "Restart missing" in its title. A kernel that cannot be judged is listed in `not_scanned` with the reason, and the module `vulnerability-intake` records per host which running kernel was scanned (`running_kernel`, gauge `hnx_vulnerability_intake_running_kernel_scanned`), so that no findings is not read as clean on a host that never looked. The findings count towards `trivy_max_findings`.
