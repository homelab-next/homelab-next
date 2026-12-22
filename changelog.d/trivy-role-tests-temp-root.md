---
group: Fixed
---
tests: the trivy role tests keep the sender, its configuration and the package comparison inside their temporary folder; before, they reached the machine's own files under /usr/local/libexec/homelabnext and /etc/homelabnext. The stop-time test no longer exempts the misp database. modules/media-automation: the README says that a changed excluded-file-name list does not un-skip files of torrents already added.
