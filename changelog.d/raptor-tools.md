group: Added

- `modules/raptor`: Bandit (hash-locked, in its own venv) and gosec with Go for runs by hand; every
  release download is checked against a pinned sha256. CodeQL (its terms allow only some uses) and
  Snyk (it sends what it tests to its own cloud) are installed only where the site switches them on.
