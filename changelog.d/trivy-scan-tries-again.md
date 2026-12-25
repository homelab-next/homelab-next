---
group: Fixed
---
Role `trivy`: a scan of the machine's own file system that ends because a file or folder vanished or changed while it was read is tried again, at most twice, and the journal says so. Before, it failed the job and left that day without a result for the machine. Any other error fails at once, and so does a third such failure.
