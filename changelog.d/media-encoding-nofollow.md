---
group: Fixed
---
The media role's `encoding.xml` editor opens the container-writable directory once (`O_NOFOLLOW|O_DIRECTORY`), reads the file through `O_NOFOLLOW`, refuses non-regular files, and writes a temp file plus rename through that same directory descriptor after re-checking the inode, so a swapped-in symlink can no longer make root write elsewhere (audit finding F22, CWE-367).
