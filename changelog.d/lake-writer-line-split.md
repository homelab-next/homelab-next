---
group: Fixed
---
module `lake-writer`: a staged event whose text holds U+2028, U+2029 or U+0085 is committed. The batch was split with `str.splitlines`, which cuts at those characters too, and the pieces were rejected as `not JSON`.
