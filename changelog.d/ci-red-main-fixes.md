---
group: Fixed
---
The contract lock's suite digest no longer depends on the Python version (the stock `ast.dump` differs between 3.11 and 3.13), so `hnx conform versions freeze` agrees with a lock frozen on another Python; the nightly's 3.11 floor failed on it. The key-order rerun's gpu_watchdog test keeps its "dead" port bound so another worker cannot answer on it.
