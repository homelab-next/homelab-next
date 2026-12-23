---
group: Fixed
---
dfir-iris module: a read-only account (`dfir_iris_readers`) was told that no alert exists. The product shows an account that is no administrator only the alerts of the customers it is assigned to, and answers an account with none an empty list with status 200. The role now assigns every customer at the read-only level, and health fails when one is missing or when the reader is told of fewer alerts than the administrator.
