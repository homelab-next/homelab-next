---
group: Added
---
`lake_verify.py --listing` fails a copied or restored table whose current data files, delete files or manifests are not in the object store's key listing, beside `catalog_register.py verify`, which resolves the metadata file, the manifest list and the statistics files (LL-586).
