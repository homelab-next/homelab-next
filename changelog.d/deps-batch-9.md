---
group: Changed
---
Dependencies: cryptography 51.0.1, filelock 4.3.3, hf-xet 1.8.2, idna 3.21, jsonpointer 3.12, platformdirs 4.14.9, python-multipart 0.0.34, uvicorn 0.56.0 and zstandard 0.26.0 in `constraints/ci.txt`, and the ntfy image v2.38.4 in the lab-in-a-box compose file. pyiceberg-core stays at 0.10.1 (pyiceberg 0.12.0 requires below 0.11). Regenerating also corrects the Python marker of ansible-core 2.22.1, which needs Python 3.13.
