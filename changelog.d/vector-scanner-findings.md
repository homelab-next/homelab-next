---
group: Added
---
module `vector`: a network scanner's finding record from the SIEM (`ov_finding`) becomes `vulnerability_finding` rows, one per CVE with a score above 0 (product `greenbone`); a finding with no CVE stays out and is counted (`vulnerability_without_cve`).
