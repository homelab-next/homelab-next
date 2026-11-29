---
group: Security
---
honeypot report: the attacker-address geo/ASN lookup no longer posts the address list to a plain-HTTP geolocation service. It reads a local MaxMind-format database (`honeypot_geo_db`, optional `honeypot_asn_db`; GeoLite2 or IPinfo free), and with no database the geo columns are empty and nothing is looked up over the network. Database values are read only as short strings.
