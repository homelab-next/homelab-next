group: Added

- `ansible/roles/trivy`: a new `trivy_http_proxy` setting carries a forward proxy for the release-package fetch only; empty keeps direct egress. A guest whose firewall forbids direct outbound can take the control through the lab's update relay, and the sha256 pin keeps the fetch no weaker. Lifts the "Trivy fetches github.com directly" waiver the overlay's hnx-assess-01 and hnx-blue-01 guest records carry.
