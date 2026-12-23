---
group: Changed
---
`hnx modules check` refuses a selection that marks a host `isolated: true` while nothing holds its guest's outbound traffic: `firewall_rules.policy_out` is ACCEPT (also the default), or an `outbound_allow` rule opens everywhere without a port limit. A guest whose NIC firewall is off must name what filters it instead (`firewall_exemption.filtered_by` and a `review_by` date that has not passed), and a zone named there must deny the internet in the network model.
