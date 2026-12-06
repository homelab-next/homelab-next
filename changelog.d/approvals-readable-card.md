---
group: Fixed
---
the status hub's Approvals cards are now readable: the header shows the proposal's title (not the broker note name), then chips for the originating agent, the type (proposal, completion-request, ...) and a validator-verdict badge (validated green, validated with caveats light green, contradicted red, anything else dashed grey), with the request id small. The title, agent, type and verdict come from the vault bridge's header block, and are derived from the file name and the proposal's front matter for requests filed without them. The proposal text is the card's main content; the separate params table and the disabled Modify button are gone. The decision path is unchanged.
