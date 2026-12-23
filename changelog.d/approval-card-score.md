---
group: Added
---
Status hub: an Approvals card shows the broker's own risk score when the gate judged the request ("Broker's score 7 of 12 when filed: waits for you", the reasons in words, worded from the record's verdict, mode and caller), and the board filters and sorts a program's request by it instead of by what the request calls itself. For a vault proposal the score is of the filing only: the line says so and the proposal keeps its own claim, labelled "calls itself". A score that cannot be read leaves a program's request unrated. A judged or unread program request no longer offers *Approve with changes*, and such a post is refused. `/app/requests.json` and `/app/request.json` say the same in a new `broker` block (draft schemas). The broker is unchanged.
