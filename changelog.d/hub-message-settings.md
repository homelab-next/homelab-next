---
group: Added
---
Status hub (ADR-0065): one door for every write (`decide` answers as before) and a closed list of them; `views.yml` can name message categories and give every status source one (views 1.23), the collector can send for the hub's own items by category (`status_hub_messages`, default `off`; `shadow` only writes down what would be sent), and each person can set each kind off, quiet or loud with night hours on the new `/settings` page (`status_hub_person_store`, default off). Dismiss, undo and send an agent are on the list and still answer `405`.
