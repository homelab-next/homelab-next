---
group: Fixed
---
- **alert-intake:** an alert whose first answer from the case store was lost is paged and announced when the
  SIEM sends the event again. Before, the retry took it for a repeat, so nobody was told, whatever the severity.
