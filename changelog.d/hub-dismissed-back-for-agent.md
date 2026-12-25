---
group: Changed
---
Status hub (ADR-0065): an item a person dismissed comes back to their list when the agent sent to it asks for an approval, needs their hands or gives up, and says so ("Back on your list: ..."). Each of these counts once: what the person had seen when they dismissed it does not bring it back, and nor does anything the hub cannot read. The item's card has the link *Read its request*. With `status_hub_sender` and `status_hub_item_store` the collector's unit gets `--sender-ledger`, `--broker-socket` and `--agent-reports`; it runs as before with the hub's user, whose rights do not change. A request an agent files after its session ended is not taken for the item it was sent to, also on a hub that reads no job reports. No effect until "Send an agent" is switched on.
