---
group: Fixed
---
Status hub: a signed-in viewer's menu and HUD links for the module panels now lead to `/hud/panels`, which renders the full document (module names, every item's name, state and summary, and the item and source links) behind the same trusted front door and viewer grant as the HUD; before, they led to the anonymous `/index.html`, whose tiles had no module name and no items (LL-633). `/index.html` and `/status.json` are unchanged.
