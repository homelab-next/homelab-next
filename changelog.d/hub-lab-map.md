---
group: Added
---
The status hub has a signed-in, read-only page "Lab map" (`/lab-map`): every machine of the site in a fixed place around a circle with one light, a list of what is wrong, and a count that shows that every reading stands on a machine or under "Whole lab". It is off until a layout file is named (`hnx status serve --lab-map`, role setting `status_hub_lab_map_src`). Status views schema 1.30 adds the panel `lab-map`; the layout has its own draft schema `status/lab_map` 1.0.
