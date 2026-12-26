---
group: Added
---
A selected slot instance may say the version of the product it runs (`product_version`, a quoted string, in the site's selection). Its registry rows are then checked against that version instead of the module's `product.version`, and `hnx modules providers` prints it and says when the two differ.
