---
group: Fixed
---
The credential mask's Python copy takes time in step with the text's length again: three patterns (URL password, JWT, private key block) took the square of it on crafted text, so a few hundred kilobytes held it for many seconds. What is masked stays masked.
