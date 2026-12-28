---
group: Fixed
---
The credential mask hides the whole of a value that holds another secret. A password, header value or URL password with, say, a cloud key id inside it kept the text before and after that id readable, because the id was replaced first and the value then looked masked already. Such a nested value now counts as one in `masked_credentials`. A secret right after a letter outside ASCII is now masked in the Python copy too, as the gateway already did. The gateway no longer slows with the square of a text's length on many private-key openers without an end.
