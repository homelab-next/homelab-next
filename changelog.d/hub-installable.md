---
group: Added
---
- **Status hub:** it can be installed on a phone or tablet: an icon on the home screen that opens it
  full screen. The signed-in pages link a web app manifest and icons, served behind the front door
  like the maps' script, and their Content-Security-Policy adds `manifest-src 'self'`. There is no
  service worker and no new script, and it needs the hub to be reachable as before.
