// SPDX-License-Identifier: Apache-2.0
// What a hub without the phone app gives a phone that still has its service worker (docs/status.md,
// "Taking the app back").  Without this answer a browser keeps the old worker, and with it the old
// app, for good.  It answers no request, removes the stores of sw.js, and then itself.
"use strict";

const PREFIX = "hubapp-shell-";

async function leave() {
  try {
    const names = await caches.keys();
    await Promise.all(names.filter((n) => n.startsWith(PREFIX)).map((n) => caches.delete(n)));
  } finally {
    await self.registration.unregister();
  }
}

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(leave()));
