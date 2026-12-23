// SPDX-License-Identifier: Apache-2.0
// The phone app's service worker (docs/status.md, "The phone app").  It keeps the shell and nothing
// else, so that the app starts at once and can say itself that the lab is out of reach.  The hub
// writes two lines above this file (homelabnext/status/appshell.py): VERSION, made from the content
// of the shell and of this file, and FILES, each address of the shell with its hash.
//  * Only an address in FILES is ever stored, checked against its hash.  Every other request, the
//    app's data first of all, is not answered here: the browser asks the hub as if this were not.
//  * A new version fills a store of its own, then removes the older ones; the app that is open
//    keeps what it has loaded, and its next start is the new one.
"use strict";

const PREFIX = "hubapp-shell-";
const STORE = PREFIX + VERSION;
const SHELL = "/app";

async function fill() {
  const store = await caches.open(STORE);
  try {
    await Promise.all(Object.entries(FILES).map(async ([path, integrity]) => {
      const answer = await fetch(path, {
        cache: "no-store", credentials: "same-origin", redirect: "error", integrity,
      });
      if (answer.status !== 200) throw new Error("the shell was not given");  // signed out, refused
      await store.put(path, answer);
    }));
  } catch (err) {
    await caches.delete(STORE);  // half a shell is none; the browser tries again another time
    throw err;
  }
}

async function tidy() {
  const names = await caches.keys();
  await Promise.all(names.filter((n) => n.startsWith(PREFIX) && n !== STORE).map((n) => caches.delete(n)));
  await self.clients.claim();
}

// The address in FILES that answers a request, or null.  A page of the app is an address below /app
// without a dot (homelabnext/status/appshell.py, is_page).
function kept(request) {
  const url = new URL(request.url);
  if (request.method !== "GET" || url.origin !== self.location.origin) return null;
  const path = url.pathname;
  if (request.mode === "navigate") {
    const page = path === SHELL || (path.startsWith(SHELL + "/") && !path.startsWith(SHELL + "/static/")
      && !path.includes("."));
    return page ? SHELL : null;
  }
  return path !== SHELL && !url.search && Object.hasOwn(FILES, path) ? path : null;
}

async function answer(path, request) {
  try {
    const store = await caches.open(STORE);
    const kept = await store.match(path, { ignoreVary: true });
    if (kept) return kept;
  } catch (err) {
    // the phone's storage fails: the app still opens, from the hub
  }
  return fetch(request);  // unchanged: the edge reads what kind it is
}

self.addEventListener("install", (e) => e.waitUntil(fill().then(() => self.skipWaiting())));
self.addEventListener("activate", (e) => e.waitUntil(tidy()));
self.addEventListener("fetch", (e) => {
  const path = kept(e.request);
  if (path !== null) e.respondWith(answer(path, e.request));
});
