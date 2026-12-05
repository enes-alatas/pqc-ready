// Keeps a waiting or running scan page current without reloading it, so the
// progress animation does not restart. Without JavaScript, the page's
// <noscript> meta refresh reloads it instead.
"use strict";
(function () {
  const status = document.getElementById("status");
  if (!status || !status.dataset.poll) return;
  const every = Number(status.dataset.poll);
  let failures = 0;

  async function poll() {
    let next;
    try {
      const r = await fetch(location.href, { cache: "no-store", credentials: "same-origin" });
      if (!r.ok) throw new Error(String(r.status));
      const doc = new DOMParser().parseFromString(await r.text(), "text/html");
      next = doc.getElementById("status");
      if (!next) throw new Error("no status");
      document.title = doc.title;
      failures = 0;
    } catch (e) {
      // A few misses in a row: fall back to a plain reload, which also
      // shows the server's own error page (for example, an expired scan).
      if (++failures >= 3) location.reload();
      else setTimeout(poll, every);
      return;
    }
    update(next);
    if (next.dataset.poll) setTimeout(poll, every);
  }

  // Replace only the children that changed, so the indicator element stays
  // in place (and keeps animating) while the text beside it updates.
  function update(next) {
    const old = status.children;
    const fresh = next.children;
    if (old.length !== fresh.length || !next.dataset.poll) {
      status.replaceChildren(...Array.from(fresh, (n) => document.importNode(n, true)));
    } else {
      for (let i = 0; i < fresh.length; i++) {
        if (!old[i].isEqualNode(fresh[i])) old[i].replaceWith(document.importNode(fresh[i], true));
      }
    }
    if (!next.dataset.poll) delete status.dataset.poll;
  }

  setTimeout(poll, every);
})();
