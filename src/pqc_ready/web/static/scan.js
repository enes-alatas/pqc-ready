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
    let doc, next;
    try {
      const r = await fetch(location.href, { cache: "no-store", credentials: "same-origin" });
      if (!r.ok) throw new Error(String(r.status));
      doc = new DOMParser().parseFromString(await r.text(), "text/html");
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
    if (next.dataset.poll) {
      update(next);
      setTimeout(poll, every);
    } else {
      finish(doc, next);
    }
  }

  // Replace only the children that changed, so the indicator element stays
  // in place (and keeps animating) while the text beside it updates.
  function update(next) {
    const old = status.children;
    const fresh = next.children;
    if (old.length !== fresh.length) {
      status.replaceChildren(...Array.from(fresh, (n) => document.importNode(n, true)));
    } else {
      for (let i = 0; i < fresh.length; i++) {
        if (!old[i].isEqualNode(fresh[i])) old[i].replaceWith(document.importNode(fresh[i], true));
      }
    }
  }

  // Finished: the page now has more than the status (the finding, its
  // fixes, the certificates). #status is the aria-live region, so it stays
  // in the page and is updated in place, which lets screen readers announce
  // the grade. Everything around it is taken from the server's page.
  function finish(doc, next) {
    const main = status.parentElement;
    const fresh = doc.querySelector("main");
    if (!main || !fresh || next.parentElement !== fresh) {
      location.reload();
      return;
    }
    status.replaceChildren(...Array.from(next.children, (n) => document.importNode(n, true)));
    delete status.dataset.poll;
    for (const n of Array.from(main.children)) if (n !== status) n.remove();
    let before = true;
    for (const n of Array.from(fresh.children)) {
      if (n === next) {
        before = false;
        continue;
      }
      const copy = document.importNode(n, true);
      if (before) status.before(copy);
      else main.appendChild(copy);
    }
  }

  setTimeout(poll, every);
})();
