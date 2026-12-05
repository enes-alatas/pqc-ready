// The finding card's Copy buttons. Each button names, in data-copy, a hidden
// element whose text it copies. The buttons stay hidden without JavaScript
// or without the Clipboard API (which needs HTTPS outside localhost), so no
// button is shown that cannot work. One listener on the document also
// covers a card that scan.js adds after the page has loaded.
"use strict";
(function () {
  if (!navigator.clipboard || !window.isSecureContext) return;

  function show() {
    for (const box of document.querySelectorAll(".cps[hidden]")) box.hidden = false;
  }
  show();
  new MutationObserver(show).observe(document.body, { childList: true, subtree: true });

  document.addEventListener("click", async (e) => {
    const button = e.target.closest("button[data-copy]");
    if (!button) return;
    const source = document.getElementById(button.dataset.copy);
    if (!source) return;
    // The visible label changes on the button; the status beside it is
    // what a screen reader announces.
    const said = button.parentElement.querySelector(".said");
    const label = button.dataset.label || button.textContent;
    button.dataset.label = label;
    let result;
    try {
      await navigator.clipboard.writeText(source.textContent);
      button.textContent = "Copied";
      result = label === "Copy" ? "Fix copied." : "Finding copied for an AI agent.";
    } catch (err) {
      button.textContent = "Could not copy";
      result = "Could not copy.";
    }
    if (said) said.textContent = result;
    clearTimeout(button._reset);
    button._reset = setTimeout(() => {
      button.textContent = label;
      if (said) said.textContent = "";
    }, 2000);
  });
})();
