// Submit feedback: disable the button (no double submit) and show the busy label;
// after 60 s show the "still working" line. Forms work without this script.
document.addEventListener("submit", function (ev) {
  var f = ev.target, b = f.querySelector("button[type=submit]");
  if (!b || f.dataset.busy === undefined) return;
  setTimeout(function () { b.disabled = true; b.textContent = f.dataset.busy; }, 0);
  var slow = f.querySelector(".slow");
  if (slow) setTimeout(function () { slow.hidden = false; }, 60000);
});
