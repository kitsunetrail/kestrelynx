// Filtering of the image list and the switches of an image page. Without
// this script every row and every panel is shown.
(() => {
  const root = document.querySelector(".kl-images");
  if (!root) return;
  root.classList.add("kl-img--js");

  const filter = root.querySelector("[data-kl-filter]");
  if (filter) {
    const rows = root.querySelectorAll("[data-kl-name]");
    const count = root.querySelector("[data-kl-count]");
    const apply = () => {
      const query = filter.value.trim().toLowerCase();
      let shown = 0;
      for (const row of rows) {
        row.hidden = !row.dataset.klName.toLowerCase().includes(query);
        if (!row.hidden) shown++;
      }
      count.textContent = count.dataset.template.replace("{n}", shown.toLocaleString("en-US"));
    };
    filter.addEventListener("input", apply);
    // The browser may restore the value when the page is opened again.
    apply();
  }

  for (const section of root.querySelectorAll("[data-kl-panels]")) {
    const buttons = [...section.querySelectorAll("[data-kl-key]")];
    const panels = section.querySelectorAll(".kl-img-panel");
    const empty = section.querySelector("[data-kl-empty]");
    const apply = () => {
      const chosen = buttons.filter((b) => b.getAttribute("aria-pressed") === "true");
      let found = false;
      for (const panel of panels) {
        const on = chosen.every((b) => panel.dataset[b.dataset.klKey] === b.dataset.klValue);
        panel.classList.toggle("kl-img-panel--on", on);
        found = found || on;
      }
      if (empty) empty.hidden = found;
    };
    for (const button of buttons) {
      button.addEventListener("click", () => {
        for (const other of buttons) {
          if (other.dataset.klKey === button.dataset.klKey) {
            other.setAttribute("aria-pressed", String(other === button));
          }
        }
        apply();
      });
    }
  }
})();
