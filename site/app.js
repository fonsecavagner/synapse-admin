"use strict";

const menuButton = document.querySelector(".menu-toggle");
const mainNav = document.querySelector("#main-nav");

if (menuButton && mainNav) {
  menuButton.addEventListener("click", () => {
    const isOpen = menuButton.getAttribute("aria-expanded") === "true";
    menuButton.setAttribute("aria-expanded", String(!isOpen));
    mainNav.classList.toggle("is-open", !isOpen);
  });

  mainNav.addEventListener("click", (event) => {
    if (event.target.closest("a")) {
      menuButton.setAttribute("aria-expanded", "false");
      mainNav.classList.remove("is-open");
    }
  });
}

const searchInput = document.querySelector("#docs-search");
const clearButton = document.querySelector("#clear-search");
const searchStatus = document.querySelector("#search-status");
const documentationRows = Array.from(document.querySelectorAll(".doc-row"));

function filterDocumentation() {
  const query = (searchInput?.value || "").trim().toLocaleLowerCase("pt-BR");
  let visibleCount = 0;

  for (const row of documentationRows) {
    const searchableText = `${row.textContent} ${row.dataset.search || ""}`.toLocaleLowerCase("pt-BR");
    const matches = !query || searchableText.includes(query);
    row.hidden = !matches;
    if (matches) visibleCount += 1;
  }

  if (searchStatus) {
    searchStatus.textContent = query
      ? `${visibleCount} documento${visibleCount === 1 ? " encontrado" : "s encontrados"}.`
      : "";
  }
}

searchInput?.addEventListener("input", filterDocumentation);
clearButton?.addEventListener("click", () => {
  if (!searchInput) return;
  searchInput.value = "";
  filterDocumentation();
  searchInput.focus();
});


const galleryFilters = Array.from(document.querySelectorAll(".screen-filter"));
const screenshotCards = Array.from(document.querySelectorAll(".shot-card"));
const galleryCount = document.querySelector("#gallery-count");

function filterScreenshots(selected) {
  let visible = 0;
  for (const card of screenshotCards) {
    const show = selected === "all" || card.dataset.shotCategory === selected;
    card.hidden = !show;
    if (show) visible += 1;
  }
  for (const button of galleryFilters) {
    const active = button.dataset.filter === selected;
    button.classList.toggle("is-active", active);
    button.setAttribute("aria-pressed", String(active));
  }
  if (galleryCount) galleryCount.textContent = `${visible} captura${visible === 1 ? "" : "s"} sanitizada${visible === 1 ? "" : "s"}`;
}

galleryFilters.forEach((button) => button.addEventListener("click", () => filterScreenshots(button.dataset.filter)));
