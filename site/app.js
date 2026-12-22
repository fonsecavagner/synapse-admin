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

const galleryShell = document.querySelector("#gallery-shell");
const galleryFilters = Array.from(document.querySelectorAll(".screen-filter"));
const screenshotCards = Array.from(document.querySelectorAll(".shot-card"));
const galleryCount = document.querySelector("#gallery-count");
const previousButton = document.querySelector("#gallery-prev");
const nextButton = document.querySelector("#gallery-next");
let selectedGalleryFilter = "all";
let currentScreenshotIndex = 0;

function matchingScreenshots() {
  return screenshotCards.filter((card) =>
    selectedGalleryFilter === "all" || card.dataset.shotCategory === selectedGalleryFilter
  );
}

function renderGallery() {
  const visibleCards = matchingScreenshots();
  if (visibleCards.length === 0) {
    screenshotCards.forEach((card) => { card.hidden = true; });
    if (galleryCount) galleryCount.textContent = "Nenhuma captura nesta categoria.";
    return;
  }

  currentScreenshotIndex = (currentScreenshotIndex + visibleCards.length) % visibleCards.length;
  const activeCard = visibleCards[currentScreenshotIndex];
  screenshotCards.forEach((card) => { card.hidden = card !== activeCard; });

  const number = activeCard.querySelector(".shot-number")?.textContent?.trim() || "";
  const title = activeCard.querySelector("figcaption strong")?.textContent?.trim() || "Captura do sistema";
  if (galleryCount) {
    galleryCount.textContent = `Tela ${currentScreenshotIndex + 1} de ${visibleCards.length} · ${number} · ${title}`;
  }
  const isSingleImage = visibleCards.length < 2;
  if (previousButton) previousButton.disabled = isSingleImage;
  if (nextButton) nextButton.disabled = isSingleImage;
}

function moveGallery(direction) {
  const count = matchingScreenshots().length;
  if (count < 2) return;
  currentScreenshotIndex = (currentScreenshotIndex + direction + count) % count;
  renderGallery();
}

function filterScreenshots(selected) {
  selectedGalleryFilter = selected;
  currentScreenshotIndex = 0;
  for (const button of galleryFilters) {
    const active = button.dataset.filter === selected;
    button.classList.toggle("is-active", active);
    button.setAttribute("aria-pressed", String(active));
  }
  renderGallery();
}

galleryFilters.forEach((button) => {
  button.addEventListener("click", () => filterScreenshots(button.dataset.filter));
});
previousButton?.addEventListener("click", () => moveGallery(-1));
nextButton?.addEventListener("click", () => moveGallery(1));
galleryShell?.addEventListener("keydown", (event) => {
  if (event.key === "ArrowLeft") {
    event.preventDefault();
    moveGallery(-1);
  } else if (event.key === "ArrowRight") {
    event.preventDefault();
    moveGallery(1);
  }
});

renderGallery();
