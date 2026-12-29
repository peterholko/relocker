"use strict";

document.documentElement.classList.add("js");

const svgNamespace = "http://www.w3.org/2000/svg";
function icon(name) {
  const svg = document.createElementNS(svgNamespace, "svg");
  const use = document.createElementNS(svgNamespace, "use");
  svg.setAttribute("class", "icon");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("focusable", "false");
  use.setAttribute("href", "/assets/icons.svg#" + name);
  svg.append(use);
  return svg;
}

function el(tag, className, content) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (content !== undefined) element.textContent = content;
  return element;
}

const menu = document.querySelector(".primary-nav");
const toggle = document.querySelector(".nav-toggle");
const topbar = menu.closest(".topbar");
function setMenu(open) {
  menu.classList.toggle("is-open", open);
  toggle.setAttribute("aria-expanded", String(open));
  toggle.setAttribute("aria-label", open ? "Close navigation" : "Open navigation");
  toggle.replaceChildren(icon(open ? "x" : "menu"));
}
toggle.hidden = false;
toggle.addEventListener("click", () => setMenu(toggle.getAttribute("aria-expanded") === "false"));
menu.addEventListener("click", event => {
  if (event.target.closest("a")) setMenu(false);
});
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && menu.classList.contains("is-open")) {
    setMenu(false);
    toggle.focus();
  }
});
document.addEventListener("click", event => {
  if (menu.classList.contains("is-open") && !event.composedPath().includes(topbar)) setMenu(false);
});
const mobile = window.matchMedia("(max-width: 570px)");
mobile.addEventListener("change", () => setMenu(false));

const recordList = document.querySelector(".record-tabs");
const recordPanel = document.getElementById("record-panel");
const samples = {
  login: {
    fields: [
      { name: "Username", value: "owner@example.com", copy: true },
      { name: "Password", value: "sample-orbit-lantern", secret: true },
      { name: "Website", value: "bank.example" }
    ]
  },
  passkey: {
    fields: [
      { name: "Account", value: "designer@example.com", copy: true },
      { name: "Website", value: "studio.example" },
      { name: "Display name", value: "Studio account" }
    ]
  },
  api: {
    fields: [
      { name: "Service", value: "Forecast service" },
      { name: "API key", value: "sample_only_forecast_7AZ2", secret: true },
      { name: "Expires", value: "30 June 2027" }
    ]
  },
  certificate: {
    fields: [
      { name: "Hostname", value: "lab.example", copy: true },
      { name: "Issued by", value: "Example Lab CA" },
      { name: "Expires", value: "15 October 2027" }
    ]
  },
  note: {
    fields: [
      { name: "Title", value: "Home network" },
      { name: "Note", value: "The spare router and its power cable are in the hall cupboard." }
    ]
  }
};

const feedback = document.getElementById("feedback");
const restoreTimers = new WeakMap();
async function copyText(value, button, subject) {
  try {
    await navigator.clipboard.writeText(value);
  } catch {
    feedback.textContent = "Copy unavailable. Select the text to copy it manually.";
    const source = button.dataset.copyId ? document.getElementById(button.dataset.copyId) : button.parentElement.querySelector(".field-value");
    if (source) {
      const range = document.createRange();
      range.selectNodeContents(source);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
    }
    return;
  }
  feedback.textContent = subject + " copied.";
  button.querySelector(".icon").replaceWith(icon("check"));
  const label = button.querySelector("span");
  if (label) label.textContent = "Copied";
  clearTimeout(restoreTimers.get(button));
  restoreTimers.set(button, setTimeout(() => {
    button.querySelector(".icon").replaceWith(icon("copy"));
    if (label) label.textContent = "Copy";
  }, 1700));
}
document.querySelectorAll("[data-copy-id]").forEach(button => {
  button.addEventListener("click", () => {
    const source = document.getElementById(button.dataset.copyId);
    copyText(source.textContent, button, "Commands");
  });
});

function fieldRow(field) {
  const row = el("div");
  const label = el("dt", "", field.name);
  const detail = el("dd");
  const value = el("span", field.secret ? "field-value secret" : "field-value", field.secret ? "••••••••••••" : field.value);
  detail.append(value);
  row.append(label, detail);
  if (!field.secret && !field.copy) return row;
  const action = el("button", "field-action");
  action.type = "button";
  if (field.secret) {
    const name = field.name.toLowerCase();
    action.setAttribute("aria-label", "Show sample " + name);
    action.append(icon("eye"));
    action.addEventListener("click", () => {
      const isMasked = value.textContent !== field.value;
      value.textContent = isMasked ? field.value : "••••••••••••";
      action.setAttribute("aria-label", (isMasked ? "Hide" : "Show") + " sample " + name);
      action.replaceChildren(icon(isMasked ? "eye-off" : "eye"));
    });
  } else {
    action.setAttribute("aria-label", "Copy sample " + field.name.toLowerCase());
    action.append(icon("copy"));
    action.addEventListener("click", () => copyText(field.value, action, field.name));
  }
  detail.append(action);
  return row;
}

function renderRecord(tab) {
  const item = samples[tab.dataset.record];
  const head = el("div", "record-head");
  const symbol = el("span", "record-icon big");
  symbol.append(tab.querySelector("svg").cloneNode(true));
  const heading = el("div");
  heading.append(el("p", "small-label", tab.querySelector("small").textContent), el("h3", "", tab.querySelector("b").textContent));
  head.append(symbol, heading);
  const fields = el("dl", "fields");
  fields.append(...item.fields.map(fieldRow));
  recordPanel.replaceChildren(head, fields);
  recordPanel.setAttribute("aria-labelledby", tab.id);
}

if (recordList) {
  const updateOrientation = () => recordList.setAttribute("aria-orientation", mobile.matches ? "horizontal" : "vertical");
  updateOrientation();
  mobile.addEventListener("change", updateOrientation);
  renderRecord(recordList.querySelector('[aria-selected="true"]'));
}

document.querySelectorAll('[role="tablist"]').forEach(list => {
  const tabs = Array.from(list.querySelectorAll('[role="tab"]'));
  function select(next) {
    tabs.forEach(tab => {
      const selected = tab === next;
      tab.setAttribute("aria-selected", String(selected));
      tab.tabIndex = selected ? 0 : -1;
      if (tab.dataset.switch) document.getElementById(tab.getAttribute("aria-controls")).hidden = !selected;
    });
    if (next.dataset.record) renderRecord(next);
  }
  tabs.forEach((tab, index) => {
    tab.addEventListener("click", () => select(tab));
    tab.addEventListener("keydown", event => {
      const vertical = list.getAttribute("aria-orientation") === "vertical";
      const previous = vertical ? "ArrowUp" : "ArrowLeft";
      const next = vertical ? "ArrowDown" : "ArrowRight";
      let target;
      if (event.key === previous) target = tabs[(index - 1 + tabs.length) % tabs.length];
      if (event.key === next) target = tabs[(index + 1) % tabs.length];
      if (event.key === "Home") target = tabs[0];
      if (event.key === "End") target = tabs[tabs.length - 1];
      if (target) {
        event.preventDefault();
        select(target);
        target.focus();
      }
    });
  });
});

const dialog = document.getElementById("mark-dialog");
if (dialog) {
  const trigger = document.querySelector("[data-open-mark]");
  trigger.addEventListener("click", () => dialog.showModal());
  dialog.querySelector("[data-close-mark]").addEventListener("click", () => dialog.close());
  dialog.addEventListener("click", event => {
    if (event.target !== dialog) return;
    const box = dialog.getBoundingClientRect();
    if (event.clientX < box.left || event.clientX > box.right || event.clientY < box.top || event.clientY > box.bottom) dialog.close();
  });
  dialog.addEventListener("close", () => trigger.focus());
}
