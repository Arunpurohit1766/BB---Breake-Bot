/**
 * Safe DOM helpers ensuring zero unsafe innerHTML usage anywhere in the frontend.
 */

const SVG_NS = "http://www.w3.org/2000/svg";

export function clearNode(node) {
  while (node && node.firstChild) {
    node.removeChild(node.firstChild);
  }
  return node;
}

export function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  if (props) {
    for (const [key, val] of Object.entries(props)) {
      if (val === undefined || val === null || val === false) {
        continue;
      }
      if (key === "className") {
        node.className = val;
      } else if (key === "text") {
        node.textContent = String(val);
      } else if (key === "dataset" && typeof val === "object") {
        for (const [dk, dv] of Object.entries(val)) {
          if (dv !== undefined && dv !== null) {
            node.dataset[dk] = String(dv);
          }
        }
      } else if (key === "on" && typeof val === "object") {
        for (const [evt, fn] of Object.entries(val)) {
          if (typeof fn === "function") {
            node.addEventListener(evt, fn);
          }
        }
      } else if (key === "disabled" || key === "checked" || key === "selected" || key === "readOnly") {
        node[key] = Boolean(val);
      } else if (key === "value") {
        node.value = String(val);
      } else {
        node.setAttribute(key, val === true ? "" : String(val));
      }
    }
  }

  for (const child of children.flat()) {
    if (child === undefined || child === null || child === false) {
      continue;
    }
    if (child instanceof Node) {
      node.appendChild(child);
    } else {
      node.appendChild(document.createTextNode(String(child)));
    }
  }
  return node;
}

export function svgEl(tag, attrs = {}, ...children) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [key, val] of Object.entries(attrs || {})) {
    if (val !== undefined && val !== null) {
      node.setAttribute(key, String(val));
    }
  }
  for (const child of children.flat()) {
    if (child instanceof Node) {
      node.appendChild(child);
    } else if (child !== undefined && child !== null && child !== false) {
      node.appendChild(document.createTextNode(String(child)));
    }
  }
  return node;
}

export async function copyToClipboard(text) {
  if (!text && text !== "") {
    return false;
  }
  if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    try {
      await navigator.clipboard.writeText(String(text));
      return true;
    } catch {
      // Fall through to execCommand fallback
    }
  }
  const ta = document.createElement("textarea");
  ta.value = String(text);
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.select();
  let ok = false;
  try {
    ok = document.execCommand("copy");
  } catch {
    ok = false;
  }
  document.body.removeChild(ta);
  return ok;
}
