// content/content.js
console.log("✅ Content script loaded");

/* -----------------------------------------
   1️⃣ Capture credentials on input blur / submit
------------------------------------------ */
function isProbablyUsernameInput(el) {
  if (!el) return false;
  if (!(el instanceof HTMLInputElement)) return false;
  const t = (el.type || "").toLowerCase();
  if (t === "password") return false;
  if (t === "email") return true;
  if (t !== "text" && t !== "" && t !== "tel" && t !== "number") return false;

  const hay = `${el.id || ""} ${el.name || ""} ${el.autocomplete || ""} ${el.placeholder || ""}`.toLowerCase();
  return /user|username|email|login|identifier|account/.test(hay);
}

function findUsernameNear(root) {
  const inputs = Array.from(root.querySelectorAll("input"));
  const candidates = inputs.filter(isProbablyUsernameInput);
  if (candidates.length > 0) return candidates[0];
  const email = inputs.find((i) => (i.type || "").toLowerCase() === "email");
  if (email) return email;
  const text = inputs.find((i) => (i.type || "").toLowerCase() === "text" || !i.type);
  if (text) return text;
  return null;
}

function findPasswordNear(root) {
  const inputs = Array.from(root.querySelectorAll("input[type='password']"));
  if (inputs.length === 0) return null;
  return inputs[0];
}

function captureCredentials(contextNode) {
  const root = (contextNode && contextNode.closest && contextNode.closest("form")) || document;
  const passwordField = findPasswordNear(root);
  if (!passwordField) return;

  const usernameField = findUsernameNear(root);
  if (!usernameField) return;

  const username = String(usernameField.value || "").trim();
  const password = String(passwordField.value || "");
  if (!username || !password) return;

  console.log("[CONTENT] Captured credentials");

  browser.runtime.sendMessage({
    type: "PENDING_CREDENTIAL",
    site: location.origin,
    username,
    password
  });
}

/* Listen for submit */
document.addEventListener("submit", (e) => {
  if (e.target instanceof HTMLFormElement) {
    captureCredentials(e.target);
  }
}, true);

/* Listen for button clicks (fallback) */
document.addEventListener("click", (e) => {
  const btn = e.target.closest("button, input[type='submit']");
  if (!btn) return;

  captureCredentials(btn);
}, true);

document.addEventListener(
  "blur",
  (e) => {
    const el = e.target;
    if (!(el instanceof HTMLInputElement)) return;
    const t = (el.type || "").toLowerCase();
    if (t !== "password") return;
    captureCredentials(el);
  },
  true
);
