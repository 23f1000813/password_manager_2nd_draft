let maskedTimeout = null;

let registrationUnlockedLogin = false;

let draftTimer = null;

function setLoginUnlocked(unlocked) {
  registrationUnlockedLogin = Boolean(unlocked);
  const loginSection = document.getElementById("loginSection");
  const loginBtn = document.getElementById("loginBtn");
  const identifier = document.getElementById("identifier");
  const masterPassword = document.getElementById("masterPassword");

  if (!loginSection || !loginBtn || !identifier || !masterPassword) return;

  loginSection.style.display = registrationUnlockedLogin ? "block" : "none";
  loginBtn.disabled = !registrationUnlockedLogin;
  identifier.disabled = !registrationUnlockedLogin;
  masterPassword.disabled = !registrationUnlockedLogin;
}

function applyRegistrationDraft(draft) {
  if (!draft) return;
  const regUsername = document.getElementById("regUsername");
  const regEmail = document.getElementById("regEmail");
  const recoveryQuestion = document.getElementById("recoveryQuestion");

  if (regUsername && !regUsername.value) regUsername.value = String(draft.username || "");
  if (regEmail && !regEmail.value) regEmail.value = String(draft.email || "");
  if (recoveryQuestion && !recoveryQuestion.value) recoveryQuestion.value = String(draft.recoveryQuestion || "");
}

function collectRegistrationDraft() {
  const regUsername = document.getElementById("regUsername");
  const regEmail = document.getElementById("regEmail");
  const recoveryQuestion = document.getElementById("recoveryQuestion");

  return {
    username: regUsername ? regUsername.value.trim() : "",
    email: regEmail ? regEmail.value.trim() : "",
    recoveryQuestion: recoveryQuestion ? recoveryQuestion.value.trim() : ""
  };
}

function scheduleDraftSave() {
  clearTimeout(draftTimer);
  draftTimer = setTimeout(async () => {
    try {
      const draft = collectRegistrationDraft();
      await browser.runtime.sendMessage({
        type: "POPUP_UPDATE_REGISTER_DRAFT",
        username: draft.username,
        email: draft.email,
        recoveryQuestion: draft.recoveryQuestion
      });
    } catch (err) {
      console.error("[POPUP_DRAFT_SAVE]", err);
    }
  }, 250);
}

function initRegistrationDraftSync() {
  const regUsername = document.getElementById("regUsername");
  const regEmail = document.getElementById("regEmail");
  const recoveryQuestion = document.getElementById("recoveryQuestion");

  regUsername?.addEventListener("input", scheduleDraftSave);
  regEmail?.addEventListener("input", scheduleDraftSave);
  recoveryQuestion?.addEventListener("input", scheduleDraftSave);
}

function renderPending(pending) {
  const status = document.getElementById("status");
  if (!pending) {
    status.innerHTML = `<div class="row pending">● State: IDLE</div>`;
    return;
  }

  status.innerHTML = `
    <div class="row pending">● State: PENDING</div>
    <div class="row">Site: <b>${pending.site}</b></div>
    <div class="row">Username: <b>${pending.username}</b></div>
    <div class="row">Password: <span id="pwd">••••••••</span></div>
  `;

  clearTimeout(maskedTimeout);
  maskedTimeout = setTimeout(() => {
    const pwdSpan = document.getElementById("pwd");
    if (pwdSpan) pwdSpan.textContent = "••••••••";
    pwdSpan?.classList.add("mask");
  }, 200);
}

function renderAuth(session) {
  const authStatus = document.getElementById("authStatus");
  const yesBtn = document.getElementById("yesBtn");
  if (session && session.loggedIn) {
    authStatus.innerHTML = `<div class="row success">✔ Logged in as ${session.user_id}</div>`;
    if (yesBtn) yesBtn.disabled = false;
  } else {
    authStatus.innerHTML = `<div class="row pending">● Not logged in</div>`;
    if (yesBtn) yesBtn.disabled = true;
  }
}

async function refresh() {
  try {
    const state = await browser.runtime.sendMessage({ type: "POPUP_GET_STATE" });
    if (state && state.ok) {
      renderPending(state.pending);
      renderAuth(state.session);
      applyRegistrationDraft(state.registrationDraft);
    }
  } catch (err) {
    console.error("[POPUP_REFRESH]", err);
  }
}

function initConfirmSection() {
  document.getElementById("yesBtn").addEventListener("click", async () => {
    const state = await browser.runtime.sendMessage({ type: "POPUP_GET_STATE" });
    if (!state || !state.ok || !state.session || !state.session.loggedIn) {
      alert("LOGIN_REQUIRED");
      return;
    }

    const resp = await browser.runtime.sendMessage({ type: "POPUP_SAVE_PENDING" });
    if (!resp || !resp.ok) {
      alert(resp && resp.error ? resp.error : "SAVE_FAILED");
    }
  });

  document.getElementById("noBtn").addEventListener("click", async () => {
    await browser.runtime.sendMessage({ type: "POPUP_DISCARD_PENDING" });
  });
}

function initLoginSection() {
  document.getElementById("loginBtn").addEventListener("click", async () => {
    if (!registrationUnlockedLogin) {
      alert("REGISTRATION_REQUIRED_FIRST");
      return;
    }

    const identifier = document.getElementById("identifier").value.trim();
    const masterPassword = document.getElementById("masterPassword").value;

    const resp = await browser.runtime.sendMessage({
      type: "POPUP_LOGIN",
      identifier,
      masterPassword
    });

    document.getElementById("masterPassword").value = "";

    if (!resp || !resp.ok) {
      alert(resp && resp.error ? resp.error : "LOGIN_FAILED");
    }

    await refresh();
  });
}

function initRegistrationSection() {
  document.getElementById("registerBtn").addEventListener("click", async () => {
    const username = document.getElementById("regUsername").value.trim();
    const email = document.getElementById("regEmail").value.trim();
    const masterPassword = document.getElementById("regMasterPassword").value;
    const recoveryQuestion = document.getElementById("recoveryQuestion").value.trim();
    const recoveryAnswer = document.getElementById("recoveryAnswer").value;

    const resp = await browser.runtime.sendMessage({
      type: "POPUP_REGISTER",
      username,
      email,
      masterPassword,
      recoveryQuestion,
      recoveryAnswer
    });

    document.getElementById("regMasterPassword").value = "";
    document.getElementById("recoveryAnswer").value = "";

    const registerStatus = document.getElementById("registerStatus");
    if (resp && resp.ok) {
      registerStatus.innerHTML = `<div class="row success">✔ Registered: ${resp.user_id}</div>`;
      const identifier = username || email;
      if (identifier) document.getElementById("identifier").value = identifier;
      document.getElementById("regUsername").value = "";
      document.getElementById("regEmail").value = "";
      document.getElementById("recoveryQuestion").value = "";
      setLoginUnlocked(true);
    } else {
      const err = resp && resp.error ? resp.error : "REGISTER_FAILED";
      registerStatus.innerHTML = `<div class="row pending">● ${err}</div>`;

      if (err === "USER_EXISTS") {
        const identifier = username || email;
        if (identifier) document.getElementById("identifier").value = identifier;
        setLoginUnlocked(true);
      }
    }
  });
}

function initMessageListeners() {
  browser.runtime.onMessage.addListener((msg) => {
    if (msg.type === "PENDING_UPDATED") {
      renderPending(msg.pending);
      return;
    }

    if (msg.type === "AUTH_STATE_CHANGED") {
      renderAuth(msg.session);
      return;
    }

    if (msg.type === "VAULT_SAVE_SUCCESS") {
      const status = document.getElementById("status");
      status.innerHTML += `
        <div class="row success">✔ Saved to cloud vault</div>
      `;
    }
  });
}

function main() {
  setLoginUnlocked(false);
  initConfirmSection();
  initLoginSection();
  initRegistrationSection();
  initRegistrationDraftSync();
  initMessageListeners();
  refresh();
}

document.addEventListener("DOMContentLoaded", main);
