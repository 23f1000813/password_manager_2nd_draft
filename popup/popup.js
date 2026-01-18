let maskedTimeout = null;

let registrationUnlockedLogin = false;

let draftTimer = null;

let recoveryCtx = {
  identifier: "",
  email: "",
  recovery_answer_salt: "",
  recovery_question: ""
};

function setLoginUnlocked(unlocked) {
  registrationUnlockedLogin = Boolean(unlocked);
  const loginSection = document.getElementById("loginSection");
  const loginBtn = document.getElementById("loginBtn");
  const identifier = document.getElementById("identifier");
  const masterPassword = document.getElementById("masterPassword");
  const logoutBtn = document.getElementById("logoutBtn");

  if (!loginSection || !loginBtn || !identifier || !masterPassword || !logoutBtn) return;

  loginSection.style.display = registrationUnlockedLogin ? "block" : "none";
  loginBtn.disabled = !registrationUnlockedLogin;
  identifier.disabled = !registrationUnlockedLogin;
  masterPassword.disabled = !registrationUnlockedLogin;
  logoutBtn.disabled = !registrationUnlockedLogin;
}

function initSettings() {
  const toggle = document.getElementById("cloudSaveToggle");
  if (!toggle) return;

  toggle.addEventListener("change", async () => {
    try {
      await browser.runtime.sendMessage({
        type: "POPUP_SET_SETTINGS",
        cloudSave: Boolean(toggle.checked)
      });
    } catch (err) {
      console.error("[POPUP_SET_SETTINGS]", err);
    }
  });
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

function initRecoverySection() {
  const status = document.getElementById("recoveryStatus");
  const q = document.getElementById("recoveryQuestionDisplay");
  const identifierInput = document.getElementById("recoveryIdentifier");
  const emailInput = document.getElementById("recoveryEmail");
  const loginIdentifier = document.getElementById("identifier");
  const startBtn = document.getElementById("recoveryStartBtn");
  const resetBtn = document.getElementById("recoveryResetBtn");

  if (!status || !q || !identifierInput || !emailInput || !startBtn || !resetBtn) return;

  if (loginIdentifier && !identifierInput.value) {
    identifierInput.value = String(loginIdentifier.value || "").trim();
  }

  startBtn.addEventListener("click", async () => {
    const identifier = String(identifierInput.value || "").trim();
    const email = String(emailInput.value || "").trim();
    if (!identifier) {
      status.innerHTML = `<div class="row pending">● IDENTIFIER_REQUIRED</div>`;
      return;
    }
    if (!email) {
      status.innerHTML = `<div class="row pending">● EMAIL_REQUIRED</div>`;
      return;
    }

    status.innerHTML = `<div class="row pending">● Loading safety question...</div>`;
    q.innerHTML = "";
    recoveryCtx = { identifier: "", email: "", recovery_answer_salt: "", recovery_question: "" };

    const resp = await browser.runtime.sendMessage({ type: "POPUP_RECOVERY_START", identifier, email });
    if (!resp || !resp.ok) {
      status.innerHTML = `<div class="row pending">● ${resp && resp.error ? resp.error : "RECOVERY_START_FAILED"}</div>`;
      return;
    }

    recoveryCtx.identifier = identifier;
    recoveryCtx.email = email;
    recoveryCtx.recovery_answer_salt = resp.recovery_answer_salt;
    recoveryCtx.recovery_question = resp.recovery_question;

    status.innerHTML = `<div class="row success">✔ Safety question loaded</div>`;
    q.innerHTML = `<div class="row">Question: <b>${String(resp.recovery_question || "")}</b></div>`;
  });

  resetBtn.addEventListener("click", async () => {
    const identifier = String(identifierInput.value || "").trim();
    const email = String(emailInput.value || "").trim();
    const answer = String(document.getElementById("recoveryAnswerInput")?.value || "");
    const p1 = String(document.getElementById("recoveryNewPassword")?.value || "");
    const p2 = String(document.getElementById("recoveryNewPassword2")?.value || "");

    if (!identifier) {
      status.innerHTML = `<div class="row pending">● IDENTIFIER_REQUIRED</div>`;
      return;
    }
    if (!email) {
      status.innerHTML = `<div class="row pending">● EMAIL_REQUIRED</div>`;
      return;
    }
    if (!recoveryCtx.recovery_answer_salt) {
      status.innerHTML = `<div class="row pending">● LOAD_SAFETY_QUESTION_FIRST</div>`;
      return;
    }
    if (!answer) {
      status.innerHTML = `<div class="row pending">● RECOVERY_ANSWER_REQUIRED</div>`;
      return;
    }
    if (!p1 || p1 !== p2) {
      status.innerHTML = `<div class="row pending">● PASSWORD_MISMATCH</div>`;
      return;
    }

    status.innerHTML = `<div class="row pending">● Resetting password...</div>`;
    const resp = await browser.runtime.sendMessage({
      type: "POPUP_RECOVERY_RESET",
      identifier,
      email,
      recoveryAnswer: answer,
      recoveryAnswerSalt: recoveryCtx.recovery_answer_salt,
      newMasterPassword: p1
    });

    if (!resp || !resp.ok) {
      status.innerHTML = `<div class="row pending">● ${resp && resp.error ? resp.error : "RECOVERY_RESET_FAILED"}</div>`;
      return;
    }

    document.getElementById("recoveryAnswerInput").value = "";
    document.getElementById("recoveryNewPassword").value = "";
    document.getElementById("recoveryNewPassword2").value = "";
    status.innerHTML = `<div class="row success">✔ Password reset. Unlocked as ${resp.user_id}</div>`;
    await refresh();
  });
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
  const logoutBtn = document.getElementById("logoutBtn");
  if (session && session.loggedIn) {
    authStatus.innerHTML = `<div class="row success">✔ Logged in as ${session.user_id}</div>`;
    if (yesBtn) yesBtn.disabled = false;
    if (logoutBtn) logoutBtn.style.display = "block";
  } else {
    authStatus.innerHTML = `<div class="row pending">● Not logged in</div>`;
    if (yesBtn) yesBtn.disabled = true;
    if (logoutBtn) logoutBtn.style.display = "none";
  }
}

async function refreshHashVault() {
  const status = document.getElementById("vaultHashStatus");
  try {
    if (status) status.innerHTML = `<div class="row pending">● Loading hashed vault...</div>`;
    const resp = await browser.runtime.sendMessage({ type: "POPUP_GET_VAULT_HASH_LIST" });
    if (!resp || !resp.ok) {
      if (status) status.innerHTML = `<div class="row pending">● ${resp && resp.error ? resp.error : "VAULT_LOAD_FAILED"}</div>`;
      renderHashVaultList([]);
      return;
    }
    if (status) status.innerHTML = `<div class="row success">✔ Hashed vault loaded (${resp.items.length})</div>`;
    renderHashVaultList(resp.items);
  } catch (e) {
    if (status) status.innerHTML = `<div class="row pending">● EXTENSION_RELOAD_REQUIRED</div>`;
  }
}

async function refreshCloudVault() {
  const status = document.getElementById("cloudVaultStatus");
  try {
    if (status) status.innerHTML = `<div class="row pending">● Loading cloud vault...</div>`;
    const resp = await browser.runtime.sendMessage({ type: "POPUP_GET_CLOUD_VAULT_LIST" });
    if (!resp || !resp.ok) {
      if (status) status.innerHTML = `<div class="row pending">● ${resp && resp.error ? resp.error : "CLOUD_VAULT_LOAD_FAILED"}</div>`;
      renderCloudVaultList([]);
      return;
    }
    if (status) status.innerHTML = `<div class="row success">✔ Cloud vault loaded (${resp.items.length})</div>`;
    renderCloudVaultList(resp.items);
  } catch (e) {
    if (status) status.innerHTML = `<div class="row pending">● EXTENSION_RELOAD_REQUIRED</div>`;
  }
}

function renderDetails(state) {
  const el = document.getElementById("detailStatus");
  if (!el) return;

  const registered = Boolean(state && state.registration && state.registration.registered);
  const loggedIn = Boolean(state && state.session && state.session.loggedIn);
  const cloudSave = Boolean(state && state.settings && state.settings.cloudSave);

  el.innerHTML = `
    <div class="row">Registered: <b>${registered ? "YES" : "NO"}</b></div>
    <div class="row">Unlocked: <b>${loggedIn ? "YES" : "NO"}</b></div>
    <div class="row">Cloud hash save: <b>${cloudSave ? "ON" : "OFF"}</b></div>
  `;
}

function renderVaultList(items) {
  const list = document.getElementById("vaultList");
  if (!list) return;
  if (!items || items.length === 0) {
    list.innerHTML = `<div class="row muted">No saved entries yet.</div>`;
    return;
  }

  list.innerHTML = items
    .map((it) => {
      const idx = typeof it.idx === "number" ? it.idx : -1;
      const site = String(it.url_origin || "");
      const username = String(it.username || "");
      const t = typeof it.created_at === "number" ? new Date(it.created_at).toLocaleString() : "";
      return `
        <div class="vault-item">
          <div class="row">Site: <b>${site}</b></div>
          <div class="row">Username: <b>${username}</b></div>
          <div class="row">
            <button class="vault-show-btn" data-idx="${idx}">SHOW PASSWORD</button>
            <button class="vault-hide-btn" data-idx="${idx}" style="display:none">HIDE</button>
          </div>
          <div class="row muted" id="vaultPwd_${idx}" style="display:none"></div>
          <div class="row muted">Saved: ${t}</div>
        </div>
      `;
    })
    .join("");
}

function initVaultRevealHandlers() {
  const list = document.getElementById("vaultList");
  if (!list) return;

  list.addEventListener("click", async (e) => {
    const target = e.target;
    if (!(target instanceof HTMLElement)) return;

    const showBtn = target.closest(".vault-show-btn");
    const hideBtn = target.closest(".vault-hide-btn");

    if (showBtn) {
      const idx = Number(showBtn.getAttribute("data-idx"));
      const pwdEl = document.getElementById(`vaultPwd_${idx}`);
      const container = showBtn.parentElement;
      const hide = container ? container.querySelector(`.vault-hide-btn[data-idx=\"${idx}\"]`) : null;

      if (!Number.isFinite(idx) || idx < 0 || !pwdEl) {
        alert("INVALID_ENTRY");
        return;
      }

      pwdEl.style.display = "block";
      pwdEl.textContent = "Loading...";

      const resp = await browser.runtime.sendMessage({ type: "POPUP_DECRYPT_VAULT_ENTRY", idx });
      if (!resp || !resp.ok) {
        pwdEl.textContent = resp && resp.error ? resp.error : "VAULT_DECRYPT_FAILED";
        return;
      }

      pwdEl.textContent = `Password: ${String(resp.password || "")}`;
      showBtn.style.display = "none";
      if (hide && hide instanceof HTMLElement) hide.style.display = "inline-block";
      return;
    }

    if (hideBtn) {
      const idx = Number(hideBtn.getAttribute("data-idx"));
      const pwdEl = document.getElementById(`vaultPwd_${idx}`);
      const container = hideBtn.parentElement;
      const show = container ? container.querySelector(`.vault-show-btn[data-idx=\"${idx}\"]`) : null;

      if (pwdEl) {
        pwdEl.textContent = "";
        pwdEl.style.display = "none";
      }
      hideBtn.style.display = "none";
      if (show && show instanceof HTMLElement) show.style.display = "inline-block";
    }
  });
}

function renderHashVaultList(items) {
  const list = document.getElementById("vaultHashList");
  if (!list) return;
  if (!items || items.length === 0) {
    list.innerHTML = `<div class="row muted">No hashed entries yet.</div>`;
    return;
  }

  list.innerHTML = items
    .map((it) => {
      const site = String(it.url_origin || "");
      const username = String(it.username || "");
      const t = typeof it.created_at === "number" ? new Date(it.created_at).toLocaleString() : "";
      const salt = String(it.password_salt || "");
      const hash = String(it.password_hash || "");
      const saltPreview = salt ? `${salt.slice(0, 8)}…` : "—";
      const hashPreview = hash ? `${hash.slice(0, 12)}…` : "—";
      return `
        <div class="vault-item">
          <div class="row">Site: <b>${site}</b></div>
          <div class="row">Username: <b>${username}</b></div>
          <div class="row muted">Salt: ${saltPreview}</div>
          <div class="row muted">Hash: ${hashPreview}</div>
          <div class="row muted">Saved: ${t}</div>
        </div>
      `;
    })
    .join("");
}

function renderCloudVaultList(items) {
  const list = document.getElementById("cloudVaultList");
  if (!list) return;
  if (!items || items.length === 0) {
    list.innerHTML = `<div class="row muted">No cloud entries yet.</div>`;
    return;
  }

  list.innerHTML = items
    .map((it) => {
      const site = String(it.url_origin || "");
      const username = String(it.username || "");
      const createdAt = it.created_at ? new Date(it.created_at).toLocaleString() : "";
      const updatedAt = it.updated_at ? new Date(it.updated_at).toLocaleString() : "";
      const salt = String(it.password_salt || "");
      const hash = String(it.password_hash || "");
      const tsHash = String(it.timestamp_hash || "");
      const saltPreview = salt ? `${salt.slice(0, 8)}…` : "—";
      const hashPreview = hash ? `${hash.slice(0, 12)}…` : "—";
      const tsPreview = tsHash ? `${tsHash.slice(0, 12)}…` : "—";
      return `
        <div class="vault-item">
          <div class="row">Site: <b>${site}</b></div>
          <div class="row">Username: <b>${username}</b></div>
          <div class="row muted">Salt: ${saltPreview}</div>
          <div class="row muted">Hash: ${hashPreview}</div>
          <div class="row muted">Timestamp hash: ${tsPreview}</div>
          <div class="row muted">Created: ${createdAt}</div>
          <div class="row muted">Updated: ${updatedAt}</div>
        </div>
      `;
    })
    .join("");
}

async function refreshVault() {
  const status = document.getElementById("vaultStatus");
  try {
    if (status) status.innerHTML = `<div class="row pending">● Loading vault...</div>`;
    const resp = await browser.runtime.sendMessage({ type: "POPUP_GET_VAULT_LIST" });
    if (!resp || !resp.ok) {
      if (status) status.innerHTML = `<div class="row pending">● ${resp && resp.error ? resp.error : "VAULT_LOAD_FAILED"}</div>`;
      renderVaultList([]);
      return;
    }
    if (status) status.innerHTML = `<div class="row success">✔ Vault loaded (${resp.items.length})</div>`;
    renderVaultList(resp.items);
  } catch (e) {
    if (status) status.innerHTML = `<div class="row pending">● EXTENSION_RELOAD_REQUIRED</div>`;
  }
}

function applySettings(settings) {
  const toggle = document.getElementById("cloudSaveToggle");
  if (!toggle) return;
  toggle.checked = Boolean(settings && settings.cloudSave);
}

async function refresh() {
  try {
    const state = await browser.runtime.sendMessage({ type: "POPUP_GET_STATE" });
    if (state && state.ok) {
      renderPending(state.pending);
      renderAuth(state.session);
      applyRegistrationDraft(state.registrationDraft);
      applySettings(state.settings);
      renderDetails(state);
      setLoginUnlocked(Boolean(state.session && state.session.loggedIn) || Boolean(state.registration && state.registration.registered));
      if (state.session && state.session.loggedIn) {
        await refreshVault();
        await refreshHashVault();
        await refreshCloudVault();
      }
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
      return;
    }

    if (resp.cloud && resp.cloud.enabled) {
      const status = document.getElementById("status");
      if (resp.cloud.ok) {
        status.innerHTML += `
          <div class="row success">✔ Saved hashed copy to cloud</div>
        `;
      } else {
        status.innerHTML += `
          <div class="row pending">● Cloud save failed: ${resp.cloud.error || "CLOUD_SAVE_FAILED"}</div>
        `;
      }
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

    const identifier = String(document.getElementById("identifier").value || "").trim();
    const masterPassword = String(document.getElementById("masterPassword").value || "");
    if (!identifier || !masterPassword) {
      alert("IDENTIFIER_AND_PASSWORD_REQUIRED");
      return;
    }

    const resp = await browser.runtime.sendMessage({
      type: "POPUP_LOGIN",
      identifier,
      masterPassword
    });

    document.getElementById("masterPassword").value = "";

    if (!resp || !resp.ok) {
      alert(resp && resp.error ? resp.error : "LOGIN_FAILED");
      return;
    }

    await refresh();
  });

  document.getElementById("logoutBtn").addEventListener("click", async () => {
    const resp = await browser.runtime.sendMessage({ type: "POPUP_LOGOUT" });
    if (!resp || !resp.ok) {
      alert(resp && resp.error ? resp.error : "LOGOUT_FAILED");
      return;
    }
    await refresh();
  });

  document.getElementById("ssoUnlockBtn")?.addEventListener("click", async () => {
    if (!registrationUnlockedLogin) {
      alert("REGISTRATION_REQUIRED_FIRST");
      return;
    }

    const code = String(document.getElementById("ssoCode")?.value || "").trim();
    if (!code) {
      alert("SSO_CODE_REQUIRED");
      return;
    }

    const resp = await browser.runtime.sendMessage({ type: "POPUP_SSO_EXCHANGE", code });
    document.getElementById("ssoCode").value = "";
    if (!resp || !resp.ok) {
      alert(resp && resp.error ? resp.error : "SSO_EXCHANGE_FAILED");
      return;
    }
    await refresh();
  });
}

function initRegistrationSection() {
  document.getElementById("registerBtn").addEventListener("click", async () => {
    const username = document.getElementById("regUsername").value.trim();
    const email = document.getElementById("regEmail").value.trim();
    const email2 = String(document.getElementById("regEmail2")?.value || "").trim();
    const masterPassword = document.getElementById("regMasterPassword").value;
    const masterPassword2 = String(document.getElementById("regMasterPassword2")?.value || "");
    const recoveryQuestion = document.getElementById("recoveryQuestion").value.trim();
    const recoveryAnswer = document.getElementById("recoveryAnswer").value;

    if (!email || email !== email2) {
      alert("EMAIL_MISMATCH");
      return;
    }

    if (!masterPassword || masterPassword !== masterPassword2) {
      alert("PASSWORD_MISMATCH");
      return;
    }

    const resp = await browser.runtime.sendMessage({
      type: "POPUP_REGISTER",
      username,
      email,
      masterPassword,
      recoveryQuestion,
      recoveryAnswer
    });

    document.getElementById("regMasterPassword").value = "";
    document.getElementById("regMasterPassword2").value = "";
    document.getElementById("recoveryAnswer").value = "";

    const registerStatus = document.getElementById("registerStatus");
    if (resp && resp.ok) {
      registerStatus.innerHTML = `<div class="row success">✔ Registered: ${resp.user_id}</div>`;
      document.getElementById("regUsername").value = "";
      document.getElementById("regEmail").value = "";
      document.getElementById("regEmail2").value = "";
      document.getElementById("recoveryQuestion").value = "";
      setLoginUnlocked(true);
    } else {
      const err = resp && resp.error ? resp.error : "REGISTER_FAILED";
      registerStatus.innerHTML = `<div class="row pending">● ${err}</div>`;

      if (err === "USER_EXISTS") {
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
        <div class="row success">✔ Saved locally</div>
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
  initVaultRevealHandlers();
  initRecoverySection();
  initSettings();
  initMessageListeners();
  document.getElementById("vaultRefreshBtn")?.addEventListener("click", refreshVault);
  document.getElementById("vaultHashRefreshBtn")?.addEventListener("click", refreshHashVault);
  document.getElementById("cloudVaultRefreshBtn")?.addEventListener("click", refreshCloudVault);
  refresh();
}

document.addEventListener("DOMContentLoaded", main);
