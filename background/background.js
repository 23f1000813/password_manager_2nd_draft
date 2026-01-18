// background/background.js

console.log("✅ Background script loaded");

let pendingCredential = null;

let registrationDraft = {
  username: "",
  email: "",
  recoveryQuestion: ""
};

let registration = {
  registered: false,
  user_id: null
};

let settings = {
  cloudSave: false
};

let session = {
  token: null,
  user_id: null
};

let deviceSecret = null;

const CPU_BASE_URL = "http://localhost:8081";

function isCpuConfigured() {
  return typeof CPU_BASE_URL === "string" &&
    (CPU_BASE_URL.startsWith("https://") || CPU_BASE_URL.startsWith("http://")) &&
    !CPU_BASE_URL.includes("YOUR_CLOUD_CPU_DOMAIN");
}

async function cpuRequest(path, method, body, token) {
  try {
    if (!isCpuConfigured()) {
      throw new Error("CPU_BASE_URL_NOT_CONFIGURED");
    }

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 15000);

    const headers = {
      "Content-Type": "text/plain; charset=utf-8"
    };
    if (token) headers.Authorization = `Bearer ${token}`;

    let res;
    try {
      res = await fetch(`${CPU_BASE_URL}${path}`, {
        method,
        headers,
        body: body ? JSON.stringify(body) : undefined,
        signal: controller.signal
      });
    } finally {
      clearTimeout(timeout);
    }

    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data && data.error ? data.error : `HTTP_${res.status}`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  } catch (err) {
    const details = {
      path,
      method,
      cpuBaseUrl: CPU_BASE_URL,
      name: err && err.name ? err.name : undefined,
      message: err && err.message ? err.message : String(err)
    };
    console.error("[CPU_REQUEST]", details);
    throw err;
  }
}

function redactPending(p) {
  if (!p) return null;
  return {
    site: p.site,
    username: p.username,
    timestamp: p.timestamp,
    hasPassword: Boolean(p.password)
  };
}

function randomHex(bytes) {
  const b = crypto.getRandomValues(new Uint8Array(bytes));
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

function bytesToB64(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

function b64ToBytes(b64) {
  const s = atob(String(b64 || ""));
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

async function sha256Bytes(input) {
  const data = new TextEncoder().encode(String(input));
  const hashBuffer = await crypto.subtle.digest("SHA-256", data);
  return new Uint8Array(hashBuffer);
}

async function getVaultKey() {
  if (!session.token) throw new Error("NOT_LOGGED_IN");
  if (!deviceSecret) throw new Error("DEVICE_NOT_REGISTERED");
  const keyBytes = await sha256Bytes(`${session.token}:${deviceSecret}`);
  return crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "AES-GCM" },
    false,
    ["encrypt", "decrypt"]
  );
}

async function getCloudKey() {
  if (!deviceSecret) throw new Error("DEVICE_NOT_REGISTERED");
  const keyBytes = await sha256Bytes(`cloud:${deviceSecret}`);
  return crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "AES-GCM" },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptForVault(plaintext) {
  const key = await getVaultKey();
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const pt = new TextEncoder().encode(String(plaintext));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, pt);
  return {
    iv_b64: bytesToB64(iv),
    ct_b64: bytesToB64(new Uint8Array(ct))
  };
}

async function decryptFromVault(iv_b64, ct_b64) {
  const key = await getVaultKey();
  const iv = b64ToBytes(iv_b64);
  const ct = b64ToBytes(ct_b64);
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct);
  return new TextDecoder().decode(new Uint8Array(pt));
}

async function encryptForCloudPayload(payloadObj) {
  const key = await getCloudKey();
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const pt = new TextEncoder().encode(JSON.stringify(payloadObj));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, pt);
  return {
    iv_b64: bytesToB64(iv),
    ct_b64: bytesToB64(new Uint8Array(ct))
  };
}

async function decryptFromCloudPayload(iv_b64, ct_b64) {
  const key = await getCloudKey();
  const iv = b64ToBytes(iv_b64);
  const ct = b64ToBytes(ct_b64);
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct);
  const s = new TextDecoder().decode(new Uint8Array(pt));
  return JSON.parse(s);
}

async function loadPersistedState() {
  try {
    const stored = await browser.storage.local.get([
      "pm_session",
      "pm_device_secret",
      "pm_registered",
      "pm_registered_user_id",
      "pm_cloud_save"
    ]);
    const sess = stored && stored.pm_session ? stored.pm_session : null;
    const secret = stored && stored.pm_device_secret ? stored.pm_device_secret : null;
    const reg = stored && typeof stored.pm_registered === "boolean" ? stored.pm_registered : null;
    const regUserId = stored && typeof stored.pm_registered_user_id === "string" ? stored.pm_registered_user_id : null;
    const cloudSave = stored && typeof stored.pm_cloud_save === "boolean" ? stored.pm_cloud_save : null;
    if (sess && typeof sess === "object") {
      session.token = sess.token || null;
      session.user_id = sess.user_id || null;
    }
    if (typeof secret === "string" && secret) deviceSecret = secret;

    if (typeof reg === "boolean") registration.registered = reg;
    if (regUserId) registration.user_id = regUserId;
    if (typeof cloudSave === "boolean") settings.cloudSave = cloudSave;
  } catch (e) {
    console.error("[STATE_LOAD]", e);
  }
}

loadPersistedState();

browser.runtime.onMessage.addListener(async (msg, sender) => {

  if (msg.type === "POPUP_GET_STATE") {
    return {
      ok: true,
      pending: redactPending(pendingCredential),
      registrationDraft,
      registration,
      settings,
      session: {
        loggedIn: Boolean(session.token),
        user_id: session.user_id
      }
    };
  }

  if (msg.type === "POPUP_SET_SETTINGS") {
    const cloudSave = Boolean(msg.cloudSave);
    settings.cloudSave = cloudSave;
    try {
      await browser.storage.local.set({ pm_cloud_save: cloudSave });
    } catch {
      // ignore
    }
    return { ok: true };
  }

  if (msg.type === "POPUP_RECOVERY_START") {
    const identifier = String(msg.identifier || "").trim();
    const email = String(msg.email || "").trim();
    if (!identifier) return { ok: false, error: "IDENTIFIER_REQUIRED" };
    if (!email) return { ok: false, error: "EMAIL_REQUIRED" };
    try {
      const resp = await cpuRequest("/v1/recovery/start", "POST", { identifier, email });
      return {
        ok: true,
        recovery_question: resp.recovery_question,
        recovery_answer_salt: resp.recovery_answer_salt
      };
    } catch (err) {
      return { ok: false, error: err && err.message ? err.message : "RECOVERY_START_FAILED" };
    }
  }

  if (msg.type === "POPUP_RECOVERY_RESET") {
    const identifier = String(msg.identifier || "").trim();
    const email = String(msg.email || "").trim();
    const recoveryAnswer = String(msg.recoveryAnswer || "");
    const recoveryAnswerSalt = String(msg.recoveryAnswerSalt || "");
    const newMasterPassword = String(msg.newMasterPassword || "");

    if (!identifier) return { ok: false, error: "IDENTIFIER_REQUIRED" };
    if (!email) return { ok: false, error: "EMAIL_REQUIRED" };
    if (!recoveryAnswer || !recoveryAnswerSalt) return { ok: false, error: "RECOVERY_ANSWER_REQUIRED" };
    if (!newMasterPassword) return { ok: false, error: "NEW_PASSWORD_REQUIRED" };

    try {
      const recovery_answer_hash = await hashPassword(recoveryAnswer, recoveryAnswerSalt);
      const verifyResp = await cpuRequest("/v1/recovery/verify", "POST", { identifier, email, recovery_answer_hash });
      const reset_token = verifyResp.reset_token;

      const new_password_salt = generateSalt();
      const new_password_hash = await hashPassword(newMasterPassword, new_password_salt);
      await cpuRequest("/v1/recovery/reset", "POST", { reset_token, new_password_salt, new_password_hash });

      const loginResp = await cpuRequest("/v1/auth/login", "POST", { identifier, password_hash: new_password_hash });
      session.token = loginResp.token;
      session.user_id = loginResp.user_id;
      try {
        await browser.storage.local.set({ pm_session: { token: session.token, user_id: session.user_id } });
      } catch {
        // ignore
      }
      try {
        await browser.runtime.sendMessage({
          type: "AUTH_STATE_CHANGED",
          session: { loggedIn: true, user_id: session.user_id }
        });
      } catch {
        // ignore
      }

      return { ok: true, user_id: session.user_id };
    } catch (err) {
      return { ok: false, error: err && err.message ? err.message : "RECOVERY_RESET_FAILED" };
    }
  }

  if (msg.type === "POPUP_GET_VAULT_LIST") {
    if (!session.token || !session.user_id) {
      return { ok: false, error: "NOT_LOGGED_IN" };
    }
    try {
      const key = `pm_vault_${session.user_id}`;
      const current = await browser.storage.local.get(key);
      const arr = current && Array.isArray(current[key]) ? current[key] : [];
      const items = arr.map((e, idx) => ({
        idx,
        url_origin: e.url_origin,
        username: e.username,
        created_at: e.created_at
      }));
      return { ok: true, items };
    } catch (e) {
      return { ok: false, error: "VAULT_LOAD_FAILED" };
    }
  }

  if (msg.type === "POPUP_DECRYPT_VAULT_ENTRY") {
    if (!session.token || !session.user_id) {
      return { ok: false, error: "NOT_LOGGED_IN" };
    }

    const idx = Number(msg.idx);
    if (!Number.isFinite(idx) || idx < 0) {
      return { ok: false, error: "INVALID_INDEX" };
    }

    try {
      const key = `pm_vault_${session.user_id}`;
      const current = await browser.storage.local.get(key);
      const arr = current && Array.isArray(current[key]) ? current[key] : [];
      if (!arr[idx]) return { ok: false, error: "NOT_FOUND" };

      const entry = arr[idx];
      const password = await decryptFromVault(entry.password_iv_b64, entry.password_ct_b64);
      return { ok: true, password };
    } catch (e) {
      return { ok: false, error: e && e.message ? e.message : "VAULT_DECRYPT_FAILED" };
    }
  }

  if (msg.type === "POPUP_GET_VAULT_HASH_LIST") {
    if (!session.token || !session.user_id) {
      return { ok: false, error: "NOT_LOGGED_IN" };
    }
    try {
      const key = `pm_vault_hash_${session.user_id}`;
      const current = await browser.storage.local.get(key);
      const arr = current && Array.isArray(current[key]) ? current[key] : [];
      const items = arr.map((e) => ({
        url_origin: e.url_origin,
        username: e.username,
        password_salt: e.password_salt,
        password_hash: e.password_hash,
        created_at: e.created_at
      }));
      return { ok: true, items };
    } catch (e) {
      return { ok: false, error: "VAULT_LOAD_FAILED" };
    }
  }

  if (msg.type === "POPUP_GET_CLOUD_VAULT_LIST") {
    if (!session.token || !session.user_id) {
      return { ok: false, error: "NOT_LOGGED_IN" };
    }
    try {
      const resp = await cpuRequest("/v1/vault/list", "GET", null, session.token);
      const items = resp && Array.isArray(resp.items) ? resp.items : [];
      const out = [];
      for (const it of items) {
        if (it && it.enc_payload_iv_b64 && it.enc_payload_ct_b64) {
          try {
            const payload = await decryptFromCloudPayload(it.enc_payload_iv_b64, it.enc_payload_ct_b64);
            out.push({
              url_origin: it.url_origin,
              username: it.username,
              password_salt: payload.password_salt,
              password_hash: payload.password_hash,
              timestamp_hash: it.timestamp_hash,
              created_at: it.created_at,
              updated_at: it.updated_at
            });
          } catch {
            out.push({
              url_origin: it.url_origin,
              username: it.username,
              timestamp_hash: it.timestamp_hash,
              created_at: it.created_at,
              updated_at: it.updated_at
            });
          }
        } else {
          out.push({
            url_origin: it.url_origin,
            username: it.username,
            timestamp_hash: it.timestamp_hash,
            created_at: it.created_at,
            updated_at: it.updated_at
          });
        }
      }
      return { ok: true, items: out };
    } catch (e) {
      return { ok: false, error: e && e.message ? e.message : "CLOUD_VAULT_LOAD_FAILED" };
    }
  }

  if (msg.type === "POPUP_UPDATE_REGISTER_DRAFT") {
    const username = String(msg.username || "").trim().slice(0, 128);
    const email = String(msg.email || "").trim().slice(0, 254);
    const recoveryQuestion = String(msg.recoveryQuestion || "").trim().slice(0, 128);

    registrationDraft = {
      username,
      email,
      recoveryQuestion
    };

    return { ok: true };
  }

  /* 1️⃣ Stage credentials (from content.js OR popup.js) */
  if (msg.type === "PENDING_CREDENTIAL") {
    if (!session.token) {
      return;
    }
    pendingCredential = {
      site: msg.site,
      username: msg.username,
      password: msg.password,
      timestamp: Date.now()
    };

    console.log("[PENDING] Credentials staged for:", msg.site);

    try {
      await browser.runtime.sendMessage({
        type: "PENDING_UPDATED",
        pending: redactPending(pendingCredential)
      });
    } catch {
      // ignore if popup isn't open
    }
    return;
  }

  if (msg.type === "POPUP_DISCARD_PENDING") {
    pendingCredential = null;
    try {
      await browser.runtime.sendMessage({ type: "PENDING_UPDATED", pending: null });
    } catch {
      // ignore
    }
    return { ok: true };
  }

  if (msg.type === "POPUP_REGISTER") {
    const username = String(msg.username || "").trim();
    const email = String(msg.email || "").trim();
    const masterPassword = String(msg.masterPassword || "");
    const recoveryQuestion = String(msg.recoveryQuestion || "").trim();
    const recoveryAnswer = String(msg.recoveryAnswer || "");

    if (!email || !masterPassword || !recoveryQuestion || !recoveryAnswer) {
      return { ok: false, error: "MISSING_REQUIRED_FIELDS" };
    }

    try {
      const password_salt = generateSalt();
      const password_hash = await hashPassword(masterPassword, password_salt);
      const recovery_answer_salt = generateSalt();
      const recovery_answer_hash = await hashPassword(recoveryAnswer, recovery_answer_salt);

      const resp = await cpuRequest("/v1/auth/register", "POST", {
        username: username || undefined,
        email: email || undefined,
        password_salt,
        password_hash,
        recovery_question: recoveryQuestion,
        recovery_answer_salt,
        recovery_answer_hash
      });

      if (!deviceSecret) {
        deviceSecret = randomHex(32);
        try {
          await browser.storage.local.set({ pm_device_secret: deviceSecret });
        } catch {
          // ignore
        }
      }

      registration.registered = true;
      registration.user_id = resp.user_id;
      try {
        await browser.storage.local.set({
          pm_registered: true,
          pm_registered_user_id: resp.user_id
        });
      } catch {
        // ignore
      }

      if (pendingCredential) {
        pendingCredential = null;
        try {
          await browser.runtime.sendMessage({ type: "PENDING_UPDATED", pending: null });
        } catch {
          // ignore
        }
      }

      registrationDraft = {
        username: "",
        email: "",
        recoveryQuestion: ""
      };

      return { ok: true, user_id: resp.user_id };
    } catch (err) {
      const isUserExists =
        (err && err.message === "USER_EXISTS") ||
        (err && typeof err.status === "number" && err.status === 409);

      if (isUserExists) {
        if (!deviceSecret) {
          deviceSecret = randomHex(32);
          try {
            await browser.storage.local.set({ pm_device_secret: deviceSecret });
          } catch {
            // ignore
          }
        }

        registration.registered = true;
        try {
          await browser.storage.local.set({ pm_registered: true });
        } catch {
          // ignore
        }

        if (pendingCredential) {
          pendingCredential = null;
          try {
            await browser.runtime.sendMessage({ type: "PENDING_UPDATED", pending: null });
          } catch {
            // ignore
          }
        }
      }

      return { ok: false, error: err && err.message ? err.message : "REGISTER_FAILED" };
    }
  }

  if (msg.type === "POPUP_SSO_EXCHANGE") {
    const code = String(msg.code || "").trim();
    if (!code) {
      return { ok: false, error: "SSO_CODE_REQUIRED" };
    }

    try {
      const loginResp = await cpuRequest("/v1/sso/exchange", "POST", { code });

      session.token = loginResp.token;
      session.user_id = loginResp.user_id;

      try {
        await browser.storage.local.set({ pm_session: { token: session.token, user_id: session.user_id } });
      } catch {
        // ignore
      }

      try {
        await browser.runtime.sendMessage({
          type: "AUTH_STATE_CHANGED",
          session: { loggedIn: true, user_id: session.user_id }
        });
      } catch {
        // ignore
      }

      return { ok: true, user_id: session.user_id };
    } catch (err) {
      return { ok: false, error: err && err.message ? err.message : "LOGIN_FAILED" };
    }
  }

  if (msg.type === "POPUP_LOGIN") {
    const identifier = String(msg.identifier || "").trim();
    const masterPassword = String(msg.masterPassword || "");
    if (!identifier || !masterPassword) {
      return { ok: false, error: "IDENTIFIER_AND_PASSWORD_REQUIRED" };
    }

    try {
      const saltResp = await cpuRequest("/v1/auth/salt", "POST", { identifier });
      const password_hash = await hashPassword(masterPassword, saltResp.password_salt);
      const loginResp = await cpuRequest("/v1/auth/login", "POST", { identifier, password_hash });

      session.token = loginResp.token;
      session.user_id = loginResp.user_id;

      try {
        await browser.storage.local.set({ pm_session: { token: session.token, user_id: session.user_id } });
      } catch {
        // ignore
      }

      try {
        await browser.runtime.sendMessage({
          type: "AUTH_STATE_CHANGED",
          session: { loggedIn: true, user_id: session.user_id }
        });
      } catch {
        // ignore
      }

      return { ok: true, user_id: session.user_id };
    } catch (err) {
      return { ok: false, error: err && err.message ? err.message : "LOGIN_FAILED" };
    }
  }

  if (msg.type === "POPUP_LOGOUT") {
    const token = session.token;
    session.token = null;
    session.user_id = null;
    try {
      await browser.storage.local.remove("pm_session");
    } catch {
      // ignore
    }

    if (token) {
      try {
        await cpuRequest("/v1/auth/logout", "POST", {}, token);
      } catch {
        // ignore
      }
    }

    try {
      await browser.runtime.sendMessage({
        type: "AUTH_STATE_CHANGED",
        session: { loggedIn: false, user_id: null }
      });
    } catch {
      // ignore
    }

    return { ok: true };
  }

  if (msg.type === "POPUP_SAVE_PENDING") {
    if (!session.token) {
      return { ok: false, error: "NOT_LOGGED_IN" };
    }

    if (!pendingCredential) {
      return { ok: false, error: "NO_PENDING" };
    }

    try {
      const plainPassword = String(pendingCredential.password || "");
      const enc = await encryptForVault(plainPassword);
      const entry = {
        url_origin: String(pendingCredential.site || ""),
        username: String(pendingCredential.username || ""),
        password_iv_b64: enc.iv_b64,
        password_ct_b64: enc.ct_b64,
        created_at: Date.now()
      };

      const password_salt = generateSalt();
      const password_hash = await hashPassword(plainPassword, password_salt);
      const hashEntry = {
        url_origin: entry.url_origin,
        username: entry.username,
        password_salt,
        password_hash,
        created_at: entry.created_at
      };

      const key = `pm_vault_${session.user_id}`;
      const current = await browser.storage.local.get(key);
      const arr = current && Array.isArray(current[key]) ? current[key] : [];
      arr.push(entry);
      await browser.storage.local.set({ [key]: arr });

      const hashKey = `pm_vault_hash_${session.user_id}`;
      const currentHash = await browser.storage.local.get(hashKey);
      const hashArr = currentHash && Array.isArray(currentHash[hashKey]) ? currentHash[hashKey] : [];
      hashArr.push(hashEntry);
      await browser.storage.local.set({ [hashKey]: hashArr });

      let cloudResult = null;
      if (settings.cloudSave) {
        cloudResult = { enabled: true, ok: false, error: "UNKNOWN" };
        try {
          const timestamp_hash = await sha256(String(entry.created_at) + String(session.user_id));
          const encPayload = await encryptForCloudPayload({
            password_salt,
            password_hash
          });
          await cpuRequest(
            "/v1/vault/save",
            "POST",
            {
              url_origin: entry.url_origin,
              username: entry.username,
              timestamp_hash,
              enc_payload_iv_b64: encPayload.iv_b64,
              enc_payload_ct_b64: encPayload.ct_b64
            },
            session.token
          );

          cloudResult = { enabled: true, ok: true };
          try {
            await browser.runtime.sendMessage({ type: "VAULT_CLOUD_SAVE_SUCCESS" });
          } catch {
            // ignore
          }
        } catch (e) {
          cloudResult = { enabled: true, ok: false, error: e && e.message ? e.message : "CLOUD_SAVE_FAILED" };
          try {
            await browser.runtime.sendMessage({ type: "VAULT_CLOUD_SAVE_FAILED", error: cloudResult.error });
          } catch {
            // ignore
          }
        }
      }

      pendingCredential = null;

      try {
        await browser.runtime.sendMessage({ type: "VAULT_SAVE_SUCCESS" });
        await browser.runtime.sendMessage({ type: "PENDING_UPDATED", pending: null });
      } catch {
        // ignore
      }

      return { ok: true, cloud: cloudResult || { enabled: false } };
    } catch (err) {
      return { ok: false, error: err && err.message ? err.message : "SAVE_FAILED" };
    }
  }
});
