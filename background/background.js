// background/background.js

console.log("✅ Background script loaded");

let pendingCredential = null;

let registrationDraft = {
  username: "",
  email: "",
  recoveryQuestion: ""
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

async function loadPersistedState() {
  try {
    const stored = await browser.storage.local.get(["pm_session", "pm_device_secret"]);
    const sess = stored && stored.pm_session ? stored.pm_session : null;
    const secret = stored && stored.pm_device_secret ? stored.pm_device_secret : null;
    if (sess && typeof sess === "object") {
      session.token = sess.token || null;
      session.user_id = sess.user_id || null;
    }
    if (typeof secret === "string" && secret) deviceSecret = secret;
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
      session: {
        loggedIn: Boolean(session.token),
        user_id: session.user_id
      }
    };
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

    if ((!username && !email) || !masterPassword || !recoveryQuestion || !recoveryAnswer) {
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

      registrationDraft = {
        username: "",
        email: "",
        recoveryQuestion: ""
      };

      return { ok: true, user_id: resp.user_id };
    } catch (err) {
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

  if (msg.type === "POPUP_SAVE_PENDING") {
    if (!session.token) {
      return { ok: false, error: "NOT_LOGGED_IN" };
    }

    if (!pendingCredential) {
      return { ok: false, error: "NO_PENDING" };
    }

    try {
      const enc = await encryptForVault(pendingCredential.password);
      const entry = {
        url_origin: String(pendingCredential.site || ""),
        username: String(pendingCredential.username || ""),
        password_iv_b64: enc.iv_b64,
        password_ct_b64: enc.ct_b64,
        created_at: Date.now()
      };

      const key = `pm_vault_${session.user_id}`;
      const current = await browser.storage.local.get(key);
      const arr = current && Array.isArray(current[key]) ? current[key] : [];
      arr.push(entry);
      await browser.storage.local.set({ [key]: arr });

      pendingCredential = null;

      try {
        await browser.runtime.sendMessage({ type: "VAULT_SAVE_SUCCESS" });
        await browser.runtime.sendMessage({ type: "PENDING_UPDATED", pending: null });
      } catch {
        // ignore
      }

      return { ok: true };
    } catch (err) {
      return { ok: false, error: err && err.message ? err.message : "SAVE_FAILED" };
    }
  }
});
