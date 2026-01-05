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

const CPU_BASE_URL = "https://YOUR_CLOUD_CPU_DOMAIN";

function isCpuConfigured() {
  return typeof CPU_BASE_URL === "string" &&
    CPU_BASE_URL.startsWith("https://") &&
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

  if (msg.type === "POPUP_SAVE_PENDING") {
    if (!session.token) {
      return { ok: false, error: "NOT_LOGGED_IN" };
    }

    if (!pendingCredential) {
      return { ok: false, error: "NO_PENDING" };
    }

    try {
      const password_salt = generateSalt();
      const password_hash = await hashPassword(pendingCredential.password, password_salt);

      await cpuRequest(
        "/v1/vault/save",
        "POST",
        {
          url_origin: pendingCredential.site,
          username: pendingCredential.username,
          password_salt,
          password_hash
        },
        session.token
      );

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
