console.log("✅ Background script loaded");

browser.runtime.onMessage.addListener(async (msg) => {
  if (msg.type === "SAVE_PASSWORD") { 
    const salt = generateSalt();
    const hash = await hashPassword(msg.password, salt);

    await browser.storage.local.set({
      [msg.site]: {
        username: msg.username,
        salt,
        hash
      }
    });

    return { status: "stored" };
  }

  if (msg.type === "GET_CREDENTIAL") {
    const data = await browser.storage.local.get(msg.site);
    return data[msg.site] || null;
  }
});
