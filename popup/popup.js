document.getElementById("save").onclick = async () => {
  const [tab] = await browser.tabs.query({ active: true, currentWindow: true });

  browser.runtime.sendMessage({
    type: "SAVE_PASSWORD",
    site: new URL(tab.url).origin,
    username: document.getElementById("username").value,
    password: document.getElementById("password").value
  });
};
