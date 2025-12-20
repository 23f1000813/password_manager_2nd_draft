function detectLoginForm() {
  const passwordField = document.querySelector("input[type=password]");
  const usernameField = document.querySelector("input[type=email], input[type=text]");

  if (passwordField && usernameField) {
    browser.runtime.sendMessage({
      type: "GET_CREDENTIAL",
      site: location.origin
    }).then(data => {
      if (data) {
        usernameField.value = data.username;
      }
    });
  }
}

detectLoginForm();
