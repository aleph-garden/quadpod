// Runs the passkey ceremony for every form marked `data-passkey`. On submit
// it posts the form's fields to the form's `data-options` URL, hands the
// options the pod answers with to the browser's authenticator, writes the
// credential it returns as JSON into the form's `credential` field and
// submits the form. `data-passkey="create"` registers a new passkey,
// `data-passkey="get"` signs in with a stored one. When the options URL
// redirects, as it does for a session that has to sign in again, the page
// follows the redirect.
for (const form of document.querySelectorAll("form[data-passkey]")) {
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const status = document.querySelector("[data-passkey-status]");
    try {
      const response = await fetch(form.dataset.options, {
        method: "POST",
        body: new URLSearchParams(new FormData(form)),
      });
      if (response.redirected) {
        window.location.assign(response.url);
        return;
      }
      if (!response.ok) {
        throw new Error(`the pod answered ${response.status}`);
      }
      const { publicKey } = await response.json();
      const credential =
        form.dataset.passkey === "create"
          ? await navigator.credentials.create({
              publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(publicKey),
            })
          : await navigator.credentials.get({
              publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(publicKey),
            });
      form.elements.credential.value = JSON.stringify(credential.toJSON());
      form.submit();
    } catch (error) {
      status.textContent = `Passkey failed: ${error.message}`;
    }
  });
}
