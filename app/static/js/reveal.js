/* Reveal flow for a shared secret.
 *
 * The decryption key lives in the URL fragment (window.location.hash), which the
 * browser never sends to the server. We read it here and POST it only when the
 * recipient explicitly clicks "Reveal", so link-preview bots that merely GET the
 * page can't burn a one-time secret.
 */
(function () {
  "use strict";

  var btn = document.getElementById("reveal-btn");
  if (!btn) return;

  var secretId = btn.getAttribute("data-secret-id");
  var hasPassphrase = btn.getAttribute("data-has-passphrase") === "true";
  var csrf = document.querySelector('meta[name="csrf-token"]').getAttribute("content");

  var errorBox = document.getElementById("error-box");
  var resultBlock = document.getElementById("result-block");
  var output = document.getElementById("secret-output");
  var statusLine = document.getElementById("status-line");
  var passphraseBlock = document.getElementById("passphrase-block");

  if (hasPassphrase) {
    passphraseBlock.classList.remove("d-none");
  }

  function showError(msg) {
    errorBox.textContent = msg;
    errorBox.classList.remove("d-none");
  }

  function getLinkKey() {
    // Strip the leading '#'. Fragment is URL-encoded-safe (token_urlsafe).
    return (window.location.hash || "").replace(/^#/, "").trim();
  }

  btn.addEventListener("click", async function () {
    errorBox.classList.add("d-none");
    var key = getLinkKey();
    if (!key) {
      showError("This link is missing its decryption key. Ask the sender to resend the full link.");
      return;
    }

    var body = { key: key };
    if (hasPassphrase) {
      var pp = document.getElementById("passphrase").value;
      if (!pp) {
        showError("Please enter the passphrase.");
        return;
      }
      body.passphrase = pp;
    }

    btn.disabled = true;
    btn.textContent = "Revealing…";

    try {
      var resp = await fetch(window.location.pathname + "/reveal", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRFToken": csrf },
        body: JSON.stringify(body),
      });
      var data = await resp.json();

      if (!resp.ok) {
        showError(data.message || "Unable to reveal this secret.");
        btn.disabled = false;
        btn.textContent = "Reveal secret";
        return;
      }

      output.value = data.secret;
      resultBlock.classList.remove("d-none");
      btn.classList.add("d-none");
      passphraseBlock.classList.add("d-none");

      if (data.burned) {
        statusLine.innerHTML = "🔥 This secret has now been destroyed and cannot be viewed again.";
      } else if (data.views_remaining !== null && data.views_remaining !== undefined) {
        statusLine.textContent = data.views_remaining + " view(s) remaining.";
      }
    } catch (e) {
      showError("Network error. Please try again.");
      btn.disabled = false;
      btn.textContent = "Reveal secret";
    }
  });

  var copyBtn = document.getElementById("copy-secret");
  if (copyBtn) {
    copyBtn.addEventListener("click", async function () {
      try {
        await navigator.clipboard.writeText(output.value);
      } catch (e) {
        output.select();
        document.execCommand("copy");
      }
      copyBtn.textContent = "Copied!";
      setTimeout(function () { copyBtn.textContent = "Copy"; }, 1500);
    });
  }
})();
