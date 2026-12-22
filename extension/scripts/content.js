/**
 * Content script PassGuard : Détection et remplissage automatique sécurisé
 * des formulaires d'authentification sur les pages web.
 */

function isHostMatch(pageHost, expectedHost) {
  if (!expectedHost) return true;
  const p = pageHost.toLowerCase().replace(/^www\./, "");
  const e = expectedHost.toLowerCase().replace(/^www\./, "");
  return p === e || p.endsWith("." + e);
}

function isSecureEnoughForPassword(loc) {
  const host = (loc.hostname || "").toLowerCase();
  return loc.protocol === "https:" || host === "localhost" || host === "127.0.0.1";
}

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === "PASSGUARD_FILL") {
    const { username, password, expectedHost } = request;
    if (expectedHost && !isHostMatch(window.location.hostname, expectedHost)) {
      sendResponse({
        success: false,
        error: "Domaine incompatible avec l'entrée sélectionnée (protection anti-phishing).",
      });
      return true;
    }
    if (password && !isSecureEnoughForPassword(window.location)) {
      sendResponse({
        success: false,
        error: "Remplissage du mot de passe refusé sur une page HTTP non chiffrée.",
      });
      return true;
    }
    const result = autoFillLoginForm(username, password);
    sendResponse(result);
  }
  return true;
});

function autoFillLoginForm(username, password) {
  // 1. Trouver les champs de mot de passe visibles
  const pwdInputs = Array.from(document.querySelectorAll("input[type='password']:not([disabled])")).filter(i => {
    const style = window.getComputedStyle(i);
    return style.display !== "none" && style.visibility !== "hidden" && style.opacity !== "0";
  });

  const pwdInput = pwdInputs[0];
  let userInput = null;

  if (pwdInput) {
    const form = pwdInput.closest("form") || document;
    const candidates = Array.from(form.querySelectorAll("input:not([type='password']):not([type='submit']):not([type='button']):not([type='hidden']):not([type='checkbox']):not([type='radio'])")).filter(i => {
      const style = window.getComputedStyle(i);
      return style.display !== "none" && style.visibility !== "hidden";
    });

    userInput = candidates.find(input => {
      const type = (input.type || "").toLowerCase();
      const name = (input.name || "").toLowerCase();
      const id = (input.id || "").toLowerCase();
      const ac = (input.autocomplete || "").toLowerCase();
      const ph = (input.placeholder || "").toLowerCase();
      return type === "email" || type === "text" || type === "tel" ||
             name.includes("user") || name.includes("login") || name.includes("email") || name.includes("ident") ||
             id.includes("user") || id.includes("login") || id.includes("email") || id.includes("ident") ||
             ac.includes("username") || ac.includes("email") ||
             ph.includes("email") || ph.includes("identifiant") || ph.includes("user");
    }) || candidates[0];
  } else {
    // Cas des pages en 2 étapes (ex: Google, Microsoft où seul l'identifiant est affiché à l'étape 1)
    const allTextInputs = Array.from(document.querySelectorAll("input:not([type='password']):not([type='submit']):not([type='button']):not([type='hidden']):not([type='checkbox']):not([type='radio'])")).filter(i => {
      const style = window.getComputedStyle(i);
      return style.display !== "none" && style.visibility !== "hidden";
    });

    userInput = allTextInputs.find(input => {
      const type = (input.type || "").toLowerCase();
      const name = (input.name || "").toLowerCase();
      const id = (input.id || "").toLowerCase();
      const ac = (input.autocomplete || "").toLowerCase();
      const ph = (input.placeholder || "").toLowerCase();
      return type === "email" || type === "text" ||
             name.includes("user") || name.includes("login") || name.includes("email") ||
             id.includes("user") || id.includes("login") || id.includes("email") ||
             ac.includes("username") || ac.includes("email") ||
             ph.includes("email") || ph.includes("identifiant");
    }) || allTextInputs[0];
  }

  let filledCount = 0;
  if (userInput && username) {
    setInputValue(userInput, username);
    filledCount++;
  }

  if (pwdInput && password) {
    setInputValue(pwdInput, password);
    filledCount++;
  }

  return {
    success: filledCount > 0,
    filledCount: filledCount,
    foundUser: !!userInput,
    foundPwd: !!pwdInput
  };
}

function setInputValue(element, value) {
  element.focus();

  // Déclencheur natif compatible avec React 16+, Vue, Angular
  const proto = Object.getPrototypeOf(element);
  const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set ||
                 Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;

  if (setter) {
    setter.call(element, value);
  } else {
    element.value = value;
  }

  // Événements d'entrée utilisateur
  element.dispatchEvent(new Event("input", { bubbles: true, cancelable: true }));
  element.dispatchEvent(new Event("change", { bubbles: true, cancelable: true }));
  element.dispatchEvent(new KeyboardEvent("keydown", { bubbles: true }));
  element.dispatchEvent(new KeyboardEvent("keyup", { bubbles: true }));

  // Effet visuel vert de confirmation
  const originalBorder = element.style.border;
  const originalShadow = element.style.boxShadow;
  element.style.border = "2px solid #2ea043";
  element.style.boxShadow = "0 0 8px rgba(46, 160, 67, 0.6)";

  setTimeout(() => {
    element.style.border = originalBorder;
    element.style.boxShadow = originalShadow;
  }, 1800);
}
