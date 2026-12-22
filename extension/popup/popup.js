let API_BASE = "https://127.0.0.1:5001";
let allEntries = [];
let currentHostname = "";

async function detectApiBase() {
  const candidates = [
    "https://127.0.0.1:5001",
    "http://127.0.0.1:5000",
    "https://127.0.0.1:5000"
  ];
  for (const base of candidates) {
    try {
      const res = await fetch(`${base}/api/status`, { method: "GET", credentials: "include" });
      if (res.ok) {
        API_BASE = base;
        return base;
      }
    } catch (e) {}
  }
  return API_BASE;
}

document.addEventListener("DOMContentLoaded", async () => {
  // 1. Détection du domaine de l'onglet actif
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tabs && tabs[0] && tabs[0].url) {
      const url = new URL(tabs[0].url);
      currentHostname = url.hostname.replace(/^www\./, "").toLowerCase();
      document.getElementById("current-domain").innerText = currentHostname || "Onglet local";
    }
  } catch (err) {
    document.getElementById("current-domain").innerText = "Inconnu";
  }

  // 2. Événements
  document.getElementById("refresh-btn").addEventListener("click", async (e) => {
    e.preventDefault();
    await detectApiBase();
    checkPassGuardStatus();
  });

  document.getElementById("open-web-btn").addEventListener("click", () => {
    chrome.tabs.create({ url: API_BASE });
  });

  document.getElementById("search-input").addEventListener("input", (e) => {
    filterAndRender(e.target.value);
  });

  // 3. Détection et statut PassGuard
  await detectApiBase();
  checkPassGuardStatus();
});

async function checkPassGuardStatus() {
  const badge = document.getElementById("status-badge");
  const unlockedView = document.getElementById("unlocked-view");
  const lockedView = document.getElementById("locked-view");

  try {
    await detectApiBase();
    const res = await fetch(`${API_BASE}/api/status`, { credentials: "include" });
    const data = await res.json();

    if (data.unlocked) {
      badge.innerText = "Déverrouillé";
      badge.className = "status-badge status-unlocked";
      unlockedView.style.display = "block";
      lockedView.style.display = "none";
      loadEntries();
    } else {
      badge.innerText = "Verrouillé";
      badge.className = "status-badge status-locked";
      unlockedView.style.display = "none";
      lockedView.style.display = "block";
      document.getElementById("match-count").innerText = "";
    }
  } catch (err) {
    badge.innerText = "Hors-ligne";
    badge.className = "status-badge status-locked";
    unlockedView.style.display = "none";
    lockedView.style.display = "block";
    document.getElementById("match-count").innerText = "";
  }
}

async function loadEntries() {
  const container = document.getElementById("entries-container");
  container.innerHTML = `<div class="empty-state">Chargement...</div>`;

  try {
    const res = await fetch(`${API_BASE}/api/entries`, { credentials: "include" });
    const data = await res.json();
    allEntries = data.entries || [];
    filterAndRender("");
  } catch (err) {
    container.innerHTML = `<div class="empty-state" style="color: #f85149;">Erreur de chargement.</div>`;
  }
}

function filterAndRender(query) {
  const container = document.getElementById("entries-container");
  const matchBadge = document.getElementById("match-count");
  const q = query.trim().toLowerCase();

  // 1. Filtrage
  let matched = [];
  let others = [];

  for (const entry of allEntries) {
    const titleMatch = entry.title.toLowerCase().includes(q);
    const userMatch = (entry.username || "").toLowerCase().includes(q);
    const domainMatch = currentHostname && (
      (entry.url || "").toLowerCase().includes(currentHostname) ||
      entry.title.toLowerCase().includes(currentHostname)
    );

    if (q) {
      if (titleMatch || userMatch) others.push(entry);
    } else {
      if (domainMatch) {
        matched.push(entry);
      } else {
        others.push(entry);
      }
    }
  }

  if (matched.length > 0 && !q) {
    matchBadge.innerText = `${matched.length} suggéré(s)`;
  } else {
    matchBadge.innerText = "";
  }

  const listToRender = q ? others : [...matched, ...others];

  if (listToRender.length === 0) {
    container.innerHTML = `<div class="empty-state">Aucun compte trouvé.</div>`;
    return;
  }

  container.innerHTML = listToRender.map(e => {
    const isSuggested = matched.includes(e) && !q;
    return `
      <div class="entry-card" style="${isSuggested ? 'border-color: #238636; background: #132219;' : ''}">
        <div>
          <div class="entry-title">${escapeHtml(e.title)} ${isSuggested ? '<span style="color:#3fb950; font-size:10px;">★ Recommandé</span>' : ''}</div>
          <div class="entry-user">${escapeHtml(e.username || 'Sans identifiant')}</div>
        </div>
        <div>
          <button class="btn btn-fill" data-id="${e.id}" data-action="fill">⚡ Remplir</button>
          <button class="btn btn-copy" data-id="${e.id}" data-action="copy">📋</button>
        </div>
      </div>
    `;
  }).join("");

  // Attache des écouteurs d'événements
  container.querySelectorAll("button[data-action='fill']").forEach(btn => {
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-id");
      await fillCredentials(id, btn);
    });
  });

  container.querySelectorAll("button[data-action='copy']").forEach(btn => {
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-id");
      await copyPassword(id, btn);
    });
  });
}

async function fillCredentials(entryId, button) {
  try {
    button.innerText = "⏳...";
    const res = await fetch(`${API_BASE}/api/entries/${entryId}`, { credentials: "include" });
    const data = await res.json();
    const entry = data.entry;
    if (!entry) {
      button.innerText = "Erreur";
      return;
    }

    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    const tab = tabs && tabs[0];
    if (!tab || !tab.id) {
      button.innerText = "Onglet introuvable";
      return;
    }

    const tabUrl = (tab.url || "").toLowerCase();
    if (!tabUrl.startsWith("http://") && !tabUrl.startsWith("https://")) {
      button.innerText = "⚠️ Page non autorisée";
      setTimeout(() => button.innerText = "⚡ Remplir", 2500);
      return;
    }

    // Protection anti-phishing : vérifier le protocole et le domaine de l'entrée
    let expectedHost = "";
    if (entry.url) {
      try {
        const parsedEntryUrl = new URL(entry.url.startsWith("http") ? entry.url : `https://${entry.url}`);
        expectedHost = parsedEntryUrl.hostname.toLowerCase().replace(/^www\./, "");
      } catch (e) {}
    }
    const parsedTabUrl = new URL(tab.url);
    const tabHost = parsedTabUrl.hostname.toLowerCase().replace(/^www\./, "");
    const isLocalHost = tabHost === "localhost" || tabHost === "127.0.0.1";
    if (entry.password && parsedTabUrl.protocol !== "https:" && !isLocalHost) {
      button.innerText = "🔒 HTTPS requis";
      setTimeout(() => button.innerText = "⚡ Remplir", 2500);
      return;
    }
    if (expectedHost && tabHost !== expectedHost && !tabHost.endsWith("." + expectedHost)) {
      button.innerText = "⚠️ Domaine différent";
      setTimeout(() => button.innerText = "⚡ Remplir", 2500);
      return;
    }

    // 1. Essai direct via chrome.scripting.executeScript (fonctionne sur tout onglet déjà ouvert)
    try {
      const results = await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        func: (user, pwd) => {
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

          function setNativeValue(element, value) {
            element.focus();
            const proto = Object.getPrototypeOf(element);
            const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set ||
                           Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;

            if (setter) {
              setter.call(element, value);
            } else {
              element.value = value;
            }

            element.dispatchEvent(new Event("input", { bubbles: true, cancelable: true }));
            element.dispatchEvent(new Event("change", { bubbles: true, cancelable: true }));
            element.dispatchEvent(new KeyboardEvent("keydown", { bubbles: true }));
            element.dispatchEvent(new KeyboardEvent("keyup", { bubbles: true }));

            const originalBorder = element.style.border;
            const originalShadow = element.style.boxShadow;
            element.style.border = "2px solid #2ea043";
            element.style.boxShadow = "0 0 8px rgba(46, 160, 67, 0.6)";

            setTimeout(() => {
              element.style.border = originalBorder;
              element.style.boxShadow = originalShadow;
            }, 1800);
          }

          let count = 0;
          if (userInput && user) {
            setNativeValue(userInput, user);
            count++;
          }
          if (pwdInput && pwd) {
            setNativeValue(pwdInput, pwd);
            count++;
          }

          return { success: count > 0, count: count };
        },
        args: [entry.username || "", entry.password || ""]
      });

      const resObj = results && results[0] && results[0].result;
      if (resObj && resObj.success) {
        button.innerText = "✔ Rempli !";
        setTimeout(() => window.close(), 600);
        return;
      } else {
        button.innerText = "⚠️ Aucun champ";
        setTimeout(() => button.innerText = "⚡ Remplir", 2200);
        return;
      }
    } catch (scriptErr) {
      // 2. Fallback via chrome.tabs.sendMessage
      chrome.tabs.sendMessage(
        tab.id,
        {
          action: "PASSGUARD_FILL",
          username: entry.username,
          password: entry.password,
          expectedHost: expectedHost,
        },
        (response) => {
          if (chrome.runtime.lastError || !response || !response.success) {
            button.innerText = "⚠️ Aucun champ";
            setTimeout(() => button.innerText = "⚡ Remplir", 2200);
          } else {
            button.innerText = "✔ Rempli !";
            setTimeout(() => window.close(), 600);
          }
        }
      );
    }
  } catch (err) {
    console.error("Fill error:", err);
    button.innerText = "Erreur";
    setTimeout(() => button.innerText = "⚡ Remplir", 2000);
  }
}

async function copyPassword(entryId, button) {
  try {
    const res = await fetch(`${API_BASE}/api/entries/${entryId}`, { credentials: "include" });
    const data = await res.json();
    if (data.entry && data.entry.password) {
      await navigator.clipboard.writeText(data.entry.password);
      button.innerText = "✔";
      setTimeout(() => button.innerText = "📋", 1500);
    }
  } catch (err) {
    button.innerText = "❌";
  }
}

function escapeHtml(str) {
  return (str || "").replace(/[&<>"']/g, m => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[m]));
}
