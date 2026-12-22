/**
 * Background Service Worker PassGuard.
 * Surveille le statut du serveur PassGuard local et met à jour l'icône / badge.
 */

const BASES = [
  "https://127.0.0.1:5001",
  "http://127.0.0.1:5000",
  "https://127.0.0.1:5000"
];

async function updateBadge() {
  for (const base of BASES) {
    try {
      const res = await fetch(`${base}/api/status`);
      if (res.ok) {
        const data = await res.json();
        if (data.unlocked) {
          chrome.action.setBadgeText({ text: "✔" });
          chrome.action.setBadgeBackgroundColor({ color: "#2ea043" });
        } else {
          chrome.action.setBadgeText({ text: "🔒" });
          chrome.action.setBadgeBackgroundColor({ color: "#f85149" });
        }
        return;
      }
    } catch (err) {}
  }
  chrome.action.setBadgeText({ text: "" });
}

// Vérification au démarrage et à intervalles réguliers
chrome.runtime.onInstalled.addListener(() => {
  updateBadge();
});

chrome.alarms.create("poll_status", { periodInMinutes: 0.2 });
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "poll_status") {
    updateBadge();
  }
});
