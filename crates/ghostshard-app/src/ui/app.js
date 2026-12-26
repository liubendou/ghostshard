"use strict";

const LANG_KEY = "ghostshard_app_lang";
const DICT = window.GHOSTSHARD_APP_I18N || {};

function initialLang() {
  try {
    const saved = window.localStorage.getItem(LANG_KEY);
    if (saved && DICT[saved]) return saved;
  } catch (_) {
    // Ignore storage errors.
  }
  return "zh-CN";
}

const ALLOWED_IMAGE_MIMES = new Set(["image/png", "image/webp", "image/jpeg"]);

const state = {
  lang: initialLang(),
  status: null,
  activeContactId: null,
  activeMessages: [],
  lastRenderedKey: "",
  pendingMedia: null,
  busy: false,
  refreshInFlight: false,
  pollTimer: null,
};

function t(key, vars) {
  const table = DICT[state.lang] || DICT["zh-CN"] || {};
  let str = Object.prototype.hasOwnProperty.call(table, key) ? table[key] : key;
  if (vars) {
    for (const [k, v] of Object.entries(vars)) {
      str = str.split("{" + k + "}").join(String(v));
    }
  }
  return str;
}

const el = {
  langSelect: document.getElementById("lang-select"),
  profileLabel: document.getElementById("profile-label"),
  btnSync: document.getElementById("btn-sync"),
  btnSettings: document.getElementById("btn-settings"),
  btnLock: document.getElementById("btn-lock"),
  statusBanner: document.getElementById("status-banner"),

  vaultGate: document.getElementById("vault-gate"),
  vaultHeading: document.getElementById("vault-heading"),
  vaultDesc: document.getElementById("vault-desc"),
  unlockForm: document.getElementById("unlock-form"),
  displayNameField: document.getElementById("display-name-field"),
  inputDisplayName: document.getElementById("input-display-name"),
  inputPassphrase: document.getElementById("input-passphrase"),
  btnUnlock: document.getElementById("btn-unlock"),

  messengerShell: document.getElementById("messenger-shell"),
  btnOpenPair: document.getElementById("btn-open-pair"),
  transportSummary: document.getElementById("transport-summary"),
  contactList: document.getElementById("contact-list"),

  chatEmptyState: document.getElementById("chat-empty-state"),
  chatActive: document.getElementById("chat-active"),
  activePeerName: document.getElementById("active-peer-name"),
  activePeerEpochs: document.getElementById("active-peer-epochs"),
  activePeerFp: document.getElementById("active-peer-fp"),
  messageStream: document.getElementById("message-stream"),

  composerForm: document.getElementById("composer-form"),
  attachmentBar: document.getElementById("attachment-bar"),
  attachmentName: document.getElementById("attachment-name"),
  btnClearAttachment: document.getElementById("btn-clear-attachment"),
  fileInput: document.getElementById("file-input"),
  chatInput: document.getElementById("chat-input"),
  btnSendMsg: document.getElementById("btn-send-msg"),

  pairDialog: document.getElementById("pair-dialog"),
  btnClosePair: document.getElementById("btn-close-pair"),
  tabCreate: document.getElementById("tab-create"),
  tabJoin: document.getElementById("tab-join"),
  panelCreate: document.getElementById("panel-create"),
  panelJoin: document.getElementById("panel-join"),
  createContactForm: document.getElementById("create-contact-form"),
  inputCreateName: document.getElementById("input-create-name"),
  generatedInviteBox: document.getElementById("generated-invite-box"),
  generatedQrImg: document.getElementById("generated-qr-img"),
  generatedInviteText: document.getElementById("generated-invite-text"),
  generatedFpText: document.getElementById("generated-fp-text"),
  btnCopyInvite: document.getElementById("btn-copy-invite"),
  joinContactForm: document.getElementById("join-contact-form"),
  inputJoinName: document.getElementById("input-join-name"),
  inputJoinInvite: document.getElementById("input-join-invite"),

  settingsDialog: document.getElementById("settings-dialog"),
  btnCloseSettings: document.getElementById("btn-close-settings"),
  settingsForm: document.getElementById("settings-form"),
  selectCarrierMode: document.getElementById("select-carrier-mode"),
  inputCouriers: document.getElementById("input-couriers"),
  inputRelays: document.getElementById("input-relays"),
};

function clearChildren(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function showBanner(msg) {
  if (!msg) {
    el.statusBanner.hidden = true;
    el.statusBanner.textContent = "";
    return;
  }
  el.statusBanner.textContent = msg;
  el.statusBanner.hidden = false;
}

async function apiJson(path, options) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  const raw = await res.text();
  let data = null;
  if (raw) {
    try {
      data = JSON.parse(raw);
    } catch (_) {
      data = null;
    }
  }
  if (!res.ok) {
    throw new Error(
      (data && data.error) || (raw && raw.slice(0, 180)) || "HTTP " + res.status
    );
  }
  return data;
}

function applyStaticI18n() {
  document.documentElement.lang = t("htmlLang");
  document.title = t("pageTitle");
  el.langSelect.value = state.lang;
  for (const node of document.querySelectorAll("[data-i18n]")) {
    const key = node.getAttribute("data-i18n");
    if (key) node.textContent = t(key);
  }
  for (const node of document.querySelectorAll("[data-i18n-placeholder]")) {
    const key = node.getAttribute("data-i18n-placeholder");
    if (key) node.setAttribute("placeholder", t(key));
  }
}

function modeLabel(mode) {
  const map = {
    live: "modeLive",
    "relay-only": "modeRelayOnly",
    courier: "modeCourier",
    lan: "modeLan",
  };
  return t(map[mode] || "modeLive");
}

function renderStatus() {
  const st = state.status;
  if (!st) return;

  if (!st.unlocked) {
    el.vaultGate.hidden = false;
    el.messengerShell.hidden = true;
    el.btnSync.hidden = true;
    el.btnSettings.hidden = true;
    el.btnLock.hidden = true;
    el.profileLabel.textContent = t("appSubtitle");

    if (st.vault_exists) {
      el.vaultHeading.textContent = t("vaultUnlockTitle");
      el.vaultDesc.textContent = t("vaultUnlockDesc");
      el.displayNameField.hidden = true;
      el.btnUnlock.textContent = t("btnUnlockOpen");
    } else {
      el.vaultHeading.textContent = t("vaultCreateTitle");
      el.vaultDesc.textContent = t("vaultCreateDesc");
      el.displayNameField.hidden = false;
      el.btnUnlock.textContent = t("btnUnlockCreate");
    }
    stopAutoPoll();
    return;
  }

  el.vaultGate.hidden = true;
  el.messengerShell.hidden = false;
  el.btnSync.hidden = false;
  el.btnSettings.hidden = false;
  el.btnLock.hidden = false;
  el.profileLabel.textContent = st.display_name || t("appSubtitle");

  if (st.transport) {
    el.transportSummary.textContent = t("transportFmt", {
      mode: modeLabel(st.transport.mode),
    });
  }

  renderContacts(st.contacts);
  renderActiveHeader();
  renderMessages();
  startAutoPoll();
}

function renderContacts(contacts) {
  clearChildren(el.contactList);
  if (!contacts.length) {
    const p = document.createElement("p");
    p.className = "section-note";
    p.style.padding = "14px 16px";
    p.textContent = t("noContacts");
    el.contactList.appendChild(p);
    return;
  }

  for (const c of contacts) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className =
      "contact-item" + (c.id === state.activeContactId ? " active" : "");

    const top = document.createElement("div");
    top.className = "contact-top";
    const nameEl = document.createElement("span");
    nameEl.className = "contact-name";
    nameEl.textContent = c.name;
    top.appendChild(nameEl);

    if (c.unread_count > 0) {
      const badge = document.createElement("span");
      badge.className = "contact-unread";
      badge.textContent = t("unreadFmt", { count: c.unread_count });
      top.appendChild(badge);
    } else if (c.queued_outbox_count > 0) {
      const q = document.createElement("span");
      q.className = "contact-unread";
      q.style.color = "#9a4a06";
      q.textContent = t("queuedFmt", { count: c.queued_outbox_count });
      top.appendChild(q);
    }

    const preview = document.createElement("div");
    preview.className = "contact-preview";
    preview.textContent = c.last_preview || "...";

    const sub = document.createElement("div");
    sub.className = "contact-submeta";
    sub.textContent = t("epochBadgeFmt", {
      tx: c.session.tx_epoch,
      rx: c.session.rx_epoch,
    });

    btn.appendChild(top);
    btn.appendChild(preview);
    btn.appendChild(sub);

    btn.addEventListener("click", () => selectContact(c.id));
    el.contactList.appendChild(btn);
  }
}

function renderActiveHeader() {
  const st = state.status;
  if (!st || !state.activeContactId) {
    el.chatEmptyState.hidden = false;
    el.chatActive.hidden = true;
    return;
  }
  const contact = st.contacts.find((c) => c.id === state.activeContactId);
  if (!contact) {
    el.chatEmptyState.hidden = false;
    el.chatActive.hidden = true;
    return;
  }
  el.chatEmptyState.hidden = true;
  el.chatActive.hidden = false;
  el.activePeerName.textContent = contact.name;
  el.activePeerFp.textContent = contact.safety_fingerprint;
  el.activePeerEpochs.textContent = t("peerEpochsFmt", {
    role:
      contact.session.role === "Initiator"
        ? t("roleInitiator")
        : t("roleResponder"),
    tx: contact.session.tx_epoch,
    rx: contact.session.rx_epoch,
  });
}

function messagesSignature(contactId, lang, messages) {
  if (!contactId) return "";
  const parts = [contactId, lang, String(messages.length)];
  for (const m of messages) {
    parts.push(
      m.id +
        ":" +
        m.delivery +
        ":" +
        m.shards_confirmed +
        ":" +
        m.epoch +
        ":" +
        (m.retry_note || "")
    );
  }
  return parts.join("|");
}

function renderMessages(forceScroll) {
  if (!state.activeContactId) {
    clearChildren(el.messageStream);
    state.lastRenderedKey = "";
    return;
  }
  const sig = messagesSignature(
    state.activeContactId,
    state.lang,
    state.activeMessages
  );
  if (!forceScroll && sig === state.lastRenderedKey) {
    return;
  }
  const prevDistFromBottom =
    el.messageStream.scrollHeight -
    el.messageStream.scrollTop -
    el.messageStream.clientHeight;
  const shouldScroll =
    forceScroll || state.lastRenderedKey === "" || prevDistFromBottom < 80;
  state.lastRenderedKey = sig;

  clearChildren(el.messageStream);
  if (!state.activeMessages.length) {
    const p = document.createElement("p");
    p.className = "section-note";
    p.textContent = t("noMessagesYet");
    el.messageStream.appendChild(p);
    return;
  }

  for (const m of state.activeMessages) {
    const bubble = document.createElement("article");
    const cls = ["msg-bubble", m.direction];
    if (m.delivery === "queued") cls.push("queued");
    bubble.className = cls.join(" ");

    if (m.media_base64 && m.media_mime && ALLOWED_IMAGE_MIMES.has(m.media_mime)) {
      const img = document.createElement("img");
      img.className = "msg-media";
      img.src = "data:" + m.media_mime + ";base64," + m.media_base64;
      img.alt = m.filename || "encrypted image";
      bubble.appendChild(img);
    }

    if (m.text) {
      const textEl = document.createElement("p");
      textEl.className = "msg-text";
      textEl.textContent = m.text;
      bubble.appendChild(textEl);
    } else if (m.filename) {
      const fname = document.createElement("p");
      fname.className = "msg-text";
      fname.textContent = m.filename;
      bubble.appendChild(fname);
    }

    const meta = document.createElement("div");
    meta.className = "msg-meta" + (m.delivery === "queued" ? " queued-note" : "");
    if (m.delivery === "queued") {
      meta.textContent = t("msgQueuedFmt", { chunks: m.chunk_count });
    } else if (m.direction === "outbound") {
      meta.textContent = t("msgDeliveredFmt", {
        epoch: m.epoch,
        chunks: m.chunk_count,
        shards: m.shards_confirmed,
      });
    } else {
      meta.textContent = t("msgReceivedFmt", {
        epoch: m.epoch,
        chunks: m.chunk_count,
        shards: m.shards_confirmed,
      });
    }
    bubble.appendChild(meta);
    el.messageStream.appendChild(bubble);
  }
  if (shouldScroll) {
    el.messageStream.scrollTop = el.messageStream.scrollHeight;
  }
}

async function selectContact(contactId) {
  state.activeContactId = contactId;
  state.lastRenderedKey = "";
  try {
    showBanner("");
    const msgs = await apiJson(
      "/api/contacts/" + encodeURIComponent(contactId) + "/messages",
      { method: "GET" }
    );
    if (state.activeContactId !== contactId) return;
    state.activeMessages = msgs;
    const contact =
      state.status &&
      state.status.contacts &&
      state.status.contacts.find((c) => c.id === contactId);
    if (contact && contact.unread_count > 0) {
      state.status = await apiJson(
        "/api/contacts/" + encodeURIComponent(contactId) + "/read",
        { method: "POST", body: "{}" }
      );
    } else {
      state.status = await apiJson("/api/status", { method: "GET" });
    }
    renderStatus();
    renderMessages(true);
  } catch (err) {
    showBanner(err.message);
  }
}

async function refreshActiveSilently() {
  if (state.refreshInFlight) return;
  state.refreshInFlight = true;
  try {
    const st = await apiJson("/api/status", { method: "GET" });
    state.status = st;
    const cid = state.activeContactId;
    if (st.unlocked && cid) {
      const msgs = await apiJson(
        "/api/contacts/" + encodeURIComponent(cid) + "/messages",
        { method: "GET" }
      );
      if (state.activeContactId === cid) {
        state.activeMessages = msgs;
        const active = st.contacts.find((c) => c.id === cid);
        if (active && active.unread_count > 0) {
          state.status = await apiJson(
            "/api/contacts/" + encodeURIComponent(cid) + "/read",
            { method: "POST", body: "{}" }
          );
        }
      }
    }
    renderStatus();
  } catch (_) {
    // Ignore transient background refresh glitches.
  } finally {
    state.refreshInFlight = false;
  }
}

function startAutoPoll() {
  if (state.pollTimer) return;
  state.pollTimer = window.setInterval(refreshActiveSilently, 2500);
}

function stopAutoPoll() {
  if (state.pollTimer) {
    window.clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
}

function clearAttachment() {
  state.pendingMedia = null;
  el.fileInput.value = "";
  el.attachmentBar.hidden = true;
  el.attachmentName.textContent = "";
}

function wireEvents() {
  el.langSelect.addEventListener("change", () => {
    const next = el.langSelect.value;
    if (!DICT[next]) return;
    state.lang = next;
    try {
      window.localStorage.setItem(LANG_KEY, next);
    } catch (_) {
      // Ignore storage errors.
    }
    applyStaticI18n();
    renderStatus();
  });

  el.unlockForm.addEventListener("submit", async (evt) => {
    evt.preventDefault();
    if (state.busy) return;
    state.busy = true;
    showBanner("");
    try {
      state.status = await apiJson("/api/vault/unlock", {
        method: "POST",
        body: JSON.stringify({
          passphrase: el.inputPassphrase.value,
          display_name: el.inputDisplayName.value || null,
        }),
      });
      el.inputPassphrase.value = "";
      if (state.status.contacts.length && !state.activeContactId) {
        await selectContact(state.status.contacts[0].id);
      } else {
        renderStatus();
      }
    } catch (err) {
      showBanner(err.message);
    } finally {
      state.busy = false;
    }
  });

  el.btnLock.addEventListener("click", async () => {
    if (state.busy) return;
    state.busy = true;
    showBanner("");
    try {
      state.status = await apiJson("/api/vault/lock", {
        method: "POST",
        body: "{}",
      });
      state.activeContactId = null;
      state.activeMessages = [];
      clearAttachment();
      renderStatus();
    } catch (err) {
      showBanner(err.message);
    } finally {
      state.busy = false;
    }
  });

  el.btnSync.addEventListener("click", async () => {
    if (state.busy) return;
    state.busy = true;
    el.btnSync.disabled = true;
    el.btnSync.textContent = t("btnSyncBusy");
    showBanner("");
    try {
      state.status = await apiJson("/api/sync", { method: "POST", body: "{}" });
      if (state.activeContactId) {
        state.activeMessages = await apiJson(
          "/api/contacts/" + encodeURIComponent(state.activeContactId) + "/messages",
          { method: "GET" }
        );
      }
      renderStatus();
    } catch (err) {
      showBanner(err.message);
    } finally {
      el.btnSync.textContent = t("btnSync");
      el.btnSync.disabled = false;
      state.busy = false;
    }
  });

  el.btnOpenPair.addEventListener("click", () => {
    el.generatedInviteBox.hidden = true;
    el.inputCreateName.value = "";
    el.inputJoinName.value = "";
    el.inputJoinInvite.value = "";
    el.pairDialog.showModal();
  });

  el.btnClosePair.addEventListener("click", () => el.pairDialog.close());

  for (const tab of [el.tabCreate, el.tabJoin]) {
    tab.addEventListener("change", () => {
      el.panelCreate.hidden = !el.tabCreate.checked;
      el.panelJoin.hidden = !el.tabJoin.checked;
    });
  }

  el.createContactForm.addEventListener("submit", async (evt) => {
    evt.preventDefault();
    if (state.busy) return;
    state.busy = true;
    showBanner("");
    try {
      const created = await apiJson("/api/contacts/create", {
        method: "POST",
        body: JSON.stringify({ name: el.inputCreateName.value }),
      });
      el.generatedQrImg.src = created.qr_data_uri;
      el.generatedInviteText.value = created.invite_gs2;
      el.generatedFpText.textContent = created.safety_fingerprint;
      el.generatedInviteBox.hidden = false;
      state.status = await apiJson("/api/status", { method: "GET" });
      await selectContact(created.contact.id);
    } catch (err) {
      showBanner(err.message);
    } finally {
      state.busy = false;
    }
  });

  el.btnCopyInvite.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(el.generatedInviteText.value);
      el.btnCopyInvite.textContent = t("btnCopied");
      window.setTimeout(() => {
        el.btnCopyInvite.textContent = t("btnCopyInvite");
      }, 1500);
    } catch (_) {
      el.generatedInviteText.select();
    }
  });

  el.joinContactForm.addEventListener("submit", async (evt) => {
    evt.preventDefault();
    if (state.busy) return;
    state.busy = true;
    showBanner("");
    try {
      const joined = await apiJson("/api/contacts/join", {
        method: "POST",
        body: JSON.stringify({
          name: el.inputJoinName.value,
          invite: el.inputJoinInvite.value,
        }),
      });
      el.pairDialog.close();
      state.status = await apiJson("/api/status", { method: "GET" });
      await selectContact(joined.id);
    } catch (err) {
      showBanner(err.message);
    } finally {
      state.busy = false;
    }
  });

  el.btnSettings.addEventListener("click", () => {
    const tr = state.status && state.status.transport;
    if (tr) {
      el.selectCarrierMode.value = tr.mode;
      el.inputCouriers.value = (tr.courier_urls || []).join("\n");
      el.inputRelays.value = (tr.relay_urls || []).join("\n");
    }
    el.settingsDialog.showModal();
  });

  el.btnCloseSettings.addEventListener("click", () => el.settingsDialog.close());

  el.settingsForm.addEventListener("submit", async (evt) => {
    evt.preventDefault();
    if (state.busy) return;
    state.busy = true;
    showBanner("");
    try {
      const courier_urls = el.inputCouriers.value
        .split("\n")
        .map((s) => s.trim())
        .filter(Boolean);
      const relay_urls = el.inputRelays.value
        .split("\n")
        .map((s) => s.trim())
        .filter(Boolean);
      state.status = await apiJson("/api/settings/transport", {
        method: "POST",
        body: JSON.stringify({
          mode: el.selectCarrierMode.value,
          courier_urls,
          relay_urls,
        }),
      });
      el.settingsDialog.close();
      renderStatus();
    } catch (err) {
      showBanner(err.message);
    } finally {
      state.busy = false;
    }
  });

  el.fileInput.addEventListener("change", () => {
    const file = el.fileInput.files && el.fileInput.files[0];
    if (!file) return;
    if (file.size > 256 * 1024) {
      showBanner(t("errImageTooBig"));
      clearAttachment();
      return;
    }
    let kind = null;
    if (file.type === "image/png") kind = "imagepng";
    else if (file.type === "image/webp") kind = "imagewebp";
    else if (file.type === "image/jpeg") kind = "imagejpeg";
    if (!kind) {
      showBanner(t("errImageType"));
      clearAttachment();
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const result = String(reader.result || "");
      const idx = result.indexOf(",");
      if (idx < 0) return;
      state.pendingMedia = {
        kind,
        base64: result.slice(idx + 1),
        filename: file.name,
      };
      el.attachmentName.textContent =
        file.name + " (" + Math.ceil(file.size / 1024) + " KiB)";
      el.attachmentBar.hidden = false;
    };
    reader.readAsDataURL(file);
  });

  el.btnClearAttachment.addEventListener("click", clearAttachment);

  el.composerForm.addEventListener("submit", async (evt) => {
    evt.preventDefault();
    if (!state.activeContactId || state.busy) return;
    const text = el.chatInput.value;
    if (!text.trim() && !state.pendingMedia) return;

    state.busy = true;
    el.btnSendMsg.disabled = true;
    showBanner("");
    try {
      const payload = state.pendingMedia
        ? {
            kind: state.pendingMedia.kind,
            text,
            media_base64: state.pendingMedia.base64,
            filename: state.pendingMedia.filename,
          }
        : { kind: "text", text };

      state.activeMessages = await apiJson(
        "/api/contacts/" + encodeURIComponent(state.activeContactId) + "/send",
        {
          method: "POST",
          body: JSON.stringify(payload),
        }
      );
      el.chatInput.value = "";
      clearAttachment();
      state.status = await apiJson("/api/status", { method: "GET" });
      renderStatus();
    } catch (err) {
      showBanner(err.message);
    } finally {
      el.btnSendMsg.disabled = false;
      state.busy = false;
    }
  });
}

async function init() {
  applyStaticI18n();
  wireEvents();
  try {
    state.status = await apiJson("/api/status", { method: "GET" });
    renderStatus();
  } catch (err) {
    showBanner(err.message);
  }
}

init();
