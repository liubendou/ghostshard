"use strict";

const LANG_STORAGE_KEY = "ghostshard_workbench_lang";
const DICT = window.GHOSTSHARD_I18N || {};

function detectInitialLang() {
  try {
    const saved = window.localStorage.getItem(LANG_STORAGE_KEY);
    if (saved && DICT[saved]) return saved;
  } catch (_) {
    // Ignore storage access errors in restricted browsers.
  }
  return "zh-CN";
}

const state = {
  lang: detectInitialLang(),
  snapshot: null,
  lastProof: null,
  proofResetFlag: false,
  selectedShardIndex: 0,
  proofSelected: new Set([0, 4]),
  busy: false,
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
  statusBanner: document.getElementById("status-banner"),
  modeSandbox: document.getElementById("mode-sandbox"),
  modeLive: document.getElementById("mode-live"),
  btnHealth: document.getElementById("btn-health"),
  btnReset: document.getElementById("btn-reset"),
  chatLog: document.getElementById("chat-log"),
  sendForm: document.getElementById("send-form"),
  senderBob: document.getElementById("sender-bob"),
  senderAlice: document.getElementById("sender-alice"),
  quickSample: document.getElementById("quick-sample"),
  msgInput: document.getElementById("msg-input"),
  btnSend: document.getElementById("btn-send"),
  faultPreset: document.getElementById("fault-preset"),
  carrierModeNote: document.getElementById("carrier-mode-note"),
  carrierControls: document.getElementById("carrier-controls"),
  liveHealthBlock: document.getElementById("live-health-block"),
  healthTbody: document.getElementById("health-tbody"),
  ratchetTbody: document.getElementById("ratchet-tbody"),
  traceMeta: document.getElementById("trace-meta"),
  pipelineSvgWrap: document.getElementById("pipeline-svg-wrap"),
  shardMatrix: document.getElementById("shard-matrix"),
  proofSelector: document.getElementById("proof-selector"),
  tamperSelect: document.getElementById("tamper-select"),
  btnProve: document.getElementById("btn-prove"),
  proofOutput: document.getElementById("proof-output"),
  inspectorMeta: document.getElementById("inspector-meta"),
  inspectorFacts: document.getElementById("inspector-facts"),
  entropyFill: document.getElementById("entropy-fill"),
  entropyValue: document.getElementById("entropy-value"),
  hexDump: document.getElementById("hex-dump"),
  auditFeed: document.getElementById("audit-feed"),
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

function setBusy(flag) {
  state.busy = flag;
  el.btnSend.disabled = flag;
  el.btnHealth.disabled = flag;
  el.btnReset.disabled = flag;
  el.btnProve.disabled = flag;
}

function applyStaticTranslations() {
  document.documentElement.lang = t("htmlLang");
  document.title = t("pageTitle");
  el.langSelect.value = state.lang;

  for (const node of document.querySelectorAll("[data-i18n]")) {
    const key = node.getAttribute("data-i18n");
    if (key) {
      node.textContent = t(key);
    }
  }
  for (const node of document.querySelectorAll("[data-i18n-placeholder]")) {
    const key = node.getAttribute("data-i18n-placeholder");
    if (key) {
      node.setAttribute("placeholder", t(key));
    }
  }
}

async function apiJson(path, options) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  const rawText = await res.text();
  let data = null;
  if (rawText) {
    try {
      data = JSON.parse(rawText);
    } catch (_) {
      data = null;
    }
  }
  if (!res.ok) {
    const msg =
      (data && data.error) ||
      (rawText && rawText.slice(0, 180)) ||
      "Request failed (" + res.status + ")";
    throw new Error(msg);
  }
  return data;
}

function formatHexGrid(hexStr) {
  const bytes = [];
  for (let i = 0; i < hexStr.length; i += 2) {
    bytes.push(hexStr.slice(i, i + 2));
  }
  const lines = [];
  for (let offset = 0; offset < bytes.length; offset += 16) {
    const addr = offset.toString(16).padStart(4, "0");
    const chunk = bytes.slice(offset, offset + 16);
    const left = chunk.slice(0, 8).join(" ");
    const right = chunk.slice(8, 16).join(" ");
    lines.push(addr + "  " + left.padEnd(23, " ") + "  " + right);
  }
  return lines.join("\n");
}

function localizeFailureReason(reason) {
  if (!reason) return "";
  if (reason.includes("Dispatch quorum not met")) return t("failQuorumNotMet");
  if (reason.includes("Stored quorum shards were dropped")) return t("failReadback");
  return reason;
}

function renderAll(snapshot) {
  state.snapshot = snapshot;
  el.modeSandbox.checked = snapshot.mode === "sandbox";
  el.modeLive.checked = snapshot.mode === "live";

  renderChat(snapshot);
  renderCarriers(snapshot);
  renderLiveHealth(snapshot);
  renderRatchetLedger(snapshot);
  renderPipelineAndShards(snapshot);
  renderProofSelector(snapshot);
  renderProofOutput();
  renderInspector(snapshot);
  renderAuditFeed(snapshot);
}

function renderChat(snapshot) {
  clearChildren(el.chatLog);
  if (!snapshot.messages.length) {
    const empty = document.createElement("p");
    empty.className = "section-note";
    empty.textContent = t("chatEmpty");
    el.chatLog.appendChild(empty);
    return;
  }

  for (const msg of snapshot.messages) {
    const entry = document.createElement("article");
    entry.className =
      "chat-entry " +
      (msg.sender === "alice" ? "from-alice" : "from-bob") +
      (msg.delivered ? "" : " failed");

    const head = document.createElement("div");
    head.className = "chat-entry-head";

    const senderEl = document.createElement("span");
    senderEl.className = "chat-sender";
    const dirLabel =
      msg.sender === "alice" ? t("senderAliceToBob") : t("senderBobToAlice");
    const modeLabel =
      msg.mode === "live" ? t("chatModeLive") : t("chatModeSandbox");
    senderEl.textContent = dirLabel + " (" + modeLabel + ")";

    const rttEl = document.createElement("span");
    rttEl.textContent = t("chatEpochSeq", {
      epoch: msg.epoch,
      seq: msg.seq,
      rtt: msg.total_rtt_ms,
    });

    head.appendChild(senderEl);
    head.appendChild(rttEl);

    const body = document.createElement("p");
    body.className = "chat-body";
    body.textContent = msg.text;

    const meta = document.createElement("div");
    meta.className = "chat-meta-line";
    const parts = [
      msg.delivered ? t("chatDelivered") : t("chatUndelivered"),
      t("chatStored") + "=" + msg.stored_count + "/" + msg.total_n,
      t("chatUsed") + "=[" + msg.used_shard_indices.join(",") + "]",
    ];
    if (msg.pq_ratchet) parts.push(t("chatPqTurn"));
    if (msg.rejected_poison_blobs > 0) {
      parts.push(t("chatPoisonRejected") + "=" + msg.rejected_poison_blobs);
    }
    meta.textContent = parts.join(" | ");

    entry.appendChild(head);
    entry.appendChild(body);
    entry.appendChild(meta);

    if (msg.failure_reason) {
      const err = document.createElement("div");
      err.className = "chat-error";
      err.textContent = localizeFailureReason(msg.failure_reason);
      entry.appendChild(err);
    }

    el.chatLog.appendChild(entry);
  }
  el.chatLog.scrollTop = el.chatLog.scrollHeight;
}

function renderCarriers(snapshot) {
  const isLive = snapshot.mode === "live";
  el.faultPreset.disabled = isLive;
  el.carrierModeNote.textContent = isLive
    ? t("carrierNoteLive")
    : t("carrierNoteSandbox");

  clearChildren(el.carrierControls);

  for (const carrier of snapshot.carriers) {
    const row = document.createElement("div");
    row.className = "carrier-row";

    const head = document.createElement("div");
    head.className = "carrier-row-head";

    const titleGroup = document.createElement("div");
    titleGroup.className = "carrier-title-group";

    const name = document.createElement("span");
    name.className = "carrier-name " + (carrier.slot === "a" ? "slot-a" : "slot-b");
    name.textContent = carrier.slot === "a" ? t("carrierALabel") : t("carrierBLabel");

    const sub = document.createElement("span");
    sub.className = "carrier-sub";
    sub.textContent = carrier.slot === "a" ? t("carrierARange") : t("carrierBRange");

    titleGroup.appendChild(name);
    titleGroup.appendChild(sub);

    const switchLabel = document.createElement("label");
    switchLabel.className = "switch-label";
    const offlineCb = document.createElement("input");
    offlineCb.type = "checkbox";
    offlineCb.checked = carrier.fault_profile.offline;
    offlineCb.disabled = isLive;
    offlineCb.dataset.carrier = carrier.slot;
    offlineCb.dataset.field = "offline";
    const switchText = document.createElement("span");
    switchText.textContent = carrier.fault_profile.offline ? t("isOffline") : t("cutOffline");
    switchLabel.appendChild(offlineCb);
    switchLabel.appendChild(switchText);

    head.appendChild(titleGroup);
    head.appendChild(switchLabel);
    row.appendChild(head);

    const sliders = document.createElement("div");
    sliders.className = "slider-grid";

    const dropPct = Math.round(carrier.fault_profile.drop_rate * 100);
    const poisonPct = Math.round(carrier.fault_profile.poison_rate * 100);

    sliders.appendChild(buildSlider(carrier.slot, "drop_rate", t("dropRate"), dropPct, isLive));
    sliders.appendChild(buildSlider(carrier.slot, "poison_rate", t("poisonRate"), poisonPct, isLive));
    row.appendChild(sliders);

    const stats = document.createElement("div");
    stats.className = "carrier-stats";
    stats.textContent = t("carrierStats", {
      putsOk: carrier.stats.puts_ok,
      putsFailed: carrier.stats.puts_failed,
      getsHonest: carrier.stats.gets_honest,
      poisoned: carrier.stats.gets_poisoned,
    });
    row.appendChild(stats);

    const commitCarrierFaults = async () => {
      if (state.busy) return;
      setBusy(true);
      const dropInput = row.querySelector('input[data-field="drop_rate"]');
      const poisonInput = row.querySelector('input[data-field="poison_rate"]');
      const payload = {
        carrier: carrier.slot,
        offline: offlineCb.checked,
        drop_rate: Number(dropInput.value) / 100,
        poison_rate: Number(poisonInput.value) / 100,
        extra_latency_ms: carrier.fault_profile.extra_latency_ms,
      };
      try {
        showBanner("");
        const updated = await apiJson("/api/faults", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        renderAll(updated);
      } catch (err) {
        showBanner(err.message);
      } finally {
        setBusy(false);
      }
    };

    offlineCb.addEventListener("change", commitCarrierFaults);
    for (const rangeInput of row.querySelectorAll('input[type="range"]')) {
      rangeInput.addEventListener("input", () => {
        const valSpan = rangeInput.parentElement.querySelector(".slider-val");
        if (valSpan) {
          valSpan.textContent = rangeInput.value + "%";
        }
      });
      rangeInput.addEventListener("change", commitCarrierFaults);
    }

    el.carrierControls.appendChild(row);
  }
}

function buildSlider(slot, field, labelText, pctValue, disabled) {
  const wrap = document.createElement("label");
  wrap.className = "slider-control";

  const top = document.createElement("span");
  top.className = "slider-label-row";
  const lbl = document.createElement("span");
  lbl.textContent = labelText;
  const val = document.createElement("span");
  val.className = "slider-val";
  val.textContent = pctValue + "%";
  top.appendChild(lbl);
  top.appendChild(val);

  const input = document.createElement("input");
  input.type = "range";
  input.min = "0";
  input.max = "100";
  input.step = "5";
  input.value = String(pctValue);
  input.disabled = disabled;
  input.dataset.carrier = slot;
  input.dataset.field = field;

  wrap.appendChild(top);
  wrap.appendChild(input);
  return wrap;
}

function renderLiveHealth(snapshot) {
  if (!snapshot.live_health || !snapshot.live_health.length) {
    el.liveHealthBlock.hidden = true;
    return;
  }
  el.liveHealthBlock.hidden = false;
  clearChildren(el.healthTbody);

  for (const h of snapshot.live_health) {
    const tr = document.createElement("tr");
    const cells = [
      { text: h.carrier, cls: "mono" },
      { text: h.endpoint, cls: "mono" },
      { text: h.healthy ? t("healthOk") : t("healthBad"), cls: h.healthy ? "status-ok" : "status-bad" },
      { text: h.latency_ms + " ms", cls: "mono" },
      { text: h.detail, cls: "" },
    ];
    for (const c of cells) {
      const td = document.createElement("td");
      if (c.cls) td.className = c.cls;
      td.textContent = c.text;
      tr.appendChild(td);
    }
    el.healthTbody.appendChild(tr);
  }
}

function renderRatchetLedger(snapshot) {
  clearChildren(el.ratchetTbody);
  const rows = [
    { name: "Alice", summary: snapshot.alice },
    { name: "Bob", summary: snapshot.bob },
  ];
  for (const item of rows) {
    const tr = document.createElement("tr");
    const s = item.summary;
    const roleLabel =
      s.role === "Initiator" ? t("roleInitiator") : t("roleResponder");
    const cols = [
      { text: item.name, cls: "" },
      { text: roleLabel, cls: "" },
      { text: t("epochSeqFmt", { epoch: s.tx_epoch, seq: s.tx_next_seq }), cls: "mono" },
      { text: t("epochSeqFmt", { epoch: s.rx_epoch, seq: s.rx_next_expected_seq }), cls: "mono" },
      { text: t("probeSlotsFmt", { count: s.active_probe_slots }), cls: "mono" },
    ];
    for (const col of cols) {
      const td = document.createElement("td");
      if (col.cls) td.className = col.cls;
      td.textContent = col.text;
      tr.appendChild(td);
    }
    el.ratchetTbody.appendChild(tr);
  }
}

function svgEl(tag, attrs) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) {
    node.setAttribute(k, String(v));
  }
  return node;
}

function localizeShardKind(kind) {
  return kind === "Data" ? t("shardData") : t("shardParity");
}

function localizeDispatchState(ds) {
  if (ds === "stored") return t("tileStored");
  if (ds === "timeout") return t("tileTimeout");
  return t("tileFailed");
}

function renderPipelineAndShards(snapshot) {
  clearChildren(el.pipelineSvgWrap);
  clearChildren(el.shardMatrix);

  const trace = snapshot.latest_trace;
  if (!trace) {
    el.traceMeta.textContent = t("traceAwaiting");
    return;
  }

  el.traceMeta.textContent = t("traceMetaFmt", {
    id: trace.trace_id,
    stored: trace.stored_count,
    total: trace.total_n,
    entropy: trace.mean_entropy.toFixed(3),
    status: trace.delivered ? t("traceReconstructed") : t("traceFailed"),
  });

  renderPipelineSvg(trace);

  if (state.selectedShardIndex >= trace.shards.length) {
    state.selectedShardIndex = 0;
  }

  for (const shard of trace.shards) {
    const btn = document.createElement("button");
    btn.type = "button";
    const classes = [
      "shard-tile",
      shard.carrier_slot === "a" ? "carrier-a" : "carrier-b",
      "state-" + shard.dispatch_state,
    ];
    if (shard.used_in_quorum) classes.push("used-quorum");
    if (shard.shard_index === state.selectedShardIndex) classes.push("selected");
    btn.className = classes.join(" ");

    const top = document.createElement("div");
    top.className = "shard-tile-top";
    const idLabel = document.createElement("span");
    idLabel.textContent = "#" + shard.shard_index + " " + localizeShardKind(shard.kind);
    const stateLabel = document.createElement("span");
    if (shard.used_in_quorum) {
      stateLabel.className = "status-ok";
      stateLabel.textContent = t("tileQuorum");
    } else if (shard.dispatch_state === "stored") {
      stateLabel.textContent = t("tileStored");
    } else if (shard.dispatch_state === "timeout") {
      stateLabel.className = "status-warn";
      stateLabel.textContent = t("tileTimeout");
    } else {
      stateLabel.className = "status-bad";
      stateLabel.textContent = t("tileFailed");
    }
    top.appendChild(idLabel);
    top.appendChild(stateLabel);

    const coord = document.createElement("div");
    coord.className = "shard-tile-coord";
    coord.textContent = t("tileCoord") + " " + shard.coordinate_label;

    const foot = document.createElement("div");
    foot.className = "shard-tile-foot";
    const carrierTag = document.createElement("span");
    carrierTag.textContent = shard.carrier_slot === "a" ? t("tileCarrierA") : t("tileCarrierB");
    const ent = document.createElement("span");
    ent.textContent = shard.shannon_entropy.toFixed(2) + " b/B";
    foot.appendChild(carrierTag);
    foot.appendChild(ent);

    btn.appendChild(top);
    btn.appendChild(coord);
    btn.appendChild(foot);

    btn.addEventListener("click", () => {
      state.selectedShardIndex = shard.shard_index;
      renderPipelineAndShards(state.snapshot);
      renderInspector(state.snapshot);
    });

    el.shardMatrix.appendChild(btn);
  }
}

function renderPipelineSvg(trace) {
  const svg = svgEl("svg", {
    viewBox: "0 0 760 226",
    role: "img",
    "aria-label": t("pipelineTitle"),
  });

  // Left node: Sender
  svg.appendChild(
    svgEl("rect", {
      x: 16,
      y: 74,
      width: 128,
      height: 78,
      rx: 6,
      fill: "#ffffff",
      stroke: "#14191f",
      "stroke-width": 1.4,
    })
  );
  const senderName = trace.sender === "alice" ? "Alice" : "Bob";
  const sTitle = svgEl("text", {
    x: 80,
    y: 102,
    "text-anchor": "middle",
    fill: "#14191f",
    "font-size": 12.5,
    "font-weight": 600,
  });
  sTitle.textContent = t("svgTx", { peer: senderName });
  svg.appendChild(sTitle);

  const sSub = svgEl("text", {
    x: 80,
    y: 121,
    "text-anchor": "middle",
    fill: "#4a5562",
    "font-size": 11.5,
  });
  sSub.textContent = t("svgEpochSeq", { epoch: trace.epoch, seq: trace.seq });
  svg.appendChild(sSub);

  const sSub2 = svgEl("text", {
    x: 80,
    y: 139,
    "text-anchor": "middle",
    fill: "#0c6b53",
    "font-size": 11,
  });
  sSub2.textContent = t("svgShardsCount");
  svg.appendChild(sSub2);

  // Carrier grouping bands
  svg.appendChild(
    svgEl("rect", {
      x: 244,
      y: 10,
      width: 274,
      height: 94,
      rx: 6,
      fill: "#e6f3ef",
      stroke: "#0c6b53",
      "stroke-width": 1,
      opacity: 0.65,
    })
  );
  const lblA = svgEl("text", {
    x: 254,
    y: 26,
    fill: "#0c6b53",
    "font-size": 11,
    "font-weight": 600,
  });
  lblA.textContent = t("svgBandA");
  svg.appendChild(lblA);

  svg.appendChild(
    svgEl("rect", {
      x: 244,
      y: 112,
      width: 274,
      height: 106,
      rx: 6,
      fill: "#e8effa",
      stroke: "#224c9b",
      "stroke-width": 1,
      opacity: 0.72,
    })
  );
  const lblB = svgEl("text", {
    x: 254,
    y: 128,
    fill: "#224c9b",
    "font-size": 11,
    "font-weight": 600,
  });
  lblB.textContent = t("svgBandB");
  svg.appendChild(lblB);

  // Right node: Receiver
  svg.appendChild(
    svgEl("rect", {
      x: 616,
      y: 74,
      width: 128,
      height: 78,
      rx: 6,
      fill: trace.delivered ? "#e6f3ef" : "#fcecea",
      stroke: trace.delivered ? "#0c6b53" : "#b93126",
      "stroke-width": 1.6,
    })
  );
  const recvName = trace.receiver === "alice" ? "Alice" : "Bob";
  const rTitle = svgEl("text", {
    x: 680,
    y: 102,
    "text-anchor": "middle",
    fill: "#14191f",
    "font-size": 12.5,
    "font-weight": 600,
  });
  rTitle.textContent = t("svgRx", { peer: recvName });
  svg.appendChild(rTitle);

  const rSub = svgEl("text", {
    x: 680,
    y: 121,
    "text-anchor": "middle",
    fill: trace.delivered ? "#0c6b53" : "#b93126",
    "font-size": 11.5,
    "font-weight": 600,
  });
  rSub.textContent = trace.delivered
    ? t("svgQuorumOk", { used: trace.used_shard_indices.length, k: trace.threshold_k })
    : t("svgQuorumFail", { k: trace.threshold_k });
  svg.appendChild(rSub);

  const rSub2 = svgEl("text", {
    x: 680,
    y: 139,
    "text-anchor": "middle",
    fill: "#4a5562",
    "font-size": 11,
  });
  rSub2.textContent =
    trace.rejected_poison_blobs > 0
      ? t("svgPoisonRejected", { count: trace.rejected_poison_blobs })
      : t("svgCryptoOk");
  svg.appendChild(rSub2);

  // Draw 9 shard nodes & connecting curves
  let rowIndexA = 0;
  let rowIndexB = 0;
  for (const shard of trace.shards) {
    const isA = shard.carrier_slot === "a";
    const rowY = isA ? 40 + rowIndexA++ * 18 : 140 + rowIndexB++ * 16;

    const stored = shard.dispatch_state === "stored";
    const used = shard.used_in_quorum;
    const leftStroke = stored ? (isA ? "#0c6b53" : "#224c9b") : "#b93126";

    svg.appendChild(
      svgEl("path", {
        d: "M 144 113 C 196 113, 196 " + rowY + ", 258 " + rowY,
        fill: "none",
        stroke: leftStroke,
        "stroke-width": used ? 1.8 : 1,
        "stroke-dasharray": stored ? "none" : "4 3",
        opacity: stored ? 0.85 : 0.65,
      })
    );

    if (used) {
      svg.appendChild(
        svgEl("path", {
          d: "M 504 " + rowY + " C 560 " + rowY + ", 560 113, 616 113",
          fill: "none",
          stroke: "#0c6b53",
          "stroke-width": 2.2,
        })
      );
    } else if (stored) {
      svg.appendChild(
        svgEl("path", {
          d: "M 504 " + rowY + " C 560 " + rowY + ", 560 113, 616 113",
          fill: "none",
          stroke: "#aeb7aa",
          "stroke-width": 0.9,
          "stroke-dasharray": "2 3",
          opacity: 0.7,
        })
      );
    }

    svg.appendChild(
      svgEl("rect", {
        x: 258,
        y: rowY - 7,
        width: 246,
        height: 14,
        rx: 3,
        fill: used ? "#0c6b53" : stored ? "#ffffff" : "#fcecea",
        stroke: used ? "#0c6b53" : stored ? "#aeb7aa" : "#b93126",
        "stroke-width": 1,
      })
    );

    const shardTxt = svgEl("text", {
      x: 264,
      y: rowY + 3.5,
      fill: used ? "#ffffff" : stored ? "#14191f" : "#b93126",
      "font-size": 10.5,
      "font-family": "monospace",
    });
    const tag = used
      ? t("svgTagQuorum")
      : stored
        ? t("svgTagStored")
        : t("svgTagFailed");
    shardTxt.textContent = "#" + shard.shard_index + " " + shard.coordinate_label + "  " + tag;
    svg.appendChild(shardTxt);
  }

  el.pipelineSvgWrap.appendChild(svg);
}

function renderProofSelector(snapshot) {
  const prevTamper = el.tamperSelect.value;
  clearChildren(el.proofSelector);
  clearChildren(el.tamperSelect);

  const noneOpt = document.createElement("option");
  noneOpt.value = "";
  noneOpt.textContent = t("tamperNone");
  el.tamperSelect.appendChild(noneOpt);

  const trace = snapshot.latest_trace;
  const total = trace ? trace.shards.length : snapshot.total_n;

  for (let i = 0; i < total; i += 1) {
    const label = document.createElement("label");
    label.className = "proof-check" + (state.proofSelected.has(i) ? " checked" : "");

    const cb = document.createElement("input");
    cb.type = "checkbox";
    cb.checked = state.proofSelected.has(i);
    cb.value = String(i);
    cb.addEventListener("change", () => {
      if (cb.checked) {
        state.proofSelected.add(i);
        label.classList.add("checked");
      } else {
        state.proofSelected.delete(i);
        label.classList.remove("checked");
      }
    });

    const caption = document.createElement("span");
    caption.textContent = "#" + i;

    label.appendChild(cb);
    label.appendChild(caption);
    el.proofSelector.appendChild(label);

    const opt = document.createElement("option");
    opt.value = String(i);
    opt.textContent = t("tamperShardFmt", { idx: i });
    el.tamperSelect.appendChild(opt);
  }
  if (prevTamper !== "" && Number(prevTamper) < total) {
    el.tamperSelect.value = prevTamper;
  }
}

function renderProofOutput() {
  const proof = state.lastProof;
  clearChildren(el.proofOutput);
  if (!proof) {
    el.proofOutput.className = "proof-output";
    el.proofOutput.textContent = state.proofResetFlag
      ? t("proofResetHint")
      : t("proofPlaceholder");
    return;
  }

  el.proofOutput.className = "proof-output " + (proof.reconstructed ? "pass" : "fail");

  const rejectedStr = "[" + proof.rejected_indices.join(",") + "]";
  const verifiedStr = "[" + proof.verified_indices.join(",") + "]";
  let verdictText;
  if (proof.reconstructed) {
    verdictText = proof.rejected_indices.length
      ? t("proofVerdictOkWithTamper", {
          rejected: rejectedStr,
          verified: proof.verified_count,
          k: proof.threshold_k,
        })
      : t("proofVerdictOkClean", {
          verified: proof.verified_count,
          k: proof.threshold_k,
        });
  } else if (proof.rejected_indices.length) {
    verdictText = t("proofVerdictFailTamper", {
      rejected: rejectedStr,
      verified: proof.verified_count,
      k: proof.threshold_k,
    });
  } else {
    verdictText = t("proofVerdictFailShort", {
      verified: proof.verified_count,
      k: proof.threshold_k,
    });
  }

  const verdictEl = document.createElement("div");
  verdictEl.textContent = verdictText;
  el.proofOutput.appendChild(verdictEl);

  const summaryEl = document.createElement("div");
  summaryEl.className = "proof-recovered";
  if (proof.reconstructed) {
    summaryEl.textContent = t("proofRecoveredFmt", {
      verified: verifiedStr,
      digest: proof.recovered_digest_prefix,
      text: proof.recovered_text,
    });
  } else {
    summaryEl.textContent = t("proofBlockedFmt", {
      verified: proof.verified_count,
      k: proof.threshold_k,
      rejected: rejectedStr,
    });
  }
  el.proofOutput.appendChild(summaryEl);
}

function renderInspector(snapshot) {
  clearChildren(el.inspectorFacts);
  const trace = snapshot.latest_trace;
  if (!trace || !trace.shards.length) {
    el.inspectorMeta.textContent = t("inspectorEmptyMeta");
    el.entropyFill.style.width = "0%";
    el.entropyValue.textContent = "0.000 / 8.000 bits/B";
    el.hexDump.textContent = t("inspectorNoShard");
    return;
  }

  const shard = trace.shards[state.selectedShardIndex] || trace.shards[0];
  el.inspectorMeta.textContent = t("inspectorMetaFmt", {
    idx: shard.shard_index,
    kind: localizeShardKind(shard.kind),
    carrier: shard.substrate_id,
    bytes: shard.wire_bytes,
  });

  const facts = [
    [t("factCoord"), shard.coordinate_hex],
    [t("factEd25519"), shard.ephemeral_vk_prefix],
    [
      t("factState"),
      t("factStateFmt", {
        state: localizeDispatchState(shard.dispatch_state),
        ms: shard.latency_ms,
        replicas: shard.replicas_confirmed,
      }),
    ],
    [t("factLength"), t("factLengthFmt", { bytes: shard.wire_bytes })],
  ];

  for (const [k, v] of facts) {
    const item = document.createElement("div");
    item.className = "fact-item";
    const keyEl = document.createElement("span");
    keyEl.className = "fact-key";
    keyEl.textContent = k;
    const valEl = document.createElement("span");
    valEl.className = "fact-val";
    valEl.title = v;
    valEl.textContent = v;
    item.appendChild(keyEl);
    item.appendChild(valEl);
    el.inspectorFacts.appendChild(item);
  }

  const pct = Math.min(100, Math.max(0, (shard.shannon_entropy / 8.0) * 100));
  el.entropyFill.style.width = pct.toFixed(1) + "%";
  el.entropyValue.textContent = shard.shannon_entropy.toFixed(3) + " / 8.000 bits/B";
  el.hexDump.textContent = formatHexGrid(shard.blob_hex);
}

function localizeEventKind(kind) {
  const map = {
    ShardsSealed: "evShardsSealed",
    ShardVerified: "evShardVerified",
    ShardRejected: "evShardRejected",
    Reconstructed: "evReconstructed",
    RatchetAdvanced: "evRatchetAdvanced",
  };
  return map[kind] ? t(map[kind]) : kind;
}

function renderAuditFeed(snapshot) {
  clearChildren(el.auditFeed);
  if (!snapshot.audit_events.length) {
    const empty = document.createElement("div");
    empty.className = "audit-row";
    empty.textContent = t("auditEmpty");
    el.auditFeed.appendChild(empty);
    return;
  }

  for (const ev of snapshot.audit_events) {
    const row = document.createElement("div");
    row.className = "audit-row";

    const peer = document.createElement("span");
    peer.textContent = ev.peer === "alice" ? "Alice" : "Bob";

    const kind = document.createElement("span");
    if (ev.kind === "ShardRejected") {
      kind.className = "audit-kind-bad";
    } else if (ev.kind === "RatchetAdvanced") {
      kind.className = "audit-kind-pq";
    } else {
      kind.className = "audit-kind-ok";
    }
    kind.textContent = localizeEventKind(ev.kind);

    const detail = document.createElement("span");
    detail.className = "audit-detail";
    detail.textContent = ev.detail;

    row.appendChild(peer);
    row.appendChild(kind);
    row.appendChild(detail);
    el.auditFeed.appendChild(row);
  }
}

async function applyFaultPreset(presetKey) {
  const presets = {
    healthy: [
      { carrier: "a", offline: false, drop_rate: 0, poison_rate: 0, extra_latency_ms: 0 },
      { carrier: "b", offline: false, drop_rate: 0, poison_rate: 0, extra_latency_ms: 0 },
    ],
    "kill-a": [
      { carrier: "a", offline: true, drop_rate: 0, poison_rate: 0, extra_latency_ms: 0 },
      { carrier: "b", offline: false, drop_rate: 0, poison_rate: 0, extra_latency_ms: 0 },
    ],
    "kill-b": [
      { carrier: "a", offline: false, drop_rate: 0, poison_rate: 0, extra_latency_ms: 0 },
      { carrier: "b", offline: true, drop_rate: 0, poison_rate: 0, extra_latency_ms: 0 },
    ],
    "chaos-a": [
      { carrier: "a", offline: true, drop_rate: 0, poison_rate: 0, extra_latency_ms: 0 },
      { carrier: "b", offline: false, drop_rate: 0, poison_rate: 0.6, extra_latency_ms: 0 },
    ],
    "double-blackout": [
      { carrier: "a", offline: true, drop_rate: 0, poison_rate: 0, extra_latency_ms: 0 },
      { carrier: "b", offline: true, drop_rate: 0, poison_rate: 0, extra_latency_ms: 0 },
    ],
  };

  const steps = presets[presetKey];
  if (!steps || state.busy) return;
  setBusy(true);
  try {
    showBanner("");
    let snap = null;
    for (const payload of steps) {
      snap = await apiJson("/api/faults", {
        method: "POST",
        body: JSON.stringify(payload),
      });
    }
    if (snap) renderAll(snap);
  } catch (err) {
    showBanner(err.message);
  } finally {
    setBusy(false);
  }
}

function wireEvents() {
  el.langSelect.addEventListener("change", () => {
    const nextLang = el.langSelect.value;
    if (!DICT[nextLang]) return;
    state.lang = nextLang;
    try {
      window.localStorage.setItem(LANG_STORAGE_KEY, nextLang);
    } catch (_) {
      // Ignore storage write errors.
    }
    applyStaticTranslations();
    if (state.snapshot) {
      renderAll(state.snapshot);
    } else {
      renderProofOutput();
    }
  });

  el.quickSample.addEventListener("change", () => {
    const key = el.quickSample.value;
    if (key) {
      el.msgInput.value = t(key + "Value");
      el.quickSample.value = "";
      el.msgInput.focus();
    }
  });

  el.sendForm.addEventListener("submit", async (evt) => {
    evt.preventDefault();
    const text = el.msgInput.value;
    if (!text.trim() || state.busy) return;
    const sender = el.senderAlice.checked ? "alice" : "bob";
    setBusy(true);
    showBanner("");
    try {
      const snap = await apiJson("/api/send", {
        method: "POST",
        body: JSON.stringify({ sender, text }),
      });
      el.msgInput.value = "";
      state.lastProof = null;
      state.proofResetFlag = false;
      if (sender === "bob") {
        el.senderAlice.checked = true;
      } else {
        el.senderBob.checked = true;
      }
      renderAll(snap);
    } catch (err) {
      showBanner(err.message);
    } finally {
      setBusy(false);
    }
  });

  for (const modeInput of [el.modeSandbox, el.modeLive]) {
    modeInput.addEventListener("change", async () => {
      if (!modeInput.checked || state.busy) return;
      setBusy(true);
      showBanner("");
      try {
        const snap = await apiJson("/api/mode", {
          method: "POST",
          body: JSON.stringify({ mode: modeInput.value }),
        });
        renderAll(snap);
      } catch (err) {
        showBanner(err.message);
      } finally {
        setBusy(false);
      }
    });
  }

  el.faultPreset.addEventListener("change", () => {
    applyFaultPreset(el.faultPreset.value);
  });

  el.btnHealth.addEventListener("click", async () => {
    if (state.busy) return;
    setBusy(true);
    showBanner("");
    el.btnHealth.textContent = t("btnHealthBusy");
    try {
      const snap = await apiJson("/api/health", { method: "POST" });
      renderAll(snap);
    } catch (err) {
      showBanner(err.message);
    } finally {
      el.btnHealth.textContent = t("btnHealth");
      setBusy(false);
    }
  });

  el.btnReset.addEventListener("click", async () => {
    if (state.busy) return;
    setBusy(true);
    showBanner("");
    try {
      const snap = await apiJson("/api/reset", { method: "POST" });
      state.selectedShardIndex = 0;
      state.lastProof = null;
      state.proofResetFlag = true;
      el.faultPreset.value = "healthy";
      renderAll(snap);
    } catch (err) {
      showBanner(err.message);
    } finally {
      setBusy(false);
    }
  });

  el.btnProve.addEventListener("click", async () => {
    if (state.busy) return;
    setBusy(true);
    showBanner("");
    try {
      const indices = Array.from(state.proofSelected.values()).sort((a, b) => a - b);
      const tamperVal = el.tamperSelect.value;
      const body = {
        shard_indices: indices,
        tamper_shard_index: tamperVal === "" ? null : Number(tamperVal),
      };
      state.lastProof = await apiJson("/api/prove-threshold", {
        method: "POST",
        body: JSON.stringify(body),
      });
      state.proofResetFlag = false;
      renderProofOutput();
    } catch (err) {
      showBanner(err.message);
    } finally {
      setBusy(false);
    }
  });
}

async function init() {
  applyStaticTranslations();
  wireEvents();
  try {
    const snap = await apiJson("/api/state", { method: "GET" });
    if (snap.messages.length && snap.messages[snap.messages.length - 1].sender === "bob") {
      el.senderAlice.checked = true;
    }
    renderAll(snap);
  } catch (err) {
    showBanner(t("loadErrPrefix") + err.message);
  }
}

init();
