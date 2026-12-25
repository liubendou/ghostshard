"use strict";

const state = {
  snapshot: null,
  selectedShardIndex: 0,
  proofSelected: new Set([0, 4]),
  busy: false,
};

const el = {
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
  renderInspector(snapshot);
  renderAuditFeed(snapshot);
}

function renderChat(snapshot) {
  clearChildren(el.chatLog);
  if (!snapshot.messages.length) {
    const empty = document.createElement("p");
    empty.className = "section-note";
    empty.textContent = "No messages dispatched yet. Enter text below to encrypt and scatter 9 uniform shards.";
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
    senderEl.textContent =
      (msg.sender === "alice" ? "Alice to Bob" : "Bob to Alice") +
      (msg.mode === "live" ? " (Live public net)" : " (Sandbox)");

    const rttEl = document.createElement("span");
    rttEl.textContent =
      "epoch=" +
      msg.epoch +
      " seq=" +
      msg.seq +
      " | " +
      msg.total_rtt_ms +
      " ms";

    head.appendChild(senderEl);
    head.appendChild(rttEl);

    const body = document.createElement("p");
    body.className = "chat-body";
    body.textContent = msg.text;

    const meta = document.createElement("div");
    meta.className = "chat-meta-line";
    const statusWord = msg.delivered ? "Delivered" : "Undelivered";
    const usedText = msg.used_shard_indices.length
      ? "used=[" + msg.used_shard_indices.join(",") + "]"
      : "used=[]";
    const pqText = msg.pq_ratchet ? " | ML-KEM-768 turn" : "";
    const poisonText =
      msg.rejected_poison_blobs > 0
        ? " | poison_rejected=" + msg.rejected_poison_blobs
        : "";
    meta.textContent =
      statusWord +
      " | stored=" +
      msg.stored_count +
      "/" +
      msg.total_n +
      " | " +
      usedText +
      pqText +
      poisonText;

    entry.appendChild(head);
    entry.appendChild(body);
    entry.appendChild(meta);

    if (msg.failure_reason) {
      const err = document.createElement("div");
      err.className = "chat-error";
      err.textContent = msg.failure_reason;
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
    ? "Live public net mode routes shards #0 to #3 to global BitTorrent Mainline DHT (BEP-44) and shards #4 to #8 to 4 independent NIP-01/78 blind relays. Simulated fault sliders are paused in Live mode."
    : "Sandbox carriers simulate heterogeneous public networks deterministically. Cutting an entire carrier still preserves 4 or 5 honest shards above the k=3 threshold.";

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
    name.textContent =
      (carrier.slot === "a" ? "Carrier A: " : "Carrier B: ") + carrier.label;

    const sub = document.createElement("span");
    sub.className = "carrier-sub";
    sub.textContent = "Shards " + carrier.shard_range;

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
    switchText.textContent = carrier.fault_profile.offline ? "Carrier offline" : "Cut offline";
    switchLabel.appendChild(offlineCb);
    switchLabel.appendChild(switchText);

    head.appendChild(titleGroup);
    head.appendChild(switchLabel);
    row.appendChild(head);

    const sliders = document.createElement("div");
    sliders.className = "slider-grid";

    const dropPct = Math.round(carrier.fault_profile.drop_rate * 100);
    const poisonPct = Math.round(carrier.fault_profile.poison_rate * 100);

    sliders.appendChild(
      buildSlider(carrier.slot, "drop_rate", "Drop rate", dropPct, isLive)
    );
    sliders.appendChild(
      buildSlider(carrier.slot, "poison_rate", "Active poison rate", poisonPct, isLive)
    );
    row.appendChild(sliders);

    const stats = document.createElement("div");
    stats.className = "carrier-stats";
    stats.textContent =
      "puts_ok=" +
      carrier.stats.puts_ok +
      "  puts_failed=" +
      carrier.stats.puts_failed +
      "  gets_honest=" +
      carrier.stats.gets_honest +
      "  poison_injected=" +
      carrier.stats.gets_poisoned;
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
      { text: h.healthy ? "Healthy" : "Blocked", cls: h.healthy ? "status-ok" : "status-bad" },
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
    const cols = [
      { text: item.name, cls: "" },
      { text: s.role, cls: "" },
      { text: "epoch " + s.tx_epoch + " / seq " + s.tx_next_seq, cls: "mono" },
      { text: "epoch " + s.rx_epoch + " / seq " + s.rx_next_expected_seq, cls: "mono" },
      { text: String(s.active_probe_slots) + " slots", cls: "mono" },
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

function renderPipelineAndShards(snapshot) {
  clearChildren(el.pipelineSvgWrap);
  clearChildren(el.shardMatrix);

  const trace = snapshot.latest_trace;
  if (!trace) {
    el.traceMeta.textContent = "Awaiting first dispatch";
    return;
  }

  el.traceMeta.textContent =
    "Trace #" +
    trace.trace_id +
    " | stored " +
    trace.stored_count +
    "/" +
    trace.total_n +
    " | mean entropy " +
    trace.mean_entropy.toFixed(3) +
    " bits/B | " +
    (trace.delivered ? "quorum reconstructed" : "delivery failed");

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
    idLabel.textContent = "#" + shard.shard_index + " " + shard.kind;
    const stateLabel = document.createElement("span");
    if (shard.used_in_quorum) {
      stateLabel.className = "status-ok";
      stateLabel.textContent = "Quorum";
    } else if (shard.dispatch_state === "stored") {
      stateLabel.textContent = "Stored";
    } else if (shard.dispatch_state === "timeout") {
      stateLabel.className = "status-warn";
      stateLabel.textContent = "Timeout";
    } else {
      stateLabel.className = "status-bad";
      stateLabel.textContent = "Failed";
    }
    top.appendChild(idLabel);
    top.appendChild(stateLabel);

    const coord = document.createElement("div");
    coord.className = "shard-tile-coord";
    coord.textContent = "coord " + shard.coordinate_label;

    const foot = document.createElement("div");
    foot.className = "shard-tile-foot";
    const carrierTag = document.createElement("span");
    carrierTag.textContent = shard.carrier_slot === "a" ? "BT DHT" : "Blind relay";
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
    "aria-label": "9-shard heterogeneous carrier routing graph",
  });

  // Left node: Sender
  svg.appendChild(
    svgEl("rect", {
      x: 16,
      y: 74,
      width: 122,
      height: 78,
      rx: 6,
      fill: "#ffffff",
      stroke: "#14191f",
      "stroke-width": 1.4,
    })
  );
  const sTitle = svgEl("text", {
    x: 77,
    y: 102,
    "text-anchor": "middle",
    fill: "#14191f",
    "font-size": 13,
    "font-weight": 600,
  });
  sTitle.textContent = trace.sender === "alice" ? "Alice (TX)" : "Bob (TX)";
  svg.appendChild(sTitle);
  const sSub = svgEl("text", {
    x: 77,
    y: 122,
    "text-anchor": "middle",
    fill: "#4a5562",
    "font-size": 12,
  });
  sSub.textContent = "epoch " + trace.epoch + ", seq " + trace.seq;
  svg.appendChild(sSub);
  const sSub2 = svgEl("text", {
    x: 77,
    y: 139,
    "text-anchor": "middle",
    fill: "#0c6b53",
    "font-size": 11,
  });
  sSub2.textContent = "9 x 846 B shards";
  svg.appendChild(sSub2);

  // Carrier grouping bands
  svg.appendChild(
    svgEl("rect", {
      x: 248,
      y: 10,
      width: 266,
      height: 94,
      rx: 6,
      fill: "#e6f3ef",
      stroke: "#0c6b53",
      "stroke-width": 1,
      opacity: 0.65,
    })
  );
  const lblA = svgEl("text", {
    x: 258,
    y: 26,
    fill: "#0c6b53",
    "font-size": 11,
    "font-weight": 600,
  });
  lblA.textContent = "Carrier A: BitTorrent Mainline DHT (#0 to #3)";
  svg.appendChild(lblA);

  svg.appendChild(
    svgEl("rect", {
      x: 248,
      y: 112,
      width: 266,
      height: 106,
      rx: 6,
      fill: "#e8effa",
      stroke: "#224c9b",
      "stroke-width": 1,
      opacity: 0.72,
    })
  );
  const lblB = svgEl("text", {
    x: 258,
    y: 128,
    fill: "#224c9b",
    "font-size": 11,
    "font-weight": 600,
  });
  lblB.textContent = "Carrier B: Rotating Blind Relays (#4 to #8)";
  svg.appendChild(lblB);

  // Right node: Receiver
  svg.appendChild(
    svgEl("rect", {
      x: 622,
      y: 74,
      width: 122,
      height: 78,
      rx: 6,
      fill: trace.delivered ? "#e6f3ef" : "#fcecea",
      stroke: trace.delivered ? "#0c6b53" : "#b93126",
      "stroke-width": 1.6,
    })
  );
  const rTitle = svgEl("text", {
    x: 683,
    y: 102,
    "text-anchor": "middle",
    fill: "#14191f",
    "font-size": 13,
    "font-weight": 600,
  });
  rTitle.textContent = trace.receiver === "alice" ? "Alice (RX)" : "Bob (RX)";
  svg.appendChild(rTitle);
  const rSub = svgEl("text", {
    x: 683,
    y: 122,
    "text-anchor": "middle",
    fill: trace.delivered ? "#0c6b53" : "#b93126",
    "font-size": 12,
    "font-weight": 600,
  });
  rSub.textContent = trace.delivered
    ? "Quorum " + trace.used_shard_indices.length + "/" + trace.threshold_k + " verified"
    : "Quorum not met";
  svg.appendChild(rSub);
  const rSub2 = svgEl("text", {
    x: 683,
    y: 139,
    "text-anchor": "middle",
    fill: "#4a5562",
    "font-size": 11,
  });
  rSub2.textContent =
    trace.rejected_poison_blobs > 0
      ? trace.rejected_poison_blobs + " poison rejected"
      : "AEAD + Shamir OK";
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

    // Sender -> Shard curve
    svg.appendChild(
      svgEl("path", {
        d: "M 138 113 C 195 113, 195 " + rowY + ", 262 " + rowY,
        fill: "none",
        stroke: leftStroke,
        "stroke-width": used ? 1.8 : 1,
        "stroke-dasharray": stored ? "none" : "4 3",
        opacity: stored ? 0.85 : 0.65,
      })
    );

    // Shard -> Receiver curve (highlighted when part of k=3 quorum!)
    if (used) {
      svg.appendChild(
        svgEl("path", {
          d: "M 500 " + rowY + " C 560 " + rowY + ", 560 113, 622 113",
          fill: "none",
          stroke: "#0c6b53",
          "stroke-width": 2.2,
        })
      );
    } else if (stored) {
      svg.appendChild(
        svgEl("path", {
          d: "M 500 " + rowY + " C 560 " + rowY + ", 560 113, 622 113",
          fill: "none",
          stroke: "#aeb7aa",
          "stroke-width": 0.9,
          "stroke-dasharray": "2 3",
          opacity: 0.7,
        })
      );
    }

    // Shard node pill
    svg.appendChild(
      svgEl("rect", {
        x: 262,
        y: rowY - 7,
        width: 238,
        height: 14,
        rx: 3,
        fill: used ? "#0c6b53" : stored ? "#ffffff" : "#fcecea",
        stroke: used ? "#0c6b53" : stored ? "#aeb7aa" : "#b93126",
        "stroke-width": 1,
      })
    );

    const shardTxt = svgEl("text", {
      x: 268,
      y: rowY + 3.5,
      fill: used ? "#ffffff" : stored ? "#14191f" : "#b93126",
      "font-size": 10.5,
      "font-family": "monospace",
    });
    shardTxt.textContent =
      "#" +
      shard.shard_index +
      " " +
      shard.coordinate_label +
      "  " +
      (used ? "QUORUM USED" : stored ? "STORED" : "OFFLINE/DROP");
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
  noneOpt.textContent = "None (intact wire blobs)";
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
    opt.textContent = "Tamper shard #" + i + " (flip 1 bit)";
    el.tamperSelect.appendChild(opt);
  }
  if (prevTamper !== "" && Number(prevTamper) < total) {
    el.tamperSelect.value = prevTamper;
  }
}

function renderInspector(snapshot) {
  clearChildren(el.inspectorFacts);
  const trace = snapshot.latest_trace;
  if (!trace || !trace.shards.length) {
    el.inspectorMeta.textContent = "No shard available yet";
    el.entropyFill.style.width = "0%";
    el.entropyValue.textContent = "0.000 / 8.000 bits/B";
    el.hexDump.textContent = "No shard selected.";
    return;
  }

  const shard = trace.shards[state.selectedShardIndex] || trace.shards[0];
  el.inspectorMeta.textContent =
    "Shard #" +
    shard.shard_index +
    " (" +
    shard.kind +
    ") on " +
    shard.substrate_id +
    " | " +
    shard.wire_bytes +
    " bytes";

  const facts = [
    ["One-time coordinate (BLAKE3)", shard.coordinate_hex],
    ["Ephemeral Ed25519 key prefix", shard.ephemeral_vk_prefix],
    ["Dispatch state", shard.dispatch_state + " (" + shard.latency_ms + " ms, replicas=" + shard.replicas_confirmed + ")"],
    ["Wire length invariance", shard.wire_bytes + " bytes (IND$-CPA uniform, zero magic prefix)"],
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

function renderAuditFeed(snapshot) {
  clearChildren(el.auditFeed);
  if (!snapshot.audit_events.length) {
    const empty = document.createElement("div");
    empty.className = "audit-row";
    empty.textContent = "No protocol events yet.";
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
    kind.textContent = ev.kind;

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
  el.quickSample.addEventListener("change", () => {
    if (el.quickSample.value) {
      el.msgInput.value = el.quickSample.value;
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
      // Alternate sender automatically for smooth natural back-and-forth PQ ratchet testing.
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
    el.btnHealth.textContent = "Probing live carriers...";
    try {
      const snap = await apiJson("/api/health", { method: "POST" });
      renderAll(snap);
    } catch (err) {
      showBanner(err.message);
    } finally {
      el.btnHealth.textContent = "Probe live carriers";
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
      el.faultPreset.value = "healthy";
      el.proofOutput.className = "proof-output";
      el.proofOutput.textContent =
        "Session reset. Send a message first, then select shards to verify threshold reconstruction.";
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
      const proof = await apiJson("/api/prove-threshold", {
        method: "POST",
        body: JSON.stringify(body),
      });

      clearChildren(el.proofOutput);
      el.proofOutput.className = "proof-output " + (proof.reconstructed ? "pass" : "fail");

      const verdictEl = document.createElement("div");
      verdictEl.textContent = proof.verdict;
      el.proofOutput.appendChild(verdictEl);

      const summaryEl = document.createElement("div");
      summaryEl.className = "proof-recovered";
      if (proof.reconstructed) {
        summaryEl.textContent =
          "Verified shards=[" +
          proof.verified_indices.join(",") +
          "] | BLAKE3=" +
          proof.recovered_digest_prefix +
          " | Plaintext: " +
          proof.recovered_text;
      } else {
        summaryEl.textContent =
          "Verified=" +
          proof.verified_count +
          "/" +
          proof.threshold_k +
          " | Rejected=[" +
          proof.rejected_indices.join(",") +
          "] | Recovered plaintext: [NONE, 0 BITS]";
      }
      el.proofOutput.appendChild(summaryEl);
    } catch (err) {
      showBanner(err.message);
    } finally {
      setBusy(false);
    }
  });
}

async function init() {
  wireEvents();
  try {
    const snap = await apiJson("/api/state", { method: "GET" });
    if (snap.messages.length && snap.messages[snap.messages.length - 1].sender === "bob") {
      el.senderAlice.checked = true;
    }
    renderAll(snap);
  } catch (err) {
    showBanner("Failed to load workbench state: " + err.message);
  }
}

init();
