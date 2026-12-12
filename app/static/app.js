"use strict";

const $ = (sel) => document.querySelector(sel);
const state = {
  catalog: [],
  selection: [],
  modules: new Map(),
  busy: false,
};

function hex(n) {
  if (n === null || n === undefined) return "—";
  const v = typeof n === "string" ? BigInt(n) : BigInt(n);
  return "0x" + v.toString(16);
}

function num(text) {
  const t = String(text).trim();
  if (!t) throw new Error("空值");
  return BigInt(t).toString();
}

function hostPayload() {
  return {
    host: {
      code: [num($("#code-start").value), num($("#code-end").value)],
      data: [num($("#data-start").value), num($("#data-end").value)],
      symbols: $("#host-symbols")
        .value.split("\n")
        .map((l) => l.trim())
        .filter((l) => l && !l.startsWith("#")),
    },
  };
}

function setStatus(text, cls) {
  const el = $("#status");
  el.textContent = text;
  el.className = "status" + (cls ? " " + cls : "");
}

async function api(path, opts) {
  const res = await fetch(path, opts);
  const ct = res.headers.get("content-type") || "";
  if (ct.includes("application/json")) {
    const body = await res.json();
    return { ok: res.ok, status: res.status, body };
  }
  return { ok: res.ok, status: res.status, blob: await res.blob() };
}

async function refreshModules() {
  const r = await api("/api/modules");
  if (!r.ok) return;
  renderCatalog(r.body.modules);
}

function renderCatalog(mods) {
  const host = $("#catalog");
  host.innerHTML = "";
  state.catalog = mods;
  state.modules = new Map(mods.map((m) => [m.id, m]));
  if (!mods.length) {
    host.innerHTML = '<div class="hint">暂无模块，可上传 .o 或使用内置样本。</div>';
    return;
  }
  for (const m of mods) {
    const card = document.createElement("div");
    card.className = "card" + (m.valid ? "" : " bad");
    const tag = m.valid
      ? '<span class="tag ok">valid</span>'
      : '<span class="tag bad">' + (m.expect || "invalid") + "</span>";
    const inUse = state.selection.includes(m.id);
    const sizeKb = (m.size / 1024).toFixed(1);
    card.innerHTML =
      '<div class="grow"><div class="name"></div><div class="desc"></div></div>' +
      tag +
      '<span class="hint">' + sizeKb + " KiB</span>";
    card.querySelector(".name").textContent = m.name;
    card.querySelector(".desc").textContent = m.description || m.source;
    const add = document.createElement("button");
    add.textContent = inUse ? "已选" : "加入";
    add.disabled = inUse;
    add.onclick = () => {
      if (!state.selection.includes(m.id)) {
        state.selection.push(m.id);
        renderSelection();
        renderCatalog(state.catalog);
      }
    };
    card.appendChild(add);
    if (m.source === "upload") {
      const del = document.createElement("button");
      del.textContent = "删除";
      del.disabled = m.in_use;
      del.title = m.in_use ? "在用模块不可删除" : "删除上传模块";
      del.onclick = async () => {
        const res = await api("/api/modules/" + encodeURIComponent(m.id), { method: "DELETE" });
        if (!res.ok) {
          setStatus(res.body.error || "删除失败", "bad");
        }
        state.selection = state.selection.filter((x) => x !== m.id);
        renderSelection();
        refreshModules();
      };
      card.appendChild(del);
    }
    host.appendChild(card);
  }
}

function renderSelection() {
  const list = $("#selection");
  list.innerHTML = "";
  $("#sel-count").textContent = String(state.selection.length);
  state.selection.forEach((id, i) => {
    const m = state.modules.get(id);
    const li = document.createElement("li");
    const grow = document.createElement("span");
    grow.className = "grow";
    grow.textContent = (m ? m.name : id) + (m && !m.valid ? "  (预计违规)" : "");
    const up = document.createElement("button");
    up.textContent = "↑";
    up.disabled = i === 0;
    up.onclick = () => {
      [state.selection[i - 1], state.selection[i]] = [state.selection[i], state.selection[i - 1]];
      renderSelection();
    };
    const down = document.createElement("button");
    down.textContent = "↓";
    down.disabled = i === state.selection.length - 1;
    down.onclick = () => {
      [state.selection[i + 1], state.selection[i]] = [state.selection[i], state.selection[i + 1]];
      renderSelection();
    };
    const rm = document.createElement("button");
    rm.textContent = "×";
    rm.onclick = () => {
      state.selection.splice(i, 1);
      renderSelection();
    };
    li.append(grow, up, down, rm);
    list.appendChild(li);
  });
  if (!state.selection.length) {
    list.innerHTML = '<li class="hint" style="list-style:none">尚未选择模块</li>';
  }
}

function clearResults() {
  $("#summary").classList.add("hidden");
  $("#errors-panel").classList.add("hidden");
  $("#results").classList.add("hidden");
}

function showErrors(errors) {
  const panel = $("#errors-panel");
  const tbody = $("#errors tbody");
  tbody.innerHTML = "";
  if (!errors || !errors.length) {
    panel.classList.add("hidden");
    return;
  }
  panel.classList.remove("hidden");
  for (const e of errors) {
    const tr = document.createElement("tr");
    const cells = [
      e.module || "—",
      e.offset_hex !== undefined && e.offset_hex !== null ? e.offset_hex : "—",
      e.symbol || "—",
      e.kind || "error",
      e.reason || "",
    ];
    cells.forEach((text, i) => {
      const td = document.createElement("td");
      if (i === 1 || i === 2) td.className = "mono";
      if (i === 4) td.className = "err-reason";
      td.textContent = text;
      tr.appendChild(td);
    });
    tbody.appendChild(tr);
  }
}

function renderResult(res) {
  const summary = $("#summary");
  summary.classList.remove("hidden");
  const body = $("#summary-body");
  const ok = res.ok;
  const usage = res.window_usage || {};
  body.innerHTML =
    '<div class="tabs-legend">' +
    '<span class="kv">状态 <b class="' + (ok ? "match-ok" : "match-bad") + '">' +
      (ok ? "PASS" : "REJECT") + "</b></span>" +
    '<span class="kv">模块 <b>' + (res.modules || []).length + "</b></span>" +
    '<span class="kv">节 <b>' + (res.layout_sections || []).length + "</b></span>" +
    '<span class="kv">符号 <b>' + (res.symbols || []).length + "</b></span>" +
    '<span class="kv">重定位 <b>' + (res.relocations || []).length + "</b></span>" +
    '<span class="kv">代码窗用量 <b>' + hex(usage.code) + "</b></span>" +
    '<span class="kv">数据窗用量 <b>' + hex(usage.data) + "</b></span>" +
    "</div>";
  showErrors(res.errors || []);
  if (!ok) {
    $("#results").classList.add("hidden");
    return;
  }
  $("#results").classList.remove("hidden");
  renderLayout(res.layout_sections || []);
  renderSymbols(res.symbols || []);
  renderRelocs(res.relocations || []);
  renderDigests(res.sections || []);
}

function row(cells, mono) {
  const tr = document.createElement("tr");
  cells.forEach((c, i) => {
    const td = document.createElement("td");
    if ((mono || []).includes(i)) td.className = "mono";
    td.textContent = c === null || c === undefined ? "—" : c;
    tr.appendChild(td);
  });
  return tr;
}

function renderLayout(rows) {
  const tb = $("#layout tbody");
  tb.innerHTML = "";
  rows.forEach((r) =>
    tb.appendChild(
      row(
        [
          r.index,
          r.module,
          r.section,
          r.region,
          hex(r.vaddr),
          hex(r.size),
          r.nobits ? "NOBITS" : "PROGBITS",
        ],
        [4, 5]
      )
    )
  );
}

function renderSymbols(rows) {
  const tb = $("#symbols tbody");
  tb.innerHTML = "";
  rows.forEach((r) =>
    tb.appendChild(
      row(
        [r.module, r.name, r.bind, r.section, hex(r.value), hex(r.vaddr), r.resolved_from],
        [4, 5]
      )
    )
  );
}

function renderRelocs(rows) {
  const tb = $("#relocs tbody");
  tb.innerHTML = "";
  rows.forEach((r) => {
    const status = r.status === "ok" ? "ok" : r.reason || r.status;
    tb.appendChild(
      row(
        [r.module, r.section, "R" + r.type, hex(r.offset), r.symbol, String(r.addend), hex(r.place), status],
        [3, 6]
      )
    );
  });
}

function renderDigests(rows) {
  const tb = $("#digests tbody");
  tb.innerHTML = "";
  rows.forEach((r) =>
    tb.appendChild(row([r.module, r.name, hex(r.vaddr), hex(r.size), (r.digest || "—").slice(0, 32) + "…"], [2, 3, 4]))
  );
}

async function doPreflight(pack) {
  if (state.busy) return;
  if (!state.selection.length) {
    setStatus("请先选择至少一个 .o 模块", "bad");
    return;
  }
  state.busy = true;
  $("#preflight").disabled = true;
  $("#pack").disabled = true;
  setStatus(pack ? "预检并打包…" : "预检中…", "");
  try {
    const payload = Object.assign({ modules: state.selection.slice() }, hostPayload());
    const r = await api(pack ? "/api/pack" : "/api/preflight", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (pack && r.ok && r.blob) {
      const url = URL.createObjectURL(r.blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "bundle.o";
      a.click();
      URL.revokeObjectURL(url);
      setStatus("打包完成，已下载 bundle.o", "ok");
      $("#bundle-body").classList.remove("hidden");
      $("#bundle-body").textContent = "bundle 已下载。选择该文件重导入以比对同一宿主的符号虚址与节摘要。";
      refreshModules();
      return;
    }
    if (r.body) {
      renderResult(r.body);
      const errCount = (r.body.errors || []).length;
      setStatus(
        r.body.ok ? "预检通过" : "预检拒绝：" + errCount + " 处违规",
        r.body.ok ? "ok" : "bad"
      );
      if (r.body.ok) {
        delete $("#preflight").dataset.failed;
      }
    } else {
      setStatus("请求失败", "bad");
    }
  } catch (err) {
    setStatus("错误：" + err.message, "bad");
  } finally {
    state.busy = false;
    $("#preflight").disabled = false;
    $("#pack").disabled = false;
  }
}

async function doBundleVerify(file) {
  const fd = new FormData();
  fd.append("bundle", file);
  setStatus("重导入 bundle…", "");
  const r = await api("/api/bundle/verify", { method: "POST", body: fd });
  // make sure the bundle tab is visible even before any preflight ran
  $("#results").classList.remove("hidden");
  document.querySelectorAll(".tabs button").forEach((b) => b.classList.remove("on"));
  const tabBtn = document.querySelector('.tabs button[data-tab="bundle"]');
  if (tabBtn) tabBtn.classList.add("on");
  document.querySelectorAll(".tab").forEach((t) => t.classList.add("hidden"));
  $("#tab-bundle").classList.remove("hidden");
  const div = $("#bundle-body");
  if (!r.ok) {
    setStatus("bundle 校验失败: " + ((r.body.errors || [{}])[0].reason || r.status), "bad");
    div.innerHTML = '<span class="err-reason">' + ((r.body.errors || [{}])[0].reason || "失败") + "</span>";
    return;
  }
  const b = r.body;
  const selfOk = b.self_consistent !== undefined ? b.self_consistent : b.ok;
  div.innerHTML =
    '<div class="tabs-legend">' +
    '<span class="kv">格式 <b>' + b.format + "</b></span>" +
    '<span class="kv">模块 <b>' + (b.modules || []).length + "</b></span>" +
    '<span class="kv">比对节 <b>' + (b.sections || []).length + "</b></span>" +
    '<span class="kv">包内自洽 <b class="' + (selfOk ? "match-ok" : "match-bad") + '">' +
      (selfOk ? "YES" : "NO") + "</b></span>" +
    '<span class="kv">与最近一次成功预检一致 <b class="' +
      (b.preflight_match === true ? "match-ok" : b.preflight_match === false ? "match-bad" : "") +
      '">' + (b.preflight_match === true ? "YES" : b.preflight_match === false ? "NO" : "—") +
      "</b></span>" +
    "</div>";
  if ((b.mismatches || []).length) {
    const ul = document.createElement("ul");
    ul.className = "hint";
    for (const m of b.mismatches) {
      const li = document.createElement("li");
      li.className = "err-reason";
      li.textContent = m.reason || "";
      ul.appendChild(li);
    }
    div.appendChild(ul);
  }
  const table = document.createElement("table");
  table.innerHTML = "<thead><tr><th>第几个模块</th><th>模块</th><th>节</th><th>计划虚址</th><th>bundle 虚址</th><th>摘要一致</th></tr></thead><tbody></tbody>";
  const tb = table.querySelector("tbody");
  for (const row of b.sections || []) {
    const tr = document.createElement("tr");
    const cells = [
      [row.module_index === null || row.module_index === undefined ? "—" : "#" + (row.module_index + 1), false],
      [row.module, false],
      [row.section, false],
      [hex(row.vaddr), true],
      [hex(row.bundle_vaddr), true],
      [row.match ? "✓ match" : "✗ mismatch", true],
    ];
    for (const [text, mono] of cells) {
      const td = document.createElement("td");
      if (mono) td.className = mono === true && text.startsWith("✓") ? "match-ok" : "mono";
      if (text.startsWith("✗")) td.className = "match-bad";
      td.textContent = text;
      tr.appendChild(td);
    }
    tb.appendChild(tr);
  }
  div.appendChild(table);
  if (!selfOk) {
    setStatus("bundle 包内不自洽：" + (b.mismatches || []).length + " 处不符", "bad");
  } else if (b.preflight_match === false) {
    setStatus("bundle 自洽，但与最近一次成功预检不一致", "bad");
  } else {
    setStatus("bundle 校验通过", "ok");
  }
}

function bind() {
  $("#preflight").onclick = () => doPreflight(false);
  $("#pack").onclick = () => doPreflight(true);
  $("#upload").onchange = async (ev) => {
    const file = ev.target.files[0];
    if (!file) return;
    setStatus("上传 " + file.name + "…", "");
    const url = "/api/upload?name=" + encodeURIComponent(file.name);
    const r = await api(url, { method: "POST", body: file, headers: { "Content-Type": "application/octet-stream" } });
    ev.target.value = "";
    if (!r.ok) {
      setStatus("上传失败: " + ((r.body.errors || [{}])[0].reason || r.status), "bad");
      return;
    }
    setStatus("已上传 " + file.name, "ok");
    await refreshModules();
    if (!state.selection.includes(r.body.module.id)) {
      state.selection.push(r.body.module.id);
      renderSelection();
      renderCatalog(state.catalog);
    }
  };
  $("#bundle").onchange = (ev) => {
    const file = ev.target.files[0];
    ev.target.value = "";
    if (file) doBundleVerify(file);
  };
  document.querySelectorAll(".tabs button").forEach((btn) => {
    btn.onclick = () => {
      document.querySelectorAll(".tabs button").forEach((b) => b.classList.remove("on"));
      btn.classList.add("on");
      document.querySelectorAll(".tab").forEach((t) => t.classList.add("hidden"));
      $("#tab-" + btn.dataset.tab).classList.remove("hidden");
    };
  });
}

async function init() {
  bind();
  renderSelection();
  await refreshModules();
}
init();
