import { invoke, Channel } from "@tauri-apps/api/core";
import { open as openDialog, save as saveDialog } from "@tauri-apps/plugin-dialog";
import { readText, writeText } from "@tauri-apps/plugin-clipboard-manager";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import "./styles.css";

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

const $ = (sel) => document.querySelector(sel);

function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "value") el.value = v;
    else if (k === "text") el.textContent = v;
    else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
    else if (k in el && typeof v !== "string") el[k] = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
const byName = (a, b) => collator.compare(a, b);

function storageGet(key, fallback) {
  try {
    const v = localStorage.getItem(key);
    return v === null ? fallback : JSON.parse(v);
  } catch {
    return fallback;
  }
}
function storageSet(key, value) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    /* storage unavailable: ignore */
  }
}

function b64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

const KEX_POLICIES = [
  ["pq-preferred", "Post-quantum preferred (falls back to classical)"],
  ["pq-only", "Post-quantum only (refuse classical)"],
  ["legacy", "Legacy compatible (old network gear)"],
];

// ---------------------------------------------------------------------------
// App state
// ---------------------------------------------------------------------------

let data = { sessions: [], folders: [], settings: {} };
const tabs = new Map(); // tabId -> tab
let activeTabId = null;
let selected = null; // { type: "session", id } | { type: "folder", path }
const expanded = new Set(storageGet("expanded", []));
let tabCounter = 0;

async function reload() {
  data = await invoke("get_state");
  renderTree();
}

function sessionById(id) {
  return data.sessions.find((s) => s.id === id);
}

function blankSession(folder = "") {
  return {
    id: "",
    name: "",
    folder,
    protocol: "ssh2",
    host: "",
    port: 22,
    username: "",
    keyPath: "",
    kexPolicy: "pq-preferred",
    savePassword: false,
    notes: "",
  };
}

function showError(err) {
  return message("Error", String(err));
}

// ---------------------------------------------------------------------------
// Modals (queued so prompts from several tabs never overlap)
// ---------------------------------------------------------------------------

let modalChain = Promise.resolve();

function modal(opts) {
  const run = () => new Promise((resolve) => buildModal(opts, resolve));
  const p = modalChain.then(run, run);
  modalChain = p.catch(() => {});
  return p;
}

function buildModal({ title, body, buttons, warn = false, wide = false, onOpen, focusPrimary = false }, resolve) {
  const root = $("#modal-root");
  const prevFocus = document.activeElement;
  let done = false;
  const close = (value) => {
    if (done) return;
    done = true;
    backdrop.remove();
    document.removeEventListener("keydown", onKey, true);
    if (prevFocus && prevFocus.focus) prevFocus.focus();
    resolve(value);
  };
  const buttonEls = (buttons || [{ label: "OK", primary: true, value: true }]).map((b) =>
    h("button", {
      class: b.primary ? "primary" : b.danger ? "danger" : "",
      text: b.label,
      onclick: async () => {
        if (b.validate) {
          const ok = await b.validate();
          if (!ok) return;
        }
        close(typeof b.value === "function" ? b.value() : b.value);
      },
    }),
  );
  const bodyEl = typeof body === "string" ? h("div", { class: "msg", text: body }) : body;
  const dialog = h(
    "div",
    { class: "modal" + (wide ? " wide" : "") },
    h("h2", { class: warn ? "warn" : "", text: title }),
    h("div", { class: "body" }, bodyEl),
    h("div", { class: "foot" }, buttonEls),
  );
  const backdrop = h("div", { class: "backdrop" }, dialog);
  const onKey = (e) => {
    if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      close(null);
    } else if (e.key === "Enter" && e.target.tagName !== "TEXTAREA") {
      const primary = buttonEls.find((b) => b.classList.contains("primary"));
      if (primary) {
        e.preventDefault();
        e.stopPropagation();
        primary.click();
      }
    }
  };
  document.addEventListener("keydown", onKey, true);
  root.append(backdrop);
  const first = focusPrimary ? null : dialog.querySelector("input, select, textarea");
  if (first) first.focus();
  else {
    const primary = buttonEls.find((b) => b.classList.contains("primary"));
    if (primary) primary.focus();
  }
  if (onOpen) onOpen(dialog);
}

function message(title, text, warn = false) {
  return modal({ title, body: text, warn, buttons: [{ label: "OK", primary: true, value: true }] });
}

function confirmBox(title, text, okLabel = "OK", danger = false) {
  return modal({
    title,
    body: text,
    warn: danger,
    buttons: [
      { label: "Cancel", value: false },
      danger ? { label: okLabel, danger: true, value: true } : { label: okLabel, primary: true, value: true },
    ],
  });
}

function askText(title, label, initial = "") {
  const input = h("input", { value: initial, spellcheck: "false" });
  return modal({
    title,
    body: h("label", {}, label, input),
    buttons: [
      { label: "Cancel", value: null },
      { label: "OK", primary: true, value: () => input.value.trim() },
    ],
  });
}

// ---------------------------------------------------------------------------
// Session tree
// ---------------------------------------------------------------------------

function buildTree(filterText) {
  const root = { name: "", path: "", folders: new Map(), sessions: [] };
  const ensure = (path) => {
    let node = root;
    if (!path) return node;
    let acc = "";
    for (const part of path.split("/")) {
      acc = acc ? acc + "/" + part : part;
      if (!node.folders.has(part)) node.folders.set(part, { name: part, path: acc, folders: new Map(), sessions: [] });
      node = node.folders.get(part);
    }
    return node;
  };
  const f = filterText.trim().toLowerCase();
  if (!f) for (const p of data.folders) ensure(p);
  for (const s of data.sessions) {
    if (f) {
      const hay = `${s.name} ${s.host} ${s.username} ${s.folder}`.toLowerCase();
      if (!hay.includes(f)) continue;
    }
    ensure(s.folder).sessions.push(s);
  }
  return root;
}

function renderTree() {
  const tree = $("#tree");
  const filterText = $("#filter").value;
  const filtering = filterText.trim() !== "";
  tree.replaceChildren();
  const root = buildTree(filterText);

  const addFolder = (node, depth) => {
    const folders = [...node.folders.values()].sort((a, b) => byName(a.name, b.name));
    for (const fnode of folders) {
      const open = filtering || expanded.has(fnode.path);
      const isSel = selected && selected.type === "folder" && selected.path === fnode.path;
      const row = h(
        "div",
        {
          class: "node folder" + (isSel ? " selected" : ""),
          style: `padding-left:${8 + depth * 14}px`,
          title: fnode.path,
          onclick: () => {
            selected = { type: "folder", path: fnode.path };
            if (expanded.has(fnode.path)) expanded.delete(fnode.path);
            else expanded.add(fnode.path);
            storageSet("expanded", [...expanded]);
            renderTree();
          },
          oncontextmenu: (e) => {
            e.preventDefault();
            selected = { type: "folder", path: fnode.path };
            renderTree();
            folderMenu(e, fnode.path);
          },
          ondragover: (e) => {
            e.preventDefault();
            row.classList.add("selected");
          },
          ondragleave: () => row.classList.remove("selected"),
          ondrop: (e) => {
            e.preventDefault();
            e.stopPropagation();
            moveSession(e.dataTransfer.getData("text/session-id"), fnode.path);
          },
        },
        h("span", { class: "twisty", text: open ? "\u25BE" : "\u25B8" }),
        h("span", { class: "ico", text: "\u{1F4C1}" }),
        h("span", { class: "label", text: fnode.name }),
      );
      tree.append(row);
      if (open) addFolder(fnode, depth + 1);
    }
    for (const s of [...node.sessions].sort((a, b) => byName(a.name, b.name))) {
      const isSel = selected && selected.type === "session" && selected.id === s.id;
      const unsupported = s.protocol !== "ssh2";
      const row = h(
        "div",
        {
          class: "node session" + (isSel ? " selected" : "") + (unsupported ? " unsupported" : ""),
          style: `padding-left:${8 + depth * 14}px`,
          title: `${s.username ? s.username + "@" : ""}${s.host}:${s.port}${unsupported ? " (" + s.protocol + ")" : ""}`,
          draggable: "true",
          onclick: () => {
            selected = { type: "session", id: s.id };
            renderTree();
          },
          ondblclick: () => openSession(s),
          oncontextmenu: (e) => {
            e.preventDefault();
            selected = { type: "session", id: s.id };
            renderTree();
            sessionMenu(e, s);
          },
          ondragstart: (e) => e.dataTransfer.setData("text/session-id", s.id),
        },
        h("span", { class: "twisty" }),
        h("span", { class: "ico", text: unsupported ? "\u25CB" : "\u25A3" }),
        h("span", { class: "label", text: s.name || s.host }),
        filtering && s.folder ? h("span", { class: "sub", text: s.folder }) : null,
      );
      tree.append(row);
    }
  };
  addFolder(root, 0);
  if (!data.sessions.length && !data.folders.length) {
    tree.append(h("div", { class: "node dim", text: "No sessions yet." }));
  }
}

async function moveSession(id, folder) {
  const s = sessionById(id);
  if (!s || s.folder === folder) return renderTree();
  try {
    await invoke("save_session", { session: { ...s, folder } });
    await reload();
  } catch (e) {
    showError(e);
  }
}

// ---------------------------------------------------------------------------
// Context menus
// ---------------------------------------------------------------------------

function showMenu(e, items) {
  const menu = $("#menu");
  menu.replaceChildren(
    ...items.map((it) =>
      it === "-"
        ? h("div", { class: "rule" })
        : h(
            "div",
            {
              class: "item" + (it.danger ? " danger" : "") + (it.disabled ? " disabled" : ""),
              onclick: () => {
                if (it.disabled) return;
                hideMenu();
                it.action();
              },
            },
            h("span", { text: it.label }),
            it.hint ? h("span", { class: "hint", text: it.hint }) : null,
          ),
    ),
  );
  menu.classList.remove("hidden");
  const { innerWidth: W, innerHeight: H } = window;
  const r = menu.getBoundingClientRect();
  menu.style.left = Math.min(e.clientX, W - r.width - 4) + "px";
  menu.style.top = Math.min(e.clientY, H - r.height - 4) + "px";
}
function hideMenu() {
  $("#menu").classList.add("hidden");
}

function sessionMenu(e, s) {
  showMenu(e, [
    { label: "Connect", action: () => openSession(s) },
    { label: "Open in WinSCP (SFTP)", action: () => openSftp(s, null) },
    { label: "Clear host key...", action: () => clearHostKey(s) },
    "-",
    { label: "Edit session...", action: () => editSession(s) },
    { label: "Duplicate", action: () => editSession({ ...s, id: "", name: s.name + " (copy)", savePassword: false }) },
    "-",
    { label: "Delete session", danger: true, action: () => deleteSession(s) },
  ]);
}

function tabMenu(e, tab) {
  const all = [...tabs.values()];
  const live = (t) => t.status !== "closed";
  showMenu(e, [
    { label: "Rename...", action: () => renameTab(tab) },
    { label: "Reconnect", action: () => reconnectTab(tab) },
    { label: "Disconnect", disabled: !live(tab), action: () => disconnectTab(tab) },
    "-",
    { label: "Close session", hint: "Ctrl+Shift+W", action: () => closeTab(tab.id) },
    { label: "Close other sessions", disabled: all.length < 2, action: () => closeMany(all.filter((t) => t !== tab)) },
    { label: "Close all not connected", disabled: !all.some((t) => !live(t)), action: () => closeMany(all.filter((t) => !live(t))) },
    { label: "Close all sessions", action: () => closeMany(all) },
    "-",
    { label: "Clone session", action: () => openSession(tab.session) },
    { label: "Clear host key...", action: () => clearHostKey(tab.session) },
    { label: "Open in WinSCP (SFTP)", hint: "Ctrl+Shift+S", action: () => openSftp(tab.session, tab.status === "connected" ? tab.connId : null) },
  ]);
}

async function clearHostKey(s) {
  const host = (s.host || "").trim();
  const port = s.port || 22;
  const where = port === 22 ? host : `${host}:${port}`;
  try {
    const keys = await invoke("host_keys", { host, port });
    if (!keys.length) {
      await message("Clear host key", `No host key is saved for ${where}.`);
      return;
    }
    const list = keys.map((k) => `${k.algorithm}\n  ${k.fingerprint}`).join("\n");
    const ok = await modal({
      title: `Clear host key: ${s.name || where}`,
      wide: true,
      body: h(
        "div",
        { style: "display:flex;flex-direction:column;gap:10px" },
        h("div", { class: "msg", text: `Saved host key${keys.length > 1 ? "s" : ""} for ${where}:` }),
        h("div", { class: "msg mono", text: list }),
        h(
          "div",
          { class: "note" },
          "After clearing, the next connection shows the server's key and asks you to trust it again. " +
            "Use this after reinstalling a server or changing its host keys.",
        ),
      ),
      buttons: [
        { label: "Cancel", value: false },
        { label: "Clear host key", danger: true, value: true },
      ],
    });
    if (!ok) return;
    const n = await invoke("clear_host_key", { host, port });
    await message("Clear host key", `Removed ${n} saved host key${n === 1 ? "" : "s"} for ${where}.`);
  } catch (e) {
    showError(e);
  }
}

async function closeMany(list) {
  const connected = list.filter((t) => t.status !== "closed").length;
  if (connected > 1 && !(await confirmBox("Close sessions", `Disconnect and close ${connected} connected sessions?`, "Close all"))) return;
  for (const t of list) closeTab(t.id);
}

async function renameTab(tab) {
  const name = await askText("Rename tab", "Tab name", tab.label.textContent);
  if (name) tab.label.textContent = name;
}

function folderMenu(e, path) {
  showMenu(e, [
    { label: "New session here...", action: () => editSession(blankSession(path)) },
    { label: "New subfolder...", action: () => newFolder(path) },
    { label: "Rename folder...", action: () => renameFolder(path) },
    "-",
    { label: "Delete folder...", danger: true, action: () => deleteFolder(path) },
  ]);
}

async function deleteSession(s) {
  if (!(await confirmBox("Delete session", `Delete "${s.name}"? Its saved password is removed too.`, "Delete", true))) return;
  try {
    await invoke("delete_session", { id: s.id });
    await reload();
  } catch (e) {
    showError(e);
  }
}

async function newFolder(parent = "") {
  const name = await askText("New folder", parent ? `Folder name (inside ${parent})` : "Folder name");
  if (!name) return;
  const path = parent ? `${parent}/${name}` : name;
  try {
    await invoke("add_folder", { path });
    expanded.add(path);
    if (parent) expanded.add(parent);
    storageSet("expanded", [...expanded]);
    await reload();
  } catch (e) {
    showError(e);
  }
}

async function renameFolder(path) {
  const parts = path.split("/");
  const name = await askText("Rename folder", "New name", parts[parts.length - 1]);
  if (!name) return;
  parts[parts.length - 1] = name;
  try {
    await invoke("rename_folder", { from: path, to: parts.join("/") });
    await reload();
  } catch (e) {
    showError(e);
  }
}

async function deleteFolder(path) {
  const count = data.sessions.filter((s) => s.folder === path || s.folder.startsWith(path + "/")).length;
  const ok = await confirmBox(
    "Delete folder",
    `Delete "${path}"${count ? ` and the ${count} session(s) inside it` : ""}? This cannot be undone.`,
    "Delete",
    true,
  );
  if (!ok) return;
  try {
    await invoke("delete_folder", { path });
    await reload();
  } catch (e) {
    showError(e);
  }
}

// ---------------------------------------------------------------------------
// Session editor
// ---------------------------------------------------------------------------

async function editSession(session) {
  const s = { ...blankSession(), ...session };
  const isNew = !s.id;
  const name = h("input", { value: s.name, spellcheck: "false" });
  const folders = h("datalist", { id: "folder-list" }, ...data.folders.slice().sort(byName).map((f) => h("option", { value: f })));
  const folder = h("input", { value: s.folder, list: "folder-list", spellcheck: "false" });
  const host = h("input", { value: s.host, spellcheck: "false" });
  const port = h("input", { value: String(s.port || 22), type: "number", min: "1", max: "65535" });
  const user = h("input", { value: s.username, spellcheck: "false" });
  const keyPath = h("input", { value: s.keyPath, spellcheck: "false", placeholder: "Optional: OpenSSH, PEM or .ppk key" });
  const browseKey = h("button", {
    text: "Browse...",
    onclick: async () => {
      const p = await openDialog({ multiple: false, directory: false, title: "Choose private key" });
      if (typeof p === "string") keyPath.value = p;
    },
  });
  const pw = h("input", {
    type: "password",
    placeholder: s.savePassword ? "Saved. Leave blank to keep it." : "Leave blank to be asked when connecting",
  });
  const savePw = h("input", { type: "checkbox", checked: s.savePassword });
  const kex = h(
    "select",
    {},
    ...KEX_POLICIES.map(([v, label]) => h("option", { value: v, text: label, selected: v === s.kexPolicy })),
  );
  const protocol = h(
    "select",
    {},
    h("option", { value: "ssh2", text: "SSH2", selected: s.protocol === "ssh2" }),
    s.protocol !== "ssh2" ? h("option", { value: s.protocol, text: `${s.protocol} (not supported yet)`, selected: true }) : null,
  );
  const notes = h("textarea", { rows: "3", value: s.notes });

  const body = h(
    "div",
    { style: "display:flex;flex-direction:column;gap:10px" },
    folders,
    h("div", { class: "row" }, h("label", {}, "Name", name), h("label", {}, "Folder", folder)),
    h("div", { class: "row" }, h("label", {}, "Host", host), h("label", { class: "narrow" }, "Port", port)),
    h("div", { class: "row" }, h("label", {}, "Username", user), h("label", { class: "narrow" }, "Protocol", protocol)),
    h("label", {}, "Private key", h("div", { class: "with-btn" }, keyPath, browseKey)),
    h("label", {}, "Password", pw),
    h("label", { class: "check" }, savePw, "Save password in Windows Credential Manager"),
    h("label", {}, "Key exchange", kex),
    h(
      "div",
      { class: "note" },
      "Post-quantum preferred uses ML-KEM or sntrup761 whenever the server supports them. " +
        "Use Legacy compatible only for old switches, routers and consoles.",
    ),
    h("label", {}, "Notes", notes),
  );

  const result = await modal({
    title: isNew ? "New session" : `Edit session: ${s.name}`,
    body,
    wide: true,
    buttons: [
      { label: "Cancel", value: null },
      {
        label: isNew ? "Create" : "Save",
        primary: true,
        validate: async () => {
          if (!host.value.trim()) {
            host.focus();
            return false;
          }
          return true;
        },
        value: () => ({
          ...s,
          name: name.value.trim() || host.value.trim(),
          folder: folder.value.trim(),
          host: host.value.trim(),
          port: Math.min(65535, Math.max(1, parseInt(port.value, 10) || 22)),
          username: user.value.trim(),
          protocol: protocol.value,
          keyPath: keyPath.value.trim(),
          kexPolicy: kex.value,
          notes: notes.value,
          _password: pw.value,
          _savePw: savePw.checked,
        }),
      },
    ],
  });
  if (!result) return null;

  const { _password, _savePw, ...toSave } = result;
  try {
    const saved = await invoke("save_session", { session: toSave });
    if (_savePw && _password) {
      await invoke("set_session_password", { id: saved.id, password: _password });
    } else if (!_savePw && s.savePassword) {
      await invoke("set_session_password", { id: saved.id, password: null });
    }
    if (saved.folder) {
      expanded.add(saved.folder);
      storageSet("expanded", [...expanded]);
    }
    selected = { type: "session", id: saved.id };
    await reload();
    return sessionById(saved.id);
  } catch (e) {
    showError(e);
    return null;
  }
}

// ---------------------------------------------------------------------------
// Terminals and tabs
// ---------------------------------------------------------------------------

const DARK_THEME = {
  background: "#0b1119",
  foreground: "#d8e1ee",
  cursor: "#57d9a3",
  selectionBackground: "#2f5d8f",
  black: "#1b2738",
  brightBlack: "#5c6b82",
  red: "#ff6b6b",
  brightRed: "#ff8f8f",
  green: "#57d9a3",
  brightGreen: "#7ef0bf",
  yellow: "#f0b44c",
  brightYellow: "#ffd27a",
  blue: "#4aa3ff",
  brightBlue: "#7cbcff",
  magenta: "#c792ea",
  brightMagenta: "#ddb6ff",
  cyan: "#5fd7e8",
  brightCyan: "#8ee8f4",
  white: "#d8e1ee",
  brightWhite: "#ffffff",
};

// White background, like SecureCRT's default.
const LIGHT_THEME = {
  background: "#ffffff",
  foreground: "#000000",
  cursor: "#000000",
  cursorAccent: "#ffffff",
  selectionBackground: "#add6ff",
  black: "#000000",
  brightBlack: "#767676",
  red: "#c50f1f",
  brightRed: "#e74856",
  green: "#0f8a0c",
  brightGreen: "#13a10e",
  yellow: "#9a6b00",
  brightYellow: "#b58900",
  blue: "#0037da",
  brightBlue: "#3b78ff",
  magenta: "#881798",
  brightMagenta: "#b4009e",
  cyan: "#0b7f9f",
  brightCyan: "#2a9bbd",
  white: "#6c6c6c",
  brightWhite: "#000000",
};

function currentTheme() {
  return (data.settings || {}).terminalTheme === "dark" ? DARK_THEME : LIGHT_THEME;
}

function applyPaneTheme(pane) {
  const dark = (data.settings || {}).terminalTheme === "dark";
  pane.style.background = currentTheme().background;
  pane.style.setProperty("--term-track", dark ? "#101a26" : "#efefef");
  pane.style.setProperty("--term-thumb", dark ? "#3d5272" : "#a3a3a3");
  pane.style.setProperty("--term-thumb-hover", dark ? "#5d7aa3" : "#6b6b6b");
}

function termLine(term, text, color = "90") {
  term.write(`\x1b[${color}m${String(text).replace(/\r?\n/g, "\r\n")}\x1b[0m\r\n`);
}

const STATUS_ICON = { connecting: "\u2026", connected: "\u2713", closed: "\u2716" };

// ---- Tab drag and drop (reorder) ----
let draggingTabId = null;

function clearDropMarks() {
  for (const el of document.querySelectorAll(".tab.drop-before, .tab.drop-after")) {
    el.classList.remove("drop-before", "drop-after");
  }
}

function wireTabDrag(tabEl, id) {
  tabEl.addEventListener("dragstart", (e) => {
    draggingTabId = id;
    e.dataTransfer.effectAllowed = "move";
    e.dataTransfer.setData("text/tab-id", id);
    tabEl.classList.add("dragging");
  });
  tabEl.addEventListener("dragend", () => {
    draggingTabId = null;
    tabEl.classList.remove("dragging");
    clearDropMarks();
  });
  tabEl.addEventListener("dragover", (e) => {
    if (!draggingTabId || draggingTabId === id) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = "move";
    const r = tabEl.getBoundingClientRect();
    const before = e.clientX < r.left + r.width / 2;
    clearDropMarks();
    tabEl.classList.add(before ? "drop-before" : "drop-after");
  });
  tabEl.addEventListener("drop", (e) => {
    if (!draggingTabId || draggingTabId === id) return;
    e.preventDefault();
    const moving = tabs.get(draggingTabId);
    if (!moving) return;
    const r = tabEl.getBoundingClientRect();
    if (e.clientX < r.left + r.width / 2) tabEl.before(moving.tabEl);
    else tabEl.after(moving.tabEl);
    clearDropMarks();
    syncTabOrder();
  });
}

// Keep the tabs Map in on-screen order (used by Ctrl+Tab and closing).
function syncTabOrder() {
  const ordered = [...$("#tabs").children].map((el) => el.getAttribute("data-tab-id"));
  const entries = ordered.filter((tid) => tabs.has(tid)).map((tid) => [tid, tabs.get(tid)]);
  tabs.clear();
  for (const [k, v] of entries) tabs.set(k, v);
}

function tabListMenu(e) {
  const items = [...tabs.values()].map((t) => ({
    label: `${STATUS_ICON[t.status] || ""}  ${t.label.textContent}`,
    hint: t.id === activeTabId ? "current" : "",
    action: () => activateTab(t.id),
  }));
  if (!items.length) items.push({ label: "No open tabs", disabled: true, action: () => {} });
  showMenu(e, items);
}

function openSession(session) {
  if (session.protocol !== "ssh2") {
    message("Not supported yet", `"${session.name}" is a ${session.protocol} session. SSHConsole only supports SSH2 for now.`);
    return;
  }
  const id = `tab${++tabCounter}`;
  const settings = data.settings || {};
  const pane = h("div", { class: "pane" });
  applyPaneTheme(pane);
  $("#panes").append(pane);
  const term = new Terminal({
    fontFamily: settings.fontFamily || "Consolas, monospace",
    fontSize: settings.fontSize || 14,
    scrollback: settings.scrollback || 10000,
    cursorBlink: true,
    theme: currentTheme(),
    allowProposedApi: false,
  });
  const fit = new FitAddon();
  term.loadAddon(fit);
  term.open(pane);

  const dot = h("span", { class: "st connecting", text: STATUS_ICON.connecting });
  const badge = h("span", { class: "badge hidden" });
  const label = h("span", { class: "t-name", text: session.name || session.host });
  const tabEl = h(
    "div",
    {
      class: "tab",
      title: `${session.name || session.host}\n${session.username ? session.username + "@" : ""}${session.host}:${session.port}`,
      draggable: "true",
      "data-tab-id": id,
      onclick: () => activateTab(id),
      onauxclick: (e) => {
        if (e.button === 1) closeTab(id);
      },
    },
    dot,
    label,
    badge,
    h("button", {
      class: "x",
      text: "\u2715",
      title: "Close tab",
      onclick: (e) => {
        e.stopPropagation();
        closeTab(id);
      },
    }),
  );
  $("#tabs").append(tabEl);
  wireTabDrag(tabEl, id);

  const tab = { id, session, term, fit, pane, tabEl, dot, badge, label, status: "connecting", kex: null, auth: null, gen: 0, connId: null };
  tabEl.addEventListener("contextmenu", (e) => {
    e.preventDefault();
    tabMenu(e, tab);
  });
  tabs.set(id, tab);

  term.onData((d) => {
    if (tab.status === "connected") {
      invoke("ssh_write", { tabId: tab.connId, data: d }).catch(() => {});
    } else if (tab.status === "closed" && (d === "\r" || d === "\n")) {
      connectTab(tab);
    }
  });
  term.onResize(({ cols, rows }) => {
    if (tab.status === "connected") invoke("ssh_resize", { tabId: tab.connId, cols, rows }).catch(() => {});
    if (activeTabId === id) updateStatus();
  });
  term.onSelectionChange(() => {
    if ((data.settings || {}).copyOnSelect && term.hasSelection()) {
      writeText(term.getSelection()).catch(() => {});
    }
  });
  term.attachCustomKeyEventHandler((e) => {
    if (e.type !== "keydown") return true;
    if (e.ctrlKey && e.shiftKey && e.code === "KeyC") {
      if (term.hasSelection()) writeText(term.getSelection()).catch(() => {});
      return false;
    }
    if (e.ctrlKey && e.shiftKey && e.code === "KeyV") {
      pasteInto(tab);
      return false;
    }
    if (e.shiftKey && e.code === "Insert") {
      pasteInto(tab);
      return false;
    }
    return true;
  });
  pane.addEventListener("contextmenu", (e) => {
    e.preventDefault();
    if ((data.settings || {}).rightClickPaste) pasteInto(tab);
  });
  new ResizeObserver(() => {
    if (activeTabId === id && pane.offsetWidth > 0) {
      try {
        fit.fit();
      } catch {
        /* pane hidden */
      }
    }
  }).observe(pane);

  activateTab(id);
  connectTab(tab);
}

async function pasteInto(tab) {
  let text;
  try {
    text = await readText();
  } catch {
    return; // clipboard empty or not text
  }
  if (!text) return;
  if ((data.settings || {}).confirmMultilinePaste !== false && /[\r\n]/.test(text)) {
    if (!(await confirmPaste(text))) return;
  }
  tab.term.paste(text);
}

// Like SecureCRT: show multi-line clipboard text before sending it, so a
// right-click can't flood the console by accident.
async function confirmPaste(text) {
  const lines = text.replace(/\r\n/g, "\n").replace(/\n$/, "").split("\n").length;
  const preview = h("textarea", {
    readOnly: true,
    rows: "14",
    wrap: "off",
    value: text,
    style: "font-family:Consolas,monospace;font-size:12px;resize:vertical;white-space:pre;overflow:auto",
  });
  const dontAsk = h("input", { type: "checkbox" });
  const ok = await modal({
    title: "Confirm multi-line paste",
    wide: true,
    focusPrimary: true,
    body: h(
      "div",
      { style: "display:flex;flex-direction:column;gap:8px" },
      h("div", { class: "note", text: `Clipboard contents (${lines} line${lines === 1 ? "" : "s"}):` }),
      preview,
      h("label", { class: "check" }, dontAsk, "Do not show this dialog again"),
    ),
    buttons: [
      { label: "Cancel", value: false },
      { label: "Paste", primary: true, value: true },
    ],
  });
  if (dontAsk.checked) {
    const settings = { ...data.settings, confirmMultilinePaste: false };
    try {
      await invoke("save_settings", { settings });
      data.settings = settings;
    } catch {
      /* keep asking if the setting could not be saved */
    }
  }
  return !!ok;
}

function setTabStatus(tab, status) {
  tab.status = status;
  tab.dot.className = "st " + status;
  tab.dot.textContent = STATUS_ICON[status] || "";
  tab.dot.title = { connecting: "Connecting", connected: "Connected", closed: "Disconnected" }[status] || "";
  if (activeTabId === tab.id) updateStatus();
}

function connectTab(tab) {
  const { term, session } = tab;
  if (tab.status === "connected") return;
  setTabStatus(tab, "connecting");
  tab.kex = null;
  tab.auth = null;
  tab.badge.className = "badge hidden";

  // Each connection attempt gets its own id, so events from an earlier
  // attempt (after Reconnect) can never affect the new one.
  tab.gen += 1;
  const gen = tab.gen;
  tab.connId = `${tab.id}:${gen}`;
  const channel = new Channel();
  channel.onmessage = (ev) => {
    if (tab.gen !== gen) {
      if (ev.type === "prompt") invoke("answer_prompt", { id: ev.id, response: null }).catch(() => {});
      return;
    }
    handleEvent(tab, ev);
  };
  try {
    tab.fit.fit();
  } catch {
    /* ignore */
  }
  invoke("ssh_connect", {
    tabId: tab.connId,
    session,
    cols: term.cols,
    rows: term.rows,
    onEvent: channel,
  }).catch((e) => {
    termLine(term, String(e), "31");
    setTabStatus(tab, "closed");
  });
}

async function handleEvent(tab, ev) {
  const { term } = tab;
  switch (ev.type) {
    case "data":
      term.write(b64ToBytes(ev.b64));
      break;
    case "status":
      termLine(term, ev.message);
      break;
    case "banner":
      termLine(term, ev.text.replace(/\s+$/, ""), "36");
      break;
    case "error":
      termLine(term, ev.message, "31");
      break;
    case "kex": {
      tab.kex = ev;
      tab.badge.className = "badge " + (ev.pq ? "pq" : "classic");
      tab.badge.textContent = ev.pq ? "PQ" : "Classical";
      tab.badge.title = `Key exchange: ${ev.kex}\nCipher: ${ev.cipher}\nMAC: ${ev.mac}\nHost key: ${ev.host_key}`;
      if (!ev.pq) {
        termLine(
          term,
          `Warning: this connection uses classical key exchange (${ev.kex}). ` +
            "It is not protected against harvest-now, decrypt-later attacks.",
          "33",
        );
      }
      if (activeTabId === tab.id) updateStatus();
      break;
    }
    case "auth":
      tab.auth = ev.method;
      if (activeTabId === tab.id) updateStatus();
      break;
    case "connected":
      setTabStatus(tab, "connected");
      try {
        tab.fit.fit();
      } catch {
        /* ignore */
      }
      invoke("ssh_resize", { tabId: tab.connId, cols: term.cols, rows: term.rows }).catch(() => {});
      if (activeTabId === tab.id) term.focus();
      break;
    case "closed":
      if (tab.status !== "closed") {
        setTabStatus(tab, "closed");
        termLine(term, `\r\n${ev.reason} Press Enter to reconnect.`, "33");
      }
      break;
    case "prompt": {
      const response = await answerPrompt(tab, ev);
      invoke("answer_prompt", { id: ev.id, response }).catch(() => {});
      break;
    }
    default:
      break;
  }
}

async function answerPrompt(tab, ev) {
  const where = tab.session.name || tab.session.host;
  if (ev.kind === "hostkey-new") {
    return modal({
      title: `${ev.title}: ${where}`,
      body: h("div", { class: "msg mono", text: ev.message }),
      wide: true,
      buttons: [
        { label: "Cancel", value: null },
        { label: "Connect once", value: ["once"] },
        { label: "Trust and save", primary: true, value: ["save"] },
      ],
    });
  }
  if (ev.kind === "hostkey-changed") {
    return modal({
      title: `${ev.title}: ${where}`,
      warn: true,
      wide: true,
      body: h("div", { class: "msg mono", text: ev.message }),
      buttons: [
        { label: "Disconnect", primary: true, value: null },
        { label: "Connect once", value: ["once"] },
        { label: "Replace saved key", danger: true, value: ["save"] },
      ],
    });
  }
  // Text prompts: password, passphrase, username, keyboard-interactive.
  const inputs = (ev.fields || []).map((f) => ({
    f,
    el: h("input", { type: f.echo ? "text" : "password", spellcheck: "false" }),
  }));
  const canSave = ev.kind === "password" && !!tab.session.id;
  const save = h("input", { type: "checkbox", checked: false });
  const body = h(
    "div",
    { style: "display:flex;flex-direction:column;gap:10px" },
    ev.message ? h("div", { class: "msg", text: ev.message }) : null,
    ...inputs.map(({ f, el }) => h("label", {}, f.label.replace(/:\s*$/, ""), el)),
    canSave ? h("label", { class: "check" }, save, "Save password") : null,
  );
  return modal({
    title: `${ev.title}: ${where}`,
    body,
    buttons: [
      { label: "Cancel", value: null },
      {
        label: "OK",
        primary: true,
        value: () => {
          const values = inputs.map(({ el }) => el.value);
          if (ev.kind === "password") values.push(canSave && save.checked ? "1" : "0");
          return values;
        },
      },
    ],
  });
}

function activateTab(id) {
  activeTabId = id;
  for (const t of tabs.values()) {
    const on = t.id === id;
    t.pane.classList.toggle("hidden", !on);
    t.tabEl.classList.toggle("active", on);
  }
  $("#welcome").classList.toggle("hidden", tabs.size > 0);
  const tab = tabs.get(id);
  if (tab) {
    tab.tabEl.scrollIntoView({ block: "nearest", inline: "nearest" });
    requestAnimationFrame(() => {
      try {
        tab.fit.fit();
      } catch {
        /* ignore */
      }
      tab.term.focus();
    });
  }
  updateStatus();
}

function disconnectTab(tab) {
  if (tab.connId) invoke("ssh_disconnect", { tabId: tab.connId }).catch(() => {});
}

function reconnectTab(tab) {
  if (tab.status !== "closed") {
    disconnectTab(tab);
    tab.gen += 1; // ignore the old connection's remaining events
    setTabStatus(tab, "closed");
  }
  termLine(tab.term, "\r\n--- Reconnecting ---", "36");
  setTimeout(() => connectTab(tab), 300);
}

function closeTab(id) {
  const tab = tabs.get(id);
  if (!tab) return;
  disconnectTab(tab);
  tab.gen += 1;
  tab.term.dispose();
  tab.pane.remove();
  tab.tabEl.remove();
  const ids = [...tabs.keys()];
  const idx = ids.indexOf(id);
  tabs.delete(id);
  if (activeTabId === id) {
    const next = ids[idx + 1] || ids[idx - 1];
    activeTabId = null;
    if (next && tabs.has(next)) activateTab(next);
    else {
      $("#welcome").classList.toggle("hidden", tabs.size > 0);
      updateStatus();
    }
  }
}

function cycleTab(dir) {
  const ids = [...tabs.keys()];
  if (!ids.length) return;
  const idx = ids.indexOf(activeTabId);
  activateTab(ids[(idx + dir + ids.length) % ids.length]);
}

function updateStatus() {
  const tab = tabs.get(activeTabId);
  const conn = $("#st-conn");
  const kex = $("#st-kex");
  const size = $("#st-size");
  kex.replaceChildren();
  if (!tab) {
    conn.textContent = "Not connected";
    size.textContent = "";
    return;
  }
  const s = tab.session;
  const state = { connecting: "Connecting", connected: "Connected", closed: "Disconnected" }[tab.status] || tab.status;
  const via = tab.status === "connected" && tab.auth ? ` via ${tab.auth.charAt(0).toLowerCase()}${tab.auth.slice(1)}` : "";
  conn.textContent = `${s.username ? s.username + "@" : ""}${s.host}:${s.port}  \u2022  ${state}${via}`;
  if (tab.kex) {
    kex.append(
      h("span", { class: "badge " + (tab.kex.pq ? "pq" : "classic"), text: tab.kex.pq ? "PQ" : "Classical" }),
      ` ${tab.kex.kex}  \u2022  ${tab.kex.cipher}  \u2022  host key ${tab.kex.host_key}`,
    );
  }
  size.textContent = `${tab.term.cols} \u00D7 ${tab.term.rows}`;
}

// ---------------------------------------------------------------------------
// Toolbar actions
// ---------------------------------------------------------------------------

function parseQuick(text) {
  const t = text.trim();
  if (!t) return null;
  let user = "";
  let rest = t;
  const at = t.lastIndexOf("@");
  if (at >= 0) {
    user = t.slice(0, at);
    rest = t.slice(at + 1);
  }
  let host = rest;
  let port = 22;
  const v6 = rest.match(/^\[(.+)\](?::(\d+))?$/);
  if (v6) {
    host = v6[1];
    if (v6[2]) port = parseInt(v6[2], 10);
  } else if ((rest.match(/:/g) || []).length === 1) {
    const [hh, pp] = rest.split(":");
    host = hh;
    port = parseInt(pp, 10) || 22;
  }
  return { ...blankSession(), name: t, host, port, username: user };
}

function currentSession() {
  const tab = tabs.get(activeTabId);
  if (tab) return { session: tab.session, tabId: tab.status === "connected" ? tab.connId : null };
  if (selected && selected.type === "session") {
    const s = sessionById(selected.id);
    if (s) return { session: s, tabId: null };
  }
  return null;
}

async function openSftp(session, tabId) {
  try {
    const note = await invoke("open_winscp", { session, tabId });
    if (note) await message("WinSCP needs a .ppk key", note);
  } catch (e) {
    showError(e);
  }
}

async function importSecureCrt() {
  let defaultPath = "";
  try {
    defaultPath = await invoke("default_securecrt_path");
  } catch {
    /* ignore */
  }
  const path = h("input", { value: defaultPath, spellcheck: "false", placeholder: "e.g. D:\\VanDykeSettings\\Sessions" });
  const browse = h("button", {
    text: "Browse...",
    onclick: async () => {
      const p = await openDialog({ directory: true, multiple: false, title: "SecureCRT Sessions folder" });
      if (typeof p === "string") path.value = p;
    },
  });
  const pass = h("input", { type: "password", placeholder: "Only if you set one in SecureCRT" });
  const withPw = h("input", { type: "checkbox", checked: true });
  const body = h(
    "div",
    { style: "display:flex;flex-direction:column;gap:10px" },
    h(
      "div",
      { class: "note" },
      "Choose SecureCRT's Sessions folder (the one containing your .ini files and folders). " +
        "Folders, hosts, ports, usernames and key files are imported. Importing again updates existing sessions.",
    ),
    h("label", {}, "Sessions folder", h("div", { class: "with-btn" }, path, browse)),
    h("label", { class: "check" }, withPw, "Import saved passwords into Windows Credential Manager"),
    h("label", {}, "SecureCRT configuration passphrase", pass),
  );
  const go = await modal({
    title: "Import from SecureCRT",
    body,
    wide: true,
    buttons: [
      { label: "Cancel", value: null },
      { label: "Import", primary: true, value: () => ({ path: path.value.trim(), passphrase: pass.value, withPw: withPw.checked }) },
    ],
  });
  if (!go || !go.path) return;
  try {
    const r = await invoke("import_securecrt", {
      path: go.path,
      passphrase: go.passphrase || null,
      importPasswords: go.withPw,
    });
    await reload();
    const parts = [
      h("div", { class: "msg", text: `Imported ${r.imported} session(s); ${r.passwords} saved password(s) moved to Credential Manager.` }),
    ];
    if (r.unsupported.length) {
      parts.push(
        h("div", { class: "note", text: `${r.unsupported.length} session(s) use protocols SSHConsole cannot open yet:` }),
        h("ul", {}, ...r.unsupported.map((u) => h("li", { text: u }))),
      );
    }
    if (r.passwordErrors.length) {
      parts.push(
        h("div", { class: "note", text: "Passwords that could not be imported:" }),
        h("ul", {}, ...r.passwordErrors.map((u) => h("li", { text: u }))),
      );
    }
    if (r.skipped.length) {
      parts.push(h("div", { class: "note", text: "Skipped:" }), h("ul", {}, ...r.skipped.map((u) => h("li", { text: u }))));
    }
    await modal({ title: "Import complete", body: h("div", {}, ...parts), wide: true });
  } catch (e) {
    showError(e);
  }
}

// ---------------------------------------------------------------------------
// Backup and restore
// ---------------------------------------------------------------------------

const BACKUP_FILTERS = [{ name: "SSHConsole backup", extensions: ["sshcbackup"] }];

async function backupMenu() {
  const choice = await modal({
    title: "Backup",
    body: h(
      "div",
      { class: "msg" },
      "A backup is one encrypted file with your sessions, folders, settings, trusted host keys and saved passwords. " +
        "Use it to move SSHConsole to a new PC, or keep it somewhere safe.",
    ),
    buttons: [
      { label: "Cancel", value: null },
      { label: "Restore from backup...", value: "restore" },
      { label: "Create backup...", primary: true, value: "export" },
    ],
  });
  if (choice === "export") await exportBackup();
  else if (choice === "restore") await restoreBackup();
}

async function exportBackup() {
  const pass1 = h("input", { type: "password" });
  const pass2 = h("input", { type: "password" });
  const err = h("div", { class: "note", style: "color:var(--danger)" });
  const pass = await modal({
    title: "Create backup",
    body: h(
      "div",
      { style: "display:flex;flex-direction:column;gap:10px" },
      h(
        "div",
        { class: "note" },
        "Choose a passphrase for this backup. You will need it to restore. " +
          "If you forget it, the backup cannot be opened by anyone, including you.",
      ),
      h("label", {}, "Passphrase (at least 8 characters)", pass1),
      h("label", {}, "Repeat passphrase", pass2),
      err,
    ),
    buttons: [
      { label: "Cancel", value: null },
      {
        label: "Choose file...",
        primary: true,
        validate: () => {
          if (pass1.value.length < 8) {
            err.textContent = "Use at least 8 characters.";
            return false;
          }
          if (pass1.value !== pass2.value) {
            err.textContent = "The passphrases do not match.";
            return false;
          }
          return true;
        },
        value: () => pass1.value,
      },
    ],
  });
  if (!pass) return;
  const today = new Date().toISOString().slice(0, 10);
  const path = await saveDialog({ title: "Save backup", defaultPath: `SSHConsole-backup-${today}.sshcbackup`, filters: BACKUP_FILTERS });
  if (!path) return;
  try {
    const r = await invoke("export_backup", { path, passphrase: pass });
    await message(
      "Backup created",
      `Saved ${r.sessions} session(s), ${r.passwords} saved password(s) and ${r.hostKeys} trusted host key(s) to:\n${path}`,
    );
  } catch (e) {
    showError(e);
  }
}

async function restoreBackup() {
  const path = await openDialog({ title: "Choose backup file", multiple: false, directory: false, filters: BACKUP_FILTERS });
  if (typeof path !== "string") return;
  const pass = h("input", { type: "password" });
  const mode = h(
    "select",
    {},
    h("option", { value: "replace", text: "Replace: make this PC match the backup", selected: data.sessions.length === 0 }),
    h("option", { value: "merge", text: "Merge: add and update sessions, keep the rest", selected: data.sessions.length > 0 }),
  );
  const go = await modal({
    title: "Restore backup",
    body: h(
      "div",
      { style: "display:flex;flex-direction:column;gap:10px" },
      h("div", { class: "msg mono", text: path }),
      h("label", {}, "Backup passphrase", pass),
      h("label", {}, "How to restore", mode),
      h("div", { class: "note" }, "Replace removes sessions that are not in the backup. Merge never removes anything."),
    ),
    buttons: [
      { label: "Cancel", value: null },
      { label: "Restore", primary: true, value: () => ({ passphrase: pass.value, mode: mode.value }) },
    ],
  });
  if (!go) return;
  try {
    $("#st-conn").textContent = "Restoring backup...";
    const r = await invoke("restore_backup", { path, passphrase: go.passphrase, mode: go.mode });
    await reload();
    applySettingsToTabs();
    await message(
      "Backup restored",
      `Restored ${r.sessions} session(s), ${r.passwords} saved password(s) and ${r.hostKeys} trusted host key(s).`,
    );
  } catch (e) {
    await reload().catch(() => {});
    showError(e);
  } finally {
    updateStatus();
  }
}

function applySettingsToTabs() {
  const st = data.settings || {};
  for (const t of tabs.values()) {
    t.term.options.fontFamily = st.fontFamily || "Consolas, monospace";
    t.term.options.fontSize = st.fontSize || 14;
    t.term.options.scrollback = st.scrollback || 10000;
    t.term.options.theme = currentTheme();
    applyPaneTheme(t.pane);
    try {
      t.fit.fit();
    } catch {
      /* ignore */
    }
  }
}

async function openSettings() {
  const st = { ...data.settings };
  const winscp = h("input", { value: st.winscpPath || "", spellcheck: "false", placeholder: "Auto-detect" });
  const browse = h("button", {
    text: "Browse...",
    onclick: async () => {
      const p = await openDialog({
        multiple: false,
        directory: false,
        title: "Locate WinSCP.exe",
        filters: [{ name: "WinSCP", extensions: ["exe"] }],
      });
      if (typeof p === "string") winscp.value = p;
    },
  });
  const font = h("input", { value: st.fontFamily || "", spellcheck: "false" });
  const size = h("input", { type: "number", min: "8", max: "32", value: String(st.fontSize || 14) });
  const scroll = h("input", { type: "number", min: "500", max: "200000", step: "500", value: String(st.scrollback || 10000) });
  const theme = h(
    "select",
    {},
    h("option", { value: "light", text: "White background", selected: st.terminalTheme !== "dark" }),
    h("option", { value: "dark", text: "Dark background", selected: st.terminalTheme === "dark" }),
  );
  const cos = h("input", { type: "checkbox", checked: !!st.copyOnSelect });
  const rcp = h("input", { type: "checkbox", checked: !!st.rightClickPaste });
  const cmp = h("input", { type: "checkbox", checked: st.confirmMultilinePaste !== false });
  const body = h(
    "div",
    { style: "display:flex;flex-direction:column;gap:10px" },
    h("label", {}, "WinSCP location", h("div", { class: "with-btn" }, winscp, browse)),
    h("label", {}, "Terminal colors", theme),
    h("label", {}, "Terminal font", font),
    h("div", { class: "row" }, h("label", {}, "Font size", size), h("label", {}, "Scrollback lines", scroll)),
    h("label", { class: "check" }, cos, "Copy text when selected"),
    h("label", { class: "check" }, rcp, "Right-click pastes"),
    h("label", { class: "check" }, cmp, "Confirm before pasting multiple lines"),
  );
  const result = await modal({
    title: "Settings",
    body,
    wide: true,
    buttons: [
      { label: "Cancel", value: null },
      {
        label: "Save",
        primary: true,
        value: () => ({
          ...st,
          winscpPath: winscp.value.trim(),
          fontFamily: font.value.trim() || "Consolas, monospace",
          fontSize: parseInt(size.value, 10) || 14,
          scrollback: parseInt(scroll.value, 10) || 10000,
          copyOnSelect: cos.checked,
          rightClickPaste: rcp.checked,
          confirmMultilinePaste: cmp.checked,
          terminalTheme: theme.value,
        }),
      },
    ],
  });
  if (!result) return;
  try {
    await invoke("save_settings", { settings: result });
    data.settings = result;
    for (const t of tabs.values()) {
      t.term.options.fontFamily = result.fontFamily;
      t.term.options.fontSize = result.fontSize;
      t.term.options.scrollback = result.scrollback;
      t.term.options.theme = currentTheme();
      applyPaneTheme(t.pane);
      try {
        t.fit.fit();
      } catch {
        /* ignore */
      }
    }
  } catch (e) {
    showError(e);
  }
}

// ---------------------------------------------------------------------------
// Wiring
// ---------------------------------------------------------------------------

function wire() {
  $("#btn-new").addEventListener("click", async () => {
    const folder = selected && selected.type === "folder" ? selected.path : "";
    const s = await editSession(blankSession(folder));
    if (s && (await confirmBox("Session saved", `Connect to ${s.name} now?`, "Connect"))) openSession(s);
  });
  $("#btn-new-folder").addEventListener("click", () => newFolder(selected && selected.type === "folder" ? selected.path : ""));
  $("#btn-import").addEventListener("click", importSecureCrt);
  $("#btn-settings").addEventListener("click", openSettings);
  $("#btn-backup").addEventListener("click", backupMenu);
  $("#tab-list").addEventListener("click", (e) => {
    e.stopPropagation();
    tabListMenu(e);
  });
  // Mouse wheel scrolls the tab strip sideways.
  $("#tabs").addEventListener(
    "wheel",
    (e) => {
      if (Math.abs(e.deltaY) > Math.abs(e.deltaX)) {
        e.preventDefault();
        $("#tabs").scrollLeft += e.deltaY;
      }
    },
    { passive: false },
  );
  $("#btn-sftp").addEventListener("click", () => {
    const cur = currentSession();
    if (!cur) return message("SFTP", "Open a tab or select a session first.");
    openSftp(cur.session, cur.tabId);
  });
  $("#btn-reconnect").addEventListener("click", () => {
    const tab = tabs.get(activeTabId);
    if (tab) reconnectTab(tab);
  });
  $("#quick").addEventListener("keydown", (e) => {
    if (e.key !== "Enter") return;
    const s = parseQuick(e.target.value);
    if (!s) return;
    e.target.value = "";
    openSession(s);
  });
  $("#filter").addEventListener("input", renderTree);
  $("#tree").addEventListener("keydown", (e) => {
    if (!selected || selected.type !== "session") return;
    const s = sessionById(selected.id);
    if (!s) return;
    if (e.key === "Enter") openSession(s);
    else if (e.key === "Delete") deleteSession(s);
    else if (e.key === "F2") editSession(s);
  });
  $("#tree").addEventListener("contextmenu", (e) => {
    if (e.target.closest(".node")) return;
    e.preventDefault();
    showMenu(e, [
      { label: "New session...", action: () => editSession(blankSession()) },
      { label: "New folder...", action: () => newFolder("") },
    ]);
  });
  $("#tree").addEventListener("dragover", (e) => e.preventDefault());
  $("#tree").addEventListener("drop", (e) => {
    if (e.target.closest(".folder")) return;
    e.preventDefault();
    moveSession(e.dataTransfer.getData("text/session-id"), "");
  });

  document.addEventListener("click", (e) => {
    if (!e.target.closest("#menu")) hideMenu();
  });
  window.addEventListener("blur", hideMenu);

  // App shortcuts. Capture phase so they work while a terminal has focus.
  window.addEventListener(
    "keydown",
    (e) => {
      if ($("#modal-root").children.length) return;
      if (e.ctrlKey && e.key === "Tab") {
        e.preventDefault();
        e.stopPropagation();
        cycleTab(e.shiftKey ? -1 : 1);
      } else if (e.ctrlKey && e.shiftKey && e.code === "KeyS") {
        e.preventDefault();
        e.stopPropagation();
        $("#btn-sftp").click();
      } else if (e.ctrlKey && e.shiftKey && e.code === "KeyW") {
        e.preventDefault();
        e.stopPropagation();
        if (activeTabId) closeTab(activeTabId);
      } else if (e.ctrlKey && e.shiftKey && e.code === "KeyF") {
        e.preventDefault();
        e.stopPropagation();
        $("#filter").focus();
      }
    },
    true,
  );

  // Resizable sidebar.
  const sidebar = $("#sidebar");
  const width = storageGet("sidebarWidth", 300);
  sidebar.style.width = width + "px";
  $("#splitter").addEventListener("mousedown", (e) => {
    e.preventDefault();
    const startX = e.clientX;
    const startW = sidebar.offsetWidth;
    const move = (ev) => {
      sidebar.style.width = Math.max(180, Math.min(700, startW + ev.clientX - startX)) + "px";
    };
    const up = () => {
      window.removeEventListener("mousemove", move);
      window.removeEventListener("mouseup", up);
      storageSet("sidebarWidth", sidebar.offsetWidth);
      const tab = tabs.get(activeTabId);
      if (tab)
        try {
          tab.fit.fit();
        } catch {
          /* ignore */
        }
    };
    window.addEventListener("mousemove", move);
    window.addEventListener("mouseup", up);
  });
}

wire();
reload().catch(showError);
