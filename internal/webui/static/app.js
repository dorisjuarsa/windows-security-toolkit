(() => {
  "use strict";

  const state = {
    version: "3.0.0",
    hasLocalConfig: false,
    config: {},
    live: null,
    versionStatus: null,
    chromeUrls: [],
    chromeExts: [],
    fwRules: [],
    sshSources: [],
    apps: [],
    appExists: {},
    snapshots: [],
    users: [],
    logCount: 0,
    busy: false,
  };

  const $ = (id) => document.getElementById(id);

  function showToast(msg, type = "info") {
    const el = $("toast");
    el.textContent = msg;
    el.className = "toast " + (type === "ok" ? "ok" : type === "err" ? "err" : "");
    clearTimeout(el._timer);
    el._timer = setTimeout(() => el.classList.add("hidden"), 4200);
  }

  function escapeHtml(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  async function api(url, opts = {}) {
    const res = await fetch(url, {
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
      ...opts,
    });
    const data = await res.json().catch(() => ({ ok: false, error: "Respons tidak valid" }));
    if (!res.ok || data.ok === false) {
      throw new Error(data.error || data.message || `HTTP ${res.status}`);
    }
    return data;
  }

  function setBusy(on, label = "Menjalankan proses...") {
    state.busy = on;
    $("busyBanner").classList.toggle("hidden", !on);
    $("busyLabel").textContent = label;
    document.querySelectorAll(".btn-primary, .btn-danger").forEach((b) => {
      if (b.id !== "btnAppQuit") b.disabled = on;
    });
  }

  function setScanLock(on, title = "Memindai Kondisi Nyata PC...", sub = "Menyelaraskan status keamanan, daftar user, firewall, dan optimasi. Mohon tunggu hingga selesai.", showLiveLine = false) {
    const ov = $("scanOverlay");
    if (!ov) return;
    if (on) {
      $("scanOverlayTitle").textContent = title;
      $("scanOverlaySub").textContent = sub;
      const liveEl = $("scanOverlayLive");
      if (liveEl) {
        liveEl.classList.toggle("hidden", !showLiveLine);
        if (showLiveLine) liveEl.textContent = "Menyiapkan eksekusi...";
      }
      ov.classList.remove("hidden");
    } else {
      ov.classList.add("hidden");
    }
  }

  // ---- NAVIGATION ----
  function switchTab(tabName) {
    document.querySelectorAll(".nav-item").forEach((b) => {
      b.classList.toggle("active", b.dataset.tab === tabName);
    });
    document.querySelectorAll(".panel").forEach((p) => {
      p.classList.toggle("active", p.id === "tab-" + tabName);
    });
    if (tabName === "utility") {
      refreshUtilityLive();
    }
  }

  document.querySelectorAll(".nav-item").forEach((b) => {
    b.addEventListener("click", () => switchTab(b.dataset.tab));
  });
  $("btnJumpLogs").addEventListener("click", () => switchTab("logs"));

  // ---- MODAL HELPER ----
  function openModal(title, bodyHtml, buttons) {
    $("modalTitle").textContent = title;
    $("modalBody").innerHTML = bodyHtml;
    const foot = $("modalFoot");
    foot.innerHTML = "";
    buttons.forEach((cfg) => {
      const btn = document.createElement("button");
      btn.className = "btn " + (cfg.cls || "btn-secondary");
      btn.textContent = cfg.label;
      btn.addEventListener("click", () => cfg.onClick(closeModal));
      foot.appendChild(btn);
    });
    $("modalBackdrop").classList.remove("hidden");
  }
  function closeModal() {
    $("modalBackdrop").classList.add("hidden");
  }
  $("modalClose").addEventListener("click", closeModal);
  $("modalBackdrop").addEventListener("click", (e) => {
    if (e.target === $("modalBackdrop")) closeModal();
  });

  // ---- LOG TERMINAL & SSE ----
  function appendLog(entry) {
    const term = $("logTerminal");
    const div = document.createElement("div");
    div.className = "log-line log-" + (entry.level || "INFO");
    div.innerHTML = `<span class="log-ts">[${escapeHtml(entry.timestamp || "")}]</span>[${escapeHtml(entry.level || "INFO")}] ${escapeHtml(entry.message || "")}`;
    term.appendChild(div);
    term.scrollTop = term.scrollHeight;
    state.logCount++;
    $("logCounter").textContent = String(state.logCount);

    // Tampilkan 1 baris progres terbaru di dalam Overlay Lock agar user langsung melihat proses berjalan
    const liveEl = $("scanOverlayLive");
    if (liveEl && !liveEl.classList.contains("hidden") && entry.message) {
      liveEl.textContent = `[${entry.level || "INFO"}] ${entry.message}`;
    }
  }

  function startLogStream() {
    const es = new EventSource("/api/logs/stream");
    es.onmessage = (ev) => {
      try {
        appendLog(JSON.parse(ev.data));
      } catch {}
    };
  }

  // ---- CONFIG <-> UI ----
  function loadConfigIntoUI(cfg) {
    state.config = cfg || {};
    const m = cfg.modules || {};
    $("mOperator").checked = m.enable_operator_account_hardening !== false;
    $("mUac").checked = m.enable_uac_hardening !== false;
    $("mRansomware").checked = m.enable_ransomware_script_protection !== false;
    $("mOffice").checked = m.enable_office_macro_hardening !== false;
    $("mDefender").checked = m.enable_defender_cfa !== false;
    $("mFirewall").checked = m.enable_firewall_hardening !== false;
    $("mUsb").checked = m.enable_usb_control !== false;
    $("mChrome").checked = m.enable_chrome_policy !== false;
    $("mSsh").checked = m.enable_openssh_server !== false;

    const usb = cfg.usb_storage || {};
    $("selMainUsbMode").value = usb.mode || "Disable";
    $("chkUsbMtp").checked = usb.block_wpd_mobile_mtp !== false;

    const chr = cfg.chrome_policy || {};
    state.chromeUrls = Array.isArray(chr.url_allowlist) ? [...chr.url_allowlist] : [];
    state.chromeExts = Array.isArray(chr.extension_allowlist) ? [...chr.extension_allowlist] : [];
    renderChromeLists();

    const fw = cfg.firewall || {};
    state.fwRules = Array.isArray(fw.custom_rules) ? fw.custom_rules.map((r) => ({ ...r })) : [];
    renderFwTable();

    const ssh = cfg.openssh_server || {};
    $("inpSshPort").value = ssh.port || 22;
    $("chkSshPwAuth").checked = ssh.allow_password_auth !== false;
    state.sshSources = Array.isArray(ssh.allowed_sources) ? [...ssh.allowed_sources] : ["LocalSubnet"];
    $("txtSshKeys").value = Array.isArray(ssh.authorized_public_keys) ? ssh.authorized_public_keys.join("\n") : "";
    renderSshSources();
    renderSshUsers();

    // Flatten whitelisted_apps into editable row list
    state.apps = [];
    (cfg.whitelisted_apps || []).forEach((app) => {
      (app.paths || []).forEach((p) => {
        state.apps.push({
          name: app.name || "",
          category: app.category || "InternalApp",
          path: p,
          allow_defender_cfa: app.allow_defender_cfa !== false,
          allow_firewall: app.allow_firewall !== false,
        });
      });
    });
    renderAppsTable();
  }

  function buildGroupedApps() {
    const map = new Map();
    state.apps.forEach((row) => {
      const key = `${row.name}|${row.category}|${row.allow_defender_cfa}|${row.allow_firewall}`;
      if (!map.has(key)) {
        map.set(key, {
          name: row.name,
          category: row.category,
          paths: [],
          allow_defender_cfa: row.allow_defender_cfa,
          allow_firewall: row.allow_firewall,
        });
      }
      map.get(key).paths.push(row.path);
    });
    return Array.from(map.values());
  }

  function buildOpenSshPayload() {
    const allowedUsers = [];
    document.querySelectorAll("#sshUsersBox input[type='checkbox']:checked").forEach((cb) => {
      allowedUsers.push(cb.value);
    });
    if (allowedUsers.length === 0) allowedUsers.push("Service");
    const keys = $("txtSshKeys").value.split(/\r?\n/).map((s) => s.trim()).filter((s) => s && !s.startsWith("#"));
    return {
      port: Math.max(1, Math.min(65535, parseInt($("inpSshPort").value, 10) || 22)),
      default_shell_powershell: true,
      allow_password_auth: $("chkSshPwAuth").checked,
      allowed_users: allowedUsers,
      allowed_sources: state.sshSources.length > 0 ? state.sshSources : ["LocalSubnet"],
      authorized_public_keys: keys,
    };
  }

  function collectFullLocalOverride() {
    return {
      chrome_policy: {
        mode: "whitelist_only",
        apply_to_operators_only: true,
        url_allowlist: state.chromeUrls,
        extension_allowlist: state.chromeExts,
      },
      firewall: { custom_rules: state.fwRules },
      openssh_server: buildOpenSshPayload(),
      whitelisted_apps: buildGroupedApps(),
    };
  }

  // ---- LIVE STATE RENDERING ----
  function setStat(id, text, cls) {
    const el = $(id);
    el.textContent = text;
    el.className = "stat-val " + cls;
  }
  function setTag(id, text, cls) {
    const el = $(id);
    el.textContent = text;
    el.className = "badge " + cls;
  }

  function renderLiveState(data) {
    state.live = data;
    const sys = data.sys_info || {};
    const live = data.live_state || {};
    const h = live.Hardening || {};
    const usb = data.usb || live.Usb || {};
    const chr = data.chrome || live.Chrome || {};
    const def = live.Defender || {};
    const fw = live.Firewall || {};
    const ssh = data.ssh_status || {};

    $("hdrHwid").textContent = sys.DeviceId || "PC-0000-0000-0000";
    $("hdrAdminBadge").textContent = sys.IsAdmin ? "Administrator" : "Standard User";
    $("hdrAdminBadge").className = "badge " + (sys.IsAdmin ? "badge-ok" : "badge-danger");
    $("hdrVboxBadge").classList.toggle("hidden", !sys.IsVirtualBox);
    $("hdrSysLine").textContent =
      `PC: ${sys.ComputerName || "-"} | ${sys.OsFamily || "Windows"} (${sys.EditionID || "-"}) | ` +
      `${sys.CpuSummary || "-"} | RAM ${sys.RamText || "-"} | C: ${sys.DiskCSummary || "-"} | IP ${sys.PrimaryIp || "-"}`;

    // Dashboard cards
    setStat("stWsh", h.WshDisabled ? "Diblokir (Aman)" : "Aktif (Default)", h.WshDisabled ? "val-ok" : "val-warn");

    const usbMode = usb.Mode || "Enable";
    if (usbMode === "Disable") {
      setStat("stUsb", "Diblokir (Disable)", "val-ok");
      setTag("badgeUsbLive", "STATUS PC: DIBLOKIR TOTAL", "badge-ok");
      $("chkUsbBlock").checked = true;
      $("chkUsbReadOnly").disabled = false;
      $("chkUsbReadOnly").checked = false;
    } else if (usbMode === "ReadOnly") {
      setStat("stUsb", "Hanya Baca (ReadOnly)", "val-warn");
      setTag("badgeUsbLive", "STATUS PC: HANYA BACA", "badge-warn");
      $("chkUsbBlock").checked = true;
      $("chkUsbReadOnly").disabled = false;
      $("chkUsbReadOnly").checked = true;
    } else {
      setStat("stUsb", "Aktif (Enable)", "val-warn");
      setTag("badgeUsbLive", "STATUS PC: DIIZINKAN PENUH", "badge-warn");
      $("chkUsbBlock").checked = false;
      $("chkUsbReadOnly").checked = false;
      $("chkUsbReadOnly").disabled = true;
    }
    if (usbMode !== "Enable") $("selMainUsbMode").value = usbMode;

    if (chr.IsConfigured) {
      if (chr.Scope === "OperatorOnly") {
        setStat("stChrome", `Khusus Op (${chr.AllowlistCount || 0} Allow)`, "val-ok");
        setTag("badgeChromeScope", chr.ScopeLabel || "Khusus Operator", "badge-ok");
        setTag("tagChrome", `Khusus Operator (${chr.OperatorCount || 0})`, "badge-ok");
      } else {
        setStat("stChrome", "HKLM Lama! (Terapkan)", "val-warn");
        setTag("badgeChromeScope", chr.ScopeLabel || "HKLM Lama", "badge-warn");
        setTag("tagChrome", "HKLM Lama - Terapkan Ulang", "badge-warn");
      }
    } else {
      setStat("stChrome", "Belum Diatur", "val-warn");
      setTag("badgeChromeScope", "Belum Diatur", "badge-warn");
      setTag("tagChrome", "Belum Diatur", "badge-warn");
    }

    setStat("stFirewall", fw.AllProfilesEnabled ? "Aktif (Semua Profil)" : "Sebagian Nonaktif", fw.AllProfilesEnabled ? "val-ok" : "val-danger");
    const cfaMode = def.CfaMode || "Disabled";
    setStat("stCfa", cfaMode === "Enabled" ? "Aktif (Enabled)" : cfaMode, cfaMode === "Enabled" ? "val-ok" : "val-warn");

    state.users = Array.isArray(data.users) ? data.users : (data.users ? [data.users] : []);
    const svcCnt = state.users.filter((u) => u.IsAdmin && u.Enabled).length;
    const opCnt = state.users.filter((u) => !u.IsAdmin && u.Enabled).length;
    setStat("stAccounts", `${svcCnt} Service, ${opCnt} Operator`, svcCnt >= 1 && opCnt >= 1 ? "val-ok" : "val-warn");

    const sshLabel = ssh.Label || "Nonaktif";
    setStat("stSsh", sshLabel, ssh.ServiceStatus === "Running" && ssh.IsHardened ? "val-ok" : "val-muted");
    setTag("badgeSshLive", sshLabel, ssh.ServiceStatus === "Running" ? "badge-ok" : "badge-neutral");

    setStat("stConfig", state.hasLocalConfig ? "Dual JSON (Lokal Aktif)" : "Default (config.json)", state.hasLocalConfig ? "val-ok" : "val-muted");

    // Tab 1 module badges
    setTag("tagOperator", `${svcCnt} Service, ${opCnt} Operator`, svcCnt >= 1 && opCnt >= 1 ? "badge-ok" : "badge-warn");
    setTag("tagUac", h.UacHardened ? "Aktif" : "Default", h.UacHardened ? "badge-ok" : "badge-warn");
    setTag("tagRansomware", h.WshDisabled && h.AutoRunDisabled ? "Aktif" : "Default", h.WshDisabled && h.AutoRunDisabled ? "badge-ok" : "badge-warn");
    setTag("tagOffice", h.OfficeMacroHardened ? "Aktif" : "Default", h.OfficeMacroHardened ? "badge-ok" : "badge-warn");
    setTag("tagDefender", cfaMode !== "Disabled" ? cfaMode : "Nonaktif", cfaMode === "Enabled" ? "badge-ok" : "badge-warn");
    setTag("tagFirewall", fw.AllProfilesEnabled && (fw.ToolkitRulesCount || 0) > 0 ? "Aktif" : "Default", fw.AllProfilesEnabled && (fw.ToolkitRulesCount || 0) > 0 ? "badge-ok" : "badge-warn");
    setTag("tagUsb", `PC: ${usbMode}`, usbMode === "Disable" ? "badge-ok" : "badge-warn");
    setTag("tagSsh", ssh.ServiceStatus === "Running" ? "Aktif" : "Nonaktif", ssh.ServiceStatus === "Running" ? "badge-ok" : "badge-neutral");

    // Populate live Chrome lists if active
    if (chr.IsConfigured && Array.isArray(chr.UrlAllowlist) && chr.UrlAllowlist.length > 0) {
      state.chromeUrls = [...chr.UrlAllowlist];
      if (Array.isArray(chr.ExtensionAllowlist)) state.chromeExts = [...chr.ExtensionAllowlist];
      renderChromeLists();
    }

    state.appExists = data.app_exists || {};
    renderUsersTable();
    renderSshUsers();
    renderAppsTable();
    renderUtilityState(data.utility || {});

    state.snapshots = Array.isArray(data.snapshots) ? data.snapshots : (data.snapshots ? [data.snapshots] : []);
    renderSnapshots();
  }

  // ---- TAB 2: USERS ----
  function renderUsersTable() {
    const tb = $("tbodyUsers");
    if (state.users.length === 0) {
      tb.innerHTML = `<tr><td colspan="6" class="empty-cell">Belum ada akun lokal non-bawaan terdeteksi.</td></tr>`;
      return;
    }
    tb.innerHTML = "";
    state.users.forEach((u) => {
      const tr = document.createElement("tr");
      const roleBadge = u.IsAdmin ? `<span class="badge badge-danger">Service</span>` : `<span class="badge badge-ok">Operator</span>`;
      const stBadge = u.Enabled ? `<span class="badge badge-ok">Aktif</span>` : `<span class="badge badge-neutral">Nonaktif</span>`;
      tr.innerHTML = `
        <td><strong>${escapeHtml(u.Name)}</strong>${u.IsCurrentUser ? ' <span class="badge badge-info">Login</span>' : ""}</td>
        <td>${escapeHtml(u.FullName || "")}</td>
        <td>${roleBadge}</td>
        <td>${stBadge}</td>
        <td class="muted">${escapeHtml(u.Notes || "")}</td>
        <td>
          <div class="action-group">
            <button class="btn btn-ghost btn-sm" data-act="rename">Rename</button>
            <button class="btn btn-ghost btn-sm" data-act="role">Ganti Role</button>
            <button class="btn btn-ghost btn-sm" data-act="pw">Password</button>
            <button class="btn btn-ghost btn-sm" data-act="toggle">${u.Enabled ? "Nonaktifkan" : "Aktifkan"}</button>
            <button class="btn btn-danger btn-sm" data-act="delete">Hapus</button>
          </div>
        </td>`;
      tr.querySelector('[data-act="rename"]').addEventListener("click", () => openRenameUserModal(u));
      tr.querySelector('[data-act="role"]').addEventListener("click", () => handleRoleSwitch(u));
      tr.querySelector('[data-act="pw"]').addEventListener("click", () => openResetPwModal(u));
      tr.querySelector('[data-act="toggle"]').addEventListener("click", () => handleToggleUser(u));
      tr.querySelector('[data-act="delete"]').addEventListener("click", () => openDeleteUserModal(u));
      tb.appendChild(tr);
    });
  }

  $("btnAddUser").addEventListener("click", () => {
    openModal(
      "Tambah User Lokal Baru",
      `<div class="form-grid">
        <label>Username (tanpa spasi)<input type="text" id="mUName" placeholder="Operator" /></label>
        <label>Nama Tampilan (Full Name)<input type="text" id="mUFull" placeholder="Operator" /></label>
        <label>Role Akun
          <select id="mURole">
            <option value="Operator" selected>Operator (Standard User - Terkunci Aman)</option>
            <option value="Service">Service (Administrator IT Penuh)</option>
          </select>
        </label>
        <label>Password (min. 6 karakter)<input type="password" id="mUP1" /></label>
        <label>Ulangi Password<input type="password" id="mUP2" /></label>
      </div>`,
      [
        { label: "Batal", cls: "btn-secondary", onClick: (close) => close() },
        {
          label: "Buat User",
          cls: "btn-primary",
          onClick: async (close) => {
            const username = $("mUName").value.trim();
            const full_name = $("mUFull").value.trim() || username;
            const role = $("mURole").value;
            const p1 = $("mUP1").value;
            const p2 = $("mUP2").value;
            if (!username) return showToast("Username wajib diisi.", "err");
            if (p1.length < 6) return showToast("Password minimal 6 karakter.", "err");
            if (p1 !== p2) return showToast("Konfirmasi password tidak cocok.", "err");
            close();
            await runMutating("Membuat user " + username + "...", async () => {
              const r = await api("/api/users/create", { method: "POST", body: JSON.stringify({ username, full_name, role, password: p1 }) });
              showToast(r.message || "User berhasil dibuat!", "ok");
            });
          },
        },
      ]
    );
  });

  function openRenameUserModal(u) {
    openModal(
      "Ubah Nama / Rename: " + u.Name,
      `<div class="form-grid">
        <label>Nama Tampilan (Full Name)<input type="text" id="mRFull" value="${escapeHtml(u.FullName || u.Name)}" /></label>
        <label>Username Baru<input type="text" id="mRUser" value="${escapeHtml(u.Name)}" /></label>
        <p class="muted">Catatan Windows: Mengubah username tidak mengubah nama folder C:\\Users lama.</p>
      </div>`,
      [
        { label: "Batal", cls: "btn-secondary", onClick: (close) => close() },
        {
          label: "Simpan",
          cls: "btn-primary",
          onClick: async (close) => {
            const new_username = $("mRUser").value.trim();
            const new_full_name = $("mRFull").value.trim();
            close();
            await runMutating("Mengubah nama user...", async () => {
              const r = await api("/api/users/rename", { method: "POST", body: JSON.stringify({ current_username: u.Name, new_username, new_full_name }) });
              showToast(r.message || "Berhasil diubah.", "ok");
            });
          },
        },
      ]
    );
  }

  async function handleRoleSwitch(u) {
    const target = u.IsAdmin ? "Operator" : "Service";
    const note = target === "Operator"
      ? "Pembatasan Operator (RestrictRun, Kernel SRP, blokir CMD/Regedit, & Chrome/Edge Whitelist-Only) akan otomatis diterapkan."
      : "Seluruh pembatasan Operator (RestrictRun, CMD/Regedit, & blokir Chrome/Edge) akan otomatis dicabut sehingga bebas penuh sebagai Service.";
    openModal(
      "Konfirmasi Ganti Role",
      `<p>Ubah role akun <strong>${escapeHtml(u.Name)}</strong> dari <strong>${escapeHtml(u.Role)}</strong> menjadi <strong>${target}</strong>?</p><p class="muted">${note}</p>`,
      [
        { label: "Batal", cls: "btn-secondary", onClick: (close) => close() },
        {
          label: "Ubah ke " + target,
          cls: "btn-primary",
          onClick: async (close) => {
            close();
            await runMutating("Mengubah role " + u.Name + "...", async () => {
              const r = await api("/api/users/role", { method: "POST", body: JSON.stringify({ username: u.Name, new_role: target }) });
              showToast(r.message || "Role berhasil diubah.", "ok");
            });
          },
        },
      ]
    );
  }

  function openResetPwModal(u) {
    openModal(
      "Reset Password: " + u.Name,
      `<div class="form-grid">
        <label>Password Baru (min. 6 karakter)<input type="password" id="mP1" /></label>
        <label>Ulangi Password Baru<input type="password" id="mP2" /></label>
      </div>`,
      [
        { label: "Batal", cls: "btn-secondary", onClick: (close) => close() },
        {
          label: "Simpan Password",
          cls: "btn-primary",
          onClick: async (close) => {
            const p1 = $("mP1").value;
            const p2 = $("mP2").value;
            if (p1.length < 6) return showToast("Password minimal 6 karakter.", "err");
            if (p1 !== p2) return showToast("Konfirmasi password tidak cocok.", "err");
            close();
            await runMutating("Mengubah password...", async () => {
              const r = await api("/api/users/password", { method: "POST", body: JSON.stringify({ username: u.Name, password: p1 }) });
              showToast(r.message || "Password diubah.", "ok");
            });
          },
        },
      ]
    );
  }

  async function handleToggleUser(u) {
    const nextState = !u.Enabled;
    await runMutating((nextState ? "Mengaktifkan " : "Menonaktifkan ") + u.Name + "...", async () => {
      const r = await api("/api/users/toggle", { method: "POST", body: JSON.stringify({ username: u.Name, enable: nextState }) });
      showToast(r.message || "Status user diperbarui.", "ok");
    });
  }

  function openDeleteUserModal(u) {
    openModal(
      "Hapus User: " + u.Name,
      `<p style="color:#991b1b;font-weight:700;">PERINGATAN: Akun lokal '${escapeHtml(u.Name)}' akan dihapus permanen dari Windows.</p>
       <label class="chk-row"><input type="checkbox" id="mDelProf" /> Sekalian hapus folder profil <code>C:\\Users\\${escapeHtml(u.Name)}</code> (bersih total)</label>`,
      [
        { label: "Batal", cls: "btn-secondary", onClick: (close) => close() },
        {
          label: "Hapus Permanen",
          cls: "btn-danger",
          onClick: async (close) => {
            const remove_profile = $("mDelProf").checked;
            close();
            await runMutating("Menghapus user " + u.Name + "...", async () => {
              const r = await api("/api/users/delete", { method: "POST", body: JSON.stringify({ username: u.Name, remove_profile }) });
              showToast(r.message || "User dihapus.", "ok");
            });
          },
        },
      ]
    );
  }

  // ---- TAB 3: USB & CHROME ----
  $("chkUsbBlock").addEventListener("change", () => {
    if ($("chkUsbBlock").checked) {
      $("chkUsbReadOnly").disabled = false;
    } else {
      $("chkUsbReadOnly").checked = false;
      $("chkUsbReadOnly").disabled = true;
    }
  });

  $("btnApplyUsb").addEventListener("click", async () => {
    const mode = !$("chkUsbBlock").checked ? "Enable" : $("chkUsbReadOnly").checked ? "ReadOnly" : "Disable";
    const block_mtp = $("chkUsbMtp").checked;
    const dry_run = $("chkDryRun").checked;
    await runMutating("Menerapkan Kebijakan USB...", async () => {
      const r = await api("/api/apply/usb", { method: "POST", body: JSON.stringify({ mode, block_mtp, dry_run }) });
      showToast(r.message, "ok");
    });
  });

  function renderSimpleList(containerId, items, onRemove) {
    const box = $(containerId);
    if (items.length === 0) {
      box.innerHTML = `<div class="empty-cell">Belum ada entri.</div>`;
      return;
    }
    box.innerHTML = "";
    items.forEach((val, idx) => {
      const row = document.createElement("div");
      row.className = "item-row";
      row.innerHTML = `<span>${escapeHtml(val)}</span><button class="item-del" title="Hapus">&times;</button>`;
      row.querySelector("button").addEventListener("click", () => onRemove(idx));
      box.appendChild(row);
    });
  }

  function renderChromeLists() {
    renderSimpleList("listChromeUrls", state.chromeUrls, (i) => { state.chromeUrls.splice(i, 1); renderChromeLists(); });
    renderSimpleList("listChromeExts", state.chromeExts, (i) => { state.chromeExts.splice(i, 1); renderChromeLists(); });
  }

  function addChromeUrl() {
    const v = $("inpChromeUrl").value.replace(/\s+/g, "").trim();
    if (!v) return;
    if (!state.chromeUrls.some((x) => x.toLowerCase() === v.toLowerCase())) {
      state.chromeUrls.push(v);
      renderChromeLists();
    }
    $("inpChromeUrl").value = "";
    $("inpChromeUrl").focus();
  }
  function addChromeExt() {
    const v = $("inpChromeExt").value.replace(/\s+/g, "").trim();
    if (!v) return;
    if (!state.chromeExts.some((x) => x.toLowerCase() === v.toLowerCase())) {
      state.chromeExts.push(v);
      renderChromeLists();
    }
    $("inpChromeExt").value = "";
    $("inpChromeExt").focus();
  }
  $("btnAddChromeUrl").addEventListener("click", addChromeUrl);
  $("inpChromeUrl").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); addChromeUrl(); } });
  $("btnAddChromeExt").addEventListener("click", addChromeExt);
  $("inpChromeExt").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); addChromeExt(); } });

  $("btnApplyChrome").addEventListener("click", async () => {
    addChromeUrl();
    addChromeExt();
    await runMutating("Menerapkan Kebijakan Chrome & Edge (Khusus Operator)...", async () => {
      const r = await api("/api/apply/chrome", {
        method: "POST",
        body: JSON.stringify({
          url_allowlist: state.chromeUrls,
          extension_allowlist: state.chromeExts,
          list_apply_mode: $("selListMode").value,
          dry_run: $("chkDryRun").checked,
        }),
      });
      showToast(r.message, "ok");
    });
  });

  $("btnResetChrome").addEventListener("click", () => {
    openModal(
      "Hapus Kebijakan Chrome & Edge",
      `<p>Hapus seluruh kebijakan Google Chrome &amp; Microsoft Edge dari HKLM dan seluruh profil user?</p>`,
      [
        { label: "Batal", cls: "btn-secondary", onClick: (c) => c() },
        {
          label: "Hapus Kebijakan",
          cls: "btn-danger",
          onClick: async (c) => {
            c();
            await runMutating("Menghapus kebijakan browser...", async () => {
              const r = await api("/api/apply/chrome/reset", { method: "POST", body: JSON.stringify({ dry_run: $("chkDryRun").checked }) });
              showToast(r.message, "ok");
            });
          },
        },
      ]
    );
  });

  $("btnPullChromeLive").addEventListener("click", async () => {
    await refreshLiveState(true, "Membaca Kebijakan Browser Aktif dari PC...");
    showToast("Daftar Allowlist browser berhasil disinkronkan dari kondisi PC.", "ok");
  });

  // ---- TAB 4: FIREWALL & SSH ----
  function renderFwTable() {
    const tb = $("tbodyFwRules");
    if (state.fwRules.length === 0) {
      tb.innerHTML = `<tr><td colspan="8" class="empty-cell">Belum ada aturan Firewall.</td></tr>`;
      return;
    }
    tb.innerHTML = "";
    state.fwRules.forEach((rule, idx) => {
      const tr = document.createElement("tr");
      const actBadge = String(rule.action).toLowerCase() === "block"
        ? `<span class="badge badge-danger">Block</span>`
        : `<span class="badge badge-ok">Allow</span>`;
      tr.innerHTML = `
        <td><input type="checkbox" ${rule.enabled !== false ? "checked" : ""} /></td>
        <td><strong>${escapeHtml(rule.name)}</strong></td>
        <td>${escapeHtml(rule.direction || "Both")}</td>
        <td>${escapeHtml(rule.protocol || "TCP")}</td>
        <td class="mono">${escapeHtml(rule.port || "Any")}</td>
        <td class="mono">${escapeHtml(rule.remote_ip || "LocalSubnet")}</td>
        <td>${actBadge}</td>
        <td>
          <div class="action-group">
            <button class="btn btn-ghost btn-sm" data-act="edit">Edit</button>
            <button class="btn btn-danger btn-sm" data-act="del">&times;</button>
          </div>
        </td>`;
      tr.querySelector('input[type="checkbox"]').addEventListener("change", (e) => {
        state.fwRules[idx].enabled = e.target.checked;
      });
      tr.querySelector('[data-act="edit"]').addEventListener("click", () => openFwRuleModal(idx));
      tr.querySelector('[data-act="del"]').addEventListener("click", () => {
        state.fwRules.splice(idx, 1);
        renderFwTable();
      });
      tb.appendChild(tr);
    });
  }

  function openFwRuleModal(editIdx = -1) {
    const r = editIdx >= 0
      ? state.fwRules[editIdx]
      : { name: "", direction: "Both", protocol: "TCP", port: "9100", remote_ip: "LocalSubnet", action: "Allow", enabled: true };

    const rawIp = (r.remote_ip || "LocalSubnet").trim();
    const isPreset = ["LocalSubnet", "Any", "127.0.0.1"].includes(rawIp);
    const customIps = isPreset ? [] : rawIp.split(/[\r\n,]+/).map((s) => s.trim()).filter(Boolean);

    openModal(
      editIdx >= 0 ? "Edit Aturan Firewall" : "Tambah Aturan Firewall Baru",
      `<div class="form-grid">
        <label>Nama Aturan<input type="text" id="fwName" value="${escapeHtml(r.name)}" placeholder="contoh: Universal Printer Server" /></label>
        <div class="form-row-3">
          <label>Arah
            <select id="fwDir">
              <option value="Both" ${r.direction === "Both" ? "selected" : ""}>Both (In+Out)</option>
              <option value="Inbound" ${r.direction === "Inbound" ? "selected" : ""}>Inbound</option>
              <option value="Outbound" ${r.direction === "Outbound" ? "selected" : ""}>Outbound</option>
            </select>
          </label>
          <label>Protokol
            <select id="fwProto">
              <option value="TCP" ${r.protocol === "TCP" ? "selected" : ""}>TCP</option>
              <option value="UDP" ${r.protocol === "UDP" ? "selected" : ""}>UDP</option>
              <option value="TCP+UDP" ${r.protocol === "TCP+UDP" ? "selected" : ""}>TCP+UDP</option>
              <option value="ICMPv4" ${r.protocol === "ICMPv4" ? "selected" : ""}>ICMPv4</option>
              <option value="Any" ${r.protocol === "Any" ? "selected" : ""}>Any</option>
            </select>
          </label>
          <label>Aksi
            <select id="fwAct">
              <option value="Allow" ${r.action !== "Block" ? "selected" : ""}>Allow</option>
              <option value="Block" ${r.action === "Block" ? "selected" : ""}>Block</option>
            </select>
          </label>
        </div>
        <label>Port (misal: 9100, 9191, 5100, 515,631, atau Any)<input type="text" id="fwPort" value="${escapeHtml(r.port || "Any")}" /></label>
        <label>Target IP / Subnet
          <select id="fwIpMode">
            <option value="LocalSubnet" ${rawIp === "LocalSubnet" ? "selected" : ""}>LocalSubnet (Semua perangkat 1 LAN lokal)</option>
            <option value="Any" ${rawIp === "Any" ? "selected" : ""}>Any (Semua jaringan)</option>
            <option value="127.0.0.1" ${rawIp === "127.0.0.1" ? "selected" : ""}>127.0.0.1 (Localhost saja)</option>
            <option value="Custom" ${!isPreset ? "selected" : ""}>Daftar IP / Subnet Khusus (1 per baris)</option>
          </select>
        </label>
        <div id="fwCustomIpWrap" class="${isPreset ? "hidden" : ""}">
          <div class="input-row">
            <input type="text" id="fwCustomIpInp" placeholder="contoh: 192.168.1.50 atau 192.168.1.0/24" />
            <button type="button" id="fwCustomIpAdd" class="btn btn-primary btn-sm">+ Tambah</button>
          </div>
          <div id="fwCustomIpList" class="item-list compact" style="margin-top:6px;"></div>
        </div>
      </div>`,
      [
        { label: "Batal", cls: "btn-secondary", onClick: (c) => c() },
        {
          label: "Simpan Aturan",
          cls: "btn-primary",
          onClick: (c) => {
            const name = $("fwName").value.trim();
            if (!name) return showToast("Nama aturan wajib diisi.", "err");
            const mode = $("fwIpMode").value;
            let remote_ip = mode;
            if (mode === "Custom") {
              const pending = $("fwCustomIpInp").value.trim();
              if (pending && !customIps.includes(pending)) customIps.push(pending);
              if (customIps.length === 0) return showToast("Tambahkan minimal 1 IP/Subnet.", "err");
              remote_ip = customIps.join(", ");
            }
            const proto = $("fwProto").value;
            let port = $("fwPort").value.trim() || "Any";
            if (proto === "ICMPv4" || proto === "Any") port = "Any";
            const item = {
              name,
              direction: $("fwDir").value,
              protocol: proto,
              port,
              remote_ip,
              action: $("fwAct").value,
              enabled: editIdx >= 0 ? state.fwRules[editIdx].enabled : true,
            };
            if (editIdx >= 0) state.fwRules[editIdx] = item;
            else state.fwRules.push(item);
            renderFwTable();
            c();
          },
        },
      ]
    );

    const refreshModalIps = () => renderSimpleList("fwCustomIpList", customIps, (i) => { customIps.splice(i, 1); refreshModalIps(); });
    refreshModalIps();
    $("fwIpMode").addEventListener("change", () => {
      $("fwCustomIpWrap").classList.toggle("hidden", $("fwIpMode").value !== "Custom");
    });
    const addCustomIp = () => {
      const v = $("fwCustomIpInp").value.trim();
      if (!v) return;
      if (!customIps.includes(v)) { customIps.push(v); refreshModalIps(); }
      $("fwCustomIpInp").value = "";
      $("fwCustomIpInp").focus();
    };
    $("fwCustomIpAdd").addEventListener("click", addCustomIp);
    $("fwCustomIpInp").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); addCustomIp(); } });
  }

  $("btnAddFwRule").addEventListener("click", () => openFwRuleModal(-1));

  function renderSshSources() {
    renderSimpleList("listSshSrc", state.sshSources, (i) => { state.sshSources.splice(i, 1); renderSshSources(); });
  }
  function addSshSrc() {
    const v = $("inpSshSrc").value.trim();
    if (!v) return;
    if (!state.sshSources.some((x) => x.toLowerCase() === v.toLowerCase())) {
      state.sshSources.push(v);
      renderSshSources();
    }
    $("inpSshSrc").value = "";
  }
  $("btnAddSshSrc").addEventListener("click", addSshSrc);
  $("inpSshSrc").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); addSshSrc(); } });

  function renderSshUsers() {
    const box = $("sshUsersBox");
    const cfgUsers = (state.config.openssh_server && state.config.openssh_server.allowed_users) || ["Service"];
    const set = new Set(["Service", ...cfgUsers]);
    state.users.filter((u) => u.IsAdmin).forEach((u) => set.add(u.Name));
    box.innerHTML = "";
    Array.from(set).forEach((name) => {
      const checked = cfgUsers.some((c) => c.toLowerCase() === name.toLowerCase());
      const lbl = document.createElement("label");
      lbl.className = "chk-row";
      lbl.innerHTML = `<input type="checkbox" value="${escapeHtml(name)}" ${checked ? "checked" : ""} /> <span>${escapeHtml(name)}</span>`;
      box.appendChild(lbl);
    });
  }

  $("btnApplyFwSsh").addEventListener("click", async () => {
    addSshSrc();
    await runMutating("Menyimpan & menerapkan Firewall & OpenSSH...", async () => {
      const r = await api("/api/apply/net", {
        method: "POST",
        body: JSON.stringify({
          custom_rules: state.fwRules,
          openssh_server: buildOpenSshPayload(),
          dry_run: $("chkDryRun").checked,
        }),
      });
      showToast(r.message, "ok");
    });
  });

  $("btnDisableSsh").addEventListener("click", async () => {
    await runMutating("Menonaktifkan OpenSSH Server...", async () => {
      const r = await api("/api/apply/ssh/disable", { method: "POST", body: JSON.stringify({ dry_run: $("chkDryRun").checked }) });
      showToast(r.message, "ok");
    });
  });

  // ---- TAB 5: WHITELIST APPS ----
  function renderAppsTable() {
    const tb = $("tbodyApps");
    if (state.apps.length === 0) {
      tb.innerHTML = `<tr><td colspan="5" class="empty-cell">Belum ada aplikasi di daftar whitelist.</td></tr>`;
      return;
    }
    tb.innerHTML = "";
    state.apps.forEach((app, idx) => {
      const exists = state.appExists[app.path];
      const stHtml = exists === true
        ? `<span class="badge badge-ok">Ditemukan</span>`
        : `<span class="badge badge-neutral">Belum Terinstal</span>`;
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td><strong>${escapeHtml(app.name)}</strong></td>
        <td>${escapeHtml(app.category)}</td>
        <td class="mono">${escapeHtml(app.path)}</td>
        <td>${stHtml}</td>
        <td><button class="btn btn-danger btn-sm">&times;</button></td>`;
      tr.querySelector("button").addEventListener("click", () => {
        state.apps.splice(idx, 1);
        renderAppsTable();
      });
      tb.appendChild(tr);
    });
  }

  $("btnBrowseExe").addEventListener("click", async () => {
    try {
      const r = await api("/api/dialog/browse-exe", { method: "POST" });
      if (r.path) {
        $("inpAppPath").value = r.path;
        if (!$("inpAppName").value.trim()) {
          const leaf = r.path.split(/[\\/]/).pop() || "";
          $("inpAppName").value = leaf.replace(/\.exe$/i, "");
        }
      }
    } catch (e) {
      showToast(e.message, "err");
    }
  });

  $("btnAddApp").addEventListener("click", () => {
    const name = $("inpAppName").value.trim();
    const path = $("inpAppPath").value.trim();
    const category = $("selAppCat").value;
    if (!name || !path) return showToast("Isi Nama Aplikasi dan Path .exe terlebih dahulu.", "err");
    if (state.apps.some((a) => a.path.toLowerCase() === path.toLowerCase())) {
      return showToast("Path aplikasi sudah ada di daftar whitelist.", "err");
    }
    state.apps.push({
      name,
      category,
      path,
      allow_defender_cfa: $("chkAppCfa").checked,
      allow_firewall: $("chkAppFw").checked,
    });
    $("inpAppName").value = "";
    $("inpAppPath").value = "";
    renderAppsTable();
  });

  $("btnApplyWhitelist").addEventListener("click", async () => {
    await runMutating("Menyimpan & menerapkan Whitelist Aplikasi...", async () => {
      const r = await api("/api/apply/whitelist", {
        method: "POST",
        body: JSON.stringify({ whitelisted_apps: buildGroupedApps(), dry_run: $("chkDryRun").checked }),
      });
      showToast(r.message, "ok");
    });
  });

  // ---- TAB 6: OPTIMASI & UTILITY ----
  function renderUtilityState(u) {
    if (!u) return;
    $("uAnim").checked = !!u.DisableAnimations;
    $("uSearch").checked = !!u.HideTaskbarSearch;
    $("uNews").checked = !!u.DisableNewsWidgets;
    $("uBing").checked = !!u.DisableBingSearch;
    $("uTips").checked = !!u.DisableTipsAds;
    $("uGame").checked = !!u.DisableGameBarDvr;
    $("uPrinter").checked = !!u.OptimizeNetworkPrinters;
    $("uNeverSleep").checked = !!u.PreventSleep;

    if (typeof u.DisplayTimeoutMinutes === "number") {
      const sel = $("selDisplayTimeout");
      const valStr = String(u.DisplayTimeoutMinutes);
      if (Array.from(sel.options).some((o) => o.value === valStr)) {
        sel.value = valStr;
      }
    }

    const setU = (id, on, customText) => setTag(id, customText || (on ? "Aktif di PC" : "Default Windows"), on ? "badge-ok" : "badge-neutral");
    setU("uTagAnim", !!u.DisableAnimations);
    setU("uTagSearch", !!u.HideTaskbarSearch);
    setU("uTagNews", !!u.DisableNewsWidgets);
    setU("uTagBing", !!u.DisableBingSearch);
    setU("uTagTips", !!u.DisableTipsAds);
    setU("uTagGame", !!u.DisableGameBarDvr);
    setU("uTagPrinter", !!u.OptimizeNetworkPrinters, u.PrinterDetail || (u.OptimizeNetworkPrinters ? "Optimal" : "Default Windows"));
    setU("uTagPower", !!u.PreventSleep, u.PowerDetail || (u.PreventSleep ? "Never Sleep" : "Default Windows"));

    const now = new Date().toLocaleTimeString("id-ID", { hour12: false });
    $("lblUtilBanner").textContent = `Auto Live Scan (${now}): ${u.ActiveCount || 0} / ${u.TotalCount || 8} optimasi sedang aktif pada PC ini.`;
  }

  async function refreshUtilityLive() {
    setScanLock(true, "Auto Live Scan Optimasi & Utility...", "Memeriksa status animasi, Taskbar, Printer SNMP/BiDi, dan pengaturan daya (Sleep/Monitor)...");
    try {
      const r = await api("/api/utility-state");
      renderUtilityState(r.data);
    } catch {} finally {
      setScanLock(false);
    }
  }

  $("btnUtilCheckAll").addEventListener("click", () => {
    ["uAnim", "uSearch", "uNews", "uBing", "uTips", "uGame", "uPrinter", "uNeverSleep"].forEach((id) => ($(id).checked = true));
  });
  $("btnUtilUncheckAll").addEventListener("click", () => {
    ["uAnim", "uSearch", "uNews", "uBing", "uTips", "uGame", "uPrinter", "uNeverSleep"].forEach((id) => ($(id).checked = false));
  });

  $("btnApplyUtil").addEventListener("click", async () => {
    await runMutating("Menerapkan Optimasi & Utility...", async () => {
      const r = await api("/api/apply/utility", {
        method: "POST",
        body: JSON.stringify({
          disable_animations: $("uAnim").checked,
          hide_taskbar_search: $("uSearch").checked,
          disable_news_widgets: $("uNews").checked,
          disable_bing_search: $("uBing").checked,
          disable_tips_ads: $("uTips").checked,
          disable_game_bar_dvr: $("uGame").checked,
          optimize_network_printers: $("uPrinter").checked,
          prevent_sleep: $("uNeverSleep").checked,
          display_timeout_minutes: parseInt($("selDisplayTimeout").value, 10) || 0,
          restart_explorer: $("uRestartExp").checked,
          dry_run: $("chkDryRun").checked,
        }),
      });
      showToast(r.message, "ok");
    });
  });

  // ---- TAB 7: BACKUP & ROLLBACK ----
  function renderSnapshots() {
    const sel = $("selSnapshots");
    sel.innerHTML = "";
    if (state.snapshots.length === 0) {
      sel.innerHTML = `<option value="">(Belum ada snapshot di folder backups\\)</option>`;
      $("snapDetailBox").textContent = "Backup otomatis akan dibuat setiap kali Anda menerapkan perubahan, atau klik 'Buat Snapshot Manual'.";
      $("btnRestoreSnap").disabled = true;
      return;
    }
    state.snapshots.forEach((s, i) => {
      const opt = document.createElement("option");
      opt.value = s.BackupPath;
      opt.textContent = s.DisplayLabel || s.BackupId;
      if (i === 0) opt.selected = true;
      sel.appendChild(opt);
    });
    $("btnRestoreSnap").disabled = state.busy;
    updateSnapDetail();
  }

  function updateSnapDetail() {
    const s = state.snapshots.find((x) => x.BackupPath === $("selSnapshots").value);
    if (!s) return;
    $("snapDetailBox").innerHTML =
      `<strong>Folder:</strong> <code>${escapeHtml(s.BackupPath)}</code><br/>` +
      `<strong>PC:</strong> ${escapeHtml(s.ComputerName || "-")} | <strong>Oleh:</strong> ${escapeHtml(s.CreatedBy || "-")} | ` +
      `<strong>File Registry (.reg):</strong> ${s.RegCount || 0} | <strong>Firewall (.wfw):</strong> ${s.HasFirewall ? "Ada" : "Tidak"}`;
  }
  $("selSnapshots").addEventListener("change", updateSnapDetail);

  $("btnCreateSnap").addEventListener("click", async () => {
    await runMutating("Membuat Backup Snapshot Manual...", async () => {
      const r = await api("/api/snapshots/create", { method: "POST", body: JSON.stringify({ reason: "Backup Manual via Web Dashboard", dry_run: $("chkDryRun").checked }) });
      showToast(r.message, "ok");
    });
  });

  $("btnRestoreSnap").addEventListener("click", () => {
    const path = $("selSnapshots").value;
    if (!path) return;
    openModal(
      "Konfirmasi Exact Restore Snapshot",
      `<p>Pulihkan Registry, Firewall, OpenSSH, Defender CFA, dan ExecutionPolicy persis ke snapshot:</p><p><code>${escapeHtml(path)}</code></p><p class="muted">Akun User tidak akan dihapus.</p>`,
      [
        { label: "Batal", cls: "btn-secondary", onClick: (c) => c() },
        {
          label: "Pulihkan Sekarang",
          cls: "btn-primary",
          onClick: async (c) => {
            c();
            await runMutating("Memulihkan Exact Restore Snapshot...", async () => {
              const r = await api("/api/snapshots/restore", { method: "POST", body: JSON.stringify({ backup_path: path, dry_run: $("chkDryRun").checked }) });
              showToast(r.message, "ok");
            });
          },
        },
      ]
    );
  });

  $("btnFactoryReset").addEventListener("click", () => {
    openModal(
      "Konfirmasi Reset Total Default Windows",
      `<p style="color:#991b1b;font-weight:700;">Seluruh kebijakan toolkit (USB, Chrome/Edge, OpenSSH, WSH, SRP, UAC, Office, Defender CFA, Firewall grup toolkit) akan dikembalikan ke default standar Windows.</p><p class="muted">Akun Service &amp; Operator TIDAK dihapus.</p>`,
      [
        { label: "Batal", cls: "btn-secondary", onClick: (c) => c() },
        {
          label: "Reset Total Sekarang",
          cls: "btn-danger",
          onClick: async (c) => {
            c();
            await runMutating("Menjalankan Reset Total Default Windows...", async () => {
              const r = await api("/api/rollback/factory", { method: "POST", body: JSON.stringify({ dry_run: $("chkDryRun").checked }) });
              showToast(r.message, "ok");
            });
          },
        },
      ]
    );
  });

  // ---- TAB 1: APPLY HARDENING ALL ----
  $("btnApplyAll").addEventListener("click", () => {
    const skip = [];
    if (!$("mOperator").checked) skip.push("operator");
    if (!$("mUac").checked) skip.push("uac");
    if (!$("mRansomware").checked) skip.push("ransomware");
    if (!$("mOffice").checked) skip.push("office");
    if (!$("mDefender").checked) skip.push("defender");
    if (!$("mFirewall").checked) skip.push("firewall");
    if (!$("mUsb").checked) skip.push("usb");
    if (!$("mChrome").checked) skip.push("chrome");
    if (!$("mSsh").checked) skip.push("ssh");
    if (skip.length === 9) return showToast("Centang minimal 1 modul untuk diterapkan.", "err");

    const dry = $("chkDryRun").checked;
    const usbMode = $("selMainUsbMode").value;
    const listMode = $("selListMode").value;
    openModal(
      dry ? "Konfirmasi Simulasi (Dry-Run)" : "Konfirmasi Terapkan Hardening Utama",
      `<p>${dry ? "<strong>MODE SIMULASI (DRY-RUN)</strong> — tidak ada perubahan yang ditulis ke sistem." : "Backup snapshot lengkap otomatis dibuat di <code>backups\\</code> sebelum perubahan diterapkan. Perubahan di Tab Browser, Firewall &amp; Whitelist juga ikut tersimpan otomatis."}</p>
       <div class="info-box">
         <strong>Modul Aktif:</strong> ${9 - skip.length} / 9 modul<br/>
         <strong>Target USB:</strong> ${escapeHtml(usbMode)}<br/>
         <strong>Chrome &amp; Edge:</strong> Strict Whitelist-Only KHUSUS Role Operator (Service Bebas 100%)<br/>
         <strong>Mode Daftar:</strong> ${escapeHtml(listMode)}
       </div>`,
      [
        { label: "Batal", cls: "btn-secondary", onClick: (c) => c() },
        {
          label: dry ? "Jalankan Simulasi" : "Terapkan Sekarang",
          cls: "btn-primary",
          onClick: async (c) => {
            c();
            await runMutating(dry ? "Menjalankan Simulasi Hardening..." : "Menerapkan Hardening Utama...", async () => {
              const r = await api("/api/apply/hardening", {
                method: "POST",
                body: JSON.stringify({
                  skip_modules: skip,
                  usb_mode: usbMode,
                  list_apply_mode: listMode,
                  dry_run: dry,
                  local_override: collectFullLocalOverride(),
                }),
              });
              showToast(r.message, "ok");
            });
          },
        },
      ]
    );
  });

  // ---- VERSION SCANNER & 1-CLICK SELF-UPDATE ----
  function renderVersionBadge(st) {
    if (!st) return;
    state.versionStatus = st;
    const btn = $("btnUpdateBadge");
    if (st.state === "update_available") {
      btn.textContent = `Update v${st.latest_version}!`;
      btn.className = "btn btn-update-avail";
    } else if (st.state === "latest") {
      btn.textContent = `v${st.current_version} • Terbaru`;
      btn.className = "btn btn-update-latest";
    } else if (st.state === "offline") {
      btn.textContent = `Offline (v${st.current_version})`;
      btn.className = "btn btn-update-offline";
    } else {
      btn.textContent = "Cek Update...";
      btn.className = "btn btn-update-checking";
    }
  }

  $("btnUpdateBadge").addEventListener("click", async () => {
    try {
      const r = await api("/api/version/check", { method: "POST" });
      renderVersionBadge(r.status);
    } catch {}
    const st = state.versionStatus || {};
    const hl = (st.highlights || []).map((x) => `<li>${escapeHtml(x)}</li>`).join("") || "<li>Lihat CHANGELOG.md di repository GitHub.</li>";
    const buttons = [
      { label: "Tutup", cls: "btn-secondary", onClick: (c) => c() },
    ];
    if (st.state === "update_available") {
      buttons.push({
        label: `Update Sekarang ke v${st.latest_version} (1-Klik)`,
        cls: "btn-primary",
        onClick: async (c) => {
          c();
          setBusy(true, `Mengunduh & memverifikasi SHA-256 v${st.latest_version}...`);
          setScanLock(true, `Memperbarui ke v${st.latest_version}...`, "Mengunduh binary baru, memverifikasi checksum SHA-256, dan memulai ulang aplikasi otomatis. Halaman akan dimuat ulang...", true);
          try {
            const r = await api("/api/version/apply", { method: "POST" });
            showToast(r.message || "Update berhasil! Memulai ulang...", "ok");
            setTimeout(() => window.location.reload(), 3500);
          } catch (e) {
            setScanLock(false);
            showToast("Update gagal: " + e.message, "err");
            setBusy(false);
          }
        },
      });
    }
    openModal(
      st.state === "update_available" ? `Pembaruan Tersedia: v${st.latest_version}` : `Status Versi Toolkit (v${st.current_version || state.version})`,
      `<p><strong>${escapeHtml(st.message || "")}</strong></p>
       ${st.released_at ? `<p class="muted">Tanggal rilis: ${escapeHtml(st.released_at)} ${st.exe_sha256 ? "| SHA-256: <code>" + escapeHtml(st.exe_sha256.slice(0, 12)) + "...</code>" : ""}</p>` : ""}
       <div class="info-box"><strong>Changelog / Sorotan:</strong><ul style="margin:6px 0 0 18px;padding:0;">${hl}</ul></div>
       <p class="muted">Repo GitHub: <a href="${escapeHtml(st.repo_url || "#")}" target="_blank" rel="noopener">${escapeHtml(st.repo_url || "")}</a></p>`,
      buttons
    );
  });

  // ---- COMMON HELPERS & TOPBAR ACTIONS ----
  function showResultDialog(isOk, title, message) {
    const icon = isOk ? "&#10003;" : "!";
    const cls = isOk ? "ok" : "err";
    openModal(
      isOk ? "Proses Selesai" : "Proses Gagal / Perlu Perhatian",
      `<div class="result-banner ${cls}">
         <span class="result-icon">${icon}</span>
         <div>
           <div>${escapeHtml(title)}</div>
           <div style="font-weight:400;font-size:12.5px;margin-top:3px;">${escapeHtml(message)}</div>
         </div>
       </div>`,
      [
        {
          label: "Lihat Detail Log",
          cls: "btn-ghost",
          onClick: (c) => { c(); switchTab("logs"); },
        },
        {
          label: "OK, Mengerti",
          cls: isOk ? "btn-primary" : "btn-danger",
          onClick: (c) => c(),
        },
      ]
    );
  }

  async function runMutating(label, fn) {
    setBusy(true, label);
    setScanLock(true, label, "Mohon tunggu, jangan tutup browser atau aplikasi hingga proses selesai sepenuhnya.", true);
    let finalOk = false;
    let finalMsg = "Perubahan berhasil diterapkan dan status PC telah diperbarui.";
    try {
      const resMsg = await fn();
      if (typeof resMsg === "string" && resMsg.trim() !== "") {
        finalMsg = resMsg;
      }
      setScanLock(true, "Memperbarui Status PC...", "Menyinkronkan tampilan Dashboard dengan kondisi terbaru PC...", false);
      await refreshBootstrapConfigOnly();
      await refreshLiveState(false);
      finalOk = true;
    } catch (e) {
      finalOk = false;
      finalMsg = e.message || "Terjadi kesalahan saat menjalankan proses.";
      showToast(finalMsg, "err");
    } finally {
      setScanLock(false);
      setBusy(false);
    }
    showResultDialog(finalOk, finalOk ? label.replace(/\.\.\.$/, "") + " — Berhasil!" : label.replace(/\.\.\.$/, "") + " — Gagal", finalMsg);
  }

  async function refreshBootstrapConfigOnly() {
    try {
      const r = await api("/api/config");
      state.hasLocalConfig = !!r.has_local_config;
      loadConfigIntoUI(r.config);
    } catch {}
  }

  async function refreshLiveState(showLock = false, lockTitle = "Memindai Kondisi Nyata PC...") {
    if (showLock) setScanLock(true, lockTitle);
    try {
      const r = await api("/api/live-state");
      renderLiveState(r.data);
    } catch (e) {
      showToast("Gagal memindai kondisi PC: " + e.message, "err");
    } finally {
      if (showLock) setScanLock(false);
    }
  }

  $("btnGlobalScan").addEventListener("click", async () => {
    await refreshLiveState(true, "Memindai Kondisi Nyata PC (Live Scan)...");
    showToast("Live Scan PC selesai!", "ok");
  });
  $("btnRefreshUsers").addEventListener("click", () => refreshLiveState(true, "Memperbarui Daftar User Lokal..."));
  $("btnReloadTemplate").addEventListener("click", async () => {
    const r = await api("/api/config/reload", { method: "POST" });
    state.hasLocalConfig = !!r.has_local_config;
    loadConfigIntoUI(r.config);
    showToast("Konfigurasi (config.json + config.local.json) dimuat ulang.", "ok");
  });

  $("btnCopyHwid").addEventListener("click", async () => {
    const id = $("hdrHwid").textContent;
    try {
      await navigator.clipboard.writeText(id);
      showToast("HWID disalin: " + id, "ok");
    } catch {
      showToast("HWID: " + id, "info");
    }
  });

  $("btnClearLogs").addEventListener("click", async () => {
    await api("/api/logs/clear", { method: "POST" });
    $("logTerminal").innerHTML = "";
    state.logCount = 0;
    $("logCounter").textContent = "0";
  });

  const openFolder = (target) => api("/api/open-folder", { method: "POST", body: JSON.stringify({ target }) }).catch((e) => showToast(e.message, "err"));
  $("btnOpenLogsDir1").addEventListener("click", () => openFolder("logs"));
  $("btnOpenLogsDir2").addEventListener("click", () => openFolder("logs"));
  $("btnOpenBackupsDir").addEventListener("click", () => openFolder("backups"));

  $("btnAppQuit").addEventListener("click", () => {
    openModal(
      "Keluar dari Windows Security Toolkit?",
      `<p>Dashboard lokal (<code>127.0.0.1</code>) dan ikon System Tray akan ditutup dengan aman.</p>`,
      [
        { label: "Batal", cls: "btn-secondary", onClick: (c) => c() },
        {
          label: "Keluar Sekarang",
          cls: "btn-danger",
          onClick: async (c) => {
            c();
            try { await api("/api/app/quit", { method: "POST" }); } catch {}
            document.body.innerHTML = `<div style="font-family:Segoe UI,sans-serif;padding:48px;text-align:center;color:#334155;"><h2>Windows Security Toolkit telah ditutup.</h2><p>Anda dapat menutup tab browser ini.</p></div>`;
          },
        },
      ]
    );
  });

  // ---- BOOTSTRAP ON LOAD ----
  async function init() {
    setScanLock(true, "Memuat Dashboard & Memindai PC...", "Membaca konfigurasi lokal dan kondisi keamanan aktual Windows. Mohon tunggu sebentar...");
    startLogStream();
    try {
      const boot = await api("/api/bootstrap");
      state.version = boot.version || "3.0.3";
      state.hasLocalConfig = !!boot.has_local_config;
      $("hdrVersion").textContent = "v" + state.version;
      loadConfigIntoUI(boot.config || {});
      renderVersionBadge(boot.version_status);
      (boot.logs || []).forEach(appendLog);
      if (boot.busy) setBusy(true, boot.busy_label);
      await refreshLiveState(false);
    } catch (e) {
      showToast("Gagal bootstrap: " + e.message, "err");
    } finally {
      setScanLock(false);
    }

    // Refresh version badge shortly after async 3s check finishes
    setTimeout(async () => {
      try {
        const v = await api("/api/version");
        renderVersionBadge(v.status);
      } catch {}
    }, 3200);
  }

  init();
})();
