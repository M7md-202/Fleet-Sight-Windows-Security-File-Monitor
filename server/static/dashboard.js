const boot = window.__BOOT__ || { user: null, connected: [], folders: [] };
let currentChallengeId = null;
let resetChallengeId = null;

async function api(url, method = "GET", data = null) {
  const res = await fetch(url, {
    method,
    headers: { "Content-Type": "application/json" },
    body: data ? JSON.stringify(data) : undefined,
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: "Request failed" }));
    throw new Error(err.detail || "Request failed");
  }
  return res.json().catch(() => ({}));
}

function setMessage(msg) {
  const el = document.querySelector("#auth-message");
  if (el) el.textContent = msg;
}

function setupAuth() {
  const register = document.querySelector("#register-form");
  const login = document.querySelector("#login-form");
  const mfa = document.querySelector("#mfa-form");
  const forgotBtn = document.querySelector("#forgot-password-btn");
  const resetForm = document.querySelector("#reset-form");
  if (!register && !login) return;

  if (register) {
    register.addEventListener("submit", async (e) => {
      e.preventDefault();
      const f = new FormData(register);
      try {
        await api("/auth/register", "POST", Object.fromEntries(f.entries()));
        location.reload();
      } catch (err) {
        setMessage(err.message);
      }
    });
  }

  if (login) {
    login.addEventListener("submit", async (e) => {
      e.preventDefault();
      const f = new FormData(login);
      try {
        const out = await api("/auth/login", "POST", Object.fromEntries(f.entries()));
        currentChallengeId = out.challenge_id;
        if (mfa) mfa.classList.remove("hidden");
        setMessage(`Verification code sent via ${out.channel}.`);
      } catch (err) {
        setMessage(err.message);
      }
    });
  }

  if (mfa) {
    mfa.addEventListener("submit", async (e) => {
      e.preventDefault();
      const code = new FormData(mfa).get("code");
      try {
        await api("/auth/verify", "POST", { challenge_id: currentChallengeId, code });
        location.reload();
      } catch (err) {
        setMessage(err.message);
      }
    });
  }

  if (forgotBtn && resetForm) {
    forgotBtn.addEventListener("click", () => resetForm.classList.remove("hidden"));
  }
  if (resetForm) {
    resetForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const f = Object.fromEntries(new FormData(resetForm).entries());
      try {
        if (!resetChallengeId) {
          const out = await api("/auth/forgot-password", "POST", { email: f.email });
          resetChallengeId = out.challenge_id;
          setMessage("Verification code sent to your email. Submit the form again with the code.");
          return;
        }
        await api("/auth/reset-password", "POST", {
          challenge_id: resetChallengeId,
          code: f.code,
          new_password: f.new_password,
        });
        setMessage("Password reset complete. Please login.");
      } catch (err) {
        setMessage(err.message);
      }
    });
  }
}

function setupTabs() {
  const buttons = document.querySelectorAll(".tab-btn[data-tab]");
  const panes = document.querySelectorAll(".tab-pane");
  buttons.forEach((button) => {
    button.addEventListener("click", () => {
      const tab = button.dataset.tab;
      buttons.forEach((b) => b.classList.toggle("active", b === button));
      panes.forEach((pane) => pane.classList.toggle("active", pane.dataset.pane === tab));
    });
  });
}

function renderDevicePicker() {
  const select = document.querySelector("#device-select");
  if (!select) return;
  const items = boot.connected || [];
  select.innerHTML = "";
  if (!items.length) {
    select.innerHTML = '<option value="">No devices connected</option>';
    return;
  }
  items.forEach((d) => {
    const o = document.createElement("option");
    o.value = d.machine_id;
    o.textContent = `${d.hostname} (${d.ip_address})`;
    select.appendChild(o);
  });
}

function setupFolders() {
  const form = document.querySelector("#folder-form");
  const previewBtn = document.querySelector("#preview-folder-btn");
  const previewList = document.querySelector("#folder-preview");
  const list = document.querySelector("#folder-list");
  const search = document.querySelector("#folder-search");
  if (!form || !list) return;
  let items = [...(boot.folders || [])];

  const draw = () => {
    const q = (search.value || "").toLowerCase();
    list.innerHTML = "";
    items
      .filter((f) => f.display_name.toLowerCase().includes(q))
      .forEach((f) => {
        const row = document.createElement("div");
        row.className = "folder-row";
        row.innerHTML = `<strong>${f.display_name}</strong><div class="cell-muted">${f.folder_path}</div>`;
        const rename = document.createElement("button");
        rename.className = "btn btn-ghost";
        rename.textContent = "Rename";
        rename.onclick = async () => {
          const name = prompt("New folder name", f.display_name);
          if (!name) return;
          await api(`/api/folders/${f.id}`, "PATCH", { display_name: name });
          f.display_name = name;
          draw();
        };
        const del = document.createElement("button");
        del.className = "btn danger";
        del.textContent = "Delete";
        del.onclick = async () => {
          await api(`/api/folders/${f.id}`, "DELETE");
          items = items.filter((x) => x.id !== f.id);
          draw();
        };
        const actions = document.createElement("div");
        actions.className = "inline-actions";
        actions.append(rename, del);
        row.appendChild(actions);
        list.appendChild(row);
      });
  };

  previewBtn.addEventListener("click", async () => {
    const path = new FormData(form).get("folder_path");
    try {
      const out = await api("/api/folders/preview", "POST", { folder_path: path });
      previewList.innerHTML = out.items.map((n) => `<li>${n}</li>`).join("");
    } catch (err) {
      previewList.innerHTML = `<li>${err.message}</li>`;
    }
  });

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const payload = Object.fromEntries(new FormData(form).entries());
    await api("/api/folders", "POST", payload);
    const out = await api("/api/folders");
    items = out.items;
    draw();
  });
  search.addEventListener("input", draw);
  draw();
}

async function loadActivity() {
  const body = document.querySelector("#activity-body");
  if (!body) return;
  const category = document.querySelector("#activity-category")?.value || "";
  const sortBy = document.querySelector("#activity-sort")?.value || "timeline";
  const device = document.querySelector("#device-select")?.value || "";
  const query = new URLSearchParams({ sort_by: sortBy });
  if (category) query.set("category", category);
  if (device) query.set("device", device);
  const out = await api(`/api/activity?${query.toString()}`);
  body.innerHTML = out.items
    .map(
      (i) =>
        `<tr><td>${new Date(i.created_at).toLocaleString()}</td><td>${i.category}</td><td>${i.action}</td><td>${i.severity}</td><td>${i.file_name}</td></tr>`
    )
    .join("");
}

function setupActivity() {
  const refresh = document.querySelector("#refresh-activity-btn");
  if (!refresh) return;
  refresh.addEventListener("click", loadActivity);
  document.querySelector("#activity-category")?.addEventListener("change", loadActivity);
  document.querySelector("#activity-sort")?.addEventListener("change", loadActivity);
  document.querySelector("#device-select")?.addEventListener("change", loadActivity);
  loadActivity();
}

function setupDiscovery() {
  const btn = document.querySelector("#discover-btn");
  const body = document.querySelector("#discover-body");
  if (!btn || !body) return;
  btn.addEventListener("click", async () => {
    const out = await api("/api/discover-devices");
    body.innerHTML = "";
    out.items.forEach((d) => {
      const tr = document.createElement("tr");
      tr.innerHTML = `<td>${d.ip_address}</td><td>${d.hostname}</td><td>${d.machine_id}</td>`;
      const td = document.createElement("td");
      const link = document.createElement("button");
      link.className = "btn btn-primary";
      link.textContent = `Connect ${d.ip_address}`;
      link.onclick = async () => {
        await api("/api/connect-device", "POST", d);
        location.reload();
      };
      td.appendChild(link);
      tr.appendChild(td);
      body.appendChild(tr);
    });
  });
}

function setupSettings() {
  document.querySelector("#logout-btn")?.addEventListener("click", async () => {
    await api("/auth/logout", "POST");
    location.reload();
  });
  document.querySelector("#request-delete-mfa-btn")?.addEventListener("click", async () => {
    await api("/auth/account/mfa", "POST");
    alert("Deletion verification code sent.");
  });
  document.querySelector("#delete-account-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const code = new FormData(e.target).get("code");
    await fetch("/auth/account", {
      method: "DELETE",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code }),
    });
    location.reload();
  });
}

setupAuth();
setupTabs();
renderDevicePicker();
setupFolders();
setupActivity();
setupDiscovery();
setupSettings();
