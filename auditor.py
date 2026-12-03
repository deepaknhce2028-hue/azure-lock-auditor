import os
from datetime import datetime, timezone
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from azure.identity import DefaultAzureCredential
from azure.mgmt.resource import ResourceManagementClient, ManagementLockClient

app = FastAPI()

SUBSCRIPTION_ID = os.environ.get("AZURE_SUBSCRIPTION_ID")
RESOURCE_GROUP = os.environ.get("RESOURCE_GROUP_NAME", "rg-lock-auditor")

CRITICAL_TYPES = {
    "Microsoft.Storage/storageAccounts",
    "Microsoft.Compute/virtualMachines",
    "Microsoft.Sql/servers",
    "Microsoft.Web/sites"
}

class LockRequest(BaseModel):
    resource_id: str
    resource_name: str
    level: str = "CanNotDelete"

def get_clients():
    credential = DefaultAzureCredential()
    resource_client = ResourceManagementClient(credential, SUBSCRIPTION_ID)
    lock_client = ManagementLockClient(credential, SUBSCRIPTION_ID)
    return resource_client, lock_client

def scan_and_enforce(auto_lock: bool = True):
    resource_client, lock_client = get_clients()
    resources = list(resource_client.resources.list_by_resource_group(RESOURCE_GROUP))
    existing_locks = list(lock_client.management_locks.list_at_resource_group_level(RESOURCE_GROUP))

    lock_map = {}
    for lock in existing_locks:
        scope = lock.id.split("/providers/Microsoft.Authorization/locks/")[0].lower()
        lock_map[scope] = {
            "lock_name": lock.name,
            "level": lock.level,
            "notes": lock.notes or ""
        }

    items = []
    newly_locked = 0
    for res in resources:
        is_critical = res.type in CRITICAL_TYPES
        scope_key = res.id.lower()
        lock_info = lock_map.get(scope_key)
        action = "Unprotected"

        if lock_info:
            action = f"Locked ({lock_info['level']})"
        elif is_critical and auto_lock:
            lock_name = f"auto-lock-{res.name}"
            lock_client.management_locks.create_or_update_by_scope(
                scope=res.id,
                lock_name=lock_name,
                parameters={"level": "CanNotDelete", "notes": "Applied automatically by Lock Auditor"}
            )
            lock_info = {"lock_name": lock_name, "level": "CanNotDelete", "notes": "Applied automatically by Lock Auditor"}
            action = "Lock Applied (CanNotDelete)"
            newly_locked += 1

        items.append({
            "id": res.id,
            "name": res.name,
            "type": res.type,
            "location": res.location or "global",
            "critical": is_critical,
            "locked": lock_info is not None,
            "lock_name": lock_info["lock_name"] if lock_info else None,
            "lock_level": lock_info["level"] if lock_info else None,
            "status": action
        })

    return {
        "resource_group": RESOURCE_GROUP,
        "subscription_id": SUBSCRIPTION_ID,
        "audited_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "summary": {
            "total": len(items),
            "critical": sum(1 for i in items if i["critical"]),
            "locked": sum(1 for i in items if i["locked"]),
            "newly_locked": newly_locked
        },
        "resources": items
    }

@app.get("/api/audit")
def api_audit(auto_lock: bool = True):
    try:
        return scan_and_enforce(auto_lock=auto_lock)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))

@app.post("/api/lock")
def api_lock(req: LockRequest):
    try:
        _, lock_client = get_clients()
        lock_name = f"auto-lock-{req.resource_name}"
        lock_client.management_locks.create_or_update_by_scope(
            scope=req.resource_id,
            lock_name=lock_name,
            parameters={"level": req.level, "notes": "Applied via Lock Auditor Dashboard"}
        )
        return {"message": f"Applied {req.level} lock on {req.resource_name}", "lock_name": lock_name}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))

@app.post("/api/unlock")
def api_unlock(req: LockRequest):
    try:
        _, lock_client = get_clients()
        lock_name = f"auto-lock-{req.resource_name}"
        lock_client.management_locks.delete_by_scope(
            scope=req.resource_id,
            lock_name=lock_name
        )
        return {"message": f"Removed lock from {req.resource_name}"}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))

@app.get("/", response_class=HTMLResponse)
def dashboard():
    return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Azure Critical Resource Lock Auditor</title>
<script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-950 text-slate-100 min-h-screen font-sans antialiased">
<div class="max-w-6xl mx-auto px-6 py-8">
  <header class="flex flex-col md:flex-row md:items-center md:justify-between gap-4 border-b border-slate-800 pb-6">
    <div>
      <div class="flex items-center gap-2.5">
        <span class="inline-flex h-3 w-3 rounded-full bg-emerald-400 animate-pulse"></span>
        <span class="text-xs font-semibold uppercase tracking-wider text-sky-400">Azure Governance &bull; RBAC Managed Identity</span>
      </div>
      <h1 class="text-2xl md:text-3xl font-bold tracking-tight text-white mt-1">Azure Critical Resource Lock Auditor</h1>
      <p id="metaLine" class="text-sm text-slate-400 mt-1">Connecting to Azure Resource Manager...</p>
    </div>
    <div class="flex flex-wrap items-center gap-3">
      <button onclick="exportJson()" class="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-sm font-medium text-slate-200 transition">
        Export JSON
      </button>
      <button id="auditBtn" onclick="runAudit(true)" class="px-4 py-2 rounded-lg bg-sky-600 hover:bg-sky-500 text-sm font-semibold text-white shadow-lg shadow-sky-950/50 transition flex items-center gap-2">
        <span id="auditSpinner" class="hidden h-4 w-4 border-2 border-white border-t-transparent rounded-full animate-spin"></span>
        <span>Run Live Audit</span>
      </button>
    </div>
  </header>

  <div id="toast" class="hidden mt-4 px-4 py-3 rounded-lg border text-sm font-medium"></div>

  <section class="grid grid-cols-2 lg:grid-cols-4 gap-4 mt-6">
    <div class="bg-slate-900/90 border border-slate-800 rounded-xl p-4">
      <p class="text-xs uppercase tracking-wider text-slate-400">Total Resources</p>
      <p id="statTotal" class="text-3xl font-bold text-white mt-1">-</p>
      <p class="text-xs text-slate-500 mt-1">In target resource group</p>
    </div>
    <div class="bg-slate-900/90 border border-slate-800 rounded-xl p-4">
      <p class="text-xs uppercase tracking-wider text-slate-400">Critical Assets</p>
      <p id="statCritical" class="text-3xl font-bold text-sky-400 mt-1">-</p>
      <p class="text-xs text-slate-500 mt-1">Storage, Web, Compute, SQL</p>
    </div>
    <div class="bg-slate-900/90 border border-slate-800 rounded-xl p-4">
      <p class="text-xs uppercase tracking-wider text-slate-400">Protected (Locked)</p>
      <p id="statLocked" class="text-3xl font-bold text-emerald-400 mt-1">-</p>
      <p class="text-xs text-slate-500 mt-1">CanNotDelete enforced</p>
    </div>
    <div class="bg-slate-900/90 border border-slate-800 rounded-xl p-4">
      <p class="text-xs uppercase tracking-wider text-slate-400">Newly Enforced</p>
      <p id="statNew" class="text-3xl font-bold text-amber-400 mt-1">-</p>
      <p class="text-xs text-slate-500 mt-1">Applied on latest scan</p>
    </div>
  </section>

  <section class="mt-6 bg-slate-900/90 border border-slate-800 rounded-xl overflow-hidden">
    <div class="p-4 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
      <div class="flex flex-wrap items-center gap-2">
        <input id="searchInput" oninput="renderTable()" type="text" placeholder="Filter by resource name or type..."
          class="bg-slate-950 border border-slate-700 rounded-lg px-3 py-1.5 text-sm text-slate-200 placeholder-slate-500 focus:outline-none focus:border-sky-500 w-64">
        <select id="statusFilter" onchange="renderTable()"
          class="bg-slate-950 border border-slate-700 rounded-lg px-3 py-1.5 text-sm text-slate-200 focus:outline-none focus:border-sky-500">
          <option value="all">All Statuses</option>
          <option value="locked">Locked Only</option>
          <option value="unlocked">Unlocked Only</option>
        </select>
      </div>
      <label class="inline-flex items-center gap-2 text-sm text-slate-300 cursor-pointer select-none">
        <input id="criticalOnly" onchange="renderTable()" type="checkbox" class="rounded bg-slate-950 border-slate-700 text-sky-500 focus:ring-0">
        <span>Show critical types only</span>
      </label>
    </div>

    <div class="overflow-x-auto">
      <table class="w-full text-left border-collapse">
        <thead>
          <tr class="bg-slate-950/70 text-xs uppercase tracking-wider text-slate-400 border-b border-slate-800">
            <th class="py-3.5 px-4">Resource Name</th>
            <th class="py-3.5 px-4">Resource Type</th>
            <th class="py-3.5 px-4">Region</th>
            <th class="py-3.5 px-4">Compliance Status</th>
            <th class="py-3.5 px-4 text-right">Interactive Control</th>
          </tr>
        </thead>
        <tbody id="resourceRows" class="divide-y divide-slate-800/80 text-sm">
          <tr><td colspan="5" class="py-10 text-center text-slate-400">Scanning Azure resources...</td></tr>
        </tbody>
      </table>
    </div>
  </section>
</div>

<script>
let auditData = null;

function showToast(msg, ok = true) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.className = ok
    ? "mt-4 px-4 py-3 rounded-lg border text-sm font-medium bg-emerald-950/60 border-emerald-700 text-emerald-200"
    : "mt-4 px-4 py-3 rounded-lg border text-sm font-medium bg-rose-950/60 border-rose-700 text-rose-200";
  setTimeout(() => { el.classList.add("hidden"); }, 4500);
}

async function runAudit(autoLock = true) {
  const btn = document.getElementById("auditBtn");
  const spin = document.getElementById("auditSpinner");
  btn.disabled = true;
  spin.classList.remove("hidden");
  try {
    const res = await fetch(`/api/audit?auto_lock=${autoLock}`);
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Audit failed");
    auditData = data;
    document.getElementById("metaLine").textContent =
      `Resource Group: ${data.resource_group}  •  Last Audited: ${data.audited_utc}`;
    document.getElementById("statTotal").textContent = data.summary.total;
    document.getElementById("statCritical").textContent = data.summary.critical;
    document.getElementById("statLocked").textContent = data.summary.locked;
    document.getElementById("statNew").textContent = data.summary.newly_locked;
    renderTable();
  } catch (err) {
    showToast(err.message, false);
  } finally {
    btn.disabled = false;
    spin.classList.add("hidden");
  }
}

function renderTable() {
  if (!auditData) return;
  const query = document.getElementById("searchInput").value.toLowerCase();
  const statusFilter = document.getElementById("statusFilter").value;
  const criticalOnly = document.getElementById("criticalOnly").checked;
  const tbody = document.getElementById("resourceRows");

  const filtered = auditData.resources.filter(r => {
    if (criticalOnly && !r.critical) return false;
    if (statusFilter === "locked" && !r.locked) return false;
    if (statusFilter === "unlocked" && r.locked) return false;
    if (query && !r.name.toLowerCase().includes(query) && !r.type.toLowerCase().includes(query)) return false;
    return true;
  });

  if (!filtered.length) {
    tbody.innerHTML = `<tr><td colspan="5" class="py-10 text-center text-slate-500">No matching resources found.</td></tr>`;
    return;
  }

  tbody.innerHTML = filtered.map(r => {
    const badge = r.locked
      ? `<span class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold bg-emerald-950 text-emerald-300 border border-emerald-800">
           <span class="h-1.5 w-1.5 rounded-full bg-emerald-400"></span>${r.status}
         </span>`
      : `<span class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold bg-amber-950 text-amber-300 border border-amber-800">
           <span class="h-1.5 w-1.5 rounded-full bg-amber-400"></span>Unprotected
         </span>`;

    const critTag = r.critical
      ? `<span class="ml-2 px-1.5 py-0.5 text-[10px] font-semibold uppercase rounded bg-sky-950 text-sky-300 border border-sky-800">Critical</span>`
      : "";

    const actionBtn = r.locked
      ? `<button onclick="toggleLock('${encodeURIComponent(r.id)}', '${r.name}', false)"
           class="px-3 py-1.5 rounded-lg text-xs font-medium bg-rose-950/70 hover:bg-rose-900 text-rose-200 border border-rose-800 transition">
           Remove Lock
         </button>`
      : `<button onclick="toggleLock('${encodeURIComponent(r.id)}', '${r.name}', true)"
           class="px-3 py-1.5 rounded-lg text-xs font-medium bg-emerald-600 hover:bg-emerald-500 text-white transition">
           Apply CanNotDelete
         </button>`;

    return `<tr class="hover:bg-slate-800/40 transition">
      <td class="py-3.5 px-4 font-medium text-white">${r.name}${critTag}</td>
      <td class="py-3.5 px-4 text-slate-300 font-mono text-xs">${r.type}</td>
      <td class="py-3.5 px-4 text-slate-400">${r.location}</td>
      <td class="py-3.5 px-4">${badge}</td>
      <td class="py-3.5 px-4 text-right">${actionBtn}</td>
    </tr>`;
  }).join("");
}

async function toggleLock(encodedId, name, shouldLock) {
  const endpoint = shouldLock ? "/api/lock" : "/api/unlock";
  try {
    const res = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ resource_id: decodeURIComponent(encodedId), resource_name: name })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Operation failed");
    showToast(data.message, true);
    await runAudit(false);
  } catch (err) {
    showToast(err.message, false);
  }
}

function exportJson() {
  if (!auditData) return;
  const blob = new Blob([JSON.stringify(auditData, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `lock-audit-${auditData.resource_group}.json`;
  a.click();
  URL.revokeObjectURL(url);
}

runAudit(true);
</script>
</body>
</html>"""

if __name__ == "__main__":
    print(scan_and_enforce(auto_lock=True))
