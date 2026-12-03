import os
from datetime import datetime
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from azure.identity import DefaultAzureCredential
from azure.mgmt.resource.resources import ResourceManagementClient
from azure.mgmt.resource.locks import ManagementLockClient

app = FastAPI()

SUBSCRIPTION_ID = os.environ.get("AZURE_SUBSCRIPTION_ID")
RESOURCE_GROUP = os.environ.get("RESOURCE_GROUP_NAME", "rg-lock-auditor")

CRITICAL_TYPES = [
    "Microsoft.Storage/storageAccounts",
    "Microsoft.Compute/virtualMachines",
    "Microsoft.Sql/servers",
    "Microsoft.Web/sites"
]

def run_lock_audit():
    credential = DefaultAzureCredential()
    resource_client = ResourceManagementClient(credential, SUBSCRIPTION_ID)
    lock_client = ManagementLockClient(credential, SUBSCRIPTION_ID)

    resources = list(resource_client.resources.list_by_resource_group(RESOURCE_GROUP))
    existing_locks = list(lock_client.management_locks.list_at_resource_group_level(RESOURCE_GROUP))
    locked_scopes = {
        lock.id.split("/providers/Microsoft.Authorization/locks/")[0].lower()
        for lock in existing_locks
    }

    audit_results = []
    for res in resources:
        if res.type in CRITICAL_TYPES:
            is_locked = res.id.lower() in locked_scopes
            status = "Already Locked"
            if not is_locked:
                lock_client.management_locks.create_or_update_by_scope(
                    scope=res.id,
                    lock_name=f"auto-lock-{res.name}",
                    parameters={"level": "CanNotDelete", "notes": "Applied automatically by Lock Auditor"}
                )
                status = "Lock Applied (CanNotDelete)"
            audit_results.append({
                "name": res.name,
                "type": res.type,
                "status": status
            })
    return audit_results

@app.get("/", response_class=HTMLResponse)
def dashboard():
    results = run_lock_audit()
    rows = "".join(
        f"<tr><td>{r['name']}</td><td>{r['type']}</td><td><b>{r['status']}</b></td></tr>"
        for r in results
    )
    return f"""
    <html>
    <head><title>Azure Lock Auditor</title></head>
    <body style="font-family: Arial, sans-serif; margin: 40px;">
        <h2>Azure Critical Resource Lock Auditor (Live)</h2>
        <p><b>Resource Group:</b> {RESOURCE_GROUP} | <b>Audited (UTC):</b> {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')}</p>
        <table border="1" cellpadding="10" cellspacing="0">
            <tr><th>Resource Name</th><th>Resource Type</th><th>Audit Action</th></tr>
            {rows or '<tr><td colspan="3">No critical resources found.</td></tr>'}
        </table>
    </body>
    </html>
    """

if __name__ == "__main__":
    for item in run_lock_audit():
        print(item)
