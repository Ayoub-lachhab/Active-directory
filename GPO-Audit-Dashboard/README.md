# GPO Audit Dashboard

Read-only Active Directory GPO inventory collector and standalone HTML dashboard.

## Requirements
- Windows PowerShell 5.1+
- RSAT modules: GroupPolicy and ActiveDirectory
- Python 3.9+ (standard library only)
- Domain account with read access

## Run
Open PowerShell in this folder:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\Collect-GPOInventory.ps1 -OutputPath .\output\gpo-inventory.json
```

Generate the dashboard:

```powershell
python .\gpo_dashboard.py --input .\output\gpo-inventory.json --output .\output\gpo-dashboard.html
```

Open `output\gpo-dashboard.html` in a browser. It is standalone and requires no web server.

To target a specific domain, add `-Domain corp.example.com` to the PowerShell command.

## Features
- Total, linked, unlinked and fully disabled GPO counters
- Search by GPO name, owner, GUID, WMI filter and description
- Linked/unlinked/disabled filters
- Sorting by name, modification date and link count
- Detail view with GPO metadata, link enabled/enforced state and link order

## Scope and limitations
This is an inventory overview, not a complete security baseline. It does not calculate resultant policy, evaluate security filtering or WMI query results, inspect every setting, verify SYSVOL replication, or audit GPO delegation/ACL permissions. Review those separately before making security decisions.

The collector only reads AD/GPO inventory and writes JSON. It does not modify policies, links, SYSVOL or directory objects.
