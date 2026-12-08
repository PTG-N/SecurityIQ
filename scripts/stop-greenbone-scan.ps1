<#
.SYNOPSIS
Stops one Greenbone task through SecurityIQ's local GMP adapter container.

.DESCRIPTION
The task UUID must be supplied explicitly. This stops scan execution only; it
does not delete the Greenbone task or its reports. SecurityIQ currently has no
cancel endpoint, so its scan row may remain `running` until cancellation state
handling is added to the API.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [ValidatePattern('^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]
  [string]$TaskId,

  [string]$ProjectRoot = (Split-Path -Parent $PSScriptRoot)
)

$composeFile = Join-Path $ProjectRoot 'greenbone\compose.adapter.yaml'
if (-not (Test-Path -LiteralPath $composeFile)) {
  throw "Greenbone adapter compose file not found: $composeFile"
}

# Python-GVM runs inside the adapter container, where it can reach gvmd's Unix
# socket. Passing TaskId as an argument avoids embedding it in Python source.
$python = @'
from app import session
import sys

task_id = sys.argv[1]
with session() as gmp:
    response = gmp.stop_task(task_id)
print(str(response))
'@

Push-Location $ProjectRoot
try {
  & docker compose -f $composeFile exec -T gvm-api python -c $python $TaskId
  if ($LASTEXITCODE -ne 0) {
    throw "Greenbone rejected stop_task for $TaskId (exit code $LASTEXITCODE)."
  }
  Write-Host "Stop requested for Greenbone task $TaskId."
  Write-Host "The task/report were retained. Refresh Greenbone Tasks to confirm its final state."
} finally {
  Pop-Location
}
