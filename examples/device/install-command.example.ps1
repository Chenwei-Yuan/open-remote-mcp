# EXAMPLE ONLY — an elevated (Administrator) PowerShell invocation of the device installer.
# Read-only first: leave -WriteRoots empty. Add a write root only after the synthetic round-trip test passes.
# Replace the placeholder values below with your own relay host, device id and synthetic sandbox folder.
#
# Run from the repository root in an elevated PowerShell ("Run as administrator"):
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\install\install-device.ps1 `
#       -RelayUrl "https://open-remote-mcp-relay.example.workers.dev" `
#       -DeviceId "win-home-01" `
#       -ReadRoots "C:\OpenRemoteMCPSandbox\read" `
#       -WriteRoots ""

# Optional dry run (validates inputs, changes nothing, needs no admin rights):
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\install\install-device.ps1 -DryRun `
#       -RelayUrl "https://open-remote-mcp-relay.example.workers.dev" `
#       -DeviceId "win-home-01" -ReadRoots "C:\OpenRemoteMCPSandbox\read"

# After a successful install the last stdout line is a JSON object, e.g.:
#   {"ok":true,"install_dir":"C:\\ProgramData\\OpenRemoteMCP","device_id":"win-home-01",
#    "device_public_key_hex":"<88 hex>","device_public_file":"C:\\ProgramData\\OpenRemoteMCP\\keys\\device-public.json",
#    "identity_reused":false,"requires_device_registration":true,"mode":"read-only","runner_running":true, ...}
# Register device_public_key_hex on the relay:
#   node scripts/configure/relay-admin.mjs register-device --relay <RELAY_URL> --device-id win-home-01 --public-key <88 hex>