<#
setup_dns.ps1  --  Point Windows DNS at the local lab resolver, and restore it.

Run from an ELEVATED PowerShell (Run as administrator).

    .\setup_dns.ps1 -Action show       # current DNS servers + the test-domain cache
    .\setup_dns.ps1 -Action set        # force the active adapter to use 127.0.0.1
    .\setup_dns.ps1 -Action flush      # ipconfig /flushdns
    .\setup_dns.ps1 -Action restore    # hand DNS back to DHCP (CLEANUP - do this after!)

Only touches the one "Up" adapter that has a default gateway.
#>
param(
    [ValidateSet("show", "set", "flush", "restore")]
    [string]$Action = "show"
)

function Get-ActiveAdapter {
    Get-NetAdapter -Physical |
        Where-Object { $_.Status -eq "Up" } |
        Where-Object {
            (Get-NetIPConfiguration -InterfaceIndex $_.ifIndex).IPv4DefaultGateway
        } |
        Select-Object -First 1
}

$a = Get-ActiveAdapter
if (-not $a) { Write-Host "[!] No active adapter with a gateway found."; exit 1 }

switch ($Action) {
    "show" {
        Write-Host "[*] Adapter: $($a.Name) (ifIndex $($a.ifIndex))"
        Write-Host "[*] DNS servers:"
        (Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4).ServerAddresses
        Write-Host "[*] Cached entries for *.test:"
        ipconfig /displaydns | Select-String -SimpleMatch ".test" -Context 0,5
    }
    "set" {
        Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses "127.0.0.1"
        ipconfig /flushdns | Out-Null
        Write-Host "[+] $($a.Name) DNS -> 127.0.0.1 ; cache flushed."
        Write-Host "    Remember to run:  .\setup_dns.ps1 -Action restore   when done."
    }
    "flush" {
        ipconfig /flushdns | Out-Null
        Write-Host "[+] DNS cache flushed."
    }
    "restore" {
        Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses
        ipconfig /flushdns | Out-Null
        Write-Host "[+] $($a.Name) DNS reset to DHCP ; cache flushed. Back to normal."
    }
}
