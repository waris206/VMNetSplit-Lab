# DNS Leak Troubleshooting

A DNS leak can happen when the VM uses a resolver outside the intended network path. VMNetSplit Lab compares host and VM DNS resolvers so you can spot shared or unexpected DNS configuration.

## Symptoms

- Host and VM reports show the same DNS resolver.
- The VM public IP differs, but DNS still points to the host router, ISP, or organization resolver.
- Browser-based DNS leak tests show DNS servers outside your expected VPN or lab network.

## Defensive Fixes

- Enable DNS leak protection in the VPN client inside the VM.
- Use the DNS resolver supplied by your VPN or lab network.
- Disable split tunneling if it routes DNS outside the intended path.
- Flush DNS cache after changing VPN or resolver settings.
- Re-run `python vmnetsplit.py check --label vm` after each change.

## Windows Commands

```powershell
ipconfig /all
ipconfig /flushdns
Get-DnsClientServerAddress -AddressFamily IPv4
```

## Linux Commands

```bash
resolvectl status
cat /etc/resolv.conf
sudo resolvectl flush-caches
```

Only change DNS settings on systems you own or are authorized to administer.
