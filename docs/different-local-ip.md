# How To Get A Different Local IP

A VM should normally have a different local IP from the host. If both reports show the same local IP, re-check where you ran the tool and how the VM network adapter is configured.

## Recommended Checks

1. Confirm you ran `python vmnetsplit.py check --label host` on the host.
2. Confirm you ran `python vmnetsplit.py check --label vm` inside the guest VM.
3. Reboot or renew DHCP inside the VM.
4. Check that the VM network adapter is enabled.
5. Use NAT mode if you want the VM behind a hypervisor-provided private network.
6. Use bridged mode if you want the VM to receive an address from the same LAN as the host.

## Windows Guest

```powershell
ipconfig /release
ipconfig /renew
ipconfig
```

## Linux Guest

```bash
ip addr
sudo dhclient -r
sudo dhclient
```

If DHCP is not available, configure a static address only inside an IP range you control.
