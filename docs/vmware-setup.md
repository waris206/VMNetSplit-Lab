# VMware Setup Notes

These notes apply to VMware Workstation and VMware Fusion concepts. Exact labels may vary by edition.

## NAT Mode

1. Power off the VM.
2. Open VM settings.
3. Choose Network Adapter.
4. Select `NAT`.
5. Boot the VM and run:

   ```bash
   python vmnetsplit.py check --label vm-nat
   ```

NAT mode usually places the guest behind VMware's virtual NAT network.

## Bridged Mode

1. Power off the VM.
2. Open VM settings.
3. Choose Network Adapter.
4. Select `Bridged`.
5. If available, choose the intended physical adapter.
6. Boot the VM and verify it receives a valid LAN address.

Bridged mode can expose the VM directly to the local network. Keep the guest firewall enabled and use only authorized lab networks.

## Host-Only Networks

Host-only mode can be useful for isolated training labs where the VM should talk to the host but not the internet. Public IP checks may fail in this mode, which is expected.
