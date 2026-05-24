# How To Get A Different Public IP Using A VPN Inside The VM

If the host and VM use the same internet connection, they commonly share the same public IP. To make the VM use a different public IP, connect the VPN client inside the VM, not only on the host.

## Defensive Lab Workflow

1. Start the VM.
2. Run a baseline check inside the VM:

   ```bash
   python vmnetsplit.py check --label vm-before-vpn
   ```

3. Connect the VPN client inside the VM.
4. Run the check again:

   ```bash
   python vmnetsplit.py check --label vm-after-vpn
   ```

5. Compare the host report and VM report:

   ```bash
   python vmnetsplit.py compare reports/host.json reports/vm-after-vpn.json
   ```

## What Success Usually Looks Like

- VM public IP differs from host public IP.
- VM DNS resolvers are provided by the VPN or by resolvers you intentionally configured.
- VM traffic stops if the VPN disconnects, if your VPN client has a kill switch.

Use VPN services only in ways allowed by law, your organization, and the service provider's terms.
