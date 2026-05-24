# VirtualBox Setup Notes

These notes help you create a basic defensive lab for comparing host and VM network identity.

## NAT Mode

1. Power off the VM.
2. Open VM settings.
3. Go to Network.
4. Enable Adapter 1.
5. Set Attached to `NAT`.
6. Boot the VM and run:

   ```bash
   python vmnetsplit.py check --label vm-nat
   ```

In VirtualBox NAT mode, the VM often receives an address like `10.0.2.15` with gateway `10.0.2.2`.

## Bridged Mode

1. Power off the VM.
2. Open VM settings.
3. Go to Network.
4. Set Attached to `Bridged Adapter`.
5. Select the physical adapter that reaches your lab network.
6. Boot the VM and renew DHCP.

Bridged mode makes the VM act like a separate device on the LAN. Only use it on networks where you are authorized to connect lab devices.

## Snapshot Tip

Take a clean snapshot before changing network settings. This makes it easier to return to a known-good configuration.
