# NAT vs Bridged Mode

VMNetSplit Lab focuses on defensive verification: run the same check on the host and inside the VM, then compare the reports.

## NAT Mode

In NAT mode, the VM usually sits behind a virtual router created by the hypervisor.

- The VM normally receives a private local IP from the hypervisor, such as `10.0.2.x` or `192.168.x.x`.
- The VM default gateway is often a virtual gateway, not the physical router.
- Without a VPN or separate upstream route inside the VM, the public IP often matches the host public IP.
- NAT is usually simple and safe for labs because inbound access to the VM is limited by default.

## Bridged Mode

In bridged mode, the VM appears as another device on the same physical network.

- The VM usually receives a local IP from the same router or DHCP server as the host.
- The VM and host often share the same default gateway.
- Without a VPN or separate upstream route inside the VM, the public IP often matches the host public IP.
- Bridged mode is useful when the VM must be reachable from other devices on the LAN.

## What To Verify

For strong separation indicators, compare:

- Host public IP vs VM public IP.
- Host local IP vs VM local IP.
- Host default gateway vs VM default gateway.
- Host DNS resolvers vs VM DNS resolvers.

Matching values are not always a security failure, but they are worth reviewing when your lab goal is network separation.
