# Network port selection

`GET /api/network/interfaces` returns a read-only snapshot of Linux interface metadata from `/sys/class/net`. The response contains each non-loopback interface name, operational state, carrier state, and negotiated speed in Mbps. A `null` carrier means the kernel did not expose a definite value; a `null` speed means no speed is currently available.

Example:

```json
{
  "interfaces": [
    {
      "name": "enp1s0",
      "operational_state": "up",
      "carrier": true,
      "speed_mbps": 1000
    },
    {
      "name": "enp2s0",
      "operational_state": "down",
      "carrier": false,
      "speed_mbps": null
    }
  ]
}
```

The Internet page shows detected interfaces and their current roles. Selecting two distinct ports in the inventory does not persist a change. Use [port reassignment](network-roles.md) for a temporary switch, then verify both links before confirming. WAN settings use the assigned WAN interface. See [LAN and DHCP](network-lan.md), [DNS](network-dns.md) and [firewall](network-firewall.md) for separate changes.
