# Router overview

Successful sign-in opens Overview. Authenticated direct links still open their requested sections. Overview and Monitoring display saved measurements without a separate open button. Services retains its service list.

| What the overview displays | Source and limits |
|---|---|
| API readiness and management | The same-origin HTTPS health check and the current administrator session. This reports access from the browser and does not probe SSH or another interface. |
| WAN carrier and link speed | The physical WAN interface in the last saved sample. Missing carrier information is shown as unknown. |
| WAN IPv4, IPv6, DHCP and PPPoE | Saved WAN interface addresses and the existing read-only WAN line and PPPoE status. Local and link-local addresses are shown as recorded. A WAN address or DHCP lease does not establish external connectivity. |
| Internet check | The external TCP result from a WAN diagnostic explicitly run in the current administrator session. The result includes a timestamp. It is marked stale after 90 seconds or when the sampled carrier is down. Diagnostics that never reached the external probe are shown as unverified. |
| Firewall | The firewall state in the last saved sample. |
| Installed version | The optional version in the authenticated dashboard response, read once at startup from the package next to the executable. |
| Resources and traffic | Saved measurements. Rates use bytes per second. A zero rate has a baseline marker. A missing rate leaves a gap. The LAN counter count describes IP addresses with counters. |

Use the isolated Debian 13 VM for WAN fault tests. With the browser on the management connection, bring down the virtual WAN peer, wait for the next saved measurements, and check that WAN carrier and API readiness differ. Bring the peer back up and check that both carrier and the lease recover. Compare the working router's saved status with read-only Debian CLI observations.

The browser regression uses Playwright 1.65.2. [Playwright](https://playwright.dev/docs/intro)
