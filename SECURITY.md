# Security policy

## Reporting a vulnerability

Use [GitHub private vulnerability reporting](https://github.com/Ssakalis/opnsense-plugins/security/advisories/new) when available. If GitHub does not offer a private reporting form, open a public issue requesting a private contact channel. Give only the plugin name and affected version in that request. Keep reproduction details private until a fix is available.

A private report should include the affected version or commit, OPNsense edition and version, the impact, and minimal steps using an isolated lab and synthetic data. Reports in English or German are welcome.

Never attach firewall backups, `config.xml`, WireGuard dumps, private or preshared keys, account numbers, API tokens, cookies or unredacted traffic captures. Review diagnostic exports for IP addresses, network names and timestamps before sharing.

## Deployment status

Mullvad Rotator test version 0.6.17 targets OPNsense CE 26.7 amd64. Use a fresh, isolated installation for this test build. Check the verified channel for the currently published version. For the [stable channel](distribution/README.md#stable-channel-installation), independently authenticate the SHA-256 fingerprint of the public PEM before registration. A key and fingerprint obtained from the same download source cannot establish trust. Stop if the fingerprint, release commit, signature or expected package version differs. Report suspected key compromise privately.

Open client failures survive history cleanup from 0.6.6. An upgrade cannot recover evidence discarded by earlier versions. Repeat uncertain tests on an isolated client. Keep safety records and journals intact. Earlier code cannot interpret new client blocks or recovery phases. Avoid downgrading with pending work.

If protection is unconfirmed, keep affected clients offline. Check pending firewall changes and loaded rules on every uplink before reconciling protection. A failed helper integrity check blocks quantum sessions until authorized verification succeeds.

The stable channel identifies the package stream. The [0.6.0 live test](security/mullvad-rotator/docs/Tests.md) covered a signed upgrade on OPNsense and hybrid ML-KEM-1024 and HQC-256 sessions with one and two relays. The interface outage test covered one IPv4 client using multihop. IPv6, silent tunnel failures and long-term operation remain unverified. Keep encrypted backups outside the repository and test on an isolated firewall with independent management access. Verify the control tunnel and client routing during failures before relying on automation. Quantum resistance remains experimental, disabled by default and intended only for isolated lab tests.

See [data storage and recovery](security/mullvad-rotator/docs/Operations.md) and the [lab acceptance procedure](security/mullvad-rotator/docs/Lab.md). A successful router probe alone cannot establish that a client is protected.

For 0.6.17 isolate affected clients before any ambiguous removal or interrupted recovery. Compare saved and running peers separately. Verify loaded rules and affected states independently. A missing alert or a stopped worker cannot establish client isolation. Use the independent console and the [maintenance procedure](security/mullvad-rotator/docs/Operations.md#package-maintenance). Never post raw client evidence or package recovery state in a public report.
