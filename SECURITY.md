# Security policy

## Reporting a vulnerability

Use [GitHub private vulnerability reporting](https://github.com/Ssakalis/opnsense-plugins/security/advisories/new) when available. If GitHub does not offer a private reporting form, open a public issue requesting a private contact channel. Give only the plugin name and affected version in that request. Keep reproduction details private until a fix is available.

A private report should include the affected version or commit, OPNsense edition and version, the impact, and minimal steps using an isolated lab and synthetic data. Reports in English or German are welcome.

Never attach firewall backups, `config.xml`, WireGuard dumps, private or preshared keys, account numbers, API tokens, cookies or unredacted traffic captures. Review diagnostic exports for IP addresses, network names and timestamps before sharing.

## Deployment status

Mullvad Rotator 0.5.0 is a development build. No production release is currently supported. Review changes on the default branch and use an isolated test firewall with independent management access. Keep encrypted backups outside the repository. Validate native package installation, the control tunnel and client routing during failures before relying on automation.

See [data storage and recovery](security/mullvad-rotator/docs/Operations.md) and the [lab acceptance procedure](security/mullvad-rotator/docs/Lab.md). A successful router probe alone cannot establish that a client is protected.
