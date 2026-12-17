# Changelog

© TECHCLIN · UNIFIED VPS GLOBAL —
[unified-vps-panel](https://github.com/techclin/unified-vps-panel) in
14 languages. Newest first.

Every change in VPS-AUTOSCRIPT and UNIFIED VPS is included here. For
the full list, see the
[main changelog](https://github.com/techclin/vps-autoscript/blob/main/CHANGELOG.md).

## 1.0.5

*2026-12-17 — Hysteria2 updated, more systems supported*

- **Hysteria2 v2.14.1.** Fixes leaks after failed logins and when
  port-hopping connections close.
- **Ubuntu 20.04 and Debian 10, 11, 12 and 13 now work too**
  (Ubuntu 22.04, 24.04 and 26.04 as before). Old systems like
  Ubuntu 20.04 and Debian 10/11 no longer get security updates,
  so a newer system is safer where you can choose.
- **New liquid-glass web panel.** Clear glass sidebar and cards,
  slide-in menu and bottom tab bar on phones. Same pages and options.
- **SSH payload, both ways.** Any payload works whether your app
  waits for the 101 response or starts SSH straight away with no
  response.
- **Dropbear version menu** (SSH menu, all 14 languages): 2019.78 default (more stable in our tests), short menu with Older versions and Newer versions submenus, Latest (system) selectable. 2019.78 is old, has no ed25519 host key and misses later security fixes, with a warning.
- **Step-by-step installer screens** on a terminal, in your language; full log still saved.
- **Panel colours toned down** (darker navy, less pink); plain http panel address redirects to https.
- **Web panel loads reliably** even when a phone browser or VPN connection stalls: one slow panel connection no longer blocks the others.
- **OpenVPN payload works too.** The same any-payload on 443/80 now routes OpenVPN apps to OpenVPN and SSH apps to SSH automatically; /ovpn-ws stays real WebSocket.
- **Web panel much darker** (near-black navy glass).
- **Web panel loads on OpenVPN.** The panel sits on the server's own public IP, which OpenVPN clients silently dropped, and some apps/browsers bypass tunnel DNS. Now traffic to the server IP goes direct while everything else stays in the VPN, so the panel loads while connected. Just disconnect and reconnect OpenVPN; downloading the fresh profile also works.
- All ports, paths, links, menus and accounts work as before, in
  all 14 languages.

## 1.0.4

*2026-12-16 — a bad download cannot break an installed server*

- **Safer installs and updates.** Each script file is downloaded and
  checked first, and only then put in place. If the network cuts a
  download halfway, the server you already have keeps working —
  just run the installer again.
- Nothing else changed. All ports, paths, links and menus work as
  before.

## 1.0.3

*2026-12-16 — Ports menu, all open by default*

- **All ports are open by default, TCP and UDP.** Another app on any
  free TCP or UDP port is reachable from outside, with no firewall
  change. Updating an older install opens it too.
- **New Ports menu** (System & Tools option 3, terminal, Telegram
  and web, in all 14 languages): view current ports, open or close
  everything the script does not use, or open and close one specific
  port. TCP and UDP change together, script ports always stay open,
  outgoing always stays open, and your choice survives updates.
- An app that listens on a public address is reachable from the
  internet while its port is open, so give it a strong password.
  fail2ban stays on, and internal services stay private on loopback.
  Ports this script uses still conflict, and incoming UDP
  20000–30000 still goes to Hysteria2.

## 1.0.2

*2026-12-14 — faster connections*

- **gRPC now works on 443 and 80**, as well as 2053, and gRPC upload
  is faster. Port 80 has no TLS, and some new apps refuse plain
  VLESS/Trojan there — use 443 or VMess.
- **SSH payload and SSH-WS connect faster**, with less freeze during
  heavy use. Your speed still depends on your network provider.
- **DNSTT is faster**, now lands on OpenSSH, and has an MTU choice:
  1231 (default), 1232, 1024 or 512.
- The new gRPC links and DNSTT MTU option are on the terminal,
  Telegram and web panel, in all 14 languages.
- Fixes: UDP gateway leak, gRPC IP limits, Xray DNS security, the
  coloured OpenSSH tunnel banner, and old Telegram menus after an
  update.
- Nothing was removed. All old ports, paths and links still work.

## 1.0.1

*2026-12-13 — install fix and new headers*

- **Fixed installation on Ubuntu 22.04.** v1.0.0 used newer Python
  syntax than Ubuntu 22.04 has.
- **© TECHCLIN · UNIFIED VPS GLOBAL headers**, with the script
  version shown clearly on the terminal, Telegram, web panel and
  installer.
- The default SSH banner now says © TECHCLIN. A banner you edited
  yourself is kept.

## 1.0.0

*2026-12-13 — first versioned release*

- The full UNIFIED VPS server and web panel, in **14 languages**.
  Pick your language by number at install, and switch any time from
  the terminal, Telegram or web panel.
- The default SSH banner follows your language.
- **Update, repair and rollback** on every panel, in every language,
  with a backup taken first. Rollback keeps accounts, settings and
  certificates, but it is not a full snapshot.
- System & Tools is split into four short groups, so the menus are
  easy to read.
