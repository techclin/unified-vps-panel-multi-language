# UNIFIED VPS GLOBAL

© TECHCLIN · `unified-vps-panel-multi-language`

**[unified-vps-panel](https://github.com/techclin/unified-vps-panel) in 14 languages.**

Same tunnel server (Xray gRPC on 443, 80 and 2053 included), same web
panel, same terminal menu, same Telegram panel.
This edition adds one thing: language support.

For the server itself see the
[main repo, vps-autoscript](https://github.com/techclin/vps-autoscript);
for the web panel see
[unified-vps-panel](https://github.com/techclin/unified-vps-panel).
This page only covers languages.

**Install only one edition per VPS** — they use the same ports and files on
purpose. No script password, no licence check, all the code is in this repo.

**All ports are open by default, TCP and UDP** — another app on a
free port just works. System & Tools → **Ports** (terminal, Telegram
and web, in every language) can close everything the script does not
use, or open and close one specific port. Script ports always stay
open, outgoing always stays open, and your choice survives updates.
An app that listens publicly is on the internet while its port is
open, so give it a strong password. Internal services stay on
loopback.

## Screenshots

Web panel login and dashboard, terminal menu, Telegram panel, and
the 14-language menu
(domain and IP blurred):

| Web login | Web dashboard | Terminal menu | Telegram panel | Language menu |
|---|---|---|---|---|
| ![Web panel login](docs/images/web-login.svg) | ![Web panel dashboard](docs/images/web-dashboard.svg) | ![Terminal menu](docs/images/terminal-menu.svg) | ![Telegram panel](docs/images/telegram-panel.svg) | ![Language menu](docs/images/language-menu.svg) |

## Languages

The installer asks for the language **first**, as a numbered list. Type the
number, or press Enter for 1 English:

```text
   1  English            8  العربية
   2  Español            9  Türkçe
   3  Bahasa Indonesia  10  اردو
   4  Bahasa Melayu     11  हिन्दी
   5  Français          12  简体中文
   6  Português (Brasil) 13  한국어
   7  Русский           14  日本語
```

English, Spanish, Indonesian, Malay, French, Brazilian Portuguese, Russian,
Arabic, Turkish, Urdu, Hindi, Simplified Chinese, Korean and Japanese.

- The install then **continues in that language**.
- It is **one global setting**: terminal menu, Telegram and web panel all use it.
- **Switch any time** from the Language option in the terminal menu, in
  Telegram, or in the web panel — the other two follow. Your install choice
  is just the starting default.
- The default **SSH banner follows the language**, at install and on every
  switch. A custom banner is kept as-is; Banner reset gives the translated
  default.
- Arabic and Urdu get a right-to-left web panel.
- **All 19 System & Tools options, in terminal order, on Telegram and
  the web panel alike** — in every language (SlowDNS shows its real
  status and the terminal's refusal where UDP 53 belongs to
  Hysteria2/DNSTT).

## Install

You need a fresh VPS with **Ubuntu 20.04, 22.04, 24.04 or 26.04, or Debian 10, 11, 12 or 13 (x86_64)**, root
access, and a domain already pointed to the VPS IP (an `A` record).

```bash
apt-get update -y && apt-get install -y wget && wget -O install.sh https://raw.githubusercontent.com/techclin/unified-vps-panel-multi-language/main/install.sh && chmod +x install.sh && ./install.sh
```

It asks for your language first (a number, 1–14), then your domain. When it
finishes, type `menu`, or open the web panel at `https://your-domain:2083`
with the one-time setup code from the end of the install.

Automation can skip the question: `./install.sh --lang es --domain vpn.example.com`
(codes: `en es id ms fr pt-BR ru ar tr ur hi zh-CN ko ja`). With no terminal
and no `--lang`, the language is English. A rerun keeps the saved language
and does not ask again, unless `--lang` is given.

## Versions and updates

This edition is versioned, like the unified panel it translates, and the
update screens are in all 14 languages too. System & Tools option 18 — in
the terminal, on Telegram and on the web panel — shows the installed
version, checks the released versions, updates to the latest, repairs the
installed version, or rolls back to a previous one. `menu version`,
`menu update` and `menu rollback` do the same. A release installer is
fetched from its exact commit and hash-checked before anything runs, and
a backup is taken first. Rollback keeps accounts, settings and
certificates, but it is not a snapshot: packages are not downgraded and
newer files or units may remain. See [CHANGELOG.md](CHANGELOG.md).

## Honest limits

Our own prompts, menus and messages are translated, but logs and third-party
output (apt, Certbot, Xray, systemd) stay as those tools print them. The
translations were made with AI help — corrections from native speakers are
very welcome.

## Contact and support

- **Questions, test reports and help:** [Telegram group](https://t.me/+KfbiD7eYYME5Y2Y0)

- **Free forever.** If it saved you money, a tip helps keep it maintained:

  - **Binance ID:** `383887370`
  - **Plasma:** `@clin`

- A star ⭐ helps too.

## Licence

Copyright (C) 2026 techclin. GPLv3, see [LICENSE](LICENSE). Upstream tools
keep their own licences (Hysteria2 MIT, DNSTT CC0, Xray and OS packages
their own); the Ookla Speedtest CLI is proprietary and downloaded from Ookla
at install time, never bundled here.

Dropbear version: SSH menu → Dropbear version (or `menu dropbear-version`). 2019.78 is the default (more stable in our tests), then Older versions and Newer versions grouped, with Latest (system) selectable; 2019.78 is old, has no ed25519 host key and misses later security fixes.

Web panel: `https://your-domain:2083` — plain `http://your-domain:2083` redirects there.
