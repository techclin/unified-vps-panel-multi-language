#!/usr/bin/env bash
# UNIFIED VPS GLOBAL (unified-vps-panel-multi-language) - the
# multi-language edition of the
# original, readable VPS tunnel installer with a web panel, in 14
# languages (see --lang below). The installer asks for the language
# first, by number, and one global setting then covers the terminal
# menu, Telegram and the web panel.
#
# This is the panel edition of techclin/vps-autoscript: the same tunnel
# stack, terminal menu and Telegram panel, plus an HTTPS web panel on
# port 2083. It deliberately keeps the vps-autoscript state, service
# and environment names (/etc/vps-autoscript, /usr/local/lib/vps-autoscript,
# vps-autoscript-* units), so the code and data stay compatible. For
# exactly that reason, do NOT install this alongside either original
# (unified-vps-panel or vps-autoscript) on the same VPS: they own the
# same ports, files and units. Pick one.
# The web panel has no default password: first visit creates the admin
# account, guarded by a random one-time setup code printed at the end.
#
# No script password, no licence or IP check, no phone-home, no mystery
# blobs. Ubuntu distro packages, the official Xray release binary pinned by version and sha256, the
# official Hysteria2 release binary pinned by version and sha256, and
# DNSTT built here from its pinned upstream commit. The pieces Ubuntu
# does not package (a badvpn-udpgw compatible UDP gateway and the UDP 53
# multiplexer) are small original Python programs, never a binary
# downloaded from a stranger's repository. The one proprietary piece is
# the official Ookla Speedtest CLI, downloaded from Ookla pinned by
# sha256 and never bundled here; it is under Ookla's own terms, not GPL,
# and running a speed test accepts Ookla's licence and GDPR terms.
# Fail-fast throughout: if a stage breaks, the install stops there and
# says so, instead of printing success over a dead stack. The single
# exception is that Speedtest download -- a tool, not the stack -- which
# warns clearly and is retried on the first test.
#
# Stack: HAProxy in front in TCP mode (TLS 443/8443/2096/2087, HTTP
# 80/8080/8880; the reserved paths are recognised from the first
# request line and routed with PROXY protocol v2, and every other
# HTTP-style payload, however malformed or pipelined, goes to an
# original payload proxy that answers 101 to waiting apps, stays silent for apps that start SSH at once, and bridges SSH), nginx
# behind it (ACME webroot,
# tokenised client downloads, gRPC on 443/80 behind HAProxy
# and over TLS on 2053), Xray (VMess,
# VLESS, Trojan, Shadowsocks over WebSocket and gRPC, Shadowsocks
# direct on 8388 TCP/UDP, stats API for quota/IP limits), Hysteria2
# (QUIC) direct on UDP 443, port hopping over UDP 20000-30000, and on
# UDP 53 through a multiplexer that also carries DNSTT DNS-tunnel TXT
# queries for a delegated zone to OpenSSH (all at once; DNSTT itself is set
# up later from the menu, once its DNS records exist), OpenSSH,
# Dropbear, SSH over SSL and over WebSocket, OpenVPN TCP/UDP and over
# WebSocket, authenticated SOCKS5, UDP gateway on 7100/7200/7300,
# vnstat, fail2ban, chrony, haveged, sysstat,
# rclone for backups, UFW, BBR, swap, and systemd timers for limit
# enforcement, expiry pruning, autobackup, and optional auto
# reboot (6h/12h/24h/30d, off by default, owned by manage.py).
#
# Supported: Ubuntu 20.04, 22.04, 24.04 and 26.04 and
# Debian 10, 11, 12 and 13, x86_64 (fresh VPS recommended; other
# architectures are refused before anything is changed, because the
# Hysteria2 binary is pinned for amd64 only). Run as root:
#   ./install.sh
# It asks for the language first (a numbered list, 1-14; Enter is
# 1 English), then the domain. Automation may instead pass
# --lang CODE --domain NAME [--email ADDRESS] [--skip-dns-check],
# where CODE is one of: en es id ms fr pt-BR ru ar tr ur hi zh-CN ko ja.
# With no terminal and no --lang the language is English. A rerun keeps
# the saved language and does not ask again, unless --lang is given.

set -Eeuo pipefail

# The one place this edition's version lives (see RELEASING.md). The
# panels read it back from the marker written after verification and
# from versions.json; they never carry a copy of their own.
SCRIPT_EDITION="unified-vps-panel-multi-language"
SCRIPT_VERSION="1.0.10"

REPO_RAW="${VPS_AUTOSCRIPT_RAW:-https://raw.githubusercontent.com/techclin/unified-vps-panel-multi-language/main}"
# sha256 of the component files in this repo; update these in the same
# commit whenever manage.py, i18n.py, ssh_ws_proxy.py,
# ssh_payload_proxy.py, telegram_bot.py, udp53_mux.py,
# web_panel.py, socks5_proxy.py or openvpn_dns.py changes.
MANAGE_SHA256="e475e50c2078104460c60dfe0ae84f7d0d2b3236a67b1cf1fddfa9d716b07814"
I18N_SHA256="e77ba1fbd4a03b5d014228f618d71983b8bb0274ff399627f8df75a6eb0746d7"
WS_SHA256="6cc655106eb292e8b0da00cbe2f38b770f16bd80c10bc675a6562db5a3d0714a"
TELEGRAM_SHA256="d287152f922e7d3edce7f5bf4116954bbd743b00ffb85b992a7f84c2ba0f8f6c"
UDP53_SHA256="978c4dcd8d35fd330e22f2773d924d8dc250123b014fd6ba1c56492ac32547b7"
PAYLOAD_SHA256="2bf0b559a8ebc35d5d7ba555f9d537b47302e68a2d2f87ed789c06a2227b8108"
SOCKS_SHA256="c45902bf8dc8bc64184159d1d67db1b4480ada71706b336952a407029ee9dd77"
OPENVPN_DNS_SHA256="4e8d334a61b06e790dcc56b52dbf07e97949788ada63dd53a711526571a62338"
# fetch_component requires an exact pin for every component, so a stale
# or all-zeros hash refuses the install instead of running unverified
# code. Update each pin in the same commit as its component.
PANEL_SHA256="de5c34ca70af367a58553aefd71b0a0a26510952b4746956facdeeac71d6f842"

# Upstream tunnel daemons, pinned exactly. Hysteria2 v2.14.1 (MIT), the
# plain linux-amd64 asset (not the AVX build, which older VPS CPUs cannot
# run); the hash is checked before the binary is moved into place, and a
# rerun whose installed binary already matches downloads nothing.
HYSTERIA_VERSION="v2.14.1"
HYSTERIA_URL="https://github.com/HyNetworks/hysteria/releases/download/app/v2.14.1/hysteria-linux-amd64"
HYSTERIA_SHA256="365d2ad2c8c3c5318930ed85f9ed2c204154af4159da327d44253f66fc200115"

# Xray-core, pinned exactly like Hysteria2. The official XTLS
# installer is deliberately NOT run any more: it installs whatever
# upstream released that day, and a future Xray removing a transport
# or outbound this script renders would break fresh installs and
# updates the same day. The official release zip is downloaded to a
# temp file, hash-checked against the pin below (which matches
# upstream's own .dgst for the asset), and the binary and geo data
# inside are hash-checked again before any of them is renamed into
# place, so a cut or swapped download leaves the installed Xray
# byte-identical. Bump version and all four hashes together, only
# after the new release has passed a fresh-install traffic test.
XRAY_VERSION="v26.12.22"
XRAY_URL="https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-linux-64.zip"
XRAY_ZIP_SHA256="70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e"
XRAY_BIN_SHA256="1c5640ac2686869b34620ced0677c46482279bd371fb290dc4bade4a5fec7fcd"
XRAY_GEOIP_SHA256="0e5380f9386523be10408024796895cf020c723f5983beb16776ea6db697ed6a"
XRAY_GEOSITE_SHA256="4abb2103fb786456108124e82271ea99ca6f9dd109937f33e7181da614f295ba"
# DNSTT by David Fifield (CC0 / public domain), built from source here:
# the tag is what is cloned and the commit is what is verified, so a
# moved tag cannot slip different code in.
DNSTT_REPO="https://www.bamsoftware.com/git/dnstt.git"
DNSTT_TAG="v1.20260501.0"
DNSTT_COMMIT="0c5c52a57d899c05428c116898941761a2ed83c2"
# Official Go toolchain, only for distros that package no Go new
# enough for DNSTT (Debian 10/11/12): downloaded into a temp
# directory for that one build, hash-checked, then removed.
GO_VERSION="1.23.12"
GO_TARBALL_URL="https://go.dev/dl/go1.23.12.linux-amd64.tar.gz"
GO_TARBALL_SHA256="d3847fef834e9db11bf64e3fb34db9c04db14e068eeb064f49af747010454f90"
# Official Ookla Speedtest CLI 1.2.0 (x86_64 static), for the speed test
# in the menu, Telegram and, where it exists, the web panel. Proprietary
# software under Ookla's own terms -- not GPL, and never bundled in this
# repo; running a test accepts Ookla's licence and GDPR terms. Pinned by
# the sha256 of the tarball and of the binary inside it; manage.py carries
# the same two for its first-use retry, so update all of them together.
SPEEDTEST_VERSION="1.2.0"
SPEEDTEST_URL="https://install.speedtest.net/app/cli/ookla-speedtest-1.2.0-linux-x86_64.tgz"
SPEEDTEST_SHA256="5690596c54ff9bed63fa3732f818a05dbc2db19ad36ed68f21ca5f64d5cfeeb7"
SPEEDTEST_BIN_SHA256="31f1124c5ab8acdae6b9fe1741e704df420f9f2e7d429679fabe62075453c051"

DOMAIN="${DOMAIN:-}"
EMAIL="${EMAIL:-}"
SKIP_DNS_CHECK=0
LOG_FILE="/var/log/vps-autoscript-install.log"
STATE_DIR="/etc/vps-autoscript"
LIB_DIR="/usr/local/lib/vps-autoscript"
TLS_DIR="$STATE_DIR/tls"

# === BEGIN VERSION MARKER ==============================================
# Written only after verification has passed, so a failed install never
# claims a version it did not finish. Atomic, and silent: the summary
# below is the installer's last word, in the chosen language. The hash
# is of the exact file that ran; piped in on stdin there is no such
# file, so it stays honestly null and the panels offer a repair.
write_version_marker() {
    local script="${BASH_SOURCE[0]:-}" digest="" tmp
    if [[ -n "$script" && -f "$script" ]]; then
        digest="$(sha256sum "$script" | awk '{print $1}')"
    fi
    tmp="$(mktemp "$STATE_DIR/.version.json.XXXXXX")"
    if [[ -n "$digest" ]]; then digest="\"$digest\""; else digest="null"; fi
    printf '{\n  "edition": "%s",\n  "version": "%s",\n  "installer_sha256": %s,\n  "installed_at": "%s"\n}\n' \
        "$SCRIPT_EDITION" "$SCRIPT_VERSION" "$digest" \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$tmp"
    chmod 0600 "$tmp"
    mv -f "$tmp" "$STATE_DIR/version.json"
}
# === END VERSION MARKER ================================================
# Every port this script serves to the internet (manage.py carries
# the same list for the Ports menu, where these stay open in every
# mode; this copy is for verification). Loopback backends
# (10001-10016, 10053, 10080, 10085, 7100/7200/7300) are deliberately
# absent. The Hysteria2 hopping range 20000-30000/udp is a NAT
# redirect below; it has no listening socket of its own. 2083 is
# the HTTPS web panel, but verification
# only expects a listener once the owner has set a panel password, so
# an unconfigured panel never fails an install.
PANEL_PORT=2083
PANEL_AUTH="$STATE_DIR/web-panel.json"
PUBLIC_TCP=(22 80 109 143 443 445 777 1080 1081 1194 2053 "$PANEL_PORT" 2087 2096
            2222 2223 3128 8080 8388 8443 8880)
PUBLIC_UDP=(53 443 1194 8388)

# === BEGIN INSTALLER I18N ============================================
# One global language for the installer, terminal menu, Telegram and
# the web panel. Codes are BCP-47-ish (pt-BR, zh-CN); bash array names
# cannot hold a hyphen, so tables are MSG_<code with _ for ->, e.g.
# MSG_pt_BR and MSG_zh_CN. msg KEY [args...] prints the selected
# language's printf template, falling back to English, then to the key.
# Placeholders are %s only, in the order the English template uses
# them; a translation must keep the same placeholders in the same order
# (reword around them), because bash printf here has no %1$s use and
# the call sites pass arguments in English order. No template may
# contain a bare % other than its %s placeholders.
#
# TRANSLATION INJECTION POINT: English (the source catalog) is below.
# Generated translations go between the BEGIN/END GENERATED
# TRANSLATIONS markers further down, one assignment per key, exactly:
#   MSG_id[domain_label]='Domain: %s'
#   MSG_pt_BR[domain_label]='...'
# (single-quoted, embedded single quotes as '\'', literal newlines in
# multiline templates are fine). The JSON source catalog this was built
# from is {key: English template}; keys never change meaning.
# Translations must keep commands, paths, unit names and the DNS
# prompt's [r]/[d]/[s]/[q] letters exactly; the verification
# ok/FAILED/warn tokens are printed outside the templates on purpose.
LANGUAGE="en"
LANGUAGE_EXPLICIT=0
# Prompt order is fixed and numbered 1-14; do not reorder casually,
# the README and the other panels show the same list.
LANGUAGE_CODES=(en es id ms fr pt-BR ru ar tr ur hi zh-CN ko ja)
LANGUAGE_NAMES=(English Español "Bahasa Indonesia" "Bahasa Melayu"
                Français "Português (Brasil)" Русский العربية Türkçe
                اردو हिन्दी 简体中文 한국어 日本語)
declare -A MSG_en=() MSG_es=() MSG_id=() MSG_ms=() MSG_fr=() MSG_pt_BR=()
declare -A MSG_ru=() MSG_ar=() MSG_tr=() MSG_ur=() MSG_hi=() MSG_zh_CN=()
declare -A MSG_ko=() MSG_ja=()
MSG_en[warning_prefix]=warning
MSG_en[error_prefix]=error
MSG_en[install_failed]='INSTALL FAILED at line %s: %s'
MSG_en[install_failed_log]='Nothing after this point ran. Full log: %s'
MSG_en[step_of]='Step %s of %s — %s'
MSG_en[checking_server]='Checking server and domain'
MSG_en[dropbear_reapply_failed]='Dropbear version choice could not be reapplied; the previous Dropbear was kept'
MSG_en[unknown_argument]='unknown argument: %s'
MSG_en[run_as_root]='run as root'
MSG_en[language_label]='Language: %s'
MSG_en[unsupported_os]='unsupported OS: %s. This supports Ubuntu 20.04, 22.04, 24.04 and 26.04 and Debian 10, 11, 12 and 13 only; refusing cleanly instead of half-installing.'
MSG_en[eol_os]='%s is end-of-life or near it: it no longer gets regular security updates. The install works, but a newer OS is the safer home for a tunnel server.'
MSG_en[archived_sources]='%s is archived: %s now points at archive.debian.org (original kept as %s)'
MSG_en[archived_sources_added]='%s is archived: added missing archive.debian.org suites in %s (provider mirror kept; any previous file kept as %s)'
MSG_en[dropbear_no_ed25519]='this Dropbear is too old for ed25519 host keys; rsa/ecdsa only'
MSG_en[dropbear_key_failed]='could not generate the Dropbear %s host key'
MSG_en[certbot_rsa]='this certbot is too old for ECDSA certificates; issuing RSA instead (same TLS, a slightly bigger handshake)'
MSG_en[ubuntu_confirmed]='%s confirmed (version %s)'
MSG_en[unsupported_arch]='unsupported architecture: %s. This supports x86_64 only (the pinned Hysteria2 binary is amd64); nothing has been changed.'
MSG_en[domain_prompt]='Domain pointed at this server (its A record must be this VPS):'
MSG_en[no_domain_entered]='no domain entered'
MSG_en[domain_invalid_retry]='That does not look like a domain: %s
Try again, for example vpn.example.com'
MSG_en[no_domain_no_tty]='no domain given and no terminal to ask on; rerun interactively or pass --domain NAME'
MSG_en[domain_invalid]='That does not look like a domain: %s'
MSG_en[domain_label]='Domain: %s'
MSG_en[installing_packages]='Installing distro packages'
MSG_en[sysstat_warn]='sysstat service would not start; sar history is optional, continuing'
MSG_en[no_ipv4]='could not detect the server IPv4'
MSG_en[no_iface]='could not detect the default network interface'
MSG_en[server_ipv4]='Server IPv4: %s on %s'
MSG_en[dns_passed]='DNS check passed: %s -> %s'
MSG_en[none_word]=none
MSG_en[dns_wrong_no_tty]='DNS A record for %s is '"'"'%s'"'"', not %s. Fix DNS and wait for it to propagate, or rerun with --skip-dns-check if you know better. TLS issuance will fail until DNS is right.'
MSG_en[dns_wrong]='DNS A record for %s is %s, not this server (%s).'
MSG_en[dns_choice_prompt]='Fix the A record, then choose: [r] retry  [d] different domain  [s] skip DNS check  [q] quit:'
MSG_en[install_cancelled]='installation cancelled'
MSG_en[dns_skipped]='DNS check skipped at the operator'"'"'s request; TLS will fail if DNS is wrong'
MSG_en[dns_cancelled]='installation cancelled; fix DNS and rerun ./install.sh'
MSG_en[dns_enter_choice]='Please enter r, d, s or q.'
MSG_en[configuring_ufw]='Configuring UFW ports (TCP + UDP; all open by default)'
MSG_en[component_empty]='%s downloaded empty'
MSG_en[component_hash]='%s hash mismatch (got %s). If you edited the component, update its sha256 in install.sh in the same commit.'
MSG_en[download_install_failed]='%s could not be installed, and nothing already installed was changed. The error is above; rerun the installer.'
MSG_en[fetching_components]='Fetching and verifying components'
MSG_en[download_token_unusable]='download token in %s/download-token is not usable'
MSG_en[adding_swap]='Adding 1G swapfile'
MSG_en[applying_sysctl]='Applying sysctl settings'
MSG_en[no_bbr]='kernel does not offer BBR; leaving the default congestion control'
MSG_en[systemd_jobs_queued]='systemd jobs still queued after 30s; continuing carefully'
MSG_en[ssh_socket_keeping]='SSH is socket-activated; keeping ssh.socket for 22/2222/2223'
MSG_en[ssh_socket_failed]='ssh.socket would not restart; your current session is untouched, see: journalctl -u ssh.socket'
MSG_en[ssh_start_failed]='could not start SSH; see: journalctl -u ssh'
MSG_en[ssh_not_answering]='SSH is not answering on 22/2222/2223 after the restart; your current session is untouched, see: journalctl -u ssh -u ssh.socket'
MSG_en[ssh_answering]='SSH answering on 22/2222/2223'
MSG_en[configuring_dropbear]='Configuring Dropbear on 109/143'
MSG_en[installing_xray]='Installing Xray'
MSG_en[xray_installer_empty]='Xray installer downloaded empty'
MSG_en[xray_binary_missing]='Xray binary missing after pinned install'
MSG_en[existing_state]='Existing state found; keeping accounts, updating domain'
MSG_en[xray_died]='xray died on start; see: journalctl -u xray'
MSG_en[starting_nginx_haproxy]='Starting nginx backend and HAProxy HTTP front for ACME'
MSG_en[requesting_tls]='Requesting TLS certificate for %s'
MSG_en[certbot_rate_limit]='Let'"'"'s Encrypt rate limit for %s.'
MSG_en[certbot_rate_limit_retry]='Let'"'"'s Encrypt rate limit for %s; retry after %s.'
MSG_en[certbot_rate_limit_body]='This is not a broken install: Let'"'"'s Encrypt will not issue another
certificate for this domain yet (its message above says which limit;
rebuilding a VPS repeatedly with the same domain is the usual cause).
The install stopped before the TLS services, so the menu will show them
red or amber until it finishes. Rerun the same install command after the
retry time -- packages, accounts and state are kept, so it picks up where
it left off -- or use a different subdomain pointed at this server.
Retrying before then will not help.'
MSG_en[certbot_failed]='certbot failed for %s; its message is above.
Check the domain'"'"'s A record is this server and port 80 is reachable from
the internet, then rerun the same install command: packages, accounts and
state are kept. Nothing after the TLS stage has run yet, so the menu will
show those services red or amber until the install finishes.'
MSG_en[certbot_missing]='certbot finished but the certificate or its key is missing/empty; stopping here'
MSG_en[tls_file_missing]='%s missing/empty after tls-refresh'
MSG_en[switching_tls]='Switching HAProxy and nginx to the full TLS configuration'
MSG_en[configuring_stunnel]='Configuring stunnel SSH-SSL on 445/777'
MSG_en[installing_udpgw]='Installing the UDP gateway on 127.0.0.1:7100/7200/7300'
MSG_en[setting_openvpn]='Setting up OpenVPN TCP/UDP 1194 with a local PKI'
MSG_en[openvpn_file_missing]='OpenVPN file %s missing/empty'
MSG_en[openvpn_pam_missing]='OpenVPN PAM plugin not found in the distro package'
MSG_en[openvpn_download_missing]='OpenVPN download %s missing/empty'
MSG_en[configuring_socks5]='Configuring authenticated SOCKS5 on 1080'
MSG_en[installing_hysteria]='Installing Hysteria2 %s, the UDP 53 multiplexer and DNSTT'
MSG_en[hysteria_present]='Hysteria2 %s already present and hash-verified; not downloading it again'
MSG_en[hysteria_download_failed]='Hysteria2 download failed: %s'
MSG_en[hysteria_hash]='Hysteria2 %s hash mismatch against the pinned sha256; refusing the binary'
MSG_en[dnstt_built]='DNSTT %s already built; not rebuilding it'
MSG_en[dnstt_building]='Building DNSTT %s from its pinned commit (needs network for Go modules)'
MSG_en[go_missing]='Go toolchain installed but %s is missing'
MSG_en[dnstt_commit_mismatch]='DNSTT tag %s is commit %s, not the pinned %s; refusing to build it'
MSG_en[dnstt_no_dir]='DNSTT source has no %s directory; the upstream layout has changed'
MSG_en[dnstt_build_no_binary]='DNSTT build produced no %s'
MSG_en[installing_speedtest]='Installing the official Ookla Speedtest CLI %s'
MSG_en[speedtest_present]='Ookla Speedtest %s already present and hash-verified; not downloading it again'
MSG_en[speedtest_download_failed]='Ookla Speedtest download failed: %s -- the install continues without it, and the first speed test will retry the download'
MSG_en[speedtest_tarball_hash]='Ookla Speedtest tarball hash mismatch against the pinned sha256; refusing it. The install continues without it, and the first speed test will retry'
MSG_en[speedtest_unpack_failed]='the verified Ookla Speedtest tarball could not be unpacked; the install continues without it, and the first speed test will retry'
MSG_en[speedtest_binary_hash]='the speedtest binary inside the Ookla tarball does not match its pinned sha256; refusing it. The install continues without it'
MSG_en[speedtest_installed]='Ookla Speedtest %s installed, pinned hash verified'
MSG_en[speedtest_install_failed]='Ookla Speedtest downloaded and verified, but could not be installed at %s/speedtest; the install continues without it'
MSG_en[speedtest_removed_unverified]='removed an unverified %s/speedtest, so the first speed test downloads the pinned one'
MSG_en[hysteria_yaml_missing]='hysteria.yaml missing/empty after render-hysteria'
MSG_en[mux_ipv4_failed]='could not detect the interface IPv4 for the UDP 53 multiplexer'
MSG_en[udp53_config_unreadable]='%s cannot be read (%s); refusing to overwrite it and lose the DNSTT zone it may hold'
MSG_en[udp53_zone_not_text]='%s has a zone that is not text; refusing it'
MSG_en[udp53_mux_status]='UDP 53 multiplexer on %s:53, DNSTT zone %s'
MSG_en[udp53_zone_none]='(none yet)'
MSG_en[iodine_disabled]='iodine SlowDNS held UDP 53; disabling it, because the Hysteria2/DNSTT multiplexer owns the port now (use: menu dnstt setup). %s/slowdns.env is kept.'
MSG_en[installing_timers]='Installing timers and service units'
MSG_en[service_died]='%s died on start; see: journalctl -u %s'
MSG_en[verifying]='Verifying configurations, services and ports'
MSG_en[config_label]='%s config'
MSG_en[xray_config_missing]='xray config missing'
MSG_en[tls_label]='TLS %s'
MSG_en[tls_missing_label]='TLS %s missing/empty'
MSG_en[openvpn_download_label]='OpenVPN download %s'
MSG_en[port_listening]='%s/%s listening'
MSG_en[port_not_listening]='%s/%s not listening'
MSG_en[port_listening_loopback]='%s/%s listening on loopback'
MSG_en[port_not_listening_loopback]='%s/%s not listening on loopback'
MSG_en[mux_listening]='53/udp multiplexer on %s'
MSG_en[mux_not_listening]='53/udp multiplexer not listening on %s'
MSG_en[hopping_redirect]='Hysteria2 hopping redirect 20000-30000 -> 443'
MSG_en[ufw_ports_setting]='UFW ports setting applied (TCP + UDP)'
MSG_en[hysteria_binary_ok]='Hysteria2 %s binary, pinned hash'
MSG_en[hysteria_binary_missing]='Hysteria2 binary missing or not the pinned %s'
MSG_en[binary_label]='%s binary'
MSG_en[binary_missing]='%s binary missing'
MSG_en[speedtest_binary_ok]='Ookla Speedtest %s binary, pinned hash'
MSG_en[speedtest_not_installed]='Ookla Speedtest not installed (see the warning above); the first speed test will retry the download'
MSG_en[dnstt_not_setup]='DNSTT not set up yet (menu dnstt setup)'
MSG_en[web_panel_installed]='web_panel.py installed'
MSG_en[web_panel_missing]='web_panel.py missing'
MSG_en[web_panel_disabled_check]='web panel disabled by operator (menu web-panel start)'
MSG_en[verification_failed]='verification failed above; the install is NOT complete. See: systemctl --failed, and %s'
MSG_en[panel_url]='Web panel: https://%s:%s'
MSG_en[panel_code]='One-time setup code: %s'
MSG_en[panel_open_url]='Open the URL and create your admin account with that code.'
MSG_en[panel_lost_code]='(Lost it? menu -> 14 Web Panel -> Status shows it until used.)'
MSG_en[panel_summary_configured]='https://%s:%s  (menu web-panel status)'
MSG_en[panel_summary_disabled]='disabled; switch it on: menu web-panel start'
MSG_en[panel_summary_awaiting]='https://%s:%s  awaiting first-visit setup;
               one-time code in menu 14 (no default password)'
MSG_en[install_complete]='Install complete and verified'
MSG_en[dnstt_summary_configured]='configured; details and public key: menu dnstt status'
MSG_en[dnstt_summary_off]='off; the binary is installed and Hysteria2 on UDP 53
               already works without it. To add it, create
                 A   tns.%s  ->  %s
                 NS  t.%s    ->  tns.%s
               then run: menu dnstt setup'
MSG_en[summary_domain]='Domain:        %s  (%s)'
MSG_en[summary_xray_ws_tls]='Xray WS TLS:   443, 8443, 2096, 2087   /vmess /vless /trojan /ss'
MSG_en[summary_xray_ws_plain]='Xray WS plain: 80, 8080, 8880          same paths'
MSG_en[summary_xray_grpc]='Xray gRPC:     443 TLS, 80 plain (no TLS), 2053 TLS
               vmess-grpc vless-grpc trojan-grpc'
MSG_en[summary_shadowsocks]='Shadowsocks:   8388 TCP/UDP direct, and /ss above'
MSG_en[summary_ssh_payload]='SSH payload:   ANY payload on every HAProxy port -- any method, path,
               Host/SNI, headers or number of pipelined blocks gets one
               101 and Dropbear SSH. Only /vmess /vless /trojan /ss /ssh-ws
               /ovpn-ws, ACME and the download path are reserved.
               On 80/443 a first line exactly PRI * HTTP/2.0 is gRPC, not SSH.'
MSG_en[summary_ssh_ws]='SSH-WS:        /ssh-ws on every HAProxy port (real WebSocket framing)'
MSG_en[summary_ovpn_ws]='OpenVPN-WS:    /ovpn-ws on every HAProxy port'
MSG_en[summary_openssh]='OpenSSH:       22, 2222, 2223'
MSG_en[summary_dropbear]='Dropbear:      109, 143'
MSG_en[summary_ssh_ssl]='SSH-SSL:       445, 777 (stunnel to Dropbear)'
MSG_en[summary_socks5]='SOCKS5:        1080 TCP+UDP, SOCKS4 1081, HTTP 3128, tunnel accounts only'
MSG_en[summary_openvpn]='OpenVPN:       TCP/UDP 1194'
MSG_en[summary_udpgw]='UDP gateway:   127.0.0.1:7100, 7200, 7300 (through the SSH tunnel)'
MSG_en[summary_hysteria]='Hysteria2:     UDP 443 direct, UDP 20000-30000 port hopping, and
               UDP 53 through the multiplexer -- all at once. Any SNI
               is accepted; keep Allow Insecure ON in the client.
               No account is seeded: menu add-hysteria NAME DAYS'
MSG_en[summary_dnstt]='DNSTT:         %s'
MSG_en[summary_slowdns]='SlowDNS:       iodine is retired; UDP 53 is the multiplexer above'
MSG_en[summary_web_panel]='Web panel:     %s'
MSG_en[summary_telegram]='Telegram bot:  off until a token is set in the menu'
MSG_en[summary_auto_reboot]='Auto reboot:   %s'
MSG_en[summary_downloads]='Downloads:     https://%s/clients-%s/client-tcp.ovpn
               https://%s/clients-%s/client-udp.ovpn
               (token kept in %s/download-token; treat the
               URLs above as secrets, they are in %s)'
MSG_en[summary_manage]='Manage:        menu'
MSG_en[summary_log]='Log:           %s'
MSG_en[summary_seeded]='Seeded Xray admin accounts (delete or replace them):'
# --- BEGIN GENERATED TRANSLATIONS (coordinator injects MSG_es etc.) ---
MSG_es[adding_swap]='Añadiendo archivo swap de 1G'
MSG_es[applying_sysctl]='Aplicando ajustes sysctl'
MSG_es[binary_label]='binario %s'
MSG_es[binary_missing]='falta el binario %s'
MSG_es[certbot_failed]='certbot falló para %s; su mensaje está arriba.
Comprueba que el registro A del dominio es este servidor y el puerto 80 es accesible desde
internet, y vuelve a ejecutar el mismo comando: paquetes, cuentas y
estado se conservan. Nada después de la etapa TLS se ha ejecutado aún, así que el menú
mostrará esos servicios rojos o ámbar hasta que la instalación termine.'
MSG_es[certbot_missing]='certbot terminó pero falta el certificado o su clave / están vacíos; se detiene aquí'
MSG_es[certbot_rate_limit]='Límite de tasa de Let'\''s Encrypt para %s.'
MSG_es[certbot_rate_limit_body]='No es una instalación rota: Let'\''s Encrypt aún no emitirá otro
certificado para este dominio (su mensaje de arriba dice qué límite;
reconstruir un VPS repetidamente con el mismo dominio es la causa habitual).
La instalación se detuvo antes de los servicios TLS, así que el menú los mostrará
rojos o ámbar hasta que termine. Vuelve a ejecutar el mismo comando tras la
hora de reintento -- paquetes, cuentas y estado se conservan, así que continúa donde
quedó -- o usa otro subdominio apuntado a este servidor.
Reintentar antes no ayudará.'
MSG_es[certbot_rate_limit_retry]='Límite de tasa de Let'\''s Encrypt para %s; reintenta después de %s.'
MSG_es[component_empty]='%s se descargó vacío'
MSG_es[component_hash]='hash de %s no coincide (obtenido %s). Si editaste el componente, actualiza su sha256 en install.sh en el mismo commit.'
MSG_es[download_install_failed]='No se pudo instalar %s, y no se cambió nada de lo ya instalado. El error está arriba; vuelve a ejecutar el instalador.'
MSG_es[config_label]='configuración %s'
MSG_es[configuring_dropbear]='Configurando Dropbear en 109/143'
MSG_es[configuring_socks5]='Configurando SOCKS5 autenticado en 1080'
MSG_es[configuring_stunnel]='Configurando stunnel SSH-SSL en 445/777'
MSG_es[configuring_ufw]='Configurando los puertos de UFW (TCP + UDP; todos abiertos por defecto)'
MSG_es[dns_cancelled]='instalación cancelada; corrige el DNS y vuelve a ejecutar ./install.sh'
MSG_es[dns_choice_prompt]='Corrige el registro A y elige: [r] reintentar  [d] otro dominio  [s] omitir comprobación DNS  [q] salir:'
MSG_es[dns_enter_choice]='Introduce r, d, s o q.'
MSG_es[dns_passed]='Comprobación DNS superada: %s -> %s'
MSG_es[dns_skipped]='comprobación DNS omitida a petición del operador; TLS fallará si el DNS es incorrecto'
MSG_es[dns_wrong]='El registro A DNS de %s es %s, no este servidor (%s).'
MSG_es[dns_wrong_no_tty]='El registro A DNS de %s es '\''%s'\'', no %s. Corrige el DNS y espera a que se propague, o vuelve a ejecutar con --skip-dns-check si sabes lo que haces. La emisión TLS fallará hasta que el DNS sea correcto.'
MSG_es[dnstt_build_no_binary]='La compilación DNSTT no produjo %s'
MSG_es[dnstt_building]='Compilando DNSTT %s desde su commit fijado (necesita red para módulos Go)'
MSG_es[dnstt_built]='DNSTT %s ya compilado; no se recompila'
MSG_es[dnstt_commit_mismatch]='La etiqueta DNSTT %s es el commit %s, no el fijado %s; se rechaza compilarlo'
MSG_es[dnstt_no_dir]='La fuente DNSTT no tiene directorio %s; la estructura upstream cambió'
MSG_es[dnstt_not_setup]='DNSTT aún no configurado (menu dnstt setup)'
MSG_es[dnstt_summary_configured]='configurado; detalles y clave pública: menu dnstt status'
MSG_es[dnstt_summary_off]='apagado; el binario está instalado y Hysteria2 en UDP 53
               ya funciona sin él. Para añadirlo, crea
                 A   tns.%s  ->  %s
                 NS  t.%s    ->  tns.%s
               y luego ejecuta: menu dnstt setup'
MSG_es[domain_invalid]='Eso no parece un dominio: %s'
MSG_es[domain_invalid_retry]='Eso no parece un dominio: %s
Inténtalo de nuevo, por ejemplo vpn.example.com'
MSG_es[domain_label]='Dominio: %s'
MSG_es[domain_prompt]='Dominio apuntado a este servidor (su registro A debe ser este VPS):'
MSG_es[download_token_unusable]='el token de descarga en %s/download-token no es usable'
MSG_es[error_prefix]='error'
MSG_es[existing_state]='Estado existente encontrado; se conservan las cuentas, se actualiza el dominio'
MSG_es[fetching_components]='Obteniendo y verificando componentes'
MSG_es[go_missing]='cadena de herramientas Go instalada pero falta %s'
MSG_es[hopping_redirect]='Redirección de salto Hysteria2 20000-30000 -> 443'
MSG_es[ufw_ports_setting]='Ajuste de puertos de UFW aplicado (TCP + UDP)'
MSG_es[hysteria_binary_missing]='Falta el binario Hysteria2 o no es el fijado %s'
MSG_es[hysteria_binary_ok]='Binario Hysteria2 %s, hash fijado'
MSG_es[hysteria_download_failed]='La descarga de Hysteria2 falló: %s'
MSG_es[hysteria_hash]='hash de Hysteria2 %s no coincide con el sha256 fijado; se rechaza el binario'
MSG_es[hysteria_present]='Hysteria2 %s ya presente y hash verificado; no se descarga de nuevo'
MSG_es[hysteria_yaml_missing]='hysteria.yaml ausente/vacío tras render-hysteria'
MSG_es[install_cancelled]='instalación cancelada'
MSG_es[install_complete]='Instalación completa y verificada'
MSG_es[install_failed]='INSTALACIÓN FALLIDA en la línea %s: %s'
MSG_es[install_failed_log]='Nada después de este punto se ejecutó. Registro completo: %s'
MSG_es[step_of]='Paso %s de %s — %s'
MSG_es[checking_server]='Comprobando servidor y dominio'
MSG_es[dropbear_reapply_failed]='No se pudo reaplicar la versión de Dropbear elegida; se mantuvo el Dropbear anterior'
MSG_es[installing_hysteria]='Instalando Hysteria2 %s, el multiplexor UDP 53 y DNSTT'
MSG_es[installing_packages]='Instalando paquetes de la distro'
MSG_es[installing_speedtest]='Instalando la CLI oficial Ookla Speedtest %s'
MSG_es[installing_timers]='Instalando temporizadores y unidades de servicio'
MSG_es[installing_udpgw]='Instalando la puerta UDP en 127.0.0.1:7100/7200/7300'
MSG_es[installing_xray]='Instalando Xray'
MSG_es[iodine_disabled]='iodine SlowDNS ocupaba UDP 53; se desactiva, porque el multiplexor Hysteria2/DNSTT es ahora dueño del puerto (usa: menu dnstt setup). %s/slowdns.env se conserva.'
MSG_es[language_label]='Idioma: %s'
MSG_es[mux_ipv4_failed]='no se pudo detectar la IPv4 de la interfaz para el multiplexor UDP 53'
MSG_es[mux_listening]='multiplexor 53/udp en %s'
MSG_es[mux_not_listening]='multiplexor 53/udp no en escucha en %s'
MSG_es[no_bbr]='el kernel no ofrece BBR; se deja el control de congestión predeterminado'
MSG_es[no_domain_entered]='no se introdujo dominio'
MSG_es[no_domain_no_tty]='no se dio dominio y no hay terminal para preguntar; vuelve a ejecutar interactivamente o pasa --domain NOMBRE'
MSG_es[no_iface]='no se pudo detectar la interfaz de red predeterminada'
MSG_es[no_ipv4]='no se pudo detectar la IPv4 del servidor'
MSG_es[none_word]='ninguno'
MSG_es[openvpn_download_label]='Descarga OpenVPN %s'
MSG_es[openvpn_download_missing]='Descarga OpenVPN %s ausente/vacía'
MSG_es[openvpn_file_missing]='Archivo OpenVPN %s ausente/vacío'
MSG_es[openvpn_pam_missing]='Plugin PAM de OpenVPN no encontrado en el paquete de la distro'
MSG_es[panel_code]='Código de configuración de un solo uso: %s'
MSG_es[panel_lost_code]='(¿Lo perdiste? menu -> 14 Panel web -> Estado lo muestra hasta usarlo.)'
MSG_es[panel_open_url]='Abre la URL y crea tu cuenta de administrador con ese código.'
MSG_es[panel_summary_awaiting]='https://%s:%s  esperando configuración de primera visita;
               código de un solo uso en el menú 14 (sin contraseña predeterminada)'
MSG_es[panel_summary_configured]='https://%s:%s  (menu web-panel status)'
MSG_es[panel_summary_disabled]='desactivado; enciéndelo: menu web-panel start'
MSG_es[panel_url]='Panel web: https://%s:%s'
MSG_es[port_listening]='%s/%s en escucha'
MSG_es[port_listening_loopback]='%s/%s en escucha en loopback'
MSG_es[port_not_listening]='%s/%s no en escucha'
MSG_es[port_not_listening_loopback]='%s/%s no en escucha en loopback'
MSG_es[requesting_tls]='Solicitando certificado TLS para %s'
MSG_es[run_as_root]='ejecutar como root'
MSG_es[server_ipv4]='IPv4 del servidor: %s en %s'
MSG_es[service_died]='%s murió al iniciar; consulta: journalctl -u %s'
MSG_es[setting_openvpn]='Configurando OpenVPN TCP/UDP 1194 con una PKI local'
MSG_es[speedtest_binary_hash]='el binario speedtest dentro del tarball Ookla no coincide con su sha256 fijado; se rechaza. La instalación continúa sin ella'
MSG_es[speedtest_binary_ok]='Binario Ookla Speedtest %s, hash fijado'
MSG_es[speedtest_download_failed]='La descarga Ookla Speedtest falló: %s -- la instalación continúa sin ella, y la primera prueba de velocidad reintentará la descarga'
MSG_es[speedtest_install_failed]='Ookla Speedtest se descargó y verificó, pero no pudo instalarse en %s/speedtest; la instalación continúa sin ella'
MSG_es[speedtest_installed]='Ookla Speedtest %s instalado, hash fijado verificado'
MSG_es[speedtest_not_installed]='Ookla Speedtest no instalado (consulta la advertencia de arriba); la primera prueba reintentará la descarga'
MSG_es[speedtest_present]='Ookla Speedtest %s ya presente y hash verificado; no se descarga de nuevo'
MSG_es[speedtest_removed_unverified]='eliminado un %s/speedtest no verificado, así que la primera prueba descarga el fijado'
MSG_es[speedtest_tarball_hash]='hash del tarball Ookla Speedtest no coincide con el sha256 fijado; se rechaza. La instalación continúa sin ella, y la primera prueba reintentará'
MSG_es[speedtest_unpack_failed]='el tarball verificado Ookla Speedtest no pudo descomprimirse; la instalación continúa sin ella, y la primera prueba reintentará'
MSG_es[ssh_answering]='SSH responde en 22/2222/2223'
MSG_es[ssh_not_answering]='SSH no responde en 22/2222/2223 tras el reinicio; tu sesión actual no se tocó, consulta: journalctl -u ssh -u ssh.socket'
MSG_es[ssh_socket_failed]='ssh.socket no se reinició; tu sesión actual no se tocó, consulta: journalctl -u ssh.socket'
MSG_es[ssh_socket_keeping]='SSH se activa por socket; se conserva ssh.socket para 22/2222/2223'
MSG_es[ssh_start_failed]='no se pudo iniciar SSH; consulta: journalctl -u ssh'
MSG_es[starting_nginx_haproxy]='Iniciando backend nginx y frente HTTP HAProxy para ACME'
MSG_es[summary_auto_reboot]='Reinicio automático: %s'
MSG_es[summary_dnstt]='DNSTT:         %s'
MSG_es[summary_domain]='Dominio:       %s  (%s)'
MSG_es[summary_downloads]='Descargas:     https://%s/clients-%s/client-tcp.ovpn
               https://%s/clients-%s/client-udp.ovpn
               (token conservado en %s/download-token; trata las
               URL de arriba como secretos, están en %s)'
MSG_es[summary_dropbear]='Dropbear:      109, 143'
MSG_es[summary_hysteria]='Hysteria2:     UDP 443 directo, salto de puertos UDP 20000-30000, y
               UDP 53 mediante el multiplexor -- todo a la vez. Se acepta cualquier SNI;
               mantén Permitir inseguro ON en el cliente.
               No se crea ninguna cuenta: menu add-hysteria NAME DAYS'
MSG_es[summary_log]='Registro:      %s'
MSG_es[summary_manage]='Gestionar:     menu'
MSG_es[summary_openssh]='OpenSSH:       22, 2222, 2223'
MSG_es[summary_openvpn]='OpenVPN:       TCP/UDP 1194'
MSG_es[summary_ovpn_ws]='OpenVPN-WS:    /ovpn-ws en todos los puertos HAProxy'
MSG_es[summary_seeded]='Cuentas de administrador Xray creadas (elimínalas o reemplázalas):'
MSG_es[summary_shadowsocks]='Shadowsocks:   8388 TCP/UDP directo, y /ss arriba'
MSG_es[summary_slowdns]='SlowDNS:       iodine está retirado; UDP 53 es el multiplexor de arriba'
MSG_es[summary_socks5]='SOCKS5:        1080 TCP+UDP, SOCKS4 1081, HTTP 3128, solo cuentas de túnel'
MSG_es[summary_ssh_payload]='Payload SSH:   CUALQUIER payload en todos los puertos HAProxy -- cualquier método, ruta,
               Host/SNI, encabezados o número de bloques en cadena obtiene un
               101 y SSH Dropbear. Solo /vmess /vless /trojan /ss /ssh-ws
               /ovpn-ws, ACME y la ruta de descarga están reservados.
               En 80/443, una primera línea exactamente PRI * HTTP/2.0 va a gRPC, no a SSH.'
MSG_es[summary_ssh_ssl]='SSH-SSL:       445, 777 (stunnel a Dropbear)'
MSG_es[summary_ssh_ws]='SSH-WS:        /ssh-ws en todos los puertos HAProxy (tramas WebSocket reales)'
MSG_es[summary_telegram]='Bot de Telegram: apagado hasta definir un token en el menú'
MSG_es[summary_udpgw]='Puerta UDP:    127.0.0.1:7100, 7200, 7300 (por el túnel SSH)'
MSG_es[summary_web_panel]='Panel web:     %s'
MSG_es[summary_xray_grpc]='Xray gRPC:     443 TLS, 80 plain (no TLS), 2053 TLS
               vmess-grpc vless-grpc trojan-grpc'
MSG_es[summary_xray_ws_plain]='Xray WS sin TLS: 80, 8080, 8880          mismas rutas'
MSG_es[summary_xray_ws_tls]='Xray WS TLS:   443, 8443, 2096, 2087   /vmess /vless /trojan /ss'
MSG_es[switching_tls]='Cambiando HAProxy y nginx a la configuración TLS completa'
MSG_es[sysstat_warn]='el servicio sysstat no inició; el historial sar es opcional, se continúa'
MSG_es[systemd_jobs_queued]='trabajos systemd aún en cola tras 30s; se continúa con cuidado'
MSG_es[tls_file_missing]='%s ausente/vacío tras tls-refresh'
MSG_es[tls_label]='TLS %s'
MSG_es[tls_missing_label]='TLS %s ausente/vacío'
MSG_es[ubuntu_confirmed]='%s confirmado (versión %s)'
MSG_es[udp53_config_unreadable]='%s no puede leerse (%s); se rechaza sobrescribirlo y perder la zona DNSTT que pueda contener'
MSG_es[udp53_mux_status]='Multiplexor UDP 53 en %s:53, zona DNSTT %s'
MSG_es[udp53_zone_none]='(ninguna aún)'
MSG_es[udp53_zone_not_text]='%s tiene una zona que no es texto; se rechaza'
MSG_es[unknown_argument]='argumento desconocido: %s'
MSG_es[unsupported_arch]='arquitectura no compatible: %s. Esto solo es compatible con x86_64 (el binario Hysteria2 fijado es amd64); no se cambió nada.'
MSG_es[unsupported_os]='SO no compatible: %s. Esto solo es compatible con Ubuntu 20.04, 22.04, 24.04 y 26.04 y Debian 10, 11, 12 y 13; se rechaza limpiamente en lugar de instalar a medias.'
MSG_es[eol_os]='%s está al final de su vida útil o cerca: ya no recibe actualizaciones de seguridad regulares. La instalación funciona, pero un SO más nuevo es más seguro para un servidor túnel.'
MSG_es[archived_sources]='%s está archivado: %s ahora apunta a archive.debian.org (original guardado como %s)'
MSG_es[archived_sources_added]='%s está archivado: se añadieron las suites faltantes de archive.debian.org en %s (se mantiene el espejo del proveedor; cualquier archivo anterior se guarda como %s)'
MSG_es[dropbear_no_ed25519]='este Dropbear es demasiado antiguo para claves de host ed25519; solo rsa/ecdsa'
MSG_es[dropbear_key_failed]='no se pudo generar la clave de host Dropbear %s'
MSG_es[certbot_rsa]='este certbot es demasiado antiguo para certificados ECDSA; se emite RSA en su lugar (el mismo TLS, un handshake un poco mayor)'
MSG_es[verification_failed]='la verificación falló arriba; la instalación NO está completa. Consulta: systemctl --failed, y %s'
MSG_es[verifying]='Verificando configuraciones, servicios y puertos'
MSG_es[warning_prefix]='advertencia'
MSG_es[web_panel_disabled_check]='panel web desactivado por el operador (menu web-panel start)'
MSG_es[web_panel_installed]='web_panel.py instalado'
MSG_es[web_panel_missing]='falta web_panel.py'
MSG_es[xray_binary_missing]='falta el binario Xray tras la instalación oficial'
MSG_es[xray_config_missing]='falta la configuración xray'
MSG_es[xray_died]='xray murió al iniciar; consulta: journalctl -u xray'
MSG_es[xray_installer_empty]='el instalador Xray se descargó vacío'
MSG_id[warning_prefix]='peringatan'
MSG_id[error_prefix]='kesalahan'
MSG_id[install_failed]='INSTALASI GAGAL di baris %s: %s'
MSG_id[install_failed_log]='Tidak ada setelah titik ini yang berjalan. Log lengkap: %s'
MSG_id[step_of]='Langkah %s dari %s — %s'
MSG_id[checking_server]='Memeriksa server dan domain'
MSG_id[dropbear_reapply_failed]='Pilihan versi Dropbear tidak dapat diterapkan lagi; Dropbear sebelumnya dipertahankan'
MSG_id[unknown_argument]='argumen tidak dikenal: %s'
MSG_id[run_as_root]='jalankan sebagai root'
MSG_id[language_label]='Bahasa: %s'
MSG_id[unsupported_os]='OS tidak didukung: %s. Ini hanya mendukung Ubuntu 20.04, 22.04, 24.04, dan 26.04 dan Debian 10, 11, 12, dan 13; menolak dengan bersih daripada menginstal separuh.'
MSG_id[eol_os]='%s sudah atau hampir akhir masa pakainya: tidak lagi menerima pembaruan keamanan reguler. Instalasi tetap berjalan, tetapi OS yang lebih baru lebih aman untuk server tunnel.'
MSG_id[archived_sources]='%s telah diarsipkan: %s sekarang menunjuk ke archive.debian.org (asli disimpan sebagai %s)'
MSG_id[archived_sources_added]='%s telah diarsipkan: suite archive.debian.org yang hilang ditambahkan di %s (mirror penyedia dipertahankan; file sebelumnya disimpan sebagai %s)'
MSG_id[dropbear_no_ed25519]='Dropbear ini terlalu lama untuk kunci host ed25519; hanya rsa/ecdsa'
MSG_id[dropbear_key_failed]='tidak dapat membuat kunci host Dropbear %s'
MSG_id[certbot_rsa]='certbot ini terlalu lama untuk sertifikat ECDSA; menerbitkan RSA sebagai gantinya (TLS yang sama, handshake sedikit lebih besar)'
MSG_id[ubuntu_confirmed]='%s terkonfirmasi (versi %s)'
MSG_id[unsupported_arch]='arsitektur tidak didukung: %s. Ini hanya mendukung x86_64 (biner Hysteria2 yang ditetapkan adalah amd64); tidak ada yang diubah.'
MSG_id[domain_prompt]='Domain yang mengarah ke server ini (record A-nya harus VPS ini):'
MSG_id[no_domain_entered]='tidak ada domain dimasukkan'
MSG_id[domain_invalid_retry]='Itu tidak tampak seperti domain: %s
Coba lagi, misalnya vpn.example.com'
MSG_id[no_domain_no_tty]='tidak ada domain diberikan dan tidak ada terminal untuk bertanya; jalankan ulang secara interaktif atau berikan --domain NAME'
MSG_id[domain_invalid]='Itu tidak tampak seperti domain: %s'
MSG_id[domain_label]='Domain: %s'
MSG_id[installing_packages]='Menginstal paket distro'
MSG_id[sysstat_warn]='layanan sysstat tidak mau mulai; riwayat sar opsional, melanjutkan'
MSG_id[no_ipv4]='tidak dapat mendeteksi IPv4 server'
MSG_id[no_iface]='tidak dapat mendeteksi antarmuka jaringan bawaan'
MSG_id[server_ipv4]='IPv4 server: %s di %s'
MSG_id[dns_passed]='Pemeriksaan DNS lolos: %s -> %s'
MSG_id[none_word]='tidak ada'
MSG_id[dns_wrong_no_tty]='Record A DNS untuk %s adalah '\''%s'\'', bukan %s. Perbaiki DNS dan tunggu menyebar, atau jalankan ulang dengan --skip-dns-check jika Anda lebih tahu. Penerbitan TLS akan gagal sampai DNS benar.'
MSG_id[dns_wrong]='Record A DNS untuk %s adalah %s, bukan server ini (%s).'
MSG_id[dns_choice_prompt]='Perbaiki record A, lalu pilih: [r] coba lagi  [d] domain berbeda  [s] lewati pemeriksaan DNS  [q] keluar:'
MSG_id[install_cancelled]='instalasi dibatalkan'
MSG_id[dns_skipped]='pemeriksaan DNS dilewati atas permintaan operator; TLS akan gagal jika DNS salah'
MSG_id[dns_cancelled]='instalasi dibatalkan; perbaiki DNS dan jalankan ulang ./install.sh'
MSG_id[dns_enter_choice]='Masukkan r, d, s, atau q.'
MSG_id[configuring_ufw]='Mengonfigurasi port UFW (TCP + UDP; semua terbuka secara default)'
MSG_id[component_empty]='%s terunduh kosong'
MSG_id[component_hash]='hash %s tidak cocok (didapat %s). Jika Anda mengedit komponennya, perbarui sha256-nya di install.sh dalam commit yang sama.'
MSG_id[download_install_failed]='%s tidak dapat diinstal, dan tidak ada yang sudah terinstal yang diubah. Kesalahannya ada di atas; jalankan ulang penginstal.'
MSG_id[fetching_components]='Mengambil dan memverifikasi komponen'
MSG_id[download_token_unusable]='token unduhan di %s/download-token tidak dapat dipakai'
MSG_id[adding_swap]='Menambahkan swapfile 1G'
MSG_id[applying_sysctl]='Menerapkan pengaturan sysctl'
MSG_id[no_bbr]='kernel tidak menawarkan BBR; membiarkan kontrol kongesti bawaan'
MSG_id[systemd_jobs_queued]='job systemd masih antre setelah 30s; melanjutkan dengan hati-hati'
MSG_id[ssh_socket_keeping]='SSH diaktifkan socket; mempertahankan ssh.socket untuk 22/2222/2223'
MSG_id[ssh_socket_failed]='ssh.socket tidak mau restart; sesi Anda saat ini tidak disentuh, lihat: journalctl -u ssh.socket'
MSG_id[ssh_start_failed]='tidak dapat memulai SSH; lihat: journalctl -u ssh'
MSG_id[ssh_not_answering]='SSH tidak merespons di 22/2222/2223 setelah restart; sesi Anda saat ini tidak disentuh, lihat: journalctl -u ssh -u ssh.socket'
MSG_id[ssh_answering]='SSH merespons di 22/2222/2223'
MSG_id[configuring_dropbear]='Mengonfigurasi Dropbear di 109/143'
MSG_id[installing_xray]='Menginstal Xray'
MSG_id[xray_installer_empty]='Installer Xray terunduh kosong'
MSG_id[xray_binary_missing]='Biner Xray tidak ada setelah instalasi resmi'
MSG_id[existing_state]='State yang ada ditemukan; mempertahankan akun, memperbarui domain'
MSG_id[xray_died]='xray mati saat mulai; lihat: journalctl -u xray'
MSG_id[starting_nginx_haproxy]='Memulai backend nginx dan front HTTP HAProxy untuk ACME'
MSG_id[requesting_tls]='Meminta sertifikat TLS untuk %s'
MSG_id[certbot_rate_limit]='Batas laju Let'\''s Encrypt untuk %s.'
MSG_id[certbot_rate_limit_retry]='Batas laju Let'\''s Encrypt untuk %s; coba lagi setelah %s.'
MSG_id[certbot_rate_limit_body]='Ini bukan instalasi rusak: Let'\''s Encrypt belum akan menerbitkan sertifikat
lain untuk domain ini (pesannya di atas menyebutkan batas yang mana;
membangun ulang VPS berulang kali dengan domain yang sama adalah penyebab biasanya).
Instalasi berhenti sebelum layanan TLS, jadi menu akan menampilkannya
merah atau kuning sampai selesai. Jalankan ulang perintah instalasi yang sama setelah
waktu coba lagi -- paket, akun, dan state disimpan, jadi instalasi melanjutkannya
dari tempat berhenti -- atau gunakan subdomain berbeda yang mengarah ke server ini.
Mencoba lagi sebelum itu tidak akan membantu.'
MSG_id[certbot_failed]='certbot gagal untuk %s; pesannya ada di atas.
Periksa record A domain adalah server ini dan port 80 dapat dijangkau dari
internet, lalu jalankan ulang perintah instalasi yang sama: paket, akun, dan
state disimpan. Tidak ada setelah tahap TLS yang berjalan, jadi menu akan
menampilkan layanan itu merah atau kuning sampai instalasi selesai.'
MSG_id[certbot_missing]='certbot selesai tetapi sertifikat atau kuncinya tidak ada/kosong; berhenti di sini'
MSG_id[tls_file_missing]='%s tidak ada/kosong setelah tls-refresh'
MSG_id[switching_tls]='Mengalihkan HAProxy dan nginx ke konfigurasi TLS penuh'
MSG_id[configuring_stunnel]='Mengonfigurasi stunnel SSH-SSL di 445/777'
MSG_id[installing_udpgw]='Menginstal gateway UDP di 127.0.0.1:7100/7200/7300'
MSG_id[setting_openvpn]='Menyiapkan OpenVPN TCP/UDP 1194 dengan PKI lokal'
MSG_id[openvpn_file_missing]='File OpenVPN %s tidak ada/kosong'
MSG_id[openvpn_pam_missing]='Plugin PAM OpenVPN tidak ditemukan di paket distro'
MSG_id[openvpn_download_missing]='Unduhan OpenVPN %s tidak ada/kosong'
MSG_id[configuring_socks5]='Mengonfigurasi SOCKS5 terautentikasi di 1080'
MSG_id[installing_hysteria]='Menginstal Hysteria2 %s, multiplexer UDP 53, dan DNSTT'
MSG_id[hysteria_present]='Hysteria2 %s sudah ada dan hash-nya terverifikasi; tidak mengunduhnya lagi'
MSG_id[hysteria_download_failed]='Unduhan Hysteria2 gagal: %s'
MSG_id[hysteria_hash]='Hash Hysteria2 %s tidak cocok dengan sha256 yang ditetapkan; menolak binernya'
MSG_id[dnstt_built]='DNSTT %s sudah dibangun; tidak membangunnya ulang'
MSG_id[dnstt_building]='Membangun DNSTT %s dari commit yang ditetapkan (butuh jaringan untuk modul Go)'
MSG_id[go_missing]='toolchain Go terinstal tetapi %s tidak ada'
MSG_id[dnstt_commit_mismatch]='Tag DNSTT %s adalah commit %s, bukan %s yang ditetapkan; menolak membangunnya'
MSG_id[dnstt_no_dir]='Sumber DNSTT tidak memiliki direktori %s; tata letak upstream telah berubah'
MSG_id[dnstt_build_no_binary]='Build DNSTT tidak menghasilkan %s'
MSG_id[installing_speedtest]='Menginstal CLI Ookla Speedtest resmi %s'
MSG_id[speedtest_present]='Ookla Speedtest %s sudah ada dan hash-nya terverifikasi; tidak mengunduhnya lagi'
MSG_id[speedtest_download_failed]='Unduhan Ookla Speedtest gagal: %s -- instalasi berlanjut tanpanya, dan uji kecepatan pertama akan mencoba lagi unduhannya'
MSG_id[speedtest_tarball_hash]='Hash tarball Ookla Speedtest tidak cocok dengan sha256 yang ditetapkan; menolaknya. Instalasi berlanjut tanpanya, dan uji kecepatan pertama akan mencoba lagi'
MSG_id[speedtest_unpack_failed]='tarball Ookla Speedtest yang terverifikasi tidak dapat diekstrak; instalasi berlanjut tanpanya, dan uji kecepatan pertama akan mencoba lagi'
MSG_id[speedtest_binary_hash]='biner speedtest di dalam tarball Ookla tidak cocok dengan sha256 yang ditetapkan; menolaknya. Instalasi berlanjut tanpanya'
MSG_id[speedtest_installed]='Ookla Speedtest %s terinstal, hash yang ditetapkan terverifikasi'
MSG_id[speedtest_install_failed]='Ookla Speedtest terunduh dan terverifikasi, tetapi tidak dapat diinstal di %s/speedtest; instalasi berlanjut tanpanya'
MSG_id[speedtest_removed_unverified]='menghapus %s/speedtest yang tidak terverifikasi, jadi uji kecepatan pertama mengunduh yang ditetapkan'
MSG_id[hysteria_yaml_missing]='hysteria.yaml tidak ada/kosong setelah render-hysteria'
MSG_id[mux_ipv4_failed]='tidak dapat mendeteksi IPv4 antarmuka untuk multiplexer UDP 53'
MSG_id[udp53_config_unreadable]='%s tidak dapat dibaca (%s); menolak menimpanya dan kehilangan zona DNSTT yang mungkin disimpannya'
MSG_id[udp53_zone_not_text]='%s memiliki zona yang bukan teks; menolaknya'
MSG_id[udp53_mux_status]='Multiplexer UDP 53 di %s:53, zona DNSTT %s'
MSG_id[udp53_zone_none]='(belum ada)'
MSG_id[iodine_disabled]='iodine SlowDNS memegang UDP 53; menonaktifkannya, karena multiplexer Hysteria2/DNSTT memiliki portnya sekarang (gunakan: menu dnstt setup). %s/slowdns.env disimpan.'
MSG_id[installing_timers]='Menginstal timer dan unit layanan'
MSG_id[service_died]='%s mati saat mulai; lihat: journalctl -u %s'
MSG_id[verifying]='Memverifikasi konfigurasi, layanan, dan port'
MSG_id[config_label]='konfigurasi %s'
MSG_id[xray_config_missing]='konfigurasi xray tidak ada'
MSG_id[tls_label]='TLS %s'
MSG_id[tls_missing_label]='TLS %s tidak ada/kosong'
MSG_id[openvpn_download_label]='Unduhan OpenVPN %s'
MSG_id[port_listening]='%s/%s mendengarkan'
MSG_id[port_not_listening]='%s/%s tidak mendengarkan'
MSG_id[port_listening_loopback]='%s/%s mendengarkan di loopback'
MSG_id[port_not_listening_loopback]='%s/%s tidak mendengarkan di loopback'
MSG_id[mux_listening]='Multiplexer 53/udp di %s'
MSG_id[mux_not_listening]='Multiplexer 53/udp tidak mendengarkan di %s'
MSG_id[hopping_redirect]='Redirect hopping Hysteria2 20000-30000 -> 443'
MSG_id[ufw_ports_setting]='Pengaturan port UFW diterapkan (TCP + UDP)'
MSG_id[hysteria_binary_ok]='Biner Hysteria2 %s, hash yang ditetapkan'
MSG_id[hysteria_binary_missing]='Biner Hysteria2 tidak ada atau bukan %s yang ditetapkan'
MSG_id[binary_label]='biner %s'
MSG_id[binary_missing]='biner %s tidak ada'
MSG_id[speedtest_binary_ok]='Biner Ookla Speedtest %s, hash yang ditetapkan'
MSG_id[speedtest_not_installed]='Ookla Speedtest tidak terinstal (lihat peringatan di atas); uji kecepatan pertama akan mencoba lagi unduhannya'
MSG_id[dnstt_not_setup]='DNSTT belum disiapkan (menu dnstt setup)'
MSG_id[web_panel_installed]='web_panel.py terinstal'
MSG_id[web_panel_missing]='web_panel.py tidak ada'
MSG_id[web_panel_disabled_check]='panel web dinonaktifkan operator (menu web-panel start)'
MSG_id[verification_failed]='verifikasi gagal di atas; instalasi BELUM selesai. Lihat: systemctl --failed, dan %s'
MSG_id[panel_url]='Panel web: https://%s:%s'
MSG_id[panel_code]='Kode penyiapan sekali pakai: %s'
MSG_id[panel_open_url]='Buka URL dan buat akun admin Anda dengan kode itu.'
MSG_id[panel_lost_code]='(Hilang? menu -> 14 Panel Web -> Status menampilkannya sampai dipakai.)'
MSG_id[panel_summary_configured]='https://%s:%s  (menu web-panel status)'
MSG_id[panel_summary_disabled]='nonaktif; nyalakan: menu web-panel start'
MSG_id[panel_summary_awaiting]='https://%s:%s  menunggu penyiapan kunjungan pertama;
               kode sekali pakai di menu 14 (tanpa kata sandi bawaan)'
MSG_id[install_complete]='Instalasi selesai dan terverifikasi'
MSG_id[dnstt_summary_configured]='dikonfigurasi; detail dan kunci publik: menu dnstt status'
MSG_id[dnstt_summary_off]='mati; binernya terinstal dan Hysteria2 di UDP 53
               sudah bekerja tanpanya. Untuk menambahkannya, buat
                 A   tns.%s  ->  %s
                 NS  t.%s    ->  tns.%s
               lalu jalankan: menu dnstt setup'
MSG_id[summary_domain]='Domain:        %s  (%s)'
MSG_id[summary_xray_ws_tls]='Xray WS TLS:   443, 8443, 2096, 2087   /vmess /vless /trojan /ss'
MSG_id[summary_xray_ws_plain]='Xray WS polos: 80, 8080, 8880          path yang sama'
MSG_id[summary_xray_grpc]='Xray gRPC:     443 TLS, 80 plain (no TLS), 2053 TLS
               vmess-grpc vless-grpc trojan-grpc'
MSG_id[summary_shadowsocks]='Shadowsocks:   8388 TCP/UDP langsung, dan /ss di atas'
MSG_id[summary_ssh_payload]='Payload SSH:   Payload APA PUN di setiap port HAProxy -- metode, path,
               Host/SNI, header, atau jumlah blok sekaligus apa pun mendapat satu
               101 dan SSH Dropbear. Hanya /vmess /vless /trojan /ss /ssh-ws
               /ovpn-ws, ACME, dan path unduhan yang dicadangkan.
               Di 80/443, baris pertama persis PRI * HTTP/2.0 pergi ke gRPC, bukan SSH.'
MSG_id[summary_ssh_ws]='SSH-WS:        /ssh-ws di setiap port HAProxy (framing WebSocket asli)'
MSG_id[summary_ovpn_ws]='OpenVPN-WS:    /ovpn-ws di setiap port HAProxy'
MSG_id[summary_openssh]='OpenSSH:       22, 2222, 2223'
MSG_id[summary_dropbear]='Dropbear:      109, 143'
MSG_id[summary_ssh_ssl]='SSH-SSL:       445, 777 (stunnel ke Dropbear)'
MSG_id[summary_socks5]='SOCKS5:        1080 TCP+UDP, SOCKS4 1081, HTTP 3128, hanya akun tunnel'
MSG_id[summary_openvpn]='OpenVPN:       TCP/UDP 1194'
MSG_id[summary_udpgw]='Gateway UDP:   127.0.0.1:7100, 7200, 7300 (lewat tunnel SSH)'
MSG_id[summary_hysteria]='Hysteria2:     UDP 443 langsung, port hopping UDP 20000-30000, dan
               UDP 53 lewat multiplexer -- semuanya sekaligus. SNI apa pun
               diterima; biarkan Allow Insecure tetap AKTIF di klien.
               Tidak ada akun yang di-seed: menu add-hysteria NAME DAYS'
MSG_id[summary_dnstt]='DNSTT:         %s'
MSG_id[summary_slowdns]='SlowDNS:       iodine dipensiunkan; UDP 53 adalah multiplexer di atas'
MSG_id[summary_web_panel]='Panel web:     %s'
MSG_id[summary_telegram]='Bot Telegram:  mati sampai token ditetapkan di menu'
MSG_id[summary_auto_reboot]='Reboot otomatis:   %s'
MSG_id[summary_downloads]='Unduhan:       https://%s/clients-%s/client-tcp.ovpn
               https://%s/clients-%s/client-udp.ovpn
               (token disimpan di %s/download-token; perlakukan
               URL di atas sebagai rahasia, URL ada di %s)'
MSG_id[summary_manage]='Kelola:        menu'
MSG_id[summary_log]='Log:           %s'
MSG_id[summary_seeded]='Akun admin Xray yang di-seed (hapus atau ganti):'
MSG_ms[warning_prefix]='amaran'
MSG_ms[error_prefix]='ralat'
MSG_ms[install_failed]='PEMASANGAN GAGAL pada baris %s: %s'
MSG_ms[install_failed_log]='Tiada selepas titik ini dijalankan. Log penuh: %s'
MSG_ms[step_of]='Langkah %s daripada %s — %s'
MSG_ms[checking_server]='Menyemak pelayan dan domain'
MSG_ms[dropbear_reapply_failed]='Pilihan versi Dropbear tidak dapat digunakan semula; Dropbear sebelumnya dikekalkan'
MSG_ms[unknown_argument]='argumen tidak diketahui: %s'
MSG_ms[run_as_root]='jalankan sebagai root'
MSG_ms[language_label]='Bahasa: %s'
MSG_ms[unsupported_os]='OS tidak disokong: %s. Ini menyokong Ubuntu 20.04, 22.04, 24.04 dan 26.04 dan Debian 10, 11, 12 dan 13 sahaja; enggan dengan bersih daripada memasang separuh.'
MSG_ms[eol_os]='%s telah atau hampir tamat hayatnya: ia tidak lagi menerima kemas kini keselamatan berkala. Pemasangan tetap berfungsi, tetapi OS yang lebih baharu lebih selamat untuk pelayan terowong.'
MSG_ms[archived_sources]='%s telah diarkibkan: %s kini menunjuk ke archive.debian.org (asal disimpan sebagai %s)'
MSG_ms[archived_sources_added]='%s telah diarkibkan: suite archive.debian.org yang tiada ditambah dalam %s (cermin pembekal dikekalkan; fail sebelumnya disimpan sebagai %s)'
MSG_ms[dropbear_no_ed25519]='Dropbear ini terlalu lama untuk kunci hos ed25519; rsa/ecdsa sahaja'
MSG_ms[dropbear_key_failed]='tidak dapat menjana kunci hos Dropbear %s'
MSG_ms[certbot_rsa]='certbot ini terlalu lama untuk sijil ECDSA; mengeluarkan RSA sebaliknya (TLS yang sama, jabat tangan sedikit lebih besar)'
MSG_ms[ubuntu_confirmed]='%s disahkan (versi %s)'
MSG_ms[unsupported_arch]='seni bina tidak disokong: %s. Ini menyokong x86_64 sahaja (binari Hysteria2 yang dipin ialah amd64); tiada yang diubah.'
MSG_ms[domain_prompt]='Domain yang ditunjuk ke pelayan ini (rekod A-nya mestilah VPS ini):'
MSG_ms[no_domain_entered]='tiada domain dimasukkan'
MSG_ms[domain_invalid_retry]='Itu tidak kelihatan seperti domain: %s
Cuba lagi, contohnya vpn.example.com'
MSG_ms[no_domain_no_tty]='tiada domain diberikan dan tiada terminal untuk bertanya; jalankan semula secara interaktif atau hantar --domain NAME'
MSG_ms[domain_invalid]='Itu tidak kelihatan seperti domain: %s'
MSG_ms[domain_label]='Domain: %s'
MSG_ms[installing_packages]='Memasang pakej distro'
MSG_ms[sysstat_warn]='perkhidmatan sysstat tidak mahu bermula; sejarah sar adalah pilihan, meneruskan'
MSG_ms[no_ipv4]='tidak dapat mengesan IPv4 pelayan'
MSG_ms[no_iface]='tidak dapat mengesan antara muka rangkaian lalai'
MSG_ms[server_ipv4]='IPv4 Pelayan: %s pada %s'
MSG_ms[dns_passed]='Semakan DNS lulus: %s -> %s'
MSG_ms[none_word]='tiada'
MSG_ms[dns_wrong_no_tty]='Rekod A DNS untuk %s ialah '\''%s'\'', bukan %s. Baiki DNS dan tunggu ia tersebar, atau jalankan semula dengan --skip-dns-check jika anda lebih tahu. Pengeluaran TLS akan gagal sehingga DNS betul.'
MSG_ms[dns_wrong]='Rekod A DNS untuk %s ialah %s, bukan pelayan ini (%s).'
MSG_ms[dns_choice_prompt]='Baiki rekod A, kemudian pilih: [r] cuba semula  [d] domain berbeza  [s] langkau semakan DNS  [q] keluar:'
MSG_ms[install_cancelled]='pemasangan dibatalkan'
MSG_ms[dns_skipped]='Semakan DNS dilangkau atas permintaan operator; TLS akan gagal jika DNS salah'
MSG_ms[dns_cancelled]='pemasangan dibatalkan; baiki DNS dan jalankan semula ./install.sh'
MSG_ms[dns_enter_choice]='Sila masukkan r, d, s atau q.'
MSG_ms[configuring_ufw]='Mengkonfigurasi port UFW (TCP + UDP; semua terbuka secara lalai)'
MSG_ms[component_empty]='%s dimuat turun kosong'
MSG_ms[component_hash]='hash %s tidak sepadan (dapat %s). Jika anda mengedit komponen, kemas kini sha256-nya dalam install.sh dalam commit sama.'
MSG_ms[download_install_failed]='%s tidak dapat dipasang, dan tiada apa-apa yang sudah dipasang diubah. Ralatnya di atas; jalankan semula pemasang.'
MSG_ms[fetching_components]='Mengambil dan mengesahkan komponen'
MSG_ms[download_token_unusable]='token muat turun dalam %s/download-token tidak boleh digunakan'
MSG_ms[adding_swap]='Menambah fail swap 1G'
MSG_ms[applying_sysctl]='Menggunakan tetapan sysctl'
MSG_ms[no_bbr]='kernel tidak menawarkan BBR; membiarkan kawalan kesesakan lalai'
MSG_ms[systemd_jobs_queued]='kerja systemd masih beratur selepas 30s; meneruskan dengan berhati-hati'
MSG_ms[ssh_socket_keeping]='SSH diaktifkan soket; mengekalkan ssh.socket untuk 22/2222/2223'
MSG_ms[ssh_socket_failed]='ssh.socket tidak mahu bermula semula; sesi semasa anda tidak disentuh, lihat: journalctl -u ssh.socket'
MSG_ms[ssh_start_failed]='tidak dapat memulakan SSH; lihat: journalctl -u ssh'
MSG_ms[ssh_not_answering]='SSH tidak menjawab pada 22/2222/2223 selepas mula semula; sesi semasa anda tidak disentuh, lihat: journalctl -u ssh -u ssh.socket'
MSG_ms[ssh_answering]='SSH menjawab pada 22/2222/2223'
MSG_ms[configuring_dropbear]='Mengkonfigurasi Dropbear pada 109/143'
MSG_ms[installing_xray]='Memasang Xray'
MSG_ms[xray_installer_empty]='Pemasang Xray dimuat turun kosong'
MSG_ms[xray_binary_missing]='Binari Xray tiada selepas pemasangan rasmi'
MSG_ms[existing_state]='Keadaan sedia ada dijumpai; mengekalkan akaun, mengemas kini domain'
MSG_ms[xray_died]='xray mati semasa mula; lihat: journalctl -u xray'
MSG_ms[starting_nginx_haproxy]='Memulakan backend nginx dan hadapan HTTP HAProxy untuk ACME'
MSG_ms[requesting_tls]='Meminta sijil TLS untuk %s'
MSG_ms[certbot_rate_limit]='Had kadar Let'\''s Encrypt untuk %s.'
MSG_ms[certbot_rate_limit_retry]='Had kadar Let'\''s Encrypt untuk %s; cuba semula selepas %s.'
MSG_ms[certbot_rate_limit_body]='Ini bukan pemasangan rosak: Let'\''s Encrypt tidak akan mengeluarkan sijil lain
untuk domain ini lagi (mesejnya di atas menyebut had mana;
membina semula VPS berulang kali dengan domain sama ialah sebab biasa).
Pemasangan berhenti sebelum perkhidmatan TLS, jadi menu akan menunjukkannya
merah atau kuning sehingga ia selesai. Jalankan semula arahan pemasangan sama selepas
masa cuba semula -- pakej, akaun dan keadaan dikekalkan, jadi ia menyambung dari mana
ia berhenti -- atau gunakan subdomain berbeza yang ditunjuk ke pelayan ini.
Mencuba semula sebelum itu tidak akan membantu.'
MSG_ms[certbot_failed]='certbot gagal untuk %s; mesejnya di atas.
Semak rekod A domain ialah pelayan ini dan port 80 boleh dicapai dari
internet, kemudian jalankan semula arahan pemasangan sama: pakej, akaun dan
keadaan dikekalkan. Tiada selepas peringkat TLS dijalankan lagi, jadi menu akan
menunjukkan perkhidmatan itu merah atau kuning sehingga pemasangan selesai.'
MSG_ms[certbot_missing]='certbot selesai tetapi sijil atau kuncinya tiada/kosong; berhenti di sini'
MSG_ms[tls_file_missing]='%s tiada/kosong selepas tls-refresh'
MSG_ms[switching_tls]='Menukar HAProxy dan nginx kepada konfigurasi TLS penuh'
MSG_ms[configuring_stunnel]='Mengkonfigurasi stunnel SSH-SSL pada 445/777'
MSG_ms[installing_udpgw]='Memasang gerbang UDP pada 127.0.0.1:7100/7200/7300'
MSG_ms[setting_openvpn]='Menyediakan OpenVPN TCP/UDP 1194 dengan PKI setempat'
MSG_ms[openvpn_file_missing]='Fail OpenVPN %s tiada/kosong'
MSG_ms[openvpn_pam_missing]='Pemalam PAM OpenVPN tidak dijumpai dalam pakej distro'
MSG_ms[openvpn_download_missing]='Muat turun OpenVPN %s tiada/kosong'
MSG_ms[configuring_socks5]='Mengkonfigurasi SOCKS5 disahkan pada 1080'
MSG_ms[installing_hysteria]='Memasang Hysteria2 %s, multiplexer UDP 53 dan DNSTT'
MSG_ms[hysteria_present]='Hysteria2 %s sudah ada dan hash disahkan; tidak memuat turunnya semula'
MSG_ms[hysteria_download_failed]='Muat turun Hysteria2 gagal: %s'
MSG_ms[hysteria_hash]='hash Hysteria2 %s tidak sepadan dengan sha256 yang dipin; menolak binari'
MSG_ms[dnstt_built]='DNSTT %s sudah dibina; tidak membinanya semula'
MSG_ms[dnstt_building]='Membina DNSTT %s dari commit yang dipin (memerlukan rangkaian untuk modul Go)'
MSG_ms[go_missing]='rantai alat Go dipasang tetapi %s tiada'
MSG_ms[dnstt_commit_mismatch]='Tag DNSTT %s ialah commit %s, bukan yang dipin %s; enggan membinanya'
MSG_ms[dnstt_no_dir]='Sumber DNSTT tiada direktori %s; susun atur upstream telah berubah'
MSG_ms[dnstt_build_no_binary]='Binaan DNSTT tidak menghasilkan %s'
MSG_ms[installing_speedtest]='Memasang CLI Ookla Speedtest rasmi %s'
MSG_ms[speedtest_present]='Ookla Speedtest %s sudah ada dan hash disahkan; tidak memuat turunnya semula'
MSG_ms[speedtest_download_failed]='Muat turun Ookla Speedtest gagal: %s -- pemasangan diteruskan tanpanya, dan ujian kelajuan pertama akan mencuba semula muat turun'
MSG_ms[speedtest_tarball_hash]='hash tarball Ookla Speedtest tidak sepadan dengan sha256 yang dipin; menolaknya. Pemasangan diteruskan tanpanya, dan ujian kelajuan pertama akan mencuba semula'
MSG_ms[speedtest_unpack_failed]='tarball Ookla Speedtest yang disahkan tidak dapat dibungkus keluar; pemasangan diteruskan tanpanya, dan ujian kelajuan pertama akan mencuba semula'
MSG_ms[speedtest_binary_hash]='binari speedtest dalam tarball Ookla tidak sepadan dengan sha256 yang dipin; menolaknya. Pemasangan diteruskan tanpanya'
MSG_ms[speedtest_installed]='Ookla Speedtest %s dipasang, hash dipin disahkan'
MSG_ms[speedtest_install_failed]='Ookla Speedtest dimuat turun dan disahkan, tetapi tidak dapat dipasang di %s/speedtest; pemasangan diteruskan tanpanya'
MSG_ms[speedtest_removed_unverified]='dibuang %s/speedtest yang tidak disahkan, jadi ujian kelajuan pertama memuat turun yang dipin'
MSG_ms[hysteria_yaml_missing]='hysteria.yaml tiada/kosong selepas render-hysteria'
MSG_ms[mux_ipv4_failed]='tidak dapat mengesan IPv4 antara muka untuk multiplexer UDP 53'
MSG_ms[udp53_config_unreadable]='%s tidak dapat dibaca (%s); enggan menulis gantinya dan kehilangan zon DNSTT yang mungkin dipegangnya'
MSG_ms[udp53_zone_not_text]='%s mempunyai zon yang bukan teks; menolaknya'
MSG_ms[udp53_mux_status]='Multiplexer UDP 53 pada %s:53, zon DNSTT %s'
MSG_ms[udp53_zone_none]='(belum ada)'
MSG_ms[iodine_disabled]='iodine SlowDNS memegang UDP 53; melumpuhkannya, kerana multiplexer Hysteria2/DNSTT memiliki port itu sekarang (gunakan: menu dnstt setup). %s/slowdns.env dikekalkan.'
MSG_ms[installing_timers]='Memasang pemasa dan unit perkhidmatan'
MSG_ms[service_died]='%s mati semasa mula; lihat: journalctl -u %s'
MSG_ms[verifying]='Mengesahkan konfigurasi, perkhidmatan dan port'
MSG_ms[config_label]='konfigurasi %s'
MSG_ms[xray_config_missing]='konfigurasi xray tiada'
MSG_ms[tls_label]='TLS %s'
MSG_ms[tls_missing_label]='TLS %s tiada/kosong'
MSG_ms[openvpn_download_label]='Muat turun OpenVPN %s'
MSG_ms[port_listening]='%s/%s mendengar'
MSG_ms[port_not_listening]='%s/%s tidak mendengar'
MSG_ms[port_listening_loopback]='%s/%s mendengar pada loopback'
MSG_ms[port_not_listening_loopback]='%s/%s tidak mendengar pada loopback'
MSG_ms[mux_listening]='multiplexer 53/udp pada %s'
MSG_ms[mux_not_listening]='multiplexer 53/udp tidak mendengar pada %s'
MSG_ms[hopping_redirect]='Lencongan hopping Hysteria2 20000-30000 -> 443'
MSG_ms[ufw_ports_setting]='Tetapan port UFW digunakan (TCP + UDP)'
MSG_ms[hysteria_binary_ok]='Binari Hysteria2 %s, hash dipin'
MSG_ms[hysteria_binary_missing]='Binari Hysteria2 tiada atau bukan %s yang dipin'
MSG_ms[binary_label]='binari %s'
MSG_ms[binary_missing]='binari %s tiada'
MSG_ms[speedtest_binary_ok]='Binari Ookla Speedtest %s, hash dipin'
MSG_ms[speedtest_not_installed]='Ookla Speedtest tidak dipasang (lihat amaran di atas); ujian kelajuan pertama akan mencuba semula muat turun'
MSG_ms[dnstt_not_setup]='DNSTT belum disediakan (menu dnstt setup)'
MSG_ms[web_panel_installed]='web_panel.py dipasang'
MSG_ms[web_panel_missing]='web_panel.py tiada'
MSG_ms[web_panel_disabled_check]='panel web dilumpuhkan oleh operator (menu web-panel start)'
MSG_ms[verification_failed]='pengesahan gagal di atas; pemasangan TIDAK lengkap. Lihat: systemctl --failed, dan %s'
MSG_ms[panel_url]='Panel web: https://%s:%s'
MSG_ms[panel_code]='Kod persediaan sekali guna: %s'
MSG_ms[panel_open_url]='Buka URL dan cipta akaun admin anda dengan kod itu.'
MSG_ms[panel_lost_code]='(Hilang? menu -> 14 Web Panel -> Status menunjukkannya sehingga digunakan.)'
MSG_ms[panel_summary_configured]='https://%s:%s  (menu web-panel status)'
MSG_ms[panel_summary_disabled]='dilumpuhkan; hidupkannya: menu web-panel start'
MSG_ms[panel_summary_awaiting]='https://%s:%s  menunggu persediaan lawatan pertama;
               kod sekali guna dalam menu 14 (tiada kata laluan lalai)'
MSG_ms[install_complete]='Pemasangan lengkap dan disahkan'
MSG_ms[dnstt_summary_configured]='dikonfigurasi; butiran dan kunci awam: menu dnstt status'
MSG_ms[dnstt_summary_off]='mati; binari dipasang dan Hysteria2 pada UDP 53
               sudah berfungsi tanpanya. Untuk menambahnya, cipta
                 A   tns.%s  ->  %s
                 NS  t.%s    ->  tns.%s
               kemudian jalankan: menu dnstt setup'
MSG_ms[summary_domain]='Domain:        %s  (%s)'
MSG_ms[summary_xray_ws_tls]='Xray WS TLS:   443, 8443, 2096, 2087   /vmess /vless /trojan /ss'
MSG_ms[summary_xray_ws_plain]='Xray WS biasa: 80, 8080, 8880          laluan sama'
MSG_ms[summary_xray_grpc]='Xray gRPC:     443 TLS, 80 plain (no TLS), 2053 TLS
               vmess-grpc vless-grpc trojan-grpc'
MSG_ms[summary_shadowsocks]='Shadowsocks:   8388 TCP/UDP terus, dan /ss di atas'
MSG_ms[summary_ssh_payload]='Payload SSH:   SEBARANG payload pada setiap port HAProxy -- sebarang kaedah, laluan,
               Host/SNI, pengepala atau bilangan blok dipaipkan mendapat satu
               101 dan Dropbear SSH. Hanya /vmess /vless /trojan /ss /ssh-ws
               /ovpn-ws, ACME dan laluan muat turun terpelihara.
               Pada 80/443, baris pertama tepat PRI * HTTP/2.0 pergi ke gRPC, bukan SSH.'
MSG_ms[summary_ssh_ws]='SSH-WS:        /ssh-ws pada setiap port HAProxy (pembingkaian WebSocket sebenar)'
MSG_ms[summary_ovpn_ws]='OpenVPN-WS:    /ovpn-ws pada setiap port HAProxy'
MSG_ms[summary_openssh]='OpenSSH:       22, 2222, 2223'
MSG_ms[summary_dropbear]='Dropbear:      109, 143'
MSG_ms[summary_ssh_ssl]='SSH-SSL:       445, 777 (stunnel ke Dropbear)'
MSG_ms[summary_socks5]='SOCKS5:        1080 TCP+UDP, SOCKS4 1081, HTTP 3128, akaun terowong sahaja'
MSG_ms[summary_openvpn]='OpenVPN:       TCP/UDP 1194'
MSG_ms[summary_udpgw]='Gerbang UDP:   127.0.0.1:7100, 7200, 7300 (melalui terowong SSH)'
MSG_ms[summary_hysteria]='Hysteria2:     UDP 443 terus, port hopping UDP 20000-30000, dan
               UDP 53 melalui multiplexer -- semuanya serentak. Sebarang SNI
               diterima; kekalkan Allow Insecure HIDUP dalam klien.
               Tiada akaun dibenihkan: menu add-hysteria NAME DAYS'
MSG_ms[summary_dnstt]='DNSTT:         %s'
MSG_ms[summary_slowdns]='SlowDNS:       iodine dibersarakan; UDP 53 ialah multiplexer di atas'
MSG_ms[summary_web_panel]='Panel web:     %s'
MSG_ms[summary_telegram]='Bot Telegram:  mati sehingga token ditetapkan dalam menu'
MSG_ms[summary_auto_reboot]='But semula automatik:   %s'
MSG_ms[summary_downloads]='Muat turun:     https://%s/clients-%s/client-tcp.ovpn
               https://%s/clients-%s/client-udp.ovpn
               (token disimpan dalam %s/download-token; layan
               URL di atas sebagai rahsia, ia dalam %s)'
MSG_ms[summary_manage]='Urus:        menu'
MSG_ms[summary_log]='Log:           %s'
MSG_ms[summary_seeded]='Akaun admin Xray dibenihkan (padam atau gantikannya):'
MSG_fr[warning_prefix]='avertissement'
MSG_fr[error_prefix]='erreur'
MSG_fr[install_failed]='INSTALLATION ÉCHOUÉE à la ligne %s : %s'
MSG_fr[install_failed_log]='Rien après ce point n'\''a tourné. Journal complet : %s'
MSG_fr[step_of]='Étape %s sur %s — %s'
MSG_fr[checking_server]='Vérification du serveur et du domaine'
MSG_fr[dropbear_reapply_failed]='Le choix de version Dropbear n’a pas pu être réappliqué ; l’ancien Dropbear a été conservé'
MSG_fr[unknown_argument]='argument inconnu : %s'
MSG_fr[run_as_root]='lancer en root'
MSG_fr[language_label]='Langue : %s'
MSG_fr[unsupported_os]='OS non pris en charge : %s. Ceci prend en charge Ubuntu 20.04, 22.04, 24.04 et 26.04 et Debian 10, 11, 12 et 13 uniquement ; refus propre plutôt qu'\''une demi-installation.'
MSG_fr[eol_os]='%s est en fin de vie ou presque : il ne reçoit plus de mises à jour de sécurité régulières. L'\''installation fonctionne, mais un OS plus récent est plus sûr pour un serveur tunnel.'
MSG_fr[archived_sources]='%s est archivé : %s pointe maintenant vers archive.debian.org (original conservé sous %s)'
MSG_fr[archived_sources_added]='%s est archivé : suites archive.debian.org manquantes ajoutées dans %s (miroir du fournisseur conservé ; tout fichier précédent conservé sous %s)'
MSG_fr[dropbear_no_ed25519]='ce Dropbear est trop ancien pour les clés d'\''hôte ed25519 ; rsa/ecdsa seulement'
MSG_fr[dropbear_key_failed]='impossible de générer la clé d'\''hôte Dropbear %s'
MSG_fr[certbot_rsa]='ce certbot est trop ancien pour les certificats ECDSA ; émission RSA à la place (même TLS, handshake un peu plus gros)'
MSG_fr[ubuntu_confirmed]='%s confirmé (version %s)'
MSG_fr[unsupported_arch]='architecture non prise en charge : %s. Ceci prend en charge x86_64 uniquement (le binaire Hysteria2 épinglé est amd64) ; rien n'\''a été changé.'
MSG_fr[domain_prompt]='Domaine pointant vers ce serveur (son enregistrement A doit être ce VPS) :'
MSG_fr[no_domain_entered]='aucun domaine entré'
MSG_fr[domain_invalid_retry]='Cela ne ressemble pas à un domaine : %s
Réessayez, par exemple vpn.example.com'
MSG_fr[no_domain_no_tty]='aucun domaine donné et aucun terminal pour demander ; relancez en interactif ou passez --domain NAME'
MSG_fr[domain_invalid]='Cela ne ressemble pas à un domaine : %s'
MSG_fr[domain_label]='Domaine : %s'
MSG_fr[installing_packages]='Installation des paquets de la distro'
MSG_fr[sysstat_warn]='le service sysstat ne démarre pas ; l'\''historique sar est optionnel, poursuite'
MSG_fr[no_ipv4]='impossible de détecter l'\''IPv4 du serveur'
MSG_fr[no_iface]='impossible de détecter l'\''interface réseau par défaut'
MSG_fr[server_ipv4]='IPv4 du serveur : %s sur %s'
MSG_fr[dns_passed]='Vérification DNS réussie : %s -> %s'
MSG_fr[none_word]='aucun'
MSG_fr[dns_wrong_no_tty]='L'\''enregistrement DNS A pour %s est '\''%s'\'', pas %s. Corrigez le DNS et attendez sa propagation, ou relancez avec --skip-dns-check si vous savez ce que vous faites. L'\''émission TLS échouera tant que le DNS sera incorrect.'
MSG_fr[dns_wrong]='L'\''enregistrement DNS A pour %s est %s, pas ce serveur (%s).'
MSG_fr[dns_choice_prompt]='Corrigez l'\''enregistrement A, puis choisissez : [r] réessayer  [d] autre domaine  [s] ignorer la vérification DNS  [q] quitter :'
MSG_fr[install_cancelled]='installation annulée'
MSG_fr[dns_skipped]='vérification DNS ignorée à la demande de l'\''opérateur ; TLS échouera si le DNS est incorrect'
MSG_fr[dns_cancelled]='installation annulée ; corrigez le DNS et relancez ./install.sh'
MSG_fr[dns_enter_choice]='Veuillez entrer r, d, s ou q.'
MSG_fr[configuring_ufw]='Configuration des ports UFW (TCP + UDP ; tous ouverts par défaut)'
MSG_fr[component_empty]='%s téléchargé vide'
MSG_fr[component_hash]='hachage de %s non concordant (obtenu %s). Si vous avez modifié le composant, mettez à jour son sha256 dans install.sh dans le même commit.'
MSG_fr[download_install_failed]='Impossible d'\''installer %s, et rien de ce qui était déjà installé n'\''a été modifié. L'\''erreur est ci-dessus ; relancez l'\''installateur.'
MSG_fr[fetching_components]='Récupération et vérification des composants'
MSG_fr[download_token_unusable]='le jeton de téléchargement dans %s/download-token n'\''est pas utilisable'
MSG_fr[adding_swap]='Ajout d'\''un fichier swap de 1G'
MSG_fr[applying_sysctl]='Application des réglages sysctl'
MSG_fr[no_bbr]='le noyau n'\''offre pas BBR ; le contrôle de congestion par défaut est laissé'
MSG_fr[systemd_jobs_queued]='tâches systemd toujours en file après 30s ; poursuite avec prudence'
MSG_fr[ssh_socket_keeping]='SSH est activé par socket ; ssh.socket conservé pour 22/2222/2223'
MSG_fr[ssh_socket_failed]='ssh.socket ne redémarre pas ; votre session actuelle est intacte, voir : journalctl -u ssh.socket'
MSG_fr[ssh_start_failed]='impossible de démarrer SSH ; voir : journalctl -u ssh'
MSG_fr[ssh_not_answering]='SSH ne répond pas sur 22/2222/2223 après le redémarrage ; votre session actuelle est intacte, voir : journalctl -u ssh -u ssh.socket'
MSG_fr[ssh_answering]='SSH répond sur 22/2222/2223'
MSG_fr[configuring_dropbear]='Configuration de Dropbear sur 109/143'
MSG_fr[installing_xray]='Installation de Xray'
MSG_fr[xray_installer_empty]='installeur Xray téléchargé vide'
MSG_fr[xray_binary_missing]='binaire Xray absent après l'\''installation officielle'
MSG_fr[existing_state]='État existant trouvé ; comptes conservés, domaine mis à jour'
MSG_fr[xray_died]='xray est mort au démarrage ; voir : journalctl -u xray'
MSG_fr[starting_nginx_haproxy]='Démarrage du backend nginx et du front HTTP HAProxy pour ACME'
MSG_fr[requesting_tls]='Demande du certificat TLS pour %s'
MSG_fr[certbot_rate_limit]='Limite de débit Let'\''s Encrypt pour %s.'
MSG_fr[certbot_rate_limit_retry]='Limite de débit Let'\''s Encrypt pour %s ; réessayez après %s.'
MSG_fr[certbot_rate_limit_body]='Ce n'\''est pas une installation cassée : Let'\''s Encrypt n'\''émettra pas encore
un autre certificat pour ce domaine (son message ci-dessus dit quelle limite ;
reconstruire un VPS à répétition avec le même domaine est la cause habituelle).
L'\''installation s'\''est arrêtée avant les services TLS, donc le menu les montrera
rouges ou ambre jusqu'\''à sa fin. Relancez la même commande d'\''installation après
l'\''heure de réessai -- paquets, comptes et état sont conservés, elle reprend où
elle s'\''était arrêtée -- ou utilisez un autre sous-domaine pointant vers ce serveur.
Réessayer avant n'\''aidera pas.'
MSG_fr[certbot_failed]='certbot a échoué pour %s ; son message est ci-dessus.
Vérifiez que l'\''enregistrement A du domaine est ce serveur et que le port 80 est joignable depuis
internet, puis relancez la même commande d'\''installation : paquets, comptes et
état sont conservés. Rien après l'\''étape TLS n'\''a encore tourné, donc le menu
montrera ces services rouges ou ambre jusqu'\''à la fin de l'\''installation.'
MSG_fr[certbot_missing]='certbot a terminé mais le certificat ou sa clé est absent/vide ; arrêt ici'
MSG_fr[tls_file_missing]='%s absent/vide après tls-refresh'
MSG_fr[switching_tls]='Bascule d'\''HAProxy et nginx vers la configuration TLS complète'
MSG_fr[configuring_stunnel]='Configuration de stunnel SSH-SSL sur 445/777'
MSG_fr[installing_udpgw]='Installation de la passerelle UDP sur 127.0.0.1:7100/7200/7300'
MSG_fr[setting_openvpn]='Configuration d'\''OpenVPN TCP/UDP 1194 avec une PKI locale'
MSG_fr[openvpn_file_missing]='fichier OpenVPN %s absent/vide'
MSG_fr[openvpn_pam_missing]='plugin PAM OpenVPN introuvable dans le paquet de la distro'
MSG_fr[openvpn_download_missing]='téléchargement OpenVPN %s absent/vide'
MSG_fr[configuring_socks5]='Configuration de SOCKS5 authentifié sur 1080'
MSG_fr[installing_hysteria]='Installation d'\''Hysteria2 %s, du multiplexeur UDP 53 et de DNSTT'
MSG_fr[hysteria_present]='Hysteria2 %s déjà présent et hachage vérifié ; pas de nouveau téléchargement'
MSG_fr[hysteria_download_failed]='téléchargement d'\''Hysteria2 échoué : %s'
MSG_fr[hysteria_hash]='hachage d'\''Hysteria2 %s non concordant avec le sha256 épinglé ; refus du binaire'
MSG_fr[dnstt_built]='DNSTT %s déjà compilé ; pas de recompilation'
MSG_fr[dnstt_building]='Compilation de DNSTT %s depuis son commit épinglé (exige le réseau pour les modules Go)'
MSG_fr[go_missing]='chaîne d'\''outils Go installée mais %s est absent'
MSG_fr[dnstt_commit_mismatch]='le tag DNSTT %s est le commit %s, pas l'\''épinglé %s ; refus de le compiler'
MSG_fr[dnstt_no_dir]='la source DNSTT n'\''a pas de dossier %s ; la disposition amont a changé'
MSG_fr[dnstt_build_no_binary]='la compilation DNSTT n'\''a produit aucun %s'
MSG_fr[installing_speedtest]='Installation du CLI officiel Ookla Speedtest %s'
MSG_fr[speedtest_present]='Ookla Speedtest %s déjà présent et hachage vérifié ; pas de nouveau téléchargement'
MSG_fr[speedtest_download_failed]='téléchargement d'\''Ookla Speedtest échoué : %s -- l'\''installation continue sans lui, et le premier test de vitesse réessaiera le téléchargement'
MSG_fr[speedtest_tarball_hash]='hachage de l'\''archive Ookla Speedtest non concordant avec le sha256 épinglé ; refus. L'\''installation continue sans lui, et le premier test de vitesse réessaiera'
MSG_fr[speedtest_unpack_failed]='l'\''archive Ookla Speedtest vérifiée n'\''a pas pu être décompressée ; l'\''installation continue sans lui, et le premier test de vitesse réessaiera'
MSG_fr[speedtest_binary_hash]='le binaire speedtest dans l'\''archive Ookla ne correspond pas à son sha256 épinglé ; refus. L'\''installation continue sans lui'
MSG_fr[speedtest_installed]='Ookla Speedtest %s installé, hachage épinglé vérifié'
MSG_fr[speedtest_install_failed]='Ookla Speedtest téléchargé et vérifié, mais impossible à installer dans %s/speedtest ; l'\''installation continue sans lui'
MSG_fr[speedtest_removed_unverified]='un %s/speedtest non vérifié supprimé, donc le premier test de vitesse télécharge l'\''épinglé'
MSG_fr[hysteria_yaml_missing]='hysteria.yaml absent/vide après render-hysteria'
MSG_fr[mux_ipv4_failed]='impossible de détecter l'\''IPv4 de l'\''interface pour le multiplexeur UDP 53'
MSG_fr[udp53_config_unreadable]='%s ne peut pas être lu (%s) ; refus de l'\''écraser et de perdre la zone DNSTT qu'\''il peut contenir'
MSG_fr[udp53_zone_not_text]='%s a une zone qui n'\''est pas du texte ; refus'
MSG_fr[udp53_mux_status]='Multiplexeur UDP 53 sur %s:53, zone DNSTT %s'
MSG_fr[udp53_zone_none]='(aucune pour l'\''instant)'
MSG_fr[iodine_disabled]='iodine SlowDNS occupait UDP 53 ; désactivation, car le multiplexeur Hysteria2/DNSTT possède le port maintenant (utilisez : menu dnstt setup). %s/slowdns.env est conservé.'
MSG_fr[installing_timers]='Installation des minuteurs et unités de service'
MSG_fr[service_died]='%s est mort au démarrage ; voir : journalctl -u %s'
MSG_fr[verifying]='Vérification des configurations, services et ports'
MSG_fr[config_label]='configuration %s'
MSG_fr[xray_config_missing]='configuration xray absente'
MSG_fr[tls_label]='TLS %s'
MSG_fr[tls_missing_label]='TLS %s absent/vide'
MSG_fr[openvpn_download_label]='téléchargement OpenVPN %s'
MSG_fr[port_listening]='%s/%s en écoute'
MSG_fr[port_not_listening]='%s/%s pas en écoute'
MSG_fr[port_listening_loopback]='%s/%s en écoute en loopback'
MSG_fr[port_not_listening_loopback]='%s/%s pas en écoute en loopback'
MSG_fr[mux_listening]='multiplexeur 53/udp sur %s'
MSG_fr[mux_not_listening]='multiplexeur 53/udp pas en écoute sur %s'
MSG_fr[hopping_redirect]='redirection de sauts Hysteria2 20000-30000 -> 443'
MSG_fr[ufw_ports_setting]='Réglage des ports UFW appliqué (TCP + UDP)'
MSG_fr[hysteria_binary_ok]='binaire Hysteria2 %s, hachage épinglé'
MSG_fr[hysteria_binary_missing]='binaire Hysteria2 absent ou pas l'\''épinglé %s'
MSG_fr[binary_label]='binaire %s'
MSG_fr[binary_missing]='binaire %s absent'
MSG_fr[speedtest_binary_ok]='binaire Ookla Speedtest %s, hachage épinglé'
MSG_fr[speedtest_not_installed]='Ookla Speedtest non installé (voir l'\''avertissement ci-dessus) ; le premier test de vitesse réessaiera le téléchargement'
MSG_fr[dnstt_not_setup]='DNSTT pas encore configuré (menu dnstt setup)'
MSG_fr[web_panel_installed]='web_panel.py installé'
MSG_fr[web_panel_missing]='web_panel.py absent'
MSG_fr[web_panel_disabled_check]='panneau web désactivé par l'\''opérateur (menu web-panel start)'
MSG_fr[verification_failed]='vérification échouée ci-dessus ; l'\''installation n'\''est PAS complète. Voir : systemctl --failed, et %s'
MSG_fr[panel_url]='Panneau web : https://%s:%s'
MSG_fr[panel_code]='Code de configuration à usage unique : %s'
MSG_fr[panel_open_url]='Ouvrez l'\''URL et créez votre compte admin avec ce code.'
MSG_fr[panel_lost_code]='(Perdu ? menu -> 14 Panneau Web -> Statut l'\''affiche jusqu'\''à usage.)'
MSG_fr[panel_summary_configured]='https://%s:%s  (menu web-panel status)'
MSG_fr[panel_summary_disabled]='désactivé ; activez-le : menu web-panel start'
MSG_fr[panel_summary_awaiting]='https://%s:%s  en attente de configuration à la première visite ;
               code à usage unique dans le menu 14 (aucun mot de passe par défaut)'
MSG_fr[install_complete]='Installation complète et vérifiée'
MSG_fr[dnstt_summary_configured]='configuré ; détails et clé publique : menu dnstt status'
MSG_fr[dnstt_summary_off]='off ; le binaire est installé et Hysteria2 en UDP 53
               fonctionne déjà sans lui. Pour l'\''ajouter, créez
                 A   tns.%s  ->  %s
                 NS  t.%s    ->  tns.%s
               puis lancez : menu dnstt setup'
MSG_fr[summary_domain]='Domaine :        %s  (%s)'
MSG_fr[summary_xray_ws_tls]='Xray WS TLS :   443, 8443, 2096, 2087   /vmess /vless /trojan /ss'
MSG_fr[summary_xray_ws_plain]='Xray WS simple : 80, 8080, 8880          mêmes chemins'
MSG_fr[summary_xray_grpc]='Xray gRPC : 443 TLS, 80 plain (no TLS), 2053 TLS
               vmess-grpc vless-grpc trojan-grpc'
MSG_fr[summary_shadowsocks]='Shadowsocks :   8388 TCP/UDP direct, et /ss ci-dessus'
MSG_fr[summary_ssh_payload]='Payload SSH :   TOUT payload sur chaque port HAProxy -- toute méthode, chemin,
               Host/SNI, en-têtes ou nombre de blocs en pipeline reçoit un
               101 et Dropbear SSH. Seuls /vmess /vless /trojan /ss /ssh-ws
               /ovpn-ws, ACME et le chemin de téléchargement sont réservés.
               Sur 80/443, une première ligne exactement PRI * HTTP/2.0 va vers gRPC, pas SSH.'
MSG_fr[summary_ssh_ws]='SSH-WS :        /ssh-ws sur chaque port HAProxy (vrai cadrage WebSocket)'
MSG_fr[summary_ovpn_ws]='OpenVPN-WS :    /ovpn-ws sur chaque port HAProxy'
MSG_fr[summary_openssh]='OpenSSH :       22, 2222, 2223'
MSG_fr[summary_dropbear]='Dropbear :      109, 143'
MSG_fr[summary_ssh_ssl]='SSH-SSL :       445, 777 (stunnel vers Dropbear)'
MSG_fr[summary_socks5]='SOCKS5 :        1080 TCP+UDP, SOCKS4 1081, HTTP 3128, comptes de tunnel uniquement'
MSG_fr[summary_openvpn]='OpenVPN :       TCP/UDP 1194'
MSG_fr[summary_udpgw]='Passerelle UDP :   127.0.0.1:7100, 7200, 7300 (via le tunnel SSH)'
MSG_fr[summary_hysteria]='Hysteria2 :     UDP 443 direct, saut de ports UDP 20000-30000, et
               UDP 53 via le multiplexeur -- tout à la fois. Tout SNI
               est accepté ; laissez Allow Insecure sur ON dans le client.
               Aucun compte n'\''est créé d'\''avance : menu add-hysteria NAME DAYS'
MSG_fr[summary_dnstt]='DNSTT :         %s'
MSG_fr[summary_slowdns]='SlowDNS :       iodine est retiré ; UDP 53 est le multiplexeur ci-dessus'
MSG_fr[summary_web_panel]='Panneau web :     %s'
MSG_fr[summary_telegram]='Bot Telegram :  off jusqu'\''à ce qu'\''un jeton soit défini dans le menu'
MSG_fr[summary_auto_reboot]='Redémarrage auto :   %s'
MSG_fr[summary_downloads]='Téléchargements :     https://%s/clients-%s/client-tcp.ovpn
               https://%s/clients-%s/client-udp.ovpn
               (jeton conservé dans %s/download-token ; traitez les
               URL ci-dessus comme des secrets, elles sont dans %s)'
MSG_fr[summary_manage]='Gérer :        menu'
MSG_fr[summary_log]='Journal :           %s'
MSG_fr[summary_seeded]='Comptes admin Xray créés d'\''avance (supprimez-les ou remplacez-les) :'
MSG_pt_BR[warning_prefix]='aviso'
MSG_pt_BR[error_prefix]='erro'
MSG_pt_BR[install_failed]='INSTALAÇÃO FALHOU na linha %s: %s'
MSG_pt_BR[install_failed_log]='Nada depois deste ponto foi executado. Log completo: %s'
MSG_pt_BR[step_of]='Etapa %s de %s — %s'
MSG_pt_BR[checking_server]='Verificando servidor e domínio'
MSG_pt_BR[dropbear_reapply_failed]='A versão do Dropbear escolhida não pôde ser reaplicada; o Dropbear anterior foi mantido'
MSG_pt_BR[unknown_argument]='argumento desconhecido: %s'
MSG_pt_BR[run_as_root]='execute como root'
MSG_pt_BR[language_label]='Idioma: %s'
MSG_pt_BR[unsupported_os]='SO não suportado: %s. Isto suporta apenas Ubuntu 20.04, 22.04, 24.04 e 26.04 e Debian 10, 11, 12 e 13; recusando de forma limpa em vez de instalar pela metade.'
MSG_pt_BR[eol_os]='%s está no fim da vida útil ou perto disso: não recebe mais atualizações regulares de segurança. A instalação funciona, mas um SO mais novo é mais seguro para um servidor de túnel.'
MSG_pt_BR[archived_sources]='%s está arquivado: %s agora aponta para archive.debian.org (original mantido como %s)'
MSG_pt_BR[archived_sources_added]='%s está arquivado: suítes ausentes do archive.debian.org adicionadas em %s (espelho do provedor mantido; qualquer arquivo anterior guardado como %s)'
MSG_pt_BR[dropbear_no_ed25519]='este Dropbear é antigo demais para chaves de host ed25519; apenas rsa/ecdsa'
MSG_pt_BR[dropbear_key_failed]='não foi possível gerar a chave de host Dropbear %s'
MSG_pt_BR[certbot_rsa]='este certbot é antigo demais para certificados ECDSA; emitindo RSA em vez disso (mesmo TLS, handshake um pouco maior)'
MSG_pt_BR[ubuntu_confirmed]='%s confirmado (versão %s)'
MSG_pt_BR[unsupported_arch]='arquitetura não suportada: %s. Isto suporta apenas x86_64 (o binário Hysteria2 fixado é amd64); nada foi alterado.'
MSG_pt_BR[domain_prompt]='Domínio apontado para este servidor (o registro A deve ser esta VPS):'
MSG_pt_BR[no_domain_entered]='nenhum domínio informado'
MSG_pt_BR[domain_invalid_retry]='Isso não parece um domínio: %s
Tente novamente, por exemplo vpn.example.com'
MSG_pt_BR[no_domain_no_tty]='nenhum domínio informado e nenhum terminal para perguntar; execute interativamente ou passe --domain NAME'
MSG_pt_BR[domain_invalid]='Isso não parece um domínio: %s'
MSG_pt_BR[domain_label]='Domínio: %s'
MSG_pt_BR[installing_packages]='Instalando pacotes da distribuição'
MSG_pt_BR[sysstat_warn]='o serviço sysstat não iniciou; o histórico sar é opcional, continuando'
MSG_pt_BR[no_ipv4]='não foi possível detectar o IPv4 do servidor'
MSG_pt_BR[no_iface]='não foi possível detectar a interface de rede padrão'
MSG_pt_BR[server_ipv4]='IPv4 do servidor: %s em %s'
MSG_pt_BR[dns_passed]='Verificação de DNS aprovada: %s -> %s'
MSG_pt_BR[none_word]='nenhum'
MSG_pt_BR[dns_wrong_no_tty]='O registro A de DNS de %s é '\''%s'\'', não %s. Corrija o DNS e aguarde propagar, ou execute novamente com --skip-dns-check se souber o que faz. A emissão TLS falhará até o DNS estar certo.'
MSG_pt_BR[dns_wrong]='O registro A de DNS de %s é %s, não este servidor (%s).'
MSG_pt_BR[dns_choice_prompt]='Corrija o registro A e escolha: [r] tentar novamente  [d] domínio diferente  [s] pular verificação de DNS  [q] sair:'
MSG_pt_BR[install_cancelled]='instalação cancelada'
MSG_pt_BR[dns_skipped]='verificação de DNS pulada a pedido do operador; o TLS falhará se o DNS estiver errado'
MSG_pt_BR[dns_cancelled]='instalação cancelada; corrija o DNS e execute ./install.sh novamente'
MSG_pt_BR[dns_enter_choice]='Digite r, d, s ou q.'
MSG_pt_BR[configuring_ufw]='Configurando as portas do UFW (TCP + UDP; todas abertas por padrão)'
MSG_pt_BR[component_empty]='%s foi baixado vazio'
MSG_pt_BR[component_hash]='hash de %s não corresponde (obtido %s). Se você editou o componente, atualize o sha256 em install.sh no mesmo commit.'
MSG_pt_BR[download_install_failed]='Não foi possível instalar %s, e nada do que já estava instalado foi alterado. O erro está acima; execute o instalador novamente.'
MSG_pt_BR[fetching_components]='Buscando e verificando componentes'
MSG_pt_BR[download_token_unusable]='o token de download em %s/download-token não é utilizável'
MSG_pt_BR[adding_swap]='Adicionando swapfile de 1G'
MSG_pt_BR[applying_sysctl]='Aplicando configurações sysctl'
MSG_pt_BR[no_bbr]='o kernel não oferece BBR; mantendo o controle de congestionamento padrão'
MSG_pt_BR[systemd_jobs_queued]='trabalhos do systemd ainda na fila após 30s; continuando com cuidado'
MSG_pt_BR[ssh_socket_keeping]='O SSH é ativado por socket; mantendo ssh.socket para 22/2222/2223'
MSG_pt_BR[ssh_socket_failed]='ssh.socket não reiniciou; sua sessão atual não foi alterada, veja: journalctl -u ssh.socket'
MSG_pt_BR[ssh_start_failed]='não foi possível iniciar o SSH; veja: journalctl -u ssh'
MSG_pt_BR[ssh_not_answering]='O SSH não responde em 22/2222/2223 após a reinicialização; sua sessão atual não foi alterada, veja: journalctl -u ssh -u ssh.socket'
MSG_pt_BR[ssh_answering]='SSH respondendo em 22/2222/2223'
MSG_pt_BR[configuring_dropbear]='Configurando o Dropbear em 109/143'
MSG_pt_BR[installing_xray]='Instalando o Xray'
MSG_pt_BR[xray_installer_empty]='O instalador do Xray foi baixado vazio'
MSG_pt_BR[xray_binary_missing]='Binário do Xray ausente após a instalação oficial'
MSG_pt_BR[existing_state]='Estado existente encontrado; mantendo contas, atualizando domínio'
MSG_pt_BR[xray_died]='o xray morreu na inicialização; veja: journalctl -u xray'
MSG_pt_BR[starting_nginx_haproxy]='Iniciando o backend nginx e a frente HTTP do HAProxy para ACME'
MSG_pt_BR[requesting_tls]='Solicitando certificado TLS para %s'
MSG_pt_BR[certbot_rate_limit]='Limite de taxa da Let'\''s Encrypt para %s.'
MSG_pt_BR[certbot_rate_limit_retry]='Limite de taxa da Let'\''s Encrypt para %s; tente após %s.'
MSG_pt_BR[certbot_rate_limit_body]='Isto não é uma instalação quebrada: a Let'\''s Encrypt ainda não emitirá outro
certificado para este domínio (a mensagem acima diz qual limite;
reconstruir uma VPS repetidamente com o mesmo domínio é a causa usual).
A instalação parou antes dos serviços TLS, então o menu os mostrará
vermelhos ou âmbar até terminar. Execute o mesmo comando de instalação após o
horário de nova tentativa -- pacotes, contas e estado são mantidos, então ele continua de onde
parou -- ou use um subdomínio diferente apontado para este servidor.
Tentar antes disso não ajudará.'
MSG_pt_BR[certbot_failed]='o certbot falhou para %s; a mensagem está acima.
Verifique se o registro A do domínio é este servidor e se a porta 80 está acessível pela
internet, e execute o mesmo comando de instalação novamente: pacotes, contas e
estado são mantidos. Nada após a etapa TLS foi executado ainda, então o menu
mostrará esses serviços vermelhos ou âmbar até a instalação terminar.'
MSG_pt_BR[certbot_missing]='o certbot terminou, mas o certificado ou a chave está ausente/vazio; parando aqui'
MSG_pt_BR[tls_file_missing]='%s ausente/vazio após tls-refresh'
MSG_pt_BR[switching_tls]='Alternando HAProxy e nginx para a configuração TLS completa'
MSG_pt_BR[configuring_stunnel]='Configurando stunnel SSH-SSL em 445/777'
MSG_pt_BR[installing_udpgw]='Instalando o gateway UDP em 127.0.0.1:7100/7200/7300'
MSG_pt_BR[setting_openvpn]='Configurando OpenVPN TCP/UDP 1194 com PKI local'
MSG_pt_BR[openvpn_file_missing]='Arquivo OpenVPN %s ausente/vazio'
MSG_pt_BR[openvpn_pam_missing]='Plugin PAM do OpenVPN não encontrado no pacote da distribuição'
MSG_pt_BR[openvpn_download_missing]='Download OpenVPN %s ausente/vazio'
MSG_pt_BR[configuring_socks5]='Configurando SOCKS5 autenticado em 1080'
MSG_pt_BR[installing_hysteria]='Instalando Hysteria2 %s, o multiplexador UDP 53 e o DNSTT'
MSG_pt_BR[hysteria_present]='Hysteria2 %s já presente e com hash verificado; não baixando novamente'
MSG_pt_BR[hysteria_download_failed]='Download do Hysteria2 falhou: %s'
MSG_pt_BR[hysteria_hash]='hash do Hysteria2 %s não corresponde ao sha256 fixado; recusando o binário'
MSG_pt_BR[dnstt_built]='DNSTT %s já compilado; não recompilando'
MSG_pt_BR[dnstt_building]='Compilando DNSTT %s do commit fixado (precisa de rede para módulos Go)'
MSG_pt_BR[go_missing]='toolchain Go instalada, mas %s está ausente'
MSG_pt_BR[dnstt_commit_mismatch]='A tag DNSTT %s é o commit %s, não o fixado %s; recusando compilá-la'
MSG_pt_BR[dnstt_no_dir]='O código-fonte do DNSTT não tem o diretório %s; o layout upstream mudou'
MSG_pt_BR[dnstt_build_no_binary]='A compilação do DNSTT não produziu %s'
MSG_pt_BR[installing_speedtest]='Instalando a CLI oficial do Ookla Speedtest %s'
MSG_pt_BR[speedtest_present]='Ookla Speedtest %s já presente e com hash verificado; não baixando novamente'
MSG_pt_BR[speedtest_download_failed]='Download do Ookla Speedtest falhou: %s -- a instalação continua sem ele, e o primeiro teste de velocidade tentará baixar novamente'
MSG_pt_BR[speedtest_tarball_hash]='hash do tarball do Ookla Speedtest não corresponde ao sha256 fixado; recusando-o. A instalação continua sem ele, e o primeiro teste de velocidade tentará novamente'
MSG_pt_BR[speedtest_unpack_failed]='o tarball verificado do Ookla Speedtest não pôde ser descompactado; a instalação continua sem ele, e o primeiro teste de velocidade tentará novamente'
MSG_pt_BR[speedtest_binary_hash]='o binário speedtest dentro do tarball da Ookla não corresponde ao sha256 fixado; recusando-o. A instalação continua sem ele'
MSG_pt_BR[speedtest_installed]='Ookla Speedtest %s instalado, hash fixado verificado'
MSG_pt_BR[speedtest_install_failed]='Ookla Speedtest baixado e verificado, mas não pôde ser instalado em %s/speedtest; a instalação continua sem ele'
MSG_pt_BR[speedtest_removed_unverified]='removido um %s/speedtest não verificado, então o primeiro teste de velocidade baixa o fixado'
MSG_pt_BR[hysteria_yaml_missing]='hysteria.yaml ausente/vazio após render-hysteria'
MSG_pt_BR[mux_ipv4_failed]='não foi possível detectar o IPv4 da interface para o multiplexador UDP 53'
MSG_pt_BR[udp53_config_unreadable]='%s não pode ser lido (%s); recusando sobrescrevê-lo e perder a zona DNSTT que pode conter'
MSG_pt_BR[udp53_zone_not_text]='%s tem uma zona que não é texto; recusando-a'
MSG_pt_BR[udp53_mux_status]='Multiplexador UDP 53 em %s:53, zona DNSTT %s'
MSG_pt_BR[udp53_zone_none]='(nenhuma ainda)'
MSG_pt_BR[iodine_disabled]='o iodine SlowDNS ocupava UDP 53; desativando-o, porque o multiplexador Hysteria2/DNSTT é dono da porta agora (use: menu dnstt setup). %s/slowdns.env é mantido.'
MSG_pt_BR[installing_timers]='Instalando timers e unidades de serviço'
MSG_pt_BR[service_died]='%s morreu na inicialização; veja: journalctl -u %s'
MSG_pt_BR[verifying]='Verificando configurações, serviços e portas'
MSG_pt_BR[config_label]='configuração de %s'
MSG_pt_BR[xray_config_missing]='configuração do xray ausente'
MSG_pt_BR[tls_label]='TLS %s'
MSG_pt_BR[tls_missing_label]='TLS %s ausente/vazio'
MSG_pt_BR[openvpn_download_label]='Download OpenVPN %s'
MSG_pt_BR[port_listening]='%s/%s escutando'
MSG_pt_BR[port_not_listening]='%s/%s não escutando'
MSG_pt_BR[port_listening_loopback]='%s/%s escutando em loopback'
MSG_pt_BR[port_not_listening_loopback]='%s/%s não escutando em loopback'
MSG_pt_BR[mux_listening]='multiplexador 53/udp em %s'
MSG_pt_BR[mux_not_listening]='multiplexador 53/udp não escutando em %s'
MSG_pt_BR[hopping_redirect]='Redirecionamento hopping do Hysteria2 20000-30000 -> 443'
MSG_pt_BR[ufw_ports_setting]='Configuração de portas do UFW aplicada (TCP + UDP)'
MSG_pt_BR[hysteria_binary_ok]='Binário Hysteria2 %s, hash fixado'
MSG_pt_BR[hysteria_binary_missing]='Binário do Hysteria2 ausente ou não é o %s fixado'
MSG_pt_BR[binary_label]='binário de %s'
MSG_pt_BR[binary_missing]='binário de %s ausente'
MSG_pt_BR[speedtest_binary_ok]='Binário Ookla Speedtest %s, hash fixado'
MSG_pt_BR[speedtest_not_installed]='Ookla Speedtest não instalado (veja o aviso acima); o primeiro teste de velocidade tentará baixar novamente'
MSG_pt_BR[dnstt_not_setup]='DNSTT ainda não configurado (menu dnstt setup)'
MSG_pt_BR[web_panel_installed]='web_panel.py instalado'
MSG_pt_BR[web_panel_missing]='web_panel.py ausente'
MSG_pt_BR[web_panel_disabled_check]='painel web desativado pelo operador (menu web-panel start)'
MSG_pt_BR[verification_failed]='a verificação acima falhou; a instalação NÃO está completa. Veja: systemctl --failed, e %s'
MSG_pt_BR[panel_url]='Painel web: https://%s:%s'
MSG_pt_BR[panel_code]='Código único de configuração: %s'
MSG_pt_BR[panel_open_url]='Abra a URL e crie sua conta admin com esse código.'
MSG_pt_BR[panel_lost_code]='(Perdeu? menu -> 14 Painel web -> Status o mostra até ser usado.)'
MSG_pt_BR[panel_summary_configured]='https://%s:%s  (menu web-panel status)'
MSG_pt_BR[panel_summary_disabled]='desativado; ative-o: menu web-panel start'
MSG_pt_BR[panel_summary_awaiting]='https://%s:%s  aguardando configuração da primeira visita;
               código único no menu 14 (sem senha padrão)'
MSG_pt_BR[install_complete]='Instalação concluída e verificada'
MSG_pt_BR[dnstt_summary_configured]='configurado; detalhes e chave pública: menu dnstt status'
MSG_pt_BR[dnstt_summary_off]='desativado; o binário está instalado e o Hysteria2 em UDP 53
               já funciona sem ele. Para adicioná-lo, crie
                 A   tns.%s  ->  %s
                 NS  t.%s    ->  tns.%s
               e execute: menu dnstt setup'
MSG_pt_BR[summary_domain]='Domínio:        %s  (%s)'
MSG_pt_BR[summary_xray_ws_tls]='Xray WS TLS:   443, 8443, 2096, 2087   /vmess /vless /trojan /ss'
MSG_pt_BR[summary_xray_ws_plain]='Xray WS simples: 80, 8080, 8880          mesmos caminhos'
MSG_pt_BR[summary_xray_grpc]='Xray gRPC:     443 TLS, 80 plain (no TLS), 2053 TLS
               vmess-grpc vless-grpc trojan-grpc'
MSG_pt_BR[summary_shadowsocks]='Shadowsocks:   8388 TCP/UDP direto, e /ss acima'
MSG_pt_BR[summary_ssh_payload]='Payload SSH:   QUALQUER payload em todas as portas HAProxy -- qualquer método, caminho,
               Host/SNI, cabeçalhos ou número de blocos em pipeline recebe um
               101 e SSH Dropbear. Só /vmess /vless /trojan /ss /ssh-ws
               /ovpn-ws, ACME e o caminho de download são reservados.
               Em 80/443, uma primeira linha exatamente PRI * HTTP/2.0 vai para gRPC, não SSH.'
MSG_pt_BR[summary_ssh_ws]='SSH-WS:        /ssh-ws em todas as portas HAProxy (framing WebSocket real)'
MSG_pt_BR[summary_ovpn_ws]='OpenVPN-WS:    /ovpn-ws em todas as portas HAProxy'
MSG_pt_BR[summary_openssh]='OpenSSH:       22, 2222, 2223'
MSG_pt_BR[summary_dropbear]='Dropbear:      109, 143'
MSG_pt_BR[summary_ssh_ssl]='SSH-SSL:       445, 777 (stunnel para Dropbear)'
MSG_pt_BR[summary_socks5]='SOCKS5:        1080 TCP+UDP, SOCKS4 1081, HTTP 3128, só contas de túnel'
MSG_pt_BR[summary_openvpn]='OpenVPN:       TCP/UDP 1194'
MSG_pt_BR[summary_udpgw]='Gateway UDP:   127.0.0.1:7100, 7200, 7300 (pelo túnel SSH)'
MSG_pt_BR[summary_hysteria]='Hysteria2:     UDP 443 direto, port hopping UDP 20000-30000 e
               UDP 53 pelo multiplexador -- tudo de uma vez. Qualquer SNI
               é aceito; mantenha Permitir Inseguro ATIVADO no cliente.
               Nenhuma conta é criada: menu add-hysteria NAME DAYS'
MSG_pt_BR[summary_dnstt]='DNSTT:         %s'
MSG_pt_BR[summary_slowdns]='SlowDNS:       o iodine foi aposentado; UDP 53 é o multiplexador acima'
MSG_pt_BR[summary_web_panel]='Painel web:     %s'
MSG_pt_BR[summary_telegram]='Bot do Telegram:  desativado até um token ser definido no menu'
MSG_pt_BR[summary_auto_reboot]='Reinicialização automática:   %s'
MSG_pt_BR[summary_downloads]='Downloads:     https://%s/clients-%s/client-tcp.ovpn
               https://%s/clients-%s/client-udp.ovpn
               (token mantido em %s/download-token; trate as
               URLs acima como segredos, elas estão em %s)'
MSG_pt_BR[summary_manage]='Gerenciar:        menu'
MSG_pt_BR[summary_log]='Log:           %s'
MSG_pt_BR[summary_seeded]='Contas admin Xray criadas (exclua-as ou substitua-as):'
MSG_ru[warning_prefix]='предупреждение'
MSG_ru[error_prefix]='ошибка'
MSG_ru[install_failed]='УСТАНОВКА НЕ УДАЛАСЬ на строке %s: %s'
MSG_ru[install_failed_log]='Ничего после этой точки не выполнялось. Полный журнал: %s'
MSG_ru[step_of]='Шаг %s из %s — %s'
MSG_ru[checking_server]='Проверка сервера и домена'
MSG_ru[dropbear_reapply_failed]='Не удалось снова применить выбранную версию Dropbear; сохранён прежний Dropbear'
MSG_ru[unknown_argument]='неизвестный аргумент: %s'
MSG_ru[run_as_root]='запускайте от root'
MSG_ru[language_label]='Язык: %s'
MSG_ru[unsupported_os]='неподдерживаемая ОС: %s. Поддерживаются только Ubuntu 20.04, 22.04, 24.04 и 26.04 и Debian 10, 11, 12 и 13; чистый отказ вместо полуустановки.'
MSG_ru[eol_os]='%s достиг конца срока поддержки или близок к нему: регулярных обновлений безопасности больше нет. Установка работает, но более новая ОС безопаснее для туннельного сервера.'
MSG_ru[archived_sources]='%s архивирован: %s теперь указывает на archive.debian.org (оригинал сохранён как %s)'
MSG_ru[archived_sources_added]='%s архивирован: недостающие наборы archive.debian.org добавлены в %s (зеркало провайдера сохранено; прежний файл сохранён как %s)'
MSG_ru[dropbear_no_ed25519]='этот Dropbear слишком стар для хост-ключей ed25519; только rsa/ecdsa'
MSG_ru[dropbear_key_failed]='не удалось создать хост-ключ Dropbear %s'
MSG_ru[certbot_rsa]='этот certbot слишком стар для сертификатов ECDSA; выпускается RSA (тот же TLS, чуть больший handshake)'
MSG_ru[ubuntu_confirmed]='%s подтверждён (версия %s)'
MSG_ru[unsupported_arch]='неподдерживаемая архитектура: %s. Поддерживается только x86_64 (закреплённый бинарник Hysteria2 — amd64); ничего не изменено.'
MSG_ru[domain_prompt]='Домен, указывающий на этот сервер (его A-запись должна быть этим VPS):'
MSG_ru[no_domain_entered]='домен не введён'
MSG_ru[domain_invalid_retry]='Это не похоже на домен: %s
Попробуйте снова, например vpn.example.com'
MSG_ru[no_domain_no_tty]='домен не дан и нет терминала для вопроса; повторно запустите интерактивно или передайте --domain NAME'
MSG_ru[domain_invalid]='Это не похоже на домен: %s'
MSG_ru[domain_label]='Домен: %s'
MSG_ru[installing_packages]='Установка пакетов дистрибутива'
MSG_ru[sysstat_warn]='служба sysstat не запустилась; история sar необязательна, продолжение'
MSG_ru[no_ipv4]='не удалось определить IPv4 сервера'
MSG_ru[no_iface]='не удалось определить сетевой интерфейс по умолчанию'
MSG_ru[server_ipv4]='IPv4 сервера: %s на %s'
MSG_ru[dns_passed]='Проверка DNS пройдена: %s -> %s'
MSG_ru[none_word]='нет'
MSG_ru[dns_wrong_no_tty]='A-запись DNS для %s — '\''%s'\'', а не %s. Исправьте DNS и дождитесь распространения или повторно запустите с --skip-dns-check, если знаете лучше. Выпуск TLS не удастся, пока DNS неверен.'
MSG_ru[dns_wrong]='A-запись DNS для %s — %s, а не этот сервер (%s).'
MSG_ru[dns_choice_prompt]='Исправьте A-запись, затем выберите: [r] повторить  [d] другой домен  [s] пропустить проверку DNS  [q] выйти:'
MSG_ru[install_cancelled]='установка отменена'
MSG_ru[dns_skipped]='Проверка DNS пропущена по запросу оператора; TLS не удастся, если DNS неверен'
MSG_ru[dns_cancelled]='установка отменена; исправьте DNS и повторно запустите ./install.sh'
MSG_ru[dns_enter_choice]='Введите r, d, s или q.'
MSG_ru[configuring_ufw]='Настройка портов UFW (TCP + UDP; по умолчанию все открыты)'
MSG_ru[component_empty]='%s загрузился пустым'
MSG_ru[component_hash]='хэш %s не совпадает (получен %s). Если вы редактировали компонент, обновите его sha256 в install.sh в том же коммите.'
MSG_ru[download_install_failed]='Не удалось установить %s, и ничего из уже установленного не изменено. Ошибка выше; запустите установщик снова.'
MSG_ru[fetching_components]='Получение и проверка компонентов'
MSG_ru[download_token_unusable]='токен загрузки в %s/download-token непригоден'
MSG_ru[adding_swap]='Добавление swapfile 1G'
MSG_ru[applying_sysctl]='Применение настроек sysctl'
MSG_ru[no_bbr]='ядро не предлагает BBR; оставлено управление перегрузкой по умолчанию'
MSG_ru[systemd_jobs_queued]='задания systemd всё ещё в очереди через 30s; осторожное продолжение'
MSG_ru[ssh_socket_keeping]='SSH активируется сокетом; ssh.socket сохранён для 22/2222/2223'
MSG_ru[ssh_socket_failed]='ssh.socket не перезапустился; ваша текущая сессия не тронута, см.: journalctl -u ssh.socket'
MSG_ru[ssh_start_failed]='не удалось запустить SSH; см.: journalctl -u ssh'
MSG_ru[ssh_not_answering]='SSH не отвечает на 22/2222/2223 после перезапуска; ваша текущая сессия не тронута, см.: journalctl -u ssh -u ssh.socket'
MSG_ru[ssh_answering]='SSH отвечает на 22/2222/2223'
MSG_ru[configuring_dropbear]='Настройка Dropbear на 109/143'
MSG_ru[installing_xray]='Установка Xray'
MSG_ru[xray_installer_empty]='Установщик Xray загрузился пустым'
MSG_ru[xray_binary_missing]='Бинарник Xray отсутствует после официальной установки'
MSG_ru[existing_state]='Найдено существующее состояние; аккаунты сохранены, домен обновлён'
MSG_ru[xray_died]='xray умер при запуске; см.: journalctl -u xray'
MSG_ru[starting_nginx_haproxy]='Запуск бэкенда nginx и HTTP-фронта HAProxy для ACME'
MSG_ru[requesting_tls]='Запрос сертификата TLS для %s'
MSG_ru[certbot_rate_limit]='Лимит скорости Let'\''s Encrypt для %s.'
MSG_ru[certbot_rate_limit_retry]='Лимит скорости Let'\''s Encrypt для %s; повторите после %s.'
MSG_ru[certbot_rate_limit_body]='Это не сломанная установка: Let'\''s Encrypt пока не выпустит ещё
сертификат для этого домена (его сообщение выше говорит, какой лимит;
повторная пересборка VPS с тем же доменом — обычная причина).
Установка остановилась перед службами TLS, поэтому меню будет показывать их
красными или жёлтыми, пока она не завершится. Повторно запустите ту же команду установки после
времени повтора -- пакеты, аккаунты и состояние сохранены, поэтому она продолжит с того места, где
остановилась -- или используйте другой поддомен, указывающий на этот сервер.
Повтор раньше не поможет.'
MSG_ru[certbot_failed]='certbot не удался для %s; его сообщение выше.
Проверьте, что A-запись домена — этот сервер и порт 80 доступен из
интернета, затем повторно запустите ту же команду установки: пакеты, аккаунты и
состояние сохранены. Ничего после этапа TLS ещё не выполнялось, поэтому меню будет
показывать эти службы красными или жёлтыми, пока установка не завершится.'
MSG_ru[certbot_missing]='certbot завершился, но сертификат или его ключ отсутствует/пуст; остановка здесь'
MSG_ru[tls_file_missing]='%s отсутствует/пуст после tls-refresh'
MSG_ru[switching_tls]='Переключение HAProxy и nginx на полную конфигурацию TLS'
MSG_ru[configuring_stunnel]='Настройка stunnel SSH-SSL на 445/777'
MSG_ru[installing_udpgw]='Установка шлюза UDP на 127.0.0.1:7100/7200/7300'
MSG_ru[setting_openvpn]='Настройка OpenVPN TCP/UDP 1194 с локальным PKI'
MSG_ru[openvpn_file_missing]='Файл OpenVPN %s отсутствует/пуст'
MSG_ru[openvpn_pam_missing]='Плагин OpenVPN PAM не найден в пакете дистрибутива'
MSG_ru[openvpn_download_missing]='Загрузка OpenVPN %s отсутствует/пуста'
MSG_ru[configuring_socks5]='Настройка аутентифицированного SOCKS5 на 1080'
MSG_ru[installing_hysteria]='Установка Hysteria2 %s, мультиплексора UDP 53 и DNSTT'
MSG_ru[hysteria_present]='Hysteria2 %s уже есть и хэш проверен; повторная загрузка не нужна'
MSG_ru[hysteria_download_failed]='Загрузка Hysteria2 не удалась: %s'
MSG_ru[hysteria_hash]='хэш Hysteria2 %s не совпадает с закреплённым sha256; отказ от бинарника'
MSG_ru[dnstt_built]='DNSTT %s уже собран; пересборка не нужна'
MSG_ru[dnstt_building]='Сборка DNSTT %s из закреплённого коммита (нужна сеть для модулей Go)'
MSG_ru[go_missing]='инструменты Go установлены, но %s отсутствует'
MSG_ru[dnstt_commit_mismatch]='Тег DNSTT %s — коммит %s, а не закреплённый %s; отказ от сборки'
MSG_ru[dnstt_no_dir]='В исходнике DNSTT нет каталога %s; структура апстрима изменилась'
MSG_ru[dnstt_build_no_binary]='Сборка DNSTT не создала %s'
MSG_ru[installing_speedtest]='Установка официального Ookla Speedtest CLI %s'
MSG_ru[speedtest_present]='Ookla Speedtest %s уже есть и хэш проверен; повторная загрузка не нужна'
MSG_ru[speedtest_download_failed]='Загрузка Ookla Speedtest не удалась: %s -- установка продолжается без него, а первый тест скорости повторит загрузку'
MSG_ru[speedtest_tarball_hash]='хэш tarball Ookla Speedtest не совпадает с закреплённым sha256; отказ. Установка продолжается без него, а первый тест скорости повторит'
MSG_ru[speedtest_unpack_failed]='проверенный tarball Ookla Speedtest не удалось распаковать; установка продолжается без него, а первый тест скорости повторит'
MSG_ru[speedtest_binary_hash]='бинарник speedtest в tarball Ookla не соответствует закреплённому sha256; отказ. Установка продолжается без него'
MSG_ru[speedtest_installed]='Ookla Speedtest %s установлен, закреплённый хэш проверен'
MSG_ru[speedtest_install_failed]='Ookla Speedtest загружен и проверен, но не удалось установить в %s/speedtest; установка продолжается без него'
MSG_ru[speedtest_removed_unverified]='удалён непроверенный %s/speedtest, поэтому первый тест скорости загрузит закреплённый'
MSG_ru[hysteria_yaml_missing]='hysteria.yaml отсутствует/пуст после render-hysteria'
MSG_ru[mux_ipv4_failed]='не удалось определить IPv4 интерфейса для мультиплексора UDP 53'
MSG_ru[udp53_config_unreadable]='%s нельзя прочитать (%s); отказ перезаписывать и терять зону DNSTT, которую он может содержать'
MSG_ru[udp53_zone_not_text]='в %s зона не текст; отказ'
MSG_ru[udp53_mux_status]='Мультиплексор UDP 53 на %s:53, зона DNSTT %s'
MSG_ru[udp53_zone_none]='(пока нет)'
MSG_ru[iodine_disabled]='iodine SlowDNS держал UDP 53; отключение, потому что мультиплексор Hysteria2/DNSTT теперь владеет портом (используйте: menu dnstt setup). %s/slowdns.env сохранён.'
MSG_ru[installing_timers]='Установка таймеров и юнитов служб'
MSG_ru[service_died]='%s умер при запуске; см.: journalctl -u %s'
MSG_ru[verifying]='Проверка конфигураций, служб и портов'
MSG_ru[config_label]='конфиг %s'
MSG_ru[xray_config_missing]='конфиг xray отсутствует'
MSG_ru[tls_label]='TLS %s'
MSG_ru[tls_missing_label]='TLS %s отсутствует/пуст'
MSG_ru[openvpn_download_label]='Загрузка OpenVPN %s'
MSG_ru[port_listening]='%s/%s слушает'
MSG_ru[port_not_listening]='%s/%s не слушает'
MSG_ru[port_listening_loopback]='%s/%s слушает на loopback'
MSG_ru[port_not_listening_loopback]='%s/%s не слушает на loopback'
MSG_ru[mux_listening]='мультиплексор 53/udp на %s'
MSG_ru[mux_not_listening]='мультиплексор 53/udp не слушает на %s'
MSG_ru[hopping_redirect]='редирект hopping Hysteria2 20000-30000 -> 443'
MSG_ru[ufw_ports_setting]='Настройка портов UFW применена (TCP + UDP)'
MSG_ru[hysteria_binary_ok]='бинарник Hysteria2 %s, закреплённый хэш'
MSG_ru[hysteria_binary_missing]='Бинарник Hysteria2 отсутствует или не закреплённый %s'
MSG_ru[binary_label]='бинарник %s'
MSG_ru[binary_missing]='бинарник %s отсутствует'
MSG_ru[speedtest_binary_ok]='бинарник Ookla Speedtest %s, закреплённый хэш'
MSG_ru[speedtest_not_installed]='Ookla Speedtest не установлен (см. предупреждение выше); первый тест скорости повторит загрузку'
MSG_ru[dnstt_not_setup]='DNSTT ещё не настроен (menu dnstt setup)'
MSG_ru[web_panel_installed]='web_panel.py установлен'
MSG_ru[web_panel_missing]='web_panel.py отсутствует'
MSG_ru[web_panel_disabled_check]='веб-панель отключена оператором (menu web-panel start)'
MSG_ru[verification_failed]='проверка выше не удалась; установка НЕ завершена. См.: systemctl --failed, и %s'
MSG_ru[panel_url]='Веб-панель: https://%s:%s'
MSG_ru[panel_code]='Одноразовый код настройки: %s'
MSG_ru[panel_open_url]='Откройте URL и создайте аккаунт администратора с этим кодом.'
MSG_ru[panel_lost_code]='(Потеряли? menu -> 14 Веб-панель -> Статус показывает его до использования.)'
MSG_ru[panel_summary_configured]='https://%s:%s  (menu web-panel status)'
MSG_ru[panel_summary_disabled]='отключена; включите: menu web-panel start'
MSG_ru[panel_summary_awaiting]='https://%s:%s  ожидает настройки при первом визите;
               одноразовый код в меню 14 (без пароля по умолчанию)'
MSG_ru[install_complete]='Установка завершена и проверена'
MSG_ru[dnstt_summary_configured]='настроен; детали и публичный ключ: menu dnstt status'
MSG_ru[dnstt_summary_off]='выкл.; бинарник установлен и Hysteria2 на UDP 53
               уже работает без него. Чтобы добавить, создайте
                 A   tns.%s  ->  %s
                 NS  t.%s    ->  tns.%s
               затем запустите: menu dnstt setup'
MSG_ru[summary_domain]='Домен:         %s  (%s)'
MSG_ru[summary_xray_ws_tls]='Xray WS TLS:   443, 8443, 2096, 2087   /vmess /vless /trojan /ss'
MSG_ru[summary_xray_ws_plain]='Xray WS обычный: 80, 8080, 8880          те же пути'
MSG_ru[summary_xray_grpc]='Xray gRPC:     443 TLS, 80 plain (no TLS), 2053 TLS
               vmess-grpc vless-grpc trojan-grpc'
MSG_ru[summary_shadowsocks]='Shadowsocks:   8388 TCP/UDP напрямую, и /ss выше'
MSG_ru[summary_ssh_payload]='SSH payload:   ЛЮБОЙ payload на каждом порту HAProxy -- любой метод, путь,
               Host/SNI, заголовки или число конвейерных блоков получает один
               101 и Dropbear SSH. Только /vmess /vless /trojan /ss /ssh-ws
               /ovpn-ws, ACME и путь загрузки зарезервированы.
               На 80/443 первая строка в точности PRI * HTTP/2.0 идёт в gRPC, а не в SSH.'
MSG_ru[summary_ssh_ws]='SSH-WS:        /ssh-ws на каждом порту HAProxy (настоящий фрейминг WebSocket)'
MSG_ru[summary_ovpn_ws]='OpenVPN-WS:    /ovpn-ws на каждом порту HAProxy'
MSG_ru[summary_openssh]='OpenSSH:       22, 2222, 2223'
MSG_ru[summary_dropbear]='Dropbear:      109, 143'
MSG_ru[summary_ssh_ssl]='SSH-SSL:       445, 777 (stunnel к Dropbear)'
MSG_ru[summary_socks5]='SOCKS5:        1080 TCP+UDP, SOCKS4 1081, HTTP 3128, только аккаунты туннелей'
MSG_ru[summary_openvpn]='OpenVPN:       TCP/UDP 1194'
MSG_ru[summary_udpgw]='Шлюз UDP:      127.0.0.1:7100, 7200, 7300 (через SSH-туннель)'
MSG_ru[summary_hysteria]='Hysteria2:     UDP 443 напрямую, UDP 20000-30000 port hopping, и
               UDP 53 через мультиплексор -- всё сразу. Любой SNI
               принимается; оставьте Allow Insecure ON в клиенте.
               Аккаунт не создан: menu add-hysteria NAME DAYS'
MSG_ru[summary_dnstt]='DNSTT:         %s'
MSG_ru[summary_slowdns]='SlowDNS:       iodine выведен; UDP 53 — мультиплексор выше'
MSG_ru[summary_web_panel]='Веб-панель:    %s'
MSG_ru[summary_telegram]='Бот Telegram:  выкл., пока токен не установлен в меню'
MSG_ru[summary_auto_reboot]='Автоперезагрузка:   %s'
MSG_ru[summary_downloads]='Загрузки:      https://%s/clients-%s/client-tcp.ovpn
               https://%s/clients-%s/client-udp.ovpn
               (токен хранится в %s/download-token; обращайтесь с
               URL выше как с секретами, они в %s)'
MSG_ru[summary_manage]='Управление:    menu'
MSG_ru[summary_log]='Журнал:        %s'
MSG_ru[summary_seeded]='Созданные админ-аккаунты Xray (удалите или замените их):'
MSG_ar[warning_prefix]='تحذير'
MSG_ar[error_prefix]='خطأ'
MSG_ar[install_failed]='فشل التثبيت عند السطر %s: %s'
MSG_ar[install_failed_log]='لم يعمل شيء بعد هذه النقطة. السجل الكامل: %s'
MSG_ar[step_of]='الخطوة %s من %s — %s'
MSG_ar[checking_server]='فحص الخادم والنطاق'
MSG_ar[dropbear_reapply_failed]='تعذر إعادة تطبيق إصدار Dropbear المختار؛ تم الاحتفاظ بـ Dropbear السابق'
MSG_ar[unknown_argument]='وسيطة غير معروفة: %s'
MSG_ar[run_as_root]='شغّل كـ root'
MSG_ar[language_label]='اللغة: %s'
MSG_ar[unsupported_os]='نظام غير مدعوم: %s. هذا يدعم Ubuntu 20.04 و22.04 و24.04 و26.04 وDebian 10 و11 و12 و13 فقط؛ الرفض بنظافة بدل التثبيت النصفي.'
MSG_ar[eol_os]='%s وصل إلى نهاية عمره أو اقترب منها: لم يعد يتلقى تحديثات أمان منتظمة. التثبيت يعمل، لكن نظامًا أحدث أكثر أمانًا لخادم النفق.'
MSG_ar[archived_sources]='%s مؤرشف: %s يشير الآن إلى archive.debian.org (الأصل محفوظ باسم %s)'
MSG_ar[archived_sources_added]='%s مؤرشف: أُضيفت مجموعات archive.debian.org المفقودة في %s (تم الاحتفاظ بمرآة المزود؛ وحُفظ أي ملف سابق باسم %s)'
MSG_ar[dropbear_no_ed25519]='هذا Dropbear قديم جدًا لمفاتيح مضيف ed25519؛ rsa/ecdsa فقط'
MSG_ar[dropbear_key_failed]='تعذر إنشاء مفتاح مضيف Dropbear %s'
MSG_ar[certbot_rsa]='هذا certbot قديم جدًا لشهادات ECDSA؛ سيتم إصدار RSA بدلاً من ذلك (نفس TLS، مصافحة أكبر قليلاً)'
MSG_ar[ubuntu_confirmed]='تم تأكيد %s (الإصدار %s)'
MSG_ar[unsupported_arch]='معمارية غير مدعومة: %s. هذا يدعم x86_64 فقط (ملف Hysteria2 المثبّت amd64)؛ لم يتغير شيء.'
MSG_ar[domain_prompt]='النطاق الموجّه إلى هذا الخادم (يجب أن يكون سجل A هو هذا VPS):'
MSG_ar[no_domain_entered]='لم يُدخل نطاق'
MSG_ar[domain_invalid_retry]='لا يبدو نطاقًا: %s
حاول مجددًا، مثل vpn.example.com'
MSG_ar[no_domain_no_tty]='لم يُقدّم نطاق ولا طرفية للسؤال؛ أعد التشغيل تفاعليًا أو مرّر --domain NAME'
MSG_ar[domain_invalid]='لا يبدو نطاقًا: %s'
MSG_ar[domain_label]='النطاق: %s'
MSG_ar[installing_packages]='تثبيت حزم التوزيعة'
MSG_ar[sysstat_warn]='لم تبدأ خدمة sysstat؛ سجل sar اختياري، المتابعة'
MSG_ar[no_ipv4]='تعذّر اكتشاف IPv4 الخادم'
MSG_ar[no_iface]='تعذّر اكتشاف واجهة الشبكة الافتراضية'
MSG_ar[server_ipv4]='IPv4 الخادم: %s على %s'
MSG_ar[dns_passed]='نجح فحص DNS: %s -> %s'
MSG_ar[none_word]='لا شيء'
MSG_ar[dns_wrong_no_tty]='سجل DNS A لـ %s هو '\''%s'\''، لا %s. أصلح DNS وانتظر انتشاره، أو أعد التشغيل مع --skip-dns-check إن كنت تعلم أفضل. سيفشل إصدار TLS حتى يصح DNS.'
MSG_ar[dns_wrong]='سجل DNS A لـ %s هو %s، لا هذا الخادم (%s).'
MSG_ar[dns_choice_prompt]='أصلح سجل A، ثم اختر: [r] إعادة  [d] نطاق مختلف  [s] تخطي فحص DNS  [q] خروج:'
MSG_ar[install_cancelled]='أُلغي التثبيت'
MSG_ar[dns_skipped]='تُخطّي فحص DNS بطلب المشغّل؛ سيفشل TLS إن كان DNS خاطئًا'
MSG_ar[dns_cancelled]='أُلغي التثبيت؛ أصلح DNS وأعد تشغيل ./install.sh'
MSG_ar[dns_enter_choice]='أدخل r أو d أو s أو q.'
MSG_ar[configuring_ufw]='تهيئة منافذ UFW (TCP + UDP؛ جميعها مفتوحة افتراضيًا)'
MSG_ar[component_empty]='نُزّل %s فارغًا'
MSG_ar[component_hash]='عدم تطابق تجزئة %s (حصلنا على %s). إن حرّرت المكوّن، حدّث sha256 في install.sh في الالتزام نفسه.'
MSG_ar[download_install_failed]='تعذّر تثبيت %s، ولم يتغيّر شيء مما هو مثبّت بالفعل. الخطأ أعلاه؛ أعد تشغيل المثبّت.'
MSG_ar[fetching_components]='جلب المكوّنات والتحقق منها'
MSG_ar[download_token_unusable]='رمز التنزيل في %s/download-token غير صالح'
MSG_ar[adding_swap]='إضافة ملف swap بحجم 1G'
MSG_ar[applying_sysctl]='تطبيق إعدادات sysctl'
MSG_ar[no_bbr]='النواة لا توفّر BBR؛ ترك التحكم الافتراضي بالازدحام'
MSG_ar[systemd_jobs_queued]='مهام systemd لا تزال في الانتظار بعد 30s؛ المتابعة بحذر'
MSG_ar[ssh_socket_keeping]='SSH مفعّل بالمقبس؛ إبقاء ssh.socket لـ 22/2222/2223'
MSG_ar[ssh_socket_failed]='لم يعد ssh.socket التشغيل؛ جلستك الحالية لم تُمس، راجع: journalctl -u ssh.socket'
MSG_ar[ssh_start_failed]='تعذّر بدء SSH؛ راجع: journalctl -u ssh'
MSG_ar[ssh_not_answering]='SSH لا يجيب على 22/2222/2223 بعد إعادة التشغيل؛ جلستك الحالية لم تُمس، راجع: journalctl -u ssh -u ssh.socket'
MSG_ar[ssh_answering]='SSH يجيب على 22/2222/2223'
MSG_ar[configuring_dropbear]='تهيئة Dropbear على 109/143'
MSG_ar[installing_xray]='تثبيت Xray'
MSG_ar[xray_installer_empty]='نُزّل مثبّت Xray فارغًا'
MSG_ar[xray_binary_missing]='ملف Xray الثنائي مفقود بعد التثبيت الرسمي'
MSG_ar[existing_state]='وُجدت حالة موجودة؛ حفظ الحسابات، تحديث النطاق'
MSG_ar[xray_died]='مات xray عند البدء؛ راجع: journalctl -u xray'
MSG_ar[starting_nginx_haproxy]='بدء خلفية nginx وواجهة HAProxy HTTP لـ ACME'
MSG_ar[requesting_tls]='طلب شهادة TLS لـ %s'
MSG_ar[certbot_rate_limit]='حد معدل Let'\''s Encrypt لـ %s.'
MSG_ar[certbot_rate_limit_retry]='حد معدل Let'\''s Encrypt لـ %s؛ حاول بعد %s.'
MSG_ar[certbot_rate_limit_body]='هذا ليس تثبيتًا معطوبًا: Let'\''s Encrypt لن يصدر شهادة
أخرى لهذا النطاق بعد (رسالته أعلاه تقول أي حد؛
إعادة بناء VPS مرارًا بالنطاق نفسه هي السبب المعتاد).
توقف التثبيت قبل خدمات TLS، لذا ستُظهرها القائمة
حمراء أو كهرمانية حتى ينتهي. أعد تشغيل أمر التثبيت نفسه بعد
وقت المحاولة -- الحزم والحسابات والحالة محفوظة، فيكمل من حيث
توقف -- أو استخدم نطاقًا فرعيًا مختلفًا موجّهًا إلى هذا الخادم.
المحاولة قبل ذلك لن تساعد.'
MSG_ar[certbot_failed]='فشل certbot لـ %s؛ رسالته أعلاه.
تحقق أن سجل A للنطاق هو هذا الخادم وأن المنفذ 80 قابل للوصول من
الإنترنت، ثم أعد تشغيل أمر التثبيت نفسه: الحزم والحسابات
والحالة محفوظة. لم يعمل شيء بعد مرحلة TLS بعد، لذا ستُظهر القائمة
تلك الخدمات حمراء أو كهرمانية حتى ينتهي التثبيت.'
MSG_ar[certbot_missing]='انتهى certbot لكن الشهادة أو مفتاحها مفقود/فارغ؛ التوقف هنا'
MSG_ar[tls_file_missing]='%s مفقود/فارغ بعد tls-refresh'
MSG_ar[switching_tls]='تبديل HAProxy وnginx إلى تهيئة TLS الكاملة'
MSG_ar[configuring_stunnel]='تهيئة stunnel SSH-SSL على 445/777'
MSG_ar[installing_udpgw]='تثبيت بوابة UDP على 127.0.0.1:7100/7200/7300'
MSG_ar[setting_openvpn]='إعداد OpenVPN TCP/UDP 1194 مع PKI محلي'
MSG_ar[openvpn_file_missing]='ملف OpenVPN %s مفقود/فارغ'
MSG_ar[openvpn_pam_missing]='لم تُوجد إضافة OpenVPN PAM في حزمة التوزيعة'
MSG_ar[openvpn_download_missing]='تنزيل OpenVPN %s مفقود/فارغ'
MSG_ar[configuring_socks5]='تهيئة SOCKS5 موثّق على 1080'
MSG_ar[installing_hysteria]='تثبيت Hysteria2 %s ومُجمّع UDP 53 وDNSTT'
MSG_ar[hysteria_present]='Hysteria2 %s موجود بالفعل ومتحقق التجزئة؛ لن يُنزّل مجددًا'
MSG_ar[hysteria_download_failed]='فشل تنزيل Hysteria2: %s'
MSG_ar[hysteria_hash]='عدم تطابق تجزئة Hysteria2 %s مع sha256 المثبّت؛ رفض الملف الثنائي'
MSG_ar[dnstt_built]='DNSTT %s مبني بالفعل؛ لن يُعاد بناؤه'
MSG_ar[dnstt_building]='بناء DNSTT %s من التزامه المثبّت (يحتاج شبكة لوحدات Go)'
MSG_ar[go_missing]='تم تثبيت أدوات Go لكن %s مفقود'
MSG_ar[dnstt_commit_mismatch]='وسم DNSTT %s هو الالتزام %s، لا المثبّت %s؛ رفض بنائه'
MSG_ar[dnstt_no_dir]='مصدر DNSTT بلا مجلد %s؛ تغيّر تخطيط المنبع'
MSG_ar[dnstt_build_no_binary]='بناء DNSTT لم يُنتج %s'
MSG_ar[installing_speedtest]='تثبيت واجهة Ookla Speedtest CLI الرسمية %s'
MSG_ar[speedtest_present]='Ookla Speedtest %s موجود بالفعل ومتحقق التجزئة؛ لن يُنزّل مجددًا'
MSG_ar[speedtest_download_failed]='فشل تنزيل Ookla Speedtest: %s -- يستمر التثبيت بدونه، وسيعيد أول اختبار سرعة التنزيل'
MSG_ar[speedtest_tarball_hash]='عدم تطابق تجزئة أرشيف Ookla Speedtest مع sha256 المثبّت؛ رفضه. يستمر التثبيت بدونه، وسيحاول أول اختبار سرعة مجددًا'
MSG_ar[speedtest_unpack_failed]='تعذّر فك أرشيف Ookla Speedtest المتحقق منه؛ يستمر التثبيت بدونه، وسيحاول أول اختبار سرعة مجددًا'
MSG_ar[speedtest_binary_hash]='ملف speedtest الثنائي داخل أرشيف Ookla لا يطابق sha256 المثبّت؛ رفضه. يستمر التثبيت بدونه'
MSG_ar[speedtest_installed]='ثُبّت Ookla Speedtest %s، وتُحقق من التجزئة المثبّتة'
MSG_ar[speedtest_install_failed]='نُزّل Ookla Speedtest وتُحقق منه، لكن تعذّر تثبيته في %s/speedtest؛ يستمر التثبيت بدونه'
MSG_ar[speedtest_removed_unverified]='أُزيل %s/speedtest غير متحقق، لينزّل أول اختبار سرعة المثبّت'
MSG_ar[hysteria_yaml_missing]='hysteria.yaml مفقود/فارغ بعد render-hysteria'
MSG_ar[mux_ipv4_failed]='تعذّر اكتشاف IPv4 الواجهة لمُجمّع UDP 53'
MSG_ar[udp53_config_unreadable]='تعذّرت قراءة %s (%s)؛ رفض الكتابة فوقه وفقد منطقة DNSTT التي قد يحويها'
MSG_ar[udp53_zone_not_text]='%s فيه منطقة ليست نصًا؛ رفضه'
MSG_ar[udp53_mux_status]='مُجمّع UDP 53 على %s:53، منطقة DNSTT %s'
MSG_ar[udp53_zone_none]='(لا شيء بعد)'
MSG_ar[iodine_disabled]='iodine SlowDNS احتفظ بـ UDP 53؛ تعطيله، لأن مُجمّع Hysteria2/DNSTT يملك المنفذ الآن (استخدم: menu dnstt setup). يُحتفظ بـ %s/slowdns.env.'
MSG_ar[installing_timers]='تثبيت المؤقتات ووحدات الخدمة'
MSG_ar[service_died]='مات %s عند البدء؛ راجع: journalctl -u %s'
MSG_ar[verifying]='التحقق من التهيئات والخدمات والمنافذ'
MSG_ar[config_label]='تهيئة %s'
MSG_ar[xray_config_missing]='تهيئة xray مفقودة'
MSG_ar[tls_label]='TLS %s'
MSG_ar[tls_missing_label]='TLS %s مفقود/فارغ'
MSG_ar[openvpn_download_label]='تنزيل OpenVPN %s'
MSG_ar[port_listening]='%s/%s يستمع'
MSG_ar[port_not_listening]='%s/%s لا يستمع'
MSG_ar[port_listening_loopback]='%s/%s يستمع على loopback'
MSG_ar[port_not_listening_loopback]='%s/%s لا يستمع على loopback'
MSG_ar[mux_listening]='مُجمّع 53/udp على %s'
MSG_ar[mux_not_listening]='مُجمّع 53/udp لا يستمع على %s'
MSG_ar[hopping_redirect]='إعادة توجيه تنقل Hysteria2 20000-30000 -> 443'
MSG_ar[ufw_ports_setting]='تم تطبيق إعداد منافذ UFW (TCP + UDP)'
MSG_ar[hysteria_binary_ok]='ملف Hysteria2 %s الثنائي، تجزئة مثبّتة'
MSG_ar[hysteria_binary_missing]='ملف Hysteria2 الثنائي مفقود أو ليس المثبّت %s'
MSG_ar[binary_label]='ملف %s الثنائي'
MSG_ar[binary_missing]='ملف %s الثنائي مفقود'
MSG_ar[speedtest_binary_ok]='ملف Ookla Speedtest %s الثنائي، تجزئة مثبّتة'
MSG_ar[speedtest_not_installed]='Ookla Speedtest غير مثبّت (راجع التحذير أعلاه)؛ سيعيد أول اختبار سرعة التنزيل'
MSG_ar[dnstt_not_setup]='DNSTT غير معدّ بعد (menu dnstt setup)'
MSG_ar[web_panel_installed]='ثُبّت web_panel.py'
MSG_ar[web_panel_missing]='web_panel.py مفقود'
MSG_ar[web_panel_disabled_check]='لوحة الويب عطّلها المشغّل (menu web-panel start)'
MSG_ar[verification_failed]='فشل التحقق أعلاه؛ التثبيت غير كامل. راجع: systemctl --failed، و%s'
MSG_ar[panel_url]='لوحة الويب: https://%s:%s'
MSG_ar[panel_code]='رمز الإعداد لمرة واحدة: %s'
MSG_ar[panel_open_url]='افتح الرابط وأنشئ حساب المسؤول بذلك الرمز.'
MSG_ar[panel_lost_code]='(فقدته؟ menu -> 14 Web Panel -> Status يُظهره حتى يُستخدم.)'
MSG_ar[panel_summary_configured]='https://%s:%s  (menu web-panel status)'
MSG_ar[panel_summary_disabled]='معطّلة؛ شغّلها: menu web-panel start'
MSG_ar[panel_summary_awaiting]='https://%s:%s  بانتظار إعداد الزيارة الأولى؛
               رمز لمرة واحدة في القائمة 14 (بلا كلمة مرور افتراضية)'
MSG_ar[install_complete]='اكتمل التثبيت وتُحقق منه'
MSG_ar[dnstt_summary_configured]='مهيّأ؛ التفاصيل والمفتاح العام: menu dnstt status'
MSG_ar[dnstt_summary_off]='متوقف؛ الملف الثنائي مثبّت وHysteria2 على UDP 53
               يعمل بالفعل بدونه. لإضافته، أنشئ
                 A   tns.%s  ->  %s
                 NS  t.%s    ->  tns.%s
               ثم شغّل: menu dnstt setup'
MSG_ar[summary_domain]='النطاق:        %s  (%s)'
MSG_ar[summary_xray_ws_tls]='Xray WS TLS:   443, 8443, 2096, 2087   /vmess /vless /trojan /ss'
MSG_ar[summary_xray_ws_plain]='Xray WS عادي: 80, 8080, 8880          المسارات نفسها'
MSG_ar[summary_xray_grpc]='Xray gRPC:     443 TLS, 80 plain (no TLS), 2053 TLS
               vmess-grpc vless-grpc trojan-grpc'
MSG_ar[summary_shadowsocks]='Shadowsocks:   8388 TCP/UDP مباشر، و/ss أعلاه'
MSG_ar[summary_ssh_payload]='SSH payload:   أي payload على كل منفذ HAProxy -- أي طريقة أو مسار أو
               Host/SNI أو ترويسات أو عدد كتل متتالية يحصل على 101
               واحد وDropbear SSH. فقط /vmess /vless /trojan /ss /ssh-ws
               /ovpn-ws وACME ومسار التنزيل محجوزة.
               على 80/443، السطر الأول PRI * HTTP/2.0 تمامًا يذهب إلى gRPC لا SSH.'
MSG_ar[summary_ssh_ws]='SSH-WS:        /ssh-ws على كل منفذ HAProxy (تأطير WebSocket حقيقي)'
MSG_ar[summary_ovpn_ws]='OpenVPN-WS:    /ovpn-ws على كل منفذ HAProxy'
MSG_ar[summary_openssh]='OpenSSH:       22, 2222, 2223'
MSG_ar[summary_dropbear]='Dropbear:      109, 143'
MSG_ar[summary_ssh_ssl]='SSH-SSL:       445, 777 (stunnel إلى Dropbear)'
MSG_ar[summary_socks5]='SOCKS5:        1080 TCP+UDP, SOCKS4 1081, HTTP 3128، حسابات النفق فقط'
MSG_ar[summary_openvpn]='OpenVPN:       TCP/UDP 1194'
MSG_ar[summary_udpgw]='بوابة UDP:   127.0.0.1:7100, 7200, 7300 (عبر نفق SSH)'
MSG_ar[summary_hysteria]='Hysteria2:     UDP 443 مباشر، تنقل منافذ UDP 20000-30000، و
               UDP 53 عبر المُجمّع -- كلها معًا. يُقبل أي SNI؛
               أبقِ Allow Insecure على ON في العميل.
               لا حساب مزروع: menu add-hysteria NAME DAYS'
MSG_ar[summary_dnstt]='DNSTT:         %s'
MSG_ar[summary_slowdns]='SlowDNS:       تقاعد iodine؛ UDP 53 هو المُجمّع أعلاه'
MSG_ar[summary_web_panel]='لوحة الويب:     %s'
MSG_ar[summary_telegram]='بوت Telegram:  متوقف حتى يُضبط رمز في القائمة'
MSG_ar[summary_auto_reboot]='إعادة التشغيل التلقائية:   %s'
MSG_ar[summary_downloads]='التنزيلات:     https://%s/clients-%s/client-tcp.ovpn
               https://%s/clients-%s/client-udp.ovpn
               (الرمز في %s/download-token؛ عامل
               الروابط أعلاه كأسرار، هي في %s)'
MSG_ar[summary_manage]='الإدارة:        menu'
MSG_ar[summary_log]='السجل:           %s'
MSG_ar[summary_seeded]='حسابات مسؤول Xray المزروعة (احذفها أو استبدلها):'
MSG_tr[warning_prefix]='uyarı'
MSG_tr[error_prefix]='hata'
MSG_tr[install_failed]='KURULUM BAŞARISIZ, satır %s: %s'
MSG_tr[install_failed_log]='Bu noktadan sonra hiçbir şey çalışmadı. Tam günlük: %s'
MSG_tr[step_of]='%s/%s adım — %s'
MSG_tr[checking_server]='Sunucu ve alan adı kontrol ediliyor'
MSG_tr[dropbear_reapply_failed]='Seçilen Dropbear sürümü yeniden uygulanamadı; önceki Dropbear korundu'
MSG_tr[unknown_argument]='bilinmeyen bağımsız değişken: %s'
MSG_tr[run_as_root]='root olarak çalıştırın'
MSG_tr[language_label]='Dil: %s'
MSG_tr[unsupported_os]='desteklenmeyen işletim sistemi: %s. Bu yalnızca Ubuntu 20.04, 22.04, 24.04 ve 26.04 ve Debian 10, 11, 12 ve 13 destekler; yarı kurulum yapmak yerine temiz şekilde reddediliyor.'
MSG_tr[eol_os]='%s kullanım ömrünün sonunda veya yakınında: artık düzenli güvenlik güncellemesi almıyor. Kurulum çalışır, ancak daha yeni bir işletim sistemi tünel sunucusu için daha güvenlidir.'
MSG_tr[archived_sources]='%s arşivlendi: %s artık archive.debian.org adresini gösteriyor (orijinal %s olarak saklandı)'
MSG_tr[archived_sources_added]='%s arşivlendi: eksik archive.debian.org paketleri %s dosyasına eklendi (sağlayıcı aynası korundu; önceki dosya %s olarak saklandı)'
MSG_tr[dropbear_no_ed25519]='bu Dropbear ed25519 ana bilgisayar anahtarları için çok eski; yalnızca rsa/ecdsa'
MSG_tr[dropbear_key_failed]='Dropbear %s ana bilgisayar anahtarı oluşturulamadı'
MSG_tr[certbot_rsa]='bu certbot ECDSA sertifikaları için çok eski; onun yerine RSA veriliyor (aynı TLS, biraz daha büyük el sıkışma)'
MSG_tr[ubuntu_confirmed]='%s doğrulandı (sürüm %s)'
MSG_tr[unsupported_arch]='desteklenmeyen mimari: %s. Bu yalnızca x86_64 destekler (sabitlenen Hysteria2 ikilisi amd64'\''tür); hiçbir şey değiştirilmedi.'
MSG_tr[domain_prompt]='Bu sunucuya yönlendirilen alan adı (A kaydı bu VPS olmalı):'
MSG_tr[no_domain_entered]='alan adı girilmedi'
MSG_tr[domain_invalid_retry]='Bu bir alan adına benzemiyor: %s
Yeniden deneyin, örneğin vpn.example.com'
MSG_tr[no_domain_no_tty]='alan adı verilmedi ve sorulacak terminal yok; etkileşimli olarak yeniden çalıştırın veya --domain NAME geçin'
MSG_tr[domain_invalid]='Bu bir alan adına benzemiyor: %s'
MSG_tr[domain_label]='Alan adı: %s'
MSG_tr[installing_packages]='Dağıtım paketleri kuruluyor'
MSG_tr[sysstat_warn]='sysstat hizmeti başlamadı; sar geçmişi isteğe bağlıdır, devam ediliyor'
MSG_tr[no_ipv4]='sunucu IPv4'\''ü algılanamadı'
MSG_tr[no_iface]='varsayılan ağ arayüzü algılanamadı'
MSG_tr[server_ipv4]='Sunucu IPv4: %s, %s üzerinde'
MSG_tr[dns_passed]='DNS kontrolü geçti: %s -> %s'
MSG_tr[none_word]='yok'
MSG_tr[dns_wrong_no_tty]='%s için DNS A kaydı '\''%s'\'', %s değil. DNS'\''i düzeltip yayılmasını bekleyin veya daha iyi biliyorsanız --skip-dns-check ile yeniden çalıştırın. DNS doğru olana kadar TLS düzenleme başarısız olacak.'
MSG_tr[dns_wrong]='%s için DNS A kaydı %s, bu sunucu değil (%s).'
MSG_tr[dns_choice_prompt]='A kaydını düzeltin, sonra seçin: [r] yeniden dene  [d] farklı alan adı  [s] DNS kontrolünü atla  [q] çık:'
MSG_tr[install_cancelled]='kurulum iptal edildi'
MSG_tr[dns_skipped]='DNS kontrolü operatörün isteğiyle atlandı; DNS yanlışsa TLS başarısız olacak'
MSG_tr[dns_cancelled]='kurulum iptal edildi; DNS'\''i düzeltip ./install.sh yeniden çalıştırın'
MSG_tr[dns_enter_choice]='Lütfen r, d, s veya q girin.'
MSG_tr[configuring_ufw]='UFW portları yapılandırılıyor (TCP + UDP; varsayılan olarak tümü açık)'
MSG_tr[component_empty]='%s boş indirildi'
MSG_tr[component_hash]='%s özet uyuşmazlığı (alınan %s). Bileşeni düzenlediyseniz aynı commit'\''te install.sh içindeki sha256'\''sını güncelleyin.'
MSG_tr[download_install_failed]='%s kurulamadı ve zaten kurulu olan hiçbir şey değiştirilmedi. Hata yukarıda; kurulumu yeniden çalıştırın.'
MSG_tr[fetching_components]='Bileşenler alınıyor ve doğrulanıyor'
MSG_tr[download_token_unusable]='%s/download-token içindeki indirme belirteci kullanılamıyor'
MSG_tr[adding_swap]='1G takas dosyası ekleniyor'
MSG_tr[applying_sysctl]='sysctl ayarları uygulanıyor'
MSG_tr[no_bbr]='çekirdek BBR sunmuyor; varsayılan tıkanıklık kontrolü bırakılıyor'
MSG_tr[systemd_jobs_queued]='systemd işleri 30s sonra hâlâ sırada; dikkatli devam ediliyor'
MSG_tr[ssh_socket_keeping]='SSH soketle etkinleştiriliyor; 22/2222/2223 için ssh.socket korunuyor'
MSG_tr[ssh_socket_failed]='ssh.socket yeniden başlamadı; geçerli oturumunuza dokunulmadı, bakın: journalctl -u ssh.socket'
MSG_tr[ssh_start_failed]='SSH başlatılamadı; bakın: journalctl -u ssh'
MSG_tr[ssh_not_answering]='SSH yeniden başlatma sonrası 22/2222/2223 üzerinde yanıt vermiyor; geçerli oturumunuza dokunulmadı, bakın: journalctl -u ssh -u ssh.socket'
MSG_tr[ssh_answering]='SSH 22/2222/2223 üzerinde yanıt veriyor'
MSG_tr[configuring_dropbear]='Dropbear 109/143 üzerinde yapılandırılıyor'
MSG_tr[installing_xray]='Xray kuruluyor'
MSG_tr[xray_installer_empty]='Xray yükleyicisi boş indirildi'
MSG_tr[xray_binary_missing]='Resmi kurulum sonrası Xray ikilisi eksik'
MSG_tr[existing_state]='Mevcut durum bulundu; hesaplar korunuyor, alan adı güncelleniyor'
MSG_tr[xray_died]='xray başlangıçta çöktü; bakın: journalctl -u xray'
MSG_tr[starting_nginx_haproxy]='ACME için nginx arka ucu ve HAProxy HTTP ön ucu başlatılıyor'
MSG_tr[requesting_tls]='%s için TLS sertifikası isteniyor'
MSG_tr[certbot_rate_limit]='%s için Let'\''s Encrypt hız sınırı.'
MSG_tr[certbot_rate_limit_retry]='%s için Let'\''s Encrypt hız sınırı; %s sonrasında yeniden deneyin.'
MSG_tr[certbot_rate_limit_body]='Bu bozuk bir kurulum değildir: Let'\''s Encrypt bu alan adı için henüz
başka bir sertifika düzenlemeyecek (yukarıdaki mesajı hangi sınır olduğunu söyler;
aynı alan adıyla bir VPS'\''yi tekrar tekrar yeniden oluşturmak olağan nedendir).
Kurulum TLS hizmetlerinden önce durdu, bu nedenle menü kurulum bitene kadar
onları kırmızı veya kehribar gösterecek. Yeniden deneme zamanından sonra aynı
kurulum komutunu yeniden çalıştırın -- paketler, hesaplar ve durum korunur, bu
nedenle kaldığı yerden devam eder -- veya bu sunucuya yönlendirilen farklı bir alt alan adı kullanın.
Ondan önce yeniden denemek yardımcı olmayacak.'
MSG_tr[certbot_failed]='certbot %s için başarısız; mesajı yukarıdadır.
Alan adının A kaydının bu sunucu olduğunu ve 80 portuna internetten
ulaşılabildiğini kontrol edin, sonra aynı kurulum komutunu yeniden çalıştırın: paketler, hesaplar ve
durum korunur. TLS aşamasından sonra henüz hiçbir şey çalışmadı, bu nedenle menü kurulum bitene kadar
bu hizmetleri kırmızı veya kehribar gösterecek.'
MSG_tr[certbot_missing]='certbot bitti ancak sertifika veya anahtarı eksik/boş; burada duruluyor'
MSG_tr[tls_file_missing]='tls-refresh sonrası %s eksik/boş'
MSG_tr[switching_tls]='HAProxy ve nginx tam TLS yapılandırmasına geçiriliyor'
MSG_tr[configuring_stunnel]='stunnel SSH-SSL 445/777 üzerinde yapılandırılıyor'
MSG_tr[installing_udpgw]='UDP ağ geçidi 127.0.0.1:7100/7200/7300 üzerinde kuruluyor'
MSG_tr[setting_openvpn]='Yerel PKI ile OpenVPN TCP/UDP 1194 kuruluyor'
MSG_tr[openvpn_file_missing]='OpenVPN dosyası %s eksik/boş'
MSG_tr[openvpn_pam_missing]='OpenVPN PAM eklentisi dağıtım paketinde bulunamadı'
MSG_tr[openvpn_download_missing]='OpenVPN indirmesi %s eksik/boş'
MSG_tr[configuring_socks5]='Kimliği doğrulanmış SOCKS5 1080 üzerinde yapılandırılıyor'
MSG_tr[installing_hysteria]='Hysteria2 %s, UDP 53 çoklayıcısı ve DNSTT kuruluyor'
MSG_tr[hysteria_present]='Hysteria2 %s zaten var ve özeti doğrulandı; yeniden indirilmiyor'
MSG_tr[hysteria_download_failed]='Hysteria2 indirmesi başarısız: %s'
MSG_tr[hysteria_hash]='Hysteria2 %s, sabitlenen sha256'\''ya karşı özet uyuşmazlığı; ikili reddediliyor'
MSG_tr[dnstt_built]='DNSTT %s zaten oluşturuldu; yeniden oluşturulmuyor'
MSG_tr[dnstt_building]='DNSTT %s sabitlenen commit'\''inden oluşturuluyor (Go modülleri için ağ gerekir)'
MSG_tr[go_missing]='Go araç zinciri kuruldu ancak %s eksik'
MSG_tr[dnstt_commit_mismatch]='DNSTT etiketi %s, commit %s, sabitlenen %s değil; oluşturulması reddediliyor'
MSG_tr[dnstt_no_dir]='DNSTT kaynağında %s dizini yok; upstream düzeni değişti'
MSG_tr[dnstt_build_no_binary]='DNSTT oluşturması %s üretmedi'
MSG_tr[installing_speedtest]='Resmi Ookla Speedtest CLI %s kuruluyor'
MSG_tr[speedtest_present]='Ookla Speedtest %s zaten var ve özeti doğrulandı; yeniden indirilmiyor'
MSG_tr[speedtest_download_failed]='Ookla Speedtest indirmesi başarısız: %s -- kurulum onsuz devam eder ve ilk hız testi indirmeyi yeniden dener'
MSG_tr[speedtest_tarball_hash]='Ookla Speedtest tarball'\''ı, sabitlenen sha256'\''ya karşı özet uyuşmazlığı; reddediliyor. Kurulum onsuz devam eder ve ilk hız testi yeniden dener'
MSG_tr[speedtest_unpack_failed]='doğrulanan Ookla Speedtest tarball'\''ı açılamadı; kurulum onsuz devam eder ve ilk hız testi yeniden dener'
MSG_tr[speedtest_binary_hash]='Ookla tarball'\''ı içindeki speedtest ikilisi sabitlenen sha256'\''sı ile eşleşmiyor; reddediliyor. Kurulum onsuz devam eder'
MSG_tr[speedtest_installed]='Ookla Speedtest %s kuruldu, sabitlenen özet doğrulandı'
MSG_tr[speedtest_install_failed]='Ookla Speedtest indirildi ve doğrulandı, ancak %s/speedtest konumuna kurulamadı; kurulum onsuz devam eder'
MSG_tr[speedtest_removed_unverified]='doğrulanmamış %s/speedtest kaldırıldı, bu nedenle ilk hız testi sabitleneni indirir'
MSG_tr[hysteria_yaml_missing]='render-hysteria sonrası hysteria.yaml eksik/boş'
MSG_tr[mux_ipv4_failed]='UDP 53 çoklayıcısı için arayüz IPv4'\''ü algılanamadı'
MSG_tr[udp53_config_unreadable]='%s okunamıyor (%s); üzerine yazılması ve içerebileceği DNSTT bölgesinin kaybedilmesi reddediliyor'
MSG_tr[udp53_zone_not_text]='%s metin olmayan bir bölgeye sahip; reddediliyor'
MSG_tr[udp53_mux_status]='UDP 53 çoklayıcısı %s:53 üzerinde, DNSTT bölgesi %s'
MSG_tr[udp53_zone_none]='(henüz yok)'
MSG_tr[iodine_disabled]='iodine SlowDNS UDP 53'\''ü tutuyordu; Hysteria2/DNSTT çoklayıcısı artık porta sahip olduğu için devre dışı bırakılıyor (kullanın: menu dnstt setup). %s/slowdns.env korunur.'
MSG_tr[installing_timers]='Zamanlayıcılar ve hizmet birimleri kuruluyor'
MSG_tr[service_died]='%s başlangıçta çöktü; bakın: journalctl -u %s'
MSG_tr[verifying]='Yapılandırmalar, hizmetler ve portlar doğrulanıyor'
MSG_tr[config_label]='%s yapılandırması'
MSG_tr[xray_config_missing]='xray yapılandırması eksik'
MSG_tr[tls_label]='TLS %s'
MSG_tr[tls_missing_label]='TLS %s eksik/boş'
MSG_tr[openvpn_download_label]='OpenVPN indirmesi %s'
MSG_tr[port_listening]='%s/%s dinliyor'
MSG_tr[port_not_listening]='%s/%s dinlemiyor'
MSG_tr[port_listening_loopback]='%s/%s loopback üzerinde dinliyor'
MSG_tr[port_not_listening_loopback]='%s/%s loopback üzerinde dinlemiyor'
MSG_tr[mux_listening]='53/udp çoklayıcısı %s üzerinde'
MSG_tr[mux_not_listening]='53/udp çoklayıcısı %s üzerinde dinlemiyor'
MSG_tr[hopping_redirect]='Hysteria2 atlama yönlendirmesi 20000-30000 -> 443'
MSG_tr[ufw_ports_setting]='UFW port ayarı uygulandı (TCP + UDP)'
MSG_tr[hysteria_binary_ok]='Hysteria2 %s ikilisi, sabitlenen özet'
MSG_tr[hysteria_binary_missing]='Hysteria2 ikilisi eksik veya sabitlenen %s değil'
MSG_tr[binary_label]='%s ikilisi'
MSG_tr[binary_missing]='%s ikilisi eksik'
MSG_tr[speedtest_binary_ok]='Ookla Speedtest %s ikilisi, sabitlenen özet'
MSG_tr[speedtest_not_installed]='Ookla Speedtest kurulu değil (yukarıdaki uyarıya bakın); ilk hız testi indirmeyi yeniden dener'
MSG_tr[dnstt_not_setup]='DNSTT henüz kurulmadı (menu dnstt setup)'
MSG_tr[web_panel_installed]='web_panel.py kuruldu'
MSG_tr[web_panel_missing]='web_panel.py eksik'
MSG_tr[web_panel_disabled_check]='web paneli operatör tarafından devre dışı bırakıldı (menu web-panel start)'
MSG_tr[verification_failed]='doğrulama yukarıda başarısız; kurulum TAMAM DEĞİL. Bakın: systemctl --failed ve %s'
MSG_tr[panel_url]='Web paneli: https://%s:%s'
MSG_tr[panel_code]='Tek kullanımlık kurulum kodu: %s'
MSG_tr[panel_open_url]='URL'\''yi açıp bu kodla yönetici hesabınızı oluşturun.'
MSG_tr[panel_lost_code]='(Kaybettiniz mi? menu -> 14 Web Paneli -> Durum, kullanılana kadar onu gösterir.)'
MSG_tr[panel_summary_configured]='https://%s:%s  (menu web-panel status)'
MSG_tr[panel_summary_disabled]='devre dışı; açın: menu web-panel start'
MSG_tr[panel_summary_awaiting]='https://%s:%s  ilk ziyaret kurulumu bekleniyor;
               tek kullanımlık kod menü 14'\''te (varsayılan parola yok)'
MSG_tr[install_complete]='Kurulum tamamlandı ve doğrulandı'
MSG_tr[dnstt_summary_configured]='yapılandırıldı; ayrıntılar ve genel anahtar: menu dnstt status'
MSG_tr[dnstt_summary_off]='kapalı; ikili kurulu ve UDP 53 üzerindeki Hysteria2
               onsuz zaten çalışıyor. Eklemek için şunları oluşturun
                 A   tns.%s  ->  %s
                 NS  t.%s    ->  tns.%s
               sonra çalıştırın: menu dnstt setup'
MSG_tr[summary_domain]='Alan adı:        %s  (%s)'
MSG_tr[summary_xray_ws_tls]='Xray WS TLS:   443, 8443, 2096, 2087   /vmess /vless /trojan /ss'
MSG_tr[summary_xray_ws_plain]='Xray WS düz: 80, 8080, 8880          aynı yollar'
MSG_tr[summary_xray_grpc]='Xray gRPC:     443 TLS, 80 plain (no TLS), 2053 TLS
               vmess-grpc vless-grpc trojan-grpc'
MSG_tr[summary_shadowsocks]='Shadowsocks:   8388 TCP/UDP doğrudan ve yukarıda /ss'
MSG_tr[summary_ssh_payload]='SSH payload:   Her HAProxy portunda HERHANGİ bir payload -- herhangi bir yöntem, yol,
               Host/SNI, başlıklar veya ardışık blok sayısı bir
               101 ve Dropbear SSH alır. Yalnızca /vmess /vless /trojan /ss /ssh-ws
               /ovpn-ws, ACME ve indirme yolu ayrılmıştır.
               80/443 üzerinde tam olarak PRI * HTTP/2.0 olan ilk satır SSH değil gRPC olur.'
MSG_tr[summary_ssh_ws]='SSH-WS:        her HAProxy portunda /ssh-ws (gerçek WebSocket çerçevelemesi)'
MSG_tr[summary_ovpn_ws]='OpenVPN-WS:    her HAProxy portunda /ovpn-ws'
MSG_tr[summary_openssh]='OpenSSH:       22, 2222, 2223'
MSG_tr[summary_dropbear]='Dropbear:      109, 143'
MSG_tr[summary_ssh_ssl]='SSH-SSL:       445, 777 (Dropbear'\''a stunnel)'
MSG_tr[summary_socks5]='SOCKS5:        1080 TCP+UDP, SOCKS4 1081, HTTP 3128, yalnızca tünel hesapları'
MSG_tr[summary_openvpn]='OpenVPN:       TCP/UDP 1194'
MSG_tr[summary_udpgw]='UDP ağ geçidi:   127.0.0.1:7100, 7200, 7300 (SSH tüneli üzerinden)'
MSG_tr[summary_hysteria]='Hysteria2:     UDP 443 doğrudan, UDP 20000-30000 port atlama ve
               çoklayıcı üzerinden UDP 53 -- hepsi aynı anda. Her SNI
               kabul edilir; istemcide Allow Insecure seçeneğini AÇIK bırakın.
               Hesap oluşturulmadı: menu add-hysteria NAME DAYS'
MSG_tr[summary_dnstt]='DNSTT:         %s'
MSG_tr[summary_slowdns]='SlowDNS:       iodine emekli edildi; UDP 53 yukarıdaki çoklayıcıdır'
MSG_tr[summary_web_panel]='Web paneli:     %s'
MSG_tr[summary_telegram]='Telegram botu:  menüde belirteç ayarlanana kadar kapalı'
MSG_tr[summary_auto_reboot]='Otomatik yeniden başlatma:   %s'
MSG_tr[summary_downloads]='İndirmeler:     https://%s/clients-%s/client-tcp.ovpn
               https://%s/clients-%s/client-udp.ovpn
               (belirteç %s/download-token içinde korunur; yukarıdaki
               URL'\''lere sır gibi davranın, %s içindedirler)'
MSG_tr[summary_manage]='Yönet:        menu'
MSG_tr[summary_log]='Günlük:           %s'
MSG_tr[summary_seeded]='Oluşturulan Xray yönetici hesapları (onları silin veya değiştirin):'
MSG_ur[warning_prefix]='انتباہ'
MSG_ur[error_prefix]='خرابی'
MSG_ur[install_failed]='انسٹال ناکام، سطر %s پر: %s'
MSG_ur[install_failed_log]='اس نقطے کے بعد کچھ نہیں چلا۔ پورا لاگ: %s'
MSG_ur[step_of]='مرحلہ %s از %s — %s'
MSG_ur[checking_server]='سرور اور ڈومین کی جانچ'
MSG_ur[dropbear_reapply_failed]='منتخب Dropbear ورژن دوبارہ لاگو نہیں ہو سکا؛ پچھلا Dropbear برقرار رکھا گیا'
MSG_ur[unknown_argument]='نامعلوم argument: %s'
MSG_ur[run_as_root]='root کے طور پر چلائیں'
MSG_ur[language_label]='زبان: %s'
MSG_ur[unsupported_os]='غیر معاون OS: %s۔ یہ صرف Ubuntu 20.04، 22.04، 24.04 اور 26.04 اور Debian 10، 11، 12 اور 13 کی حمایت کرتا ہے؛ آدھا انسٹال کرنے کے بجائے صاف انکار کیا جا رہا ہے۔'
MSG_ur[eol_os]='%s اپنی عمر کے اختتام پر یا اس کے قریب ہے: اسے اب باقاعدہ سیکیورٹی اپڈیٹس نہیں ملتیں۔ انسٹال کام کرتا ہے، لیکن نیا OS ٹنل سرور کے لیے زیادہ محفوظ ہے۔'
MSG_ur[archived_sources]='%s آرکائیو ہو چکا ہے: %s اب archive.debian.org کی طرف اشارہ کرتا ہے (اصل %s کے طور پر محفوظ ہے)'
MSG_ur[archived_sources_added]='%s آرکائیو ہو چکا ہے: archive.debian.org کے غائب سوئٹس %s میں شامل کر دیے گئے (فراہم کنندہ کا مرر برقرار؛ پچھلی فائل %s کے طور پر محفوظ)'
MSG_ur[dropbear_no_ed25519]='یہ Dropbear ed25519 ہوسٹ کیز کے لیے بہت پرانا ہے؛ صرف rsa/ecdsa'
MSG_ur[dropbear_key_failed]='Dropbear %s ہوسٹ کی نہیں بن سکی'
MSG_ur[certbot_rsa]='یہ certbot ECDSA سرٹیفکیٹس کے لیے بہت پرانا ہے؛ اس کے بجائے RSA جاری کیا جا رہا ہے (وہی TLS، تھوڑا بڑا ہینڈ شیک)'
MSG_ur[ubuntu_confirmed]='%s کی تصدیق ہو گئی (ورژن %s)'
MSG_ur[unsupported_arch]='غیر معاون architecture: %s۔ یہ صرف x86_64 کی حمایت کرتا ہے (pinned Hysteria2 binary amd64 ہے)؛ کچھ نہیں بدلا گیا۔'
MSG_ur[domain_prompt]='اس سرور کی طرف اشارہ کرتا ڈومین (اس کا A ریکارڈ یہ VPS ہونا چاہیے):'
MSG_ur[no_domain_entered]='کوئی ڈومین نہیں ڈالا گیا'
MSG_ur[domain_invalid_retry]='یہ ڈومین نہیں لگتا: %s
دوبارہ کوشش کریں، مثال کے طور پر vpn.example.com'
MSG_ur[no_domain_no_tty]='کوئی ڈومین نہیں دیا گیا اور پوچھنے کو terminal نہیں؛ انٹرایکٹو دوبارہ چلائیں یا --domain NAME دیں'
MSG_ur[domain_invalid]='یہ ڈومین نہیں لگتا: %s'
MSG_ur[domain_label]='ڈومین: %s'
MSG_ur[installing_packages]='distro packages انسٹال ہو رہے ہیں'
MSG_ur[sysstat_warn]='sysstat سروس شروع نہ ہوئی؛ sar تاریخ اختیاری ہے، جاری رکھا جا رہا ہے'
MSG_ur[no_ipv4]='سرور IPv4 معلوم نہ ہو سکا'
MSG_ur[no_iface]='ڈیفالٹ نیٹ ورک interface معلوم نہ ہو سکا'
MSG_ur[server_ipv4]='سرور IPv4: %s، %s پر'
MSG_ur[dns_passed]='DNS جانچ کامیاب: %s -> %s'
MSG_ur[none_word]='کوئی نہیں'
MSG_ur[dns_wrong_no_tty]='%s کا DNS A ریکارڈ '\''%s'\'' ہے، %s نہیں۔ DNS ٹھیک کر کے پھیلنے کا انتظار کریں، یا بہتر جانتے ہوں تو --skip-dns-check کے ساتھ دوبارہ چلائیں۔ DNS درست ہونے تک TLS اجراء ناکام رہے گا۔'
MSG_ur[dns_wrong]='%s کا DNS A ریکارڈ %s ہے، یہ سرور (%s) نہیں۔'
MSG_ur[dns_choice_prompt]='A ریکارڈ ٹھیک کریں، پھر چنیں: [r] دوبارہ کوشش  [d] دوسرا ڈومین  [s] DNS جانچ چھوڑیں  [q] باہر نکلیں:'
MSG_ur[install_cancelled]='انسٹالیشن منسوخ'
MSG_ur[dns_skipped]='آپریٹر کی درخواست پر DNS جانچ چھوڑی گئی؛ DNS غلط ہو تو TLS ناکام ہوگا'
MSG_ur[dns_cancelled]='انسٹالیشن منسوخ؛ DNS ٹھیک کر کے ./install.sh دوبارہ چلائیں'
MSG_ur[dns_enter_choice]='براہ کرم r، d، s یا q ڈالیں۔'
MSG_ur[configuring_ufw]='UFW پورٹس ترتیب دیے جا رہے ہیں (TCP + UDP؛ بطور ڈیفالٹ سب کھلے)'
MSG_ur[component_empty]='%s خالی ڈاؤن لوڈ ہوا'
MSG_ur[component_hash]='%s hash نہیں ملتا (ملا %s)۔ اگر آپ نے جز میں ترمیم کی ہے تو اسی commit میں install.sh میں اس کا sha256 اپ ڈیٹ کریں۔'
MSG_ur[download_install_failed]='%s انسٹال نہیں ہو سکا، اور پہلے سے انسٹال شدہ کسی چیز کو نہیں بدلا گیا۔ خرابی اوپر ہے؛ انسٹالر دوبارہ چلائیں۔'
MSG_ur[fetching_components]='اجزا لائے اور تصدیق کیے جا رہے ہیں'
MSG_ur[download_token_unusable]='%s/download-token میں ڈاؤن لوڈ ٹوکن قابل استعمال نہیں'
MSG_ur[adding_swap]='1G swapfile شامل کی جا رہی ہے'
MSG_ur[applying_sysctl]='sysctl ترتیبات لاگو ہو رہی ہیں'
MSG_ur[no_bbr]='kernel BBR پیش نہیں کرتا؛ ڈیفالٹ congestion control چھوڑا جا رہا ہے'
MSG_ur[systemd_jobs_queued]='30s کے بعد بھی systemd jobs قطار میں ہیں؛ احتیاط سے جاری رکھا جا رہا ہے'
MSG_ur[ssh_socket_keeping]='SSH socket-activated ہے؛ 22/2222/2223 کے لیے ssh.socket رکھا جا رہا ہے'
MSG_ur[ssh_socket_failed]='ssh.socket ری اسٹارٹ نہ ہوا؛ آپ کا موجودہ سیشن ویسا ہی ہے، دیکھیں: journalctl -u ssh.socket'
MSG_ur[ssh_start_failed]='SSH شروع نہ ہو سکا؛ دیکھیں: journalctl -u ssh'
MSG_ur[ssh_not_answering]='ری اسٹارٹ کے بعد SSH 22/2222/2223 پر جواب نہیں دے رہا؛ آپ کا موجودہ سیشن ویسا ہی ہے، دیکھیں: journalctl -u ssh -u ssh.socket'
MSG_ur[ssh_answering]='SSH 22/2222/2223 پر جواب دے رہا ہے'
MSG_ur[configuring_dropbear]='109/143 پر Dropbear ترتیب دیا جا رہا ہے'
MSG_ur[installing_xray]='Xray انسٹال ہو رہا ہے'
MSG_ur[xray_installer_empty]='Xray انسٹالر خالی ڈاؤن لوڈ ہوا'
MSG_ur[xray_binary_missing]='سرکاری انسٹال کے بعد Xray binary غائب ہے'
MSG_ur[existing_state]='موجودہ state ملی؛ اکاؤنٹ برقرار، ڈومین اپ ڈیٹ ہو رہا ہے'
MSG_ur[xray_died]='xray شروع ہوتے ہی بند ہو گیا؛ دیکھیں: journalctl -u xray'
MSG_ur[starting_nginx_haproxy]='ACME کے لیے nginx backend اور HAProxy HTTP front شروع ہو رہے ہیں'
MSG_ur[requesting_tls]='%s کے لیے TLS سرٹیفکیٹ مانگا جا رہا ہے'
MSG_ur[certbot_rate_limit]='%s کے لیے Let'\''s Encrypt rate limit۔'
MSG_ur[certbot_rate_limit_retry]='%s کے لیے Let'\''s Encrypt rate limit؛ %s کے بعد دوبارہ کوشش کریں۔'
MSG_ur[certbot_rate_limit_body]='یہ ٹوٹا ہوا انسٹال نہیں: Let'\''s Encrypt ابھی اس ڈومین کے لیے دوسرا
سرٹیفکیٹ جاری نہیں کرے گا (اوپر اس کا پیغام بتاتا ہے کون سی حد؛
ایک ہی ڈومین کے ساتھ بار بار VPS دوبارہ بنانا عام وجہ ہے)۔
انسٹال TLS سروسز سے پہلے رک گیا، اس لیے مینو انہیں ختم ہونے تک
سرخ یا عنبری دکھائے گا۔ دوبارہ کوشش کے وقت کے بعد وہی انسٹال کمانڈ دوبارہ چلائیں
-- packages، اکاؤنٹ اور state برقرار ہیں، اس لیے یہ وہیں سے شروع ہوگا جہاں
چھوٹا تھا -- یا اس سرور کی طرف اشارہ کرتا دوسرا subdomain استعمال کریں۔
اس سے پہلے دوبارہ کوشش سے فائدہ نہیں ہوگا۔'
MSG_ur[certbot_failed]='%s کے لیے certbot ناکام؛ اس کا پیغام اوپر ہے۔
چیک کریں کہ ڈومین کا A ریکارڈ یہ سرور ہے اور پورٹ 80 انٹرنیٹ سے قابل رسائی ہے،
پھر وہی انسٹال کمانڈ دوبارہ چلائیں: packages، اکاؤنٹ اور
state برقرار ہیں۔ TLS مرحلے کے بعد ابھی کچھ نہیں چلا، اس لیے مینو
انسٹال ختم ہونے تک وہ سروسز سرخ یا عنبری دکھائے گا۔'
MSG_ur[certbot_missing]='certbot ختم ہوا مگر سرٹیفکیٹ یا اس کی key غائب/خالی ہے؛ یہیں روکا جا رہا ہے'
MSG_ur[tls_file_missing]='tls-refresh کے بعد %s غائب/خالی ہے'
MSG_ur[switching_tls]='HAProxy اور nginx کو مکمل TLS ترتیب پر بدلا جا رہا ہے'
MSG_ur[configuring_stunnel]='445/777 پر stunnel SSH-SSL ترتیب دیا جا رہا ہے'
MSG_ur[installing_udpgw]='127.0.0.1:7100/7200/7300 پر UDP گیٹ وے انسٹال ہو رہا ہے'
MSG_ur[setting_openvpn]='مقامی PKI کے ساتھ OpenVPN TCP/UDP 1194 سیٹ اپ ہو رہا ہے'
MSG_ur[openvpn_file_missing]='OpenVPN فائل %s غائب/خالی ہے'
MSG_ur[openvpn_pam_missing]='distro package میں OpenVPN PAM plugin نہیں ملا'
MSG_ur[openvpn_download_missing]='OpenVPN ڈاؤن لوڈ %s غائب/خالی ہے'
MSG_ur[configuring_socks5]='1080 پر تصدیق شدہ SOCKS5 ترتیب دیا جا رہا ہے'
MSG_ur[installing_hysteria]='Hysteria2 %s، UDP 53 multiplexer اور DNSTT انسٹال ہو رہے ہیں'
MSG_ur[hysteria_present]='Hysteria2 %s پہلے سے موجود اور hash تصدیق شدہ ہے؛ دوبارہ ڈاؤن لوڈ نہیں ہو رہا'
MSG_ur[hysteria_download_failed]='Hysteria2 ڈاؤن لوڈ ناکام: %s'
MSG_ur[hysteria_hash]='Hysteria2 %s hash pinned sha256 سے نہیں ملتا؛ binary مسترد کی جا رہی ہے'
MSG_ur[dnstt_built]='DNSTT %s پہلے سے بنا ہوا ہے؛ دوبارہ نہیں بنایا جا رہا'
MSG_ur[dnstt_building]='DNSTT %s اس کے pinned commit سے بنایا جا رہا ہے (Go modules کے لیے نیٹ ورک چاہیے)'
MSG_ur[go_missing]='Go ٹول چین انسٹال ہوا مگر %s غائب ہے'
MSG_ur[dnstt_commit_mismatch]='DNSTT tag %s commit %s ہے، pinned %s نہیں؛ بنانے سے انکار'
MSG_ur[dnstt_no_dir]='DNSTT source میں %s ڈائریکٹری نہیں؛ upstream ترتیب بدل گئی ہے'
MSG_ur[dnstt_build_no_binary]='DNSTT build نے کوئی %s نہ بنایا'
MSG_ur[installing_speedtest]='سرکاری Ookla Speedtest CLI %s انسٹال ہو رہی ہے'
MSG_ur[speedtest_present]='Ookla Speedtest %s پہلے سے موجود اور hash تصدیق شدہ ہے؛ دوبارہ ڈاؤن لوڈ نہیں ہو رہا'
MSG_ur[speedtest_download_failed]='Ookla Speedtest ڈاؤن لوڈ ناکام: %s -- انسٹال اس کے بغیر جاری رہے گا، اور پہلا اسپیڈ ٹیسٹ ڈاؤن لوڈ دوبارہ آزمائے گا'
MSG_ur[speedtest_tarball_hash]='Ookla Speedtest tarball hash pinned sha256 سے نہیں ملتا؛ انکار۔ انسٹال اس کے بغیر جاری رہے گا، اور پہلا اسپیڈ ٹیسٹ دوبارہ کوشش کرے گا'
MSG_ur[speedtest_unpack_failed]='تصدیق شدہ Ookla Speedtest tarball نہ کھل سکا؛ انسٹال اس کے بغیر جاری رہے گا، اور پہلا اسپیڈ ٹیسٹ دوبارہ کوشش کرے گا'
MSG_ur[speedtest_binary_hash]='Ookla tarball کے اندر speedtest binary اپنے pinned sha256 سے نہیں ملتی؛ انکار۔ انسٹال اس کے بغیر جاری رہے گا'
MSG_ur[speedtest_installed]='Ookla Speedtest %s انسٹال ہو گیا، pinned hash تصدیق شدہ'
MSG_ur[speedtest_install_failed]='Ookla Speedtest ڈاؤن لوڈ اور تصدیق ہو گیا، مگر %s/speedtest پر انسٹال نہ ہو سکا؛ انسٹال اس کے بغیر جاری رہے گا'
MSG_ur[speedtest_removed_unverified]='غیر تصدیق شدہ %s/speedtest ہٹا دیا گیا، تاکہ پہلا اسپیڈ ٹیسٹ pinned والا ڈاؤن لوڈ کرے'
MSG_ur[hysteria_yaml_missing]='render-hysteria کے بعد hysteria.yaml غائب/خالی ہے'
MSG_ur[mux_ipv4_failed]='UDP 53 multiplexer کے لیے interface IPv4 معلوم نہ ہو سکا'
MSG_ur[udp53_config_unreadable]='%s پڑھا نہیں جا سکتا (%s)؛ اس پر لکھ کر اس میں موجود ممکنہ DNSTT zone کھونے سے انکار'
MSG_ur[udp53_zone_not_text]='%s میں zone ہے جو متن نہیں؛ انکار کیا جا رہا ہے'
MSG_ur[udp53_mux_status]='%s:53 پر UDP 53 multiplexer، DNSTT zone %s'
MSG_ur[udp53_zone_none]='(ابھی کوئی نہیں)'
MSG_ur[iodine_disabled]='iodine SlowDNS UDP 53 پر تھا؛ اسے غیر فعال کیا جا رہا ہے، کیونکہ Hysteria2/DNSTT multiplexer اب پورٹ کا مالک ہے (استعمال کریں: menu dnstt setup)۔ %s/slowdns.env برقرار ہے۔'
MSG_ur[installing_timers]='timers اور سروس units انسٹال ہو رہے ہیں'
MSG_ur[service_died]='%s شروع ہوتے ہی بند ہو گیا؛ دیکھیں: journalctl -u %s'
MSG_ur[verifying]='ترتیبات، سروسز اور پورٹس کی تصدیق ہو رہی ہے'
MSG_ur[config_label]='%s کنفگ'
MSG_ur[xray_config_missing]='xray کنفگ غائب ہے'
MSG_ur[tls_label]='TLS %s'
MSG_ur[tls_missing_label]='TLS %s غائب/خالی ہے'
MSG_ur[openvpn_download_label]='OpenVPN ڈاؤن لوڈ %s'
MSG_ur[port_listening]='%s/%s سن رہا ہے'
MSG_ur[port_not_listening]='%s/%s نہیں سن رہا'
MSG_ur[port_listening_loopback]='%s/%s loopback پر سن رہا ہے'
MSG_ur[port_not_listening_loopback]='%s/%s loopback پر نہیں سن رہا'
MSG_ur[mux_listening]='%s پر 53/udp multiplexer'
MSG_ur[mux_not_listening]='%s پر 53/udp multiplexer نہیں سن رہا'
MSG_ur[hopping_redirect]='Hysteria2 hopping redirect 20000-30000 -> 443'
MSG_ur[ufw_ports_setting]='UFW پورٹس کی ترتیب لاگو ہو گئی (TCP + UDP)'
MSG_ur[hysteria_binary_ok]='Hysteria2 %s binary، pinned hash'
MSG_ur[hysteria_binary_missing]='Hysteria2 binary غائب ہے یا pinned %s نہیں'
MSG_ur[binary_label]='%s binary'
MSG_ur[binary_missing]='%s binary غائب ہے'
MSG_ur[speedtest_binary_ok]='Ookla Speedtest %s binary، pinned hash'
MSG_ur[speedtest_not_installed]='Ookla Speedtest انسٹال نہیں (اوپر انتباہ دیکھیں)؛ پہلا اسپیڈ ٹیسٹ ڈاؤن لوڈ دوبارہ آزمائے گا'
MSG_ur[dnstt_not_setup]='DNSTT ابھی سیٹ اپ نہیں (menu dnstt setup)'
MSG_ur[web_panel_installed]='web_panel.py انسٹال ہو گیا'
MSG_ur[web_panel_missing]='web_panel.py غائب ہے'
MSG_ur[web_panel_disabled_check]='آپریٹر نے ویب پینل غیر فعال کیا (menu web-panel start)'
MSG_ur[verification_failed]='اوپر تصدیق ناکام ہوئی؛ انسٹال مکمل نہیں۔ دیکھیں: systemctl --failed، اور %s'
MSG_ur[panel_url]='ویب پینل: https://%s:%s'
MSG_ur[panel_code]='ایک بار کا سیٹ اپ کوڈ: %s'
MSG_ur[panel_open_url]='URL کھول کر اس کوڈ سے اپنا ایڈمن اکاؤنٹ بنائیں۔'
MSG_ur[panel_lost_code]='(کھو گیا؟ menu -> 14 ویب پینل -> حالت استعمال تک اسے دکھاتی ہے۔)'
MSG_ur[panel_summary_configured]='https://%s:%s  (menu web-panel status)'
MSG_ur[panel_summary_disabled]='غیر فعال؛ اسے آن کریں: menu web-panel start'
MSG_ur[panel_summary_awaiting]='https://%s:%s  پہلی وزٹ سیٹ اپ کا انتظار؛
               ایک بار کا کوڈ مینو 14 میں (کوئی ڈیفالٹ پاس ورڈ نہیں)'
MSG_ur[install_complete]='انسٹال مکمل اور تصدیق شدہ'
MSG_ur[dnstt_summary_configured]='ترتیب شدہ؛ تفصیلات اور public key: menu dnstt status'
MSG_ur[dnstt_summary_off]='بند؛ binary انسٹال ہے اور UDP 53 پر Hysteria2
               اس کے بغیر پہلے ہی چلتا ہے۔ اسے شامل کرنے کے لیے بنائیں
                 A   tns.%s  ->  %s
                 NS  t.%s    ->  tns.%s
               پھر چلائیں: menu dnstt setup'
MSG_ur[summary_domain]='ڈومین:        %s  (%s)'
MSG_ur[summary_xray_ws_tls]='Xray WS TLS:   443, 8443, 2096, 2087   /vmess /vless /trojan /ss'
MSG_ur[summary_xray_ws_plain]='Xray WS سادہ: 80, 8080, 8880          وہی paths'
MSG_ur[summary_xray_grpc]='Xray gRPC:     443 TLS, 80 plain (no TLS), 2053 TLS
               vmess-grpc vless-grpc trojan-grpc'
MSG_ur[summary_shadowsocks]='Shadowsocks:   8388 TCP/UDP براہ راست، اور اوپر /ss'
MSG_ur[summary_ssh_payload]='SSH payload:   ہر HAProxy پورٹ پر کوئی بھی payload -- کوئی بھی method، path،
               Host/SNI، headers یا pipelined blocks کی تعداد کو ایک
               101 اور Dropbear SSH ملتا ہے۔ صرف /vmess /vless /trojan /ss /ssh-ws
               /ovpn-ws، ACME اور ڈاؤن لوڈ path مخصوص ہیں۔
               80/443 پر بالکل PRI * HTTP/2.0 والی پہلی لائن SSH نہیں، gRPC کو جاتی ہے۔'
MSG_ur[summary_ssh_ws]='SSH-WS:        ہر HAProxy پورٹ پر /ssh-ws (اصل WebSocket framing)'
MSG_ur[summary_ovpn_ws]='OpenVPN-WS:    ہر HAProxy پورٹ پر /ovpn-ws'
MSG_ur[summary_openssh]='OpenSSH:       22, 2222, 2223'
MSG_ur[summary_dropbear]='Dropbear:      109, 143'
MSG_ur[summary_ssh_ssl]='SSH-SSL:       445, 777 (stunnel سے Dropbear)'
MSG_ur[summary_socks5]='SOCKS5:        1080 TCP+UDP, SOCKS4 1081, HTTP 3128، صرف tunnel اکاؤنٹ'
MSG_ur[summary_openvpn]='OpenVPN:       TCP/UDP 1194'
MSG_ur[summary_udpgw]='UDP گیٹ وے:   127.0.0.1:7100, 7200, 7300 (SSH ٹنل کے ذریعے)'
MSG_ur[summary_hysteria]='Hysteria2:     UDP 443 براہ راست، UDP 20000-30000 port hopping، اور
               multiplexer کے ذریعے UDP 53 -- سب ایک ساتھ۔ کوئی بھی SNI
               قبول ہے؛ کلائنٹ میں Allow Insecure ON رکھیں۔
               کوئی اکاؤنٹ seeded نہیں: menu add-hysteria NAME DAYS'
MSG_ur[summary_dnstt]='DNSTT:         %s'
MSG_ur[summary_slowdns]='SlowDNS:       iodine ریٹائر ہو گیا؛ UDP 53 اوپر والا multiplexer ہے'
MSG_ur[summary_web_panel]='ویب پینل:     %s'
MSG_ur[summary_telegram]='Telegram bot:  مینو میں ٹوکن مقرر ہونے تک بند'
MSG_ur[summary_auto_reboot]='خودکار ری بوٹ:   %s'
MSG_ur[summary_downloads]='ڈاؤن لوڈز:     https://%s/clients-%s/client-tcp.ovpn
               https://%s/clients-%s/client-udp.ovpn
               (ٹوکن %s/download-token میں ہے؛ اوپر والے
               URLs کو راز سمجھیں، وہ %s میں ہیں)'
MSG_ur[summary_manage]='انتظام:        menu'
MSG_ur[summary_log]='لاگ:           %s'
MSG_ur[summary_seeded]='Seeded Xray ایڈمن اکاؤنٹ (انہیں حذف کریں یا بدلیں):'
MSG_hi[warning_prefix]='चेतावनी'
MSG_hi[error_prefix]='त्रुटि'
MSG_hi[install_failed]='INSTALL विफल पंक्ति %s पर: %s'
MSG_hi[install_failed_log]='इस बिंदु के बाद कुछ नहीं चला। पूरा log: %s'
MSG_hi[step_of]='चरण %s / %s — %s'
MSG_hi[checking_server]='सर्वर और डोमेन की जाँच'
MSG_hi[dropbear_reapply_failed]='चुना गया Dropbear संस्करण फिर से लागू नहीं हो सका; पिछला Dropbear रखा गया'
MSG_hi[unknown_argument]='अज्ञात argument: %s'
MSG_hi[run_as_root]='root के रूप में चलाएँ'
MSG_hi[language_label]='भाषा: %s'
MSG_hi[unsupported_os]='असमर्थित OS: %s। यह केवल Ubuntu 20.04, 22.04, 24.04 और 26.04 और Debian 10, 11, 12 और 13 का समर्थन करता है; आधा इंस्टॉल करने के बजाय साफ़ इनकार किया जा रहा है।'
MSG_hi[eol_os]='%s अपने जीवन के अंत पर या उसके करीब है: इसे अब नियमित सुरक्षा अपडेट नहीं मिलते। इंस्टॉल काम करता है, लेकिन नया OS टनल सर्वर के लिए अधिक सुरक्षित है।'
MSG_hi[archived_sources]='%s संग्रहीत है: %s अब archive.debian.org की ओर इशारा करता है (मूल %s के रूप में रखा गया है)'
MSG_hi[archived_sources_added]='%s संग्रहीत है: archive.debian.org के छूटे हुए सूट %s में जोड़े गए (प्रदाता मिरर रखा गया; पिछली फ़ाइल %s के रूप में रखी गई)'
MSG_hi[dropbear_no_ed25519]='यह Dropbear ed25519 होस्ट कुंजियों के लिए बहुत पुराना है; केवल rsa/ecdsa'
MSG_hi[dropbear_key_failed]='Dropbear %s होस्ट कुंजी नहीं बन सकी'
MSG_hi[certbot_rsa]='यह certbot ECDSA प्रमाणपत्रों के लिए बहुत पुराना है; इसके बजाय RSA जारी किया जा रहा है (वही TLS, थोड़ा बड़ा हैंडशेक)'
MSG_hi[ubuntu_confirmed]='%s की पुष्टि हुई (संस्करण %s)'
MSG_hi[unsupported_arch]='असमर्थित architecture: %s। यह केवल x86_64 समर्थित करता है (pinned Hysteria2 binary amd64 है); कुछ नहीं बदला गया।'
MSG_hi[domain_prompt]='इस सर्वर की ओर इंगित डोमेन (इसका A रिकॉर्ड यह VPS होना चाहिए):'
MSG_hi[no_domain_entered]='कोई डोमेन दर्ज नहीं'
MSG_hi[domain_invalid_retry]='यह डोमेन जैसा नहीं लगता: %s
फिर प्रयास करें, उदाहरण के लिए vpn.example.com'
MSG_hi[no_domain_no_tty]='कोई डोमेन नहीं दिया और पूछने के लिए कोई terminal नहीं; interactively फिर चलाएँ या --domain NAME दें'
MSG_hi[domain_invalid]='यह डोमेन जैसा नहीं लगता: %s'
MSG_hi[domain_label]='डोमेन: %s'
MSG_hi[installing_packages]='Distro packages स्थापित किए जा रहे हैं'
MSG_hi[sysstat_warn]='sysstat सेवा शुरू नहीं हुई; sar इतिहास वैकल्पिक है, जारी रखा जा रहा है'
MSG_hi[no_ipv4]='सर्वर IPv4 पता नहीं चल सका'
MSG_hi[no_iface]='डिफ़ॉल्ट नेटवर्क interface पता नहीं चल सका'
MSG_hi[server_ipv4]='सर्वर IPv4: %s, %s पर'
MSG_hi[dns_passed]='DNS जाँच सफल: %s -> %s'
MSG_hi[none_word]='कोई नहीं'
MSG_hi[dns_wrong_no_tty]='%s का DNS A रिकॉर्ड '\''%s'\'' है, %s नहीं। DNS ठीक करें और फैलने की प्रतीक्षा करें, या यदि आप बेहतर जानते हैं तो --skip-dns-check के साथ फिर चलाएँ। DNS ठीक होने तक TLS जारी करना विफल होगा।'
MSG_hi[dns_wrong]='%s का DNS A रिकॉर्ड %s है, यह सर्वर (%s) नहीं।'
MSG_hi[dns_choice_prompt]='A रिकॉर्ड ठीक करें, फिर चुनें: [r] फिर प्रयास  [d] अलग डोमेन  [s] DNS जाँच छोड़ें  [q] छोड़ें:'
MSG_hi[install_cancelled]='स्थापना रद्द की गई'
MSG_hi[dns_skipped]='operator के अनुरोध पर DNS जाँच छोड़ी गई; DNS गलत होने पर TLS विफल होगा'
MSG_hi[dns_cancelled]='स्थापना रद्द की गई; DNS ठीक करें और ./install.sh फिर चलाएँ'
MSG_hi[dns_enter_choice]='कृपया r, d, s या q दर्ज करें।'
MSG_hi[configuring_ufw]='UFW पोर्ट कॉन्फ़िगर किए जा रहे हैं (TCP + UDP; डिफ़ॉल्ट रूप से सब खुले)'
MSG_hi[component_empty]='%s खाली download हुआ'
MSG_hi[component_hash]='%s hash मेल नहीं खाता (मिला %s)। यदि आपने component संपादित किया है, तो उसी commit में install.sh में इसका sha256 अपडेट करें।'
MSG_hi[download_install_failed]='%s स्थापित नहीं हो सका, और पहले से स्थापित कुछ भी नहीं बदला गया। त्रुटि ऊपर है; इंस्टॉलर फिर चलाएँ।'
MSG_hi[fetching_components]='Components लाए और सत्यापित किए जा रहे हैं'
MSG_hi[download_token_unusable]='%s/download-token में download token उपयोगी नहीं है'
MSG_hi[adding_swap]='1G swapfile जोड़ी जा रही है'
MSG_hi[applying_sysctl]='sysctl सेटिंग्स लागू की जा रही हैं'
MSG_hi[no_bbr]='kernel BBR नहीं देता; डिफ़ॉल्ट congestion control छोड़ा जा रहा है'
MSG_hi[systemd_jobs_queued]='30s के बाद भी systemd jobs कतार में हैं; सावधानी से जारी रखा जा रहा है'
MSG_hi[ssh_socket_keeping]='SSH socket-activated है; 22/2222/2223 के लिए ssh.socket रखा जा रहा है'
MSG_hi[ssh_socket_failed]='ssh.socket रीस्टार्ट नहीं हुआ; आपका मौजूदा सत्र अछूता है, देखें: journalctl -u ssh.socket'
MSG_hi[ssh_start_failed]='SSH शुरू नहीं कर सका; देखें: journalctl -u ssh'
MSG_hi[ssh_not_answering]='रीस्टार्ट के बाद SSH 22/2222/2223 पर जवाब नहीं दे रहा; आपका मौजूदा सत्र अछूता है, देखें: journalctl -u ssh -u ssh.socket'
MSG_hi[ssh_answering]='SSH 22/2222/2223 पर जवाब दे रहा है'
MSG_hi[configuring_dropbear]='109/143 पर Dropbear कॉन्फ़िगर किया जा रहा है'
MSG_hi[installing_xray]='Xray स्थापित किया जा रहा है'
MSG_hi[xray_installer_empty]='Xray installer खाली download हुआ'
MSG_hi[xray_binary_missing]='आधिकारिक स्थापना के बाद Xray binary गायब'
MSG_hi[existing_state]='मौजूदा state मिला; खाते रखे जा रहे हैं, डोमेन अपडेट किया जा रहा है'
MSG_hi[xray_died]='xray शुरू होने पर बंद हो गया; देखें: journalctl -u xray'
MSG_hi[starting_nginx_haproxy]='ACME के लिए nginx backend और HAProxy HTTP front शुरू किए जा रहे हैं'
MSG_hi[requesting_tls]='%s के लिए TLS प्रमाणपत्र माँगा जा रहा है'
MSG_hi[certbot_rate_limit]='%s के लिए Let'\''s Encrypt rate limit।'
MSG_hi[certbot_rate_limit_retry]='%s के लिए Let'\''s Encrypt rate limit; %s के बाद फिर प्रयास करें।'
MSG_hi[certbot_rate_limit_body]='यह टूटी स्थापना नहीं है: Let'\''s Encrypt अभी इस डोमेन के लिए
एक और प्रमाणपत्र जारी नहीं करेगा (ऊपर उसका संदेश बताता है कौन-सी सीमा;
एक ही डोमेन से बार-बार VPS rebuild करना सामान्य कारण है)।
स्थापना TLS सेवाओं से पहले रुकी, इसलिए समाप्त होने तक मेनू उन्हें
लाल या amber दिखाएगा। Retry समय के बाद वही install command फिर चलाएँ
-- packages, खाते और state रखे जाते हैं, इसलिए यह वहीं से आगे बढ़ता है जहाँ
छूटा था -- या इस सर्वर की ओर इंगित अलग subdomain उपयोग करें।
उससे पहले फिर प्रयास करने से मदद नहीं मिलेगी।'
MSG_hi[certbot_failed]='certbot %s के लिए विफल; उसका संदेश ऊपर है।
जाँचें कि डोमेन का A रिकॉर्ड यह सर्वर है और पोर्ट 80 internet से
पहुँच योग्य है, फिर वही install command फिर चलाएँ: packages, खाते और
state रखे जाते हैं। TLS चरण के बाद अभी कुछ नहीं चला है, इसलिए स्थापना
समाप्त होने तक मेनू उन सेवाओं को लाल या amber दिखाएगा।'
MSG_hi[certbot_missing]='certbot समाप्त हुआ लेकिन प्रमाणपत्र या उसकी कुंजी गायब/खाली है; यहाँ रोका जा रहा है'
MSG_hi[tls_file_missing]='tls-refresh के बाद %s गायब/खाली'
MSG_hi[switching_tls]='HAProxy और nginx को पूर्ण TLS कॉन्फ़िगरेशन पर बदला जा रहा है'
MSG_hi[configuring_stunnel]='445/777 पर stunnel SSH-SSL कॉन्फ़िगर किया जा रहा है'
MSG_hi[installing_udpgw]='127.0.0.1:7100/7200/7300 पर UDP gateway स्थापित किया जा रहा है'
MSG_hi[setting_openvpn]='स्थानीय PKI सहित OpenVPN TCP/UDP 1194 सेट अप किया जा रहा है'
MSG_hi[openvpn_file_missing]='OpenVPN फ़ाइल %s गायब/खाली'
MSG_hi[openvpn_pam_missing]='Distro package में OpenVPN PAM plugin नहीं मिला'
MSG_hi[openvpn_download_missing]='OpenVPN download %s गायब/खाली'
MSG_hi[configuring_socks5]='1080 पर प्रमाणीकृत SOCKS5 कॉन्फ़िगर किया जा रहा है'
MSG_hi[installing_hysteria]='Hysteria2 %s, UDP 53 multiplexer और DNSTT स्थापित किए जा रहे हैं'
MSG_hi[hysteria_present]='Hysteria2 %s पहले से मौजूद और hash-सत्यापित है; इसे फिर download नहीं किया जा रहा'
MSG_hi[hysteria_download_failed]='Hysteria2 download विफल: %s'
MSG_hi[hysteria_hash]='Hysteria2 %s hash pinned sha256 से मेल नहीं खाता; binary अस्वीकार किया जा रहा है'
MSG_hi[dnstt_built]='DNSTT %s पहले से बना है; इसे फिर नहीं बनाया जा रहा'
MSG_hi[dnstt_building]='DNSTT %s उसके pinned commit से बनाया जा रहा है (Go modules के लिए नेटवर्क चाहिए)'
MSG_hi[go_missing]='Go टूलचेन स्थापित लेकिन %s गायब है'
MSG_hi[dnstt_commit_mismatch]='DNSTT tag %s commit %s है, pinned %s नहीं; इसे बनाने से इनकार'
MSG_hi[dnstt_no_dir]='DNSTT source में कोई %s directory नहीं है; upstream layout बदल गया है'
MSG_hi[dnstt_build_no_binary]='DNSTT build ने कोई %s नहीं बनाया'
MSG_hi[installing_speedtest]='आधिकारिक Ookla Speedtest CLI %s स्थापित किया जा रहा है'
MSG_hi[speedtest_present]='Ookla Speedtest %s पहले से मौजूद और hash-सत्यापित है; इसे फिर download नहीं किया जा रहा'
MSG_hi[speedtest_download_failed]='Ookla Speedtest download विफल: %s -- स्थापना इसके बिना जारी रहती है, और पहला speed test download फिर आज़माएगा'
MSG_hi[speedtest_tarball_hash]='Ookla Speedtest tarball hash pinned sha256 से मेल नहीं खाता; इनकार किया जा रहा है। स्थापना इसके बिना जारी रहती है, और पहला speed test फिर आज़माएगा'
MSG_hi[speedtest_unpack_failed]='सत्यापित Ookla Speedtest tarball खोला नहीं जा सका; स्थापना इसके बिना जारी रहती है, और पहला speed test फिर आज़माएगा'
MSG_hi[speedtest_binary_hash]='Ookla tarball के अंदर speedtest binary उसके pinned sha256 से मेल नहीं खाता; इनकार किया जा रहा है। स्थापना इसके बिना जारी रहती है'
MSG_hi[speedtest_installed]='Ookla Speedtest %s स्थापित, pinned hash सत्यापित'
MSG_hi[speedtest_install_failed]='Ookla Speedtest download और सत्यापित हुआ, लेकिन %s/speedtest पर स्थापित नहीं हो सका; स्थापना इसके बिना जारी रहती है'
MSG_hi[speedtest_removed_unverified]='असत्यापित %s/speedtest हटाया गया, इसलिए पहला speed test pinned वाला download करता है'
MSG_hi[hysteria_yaml_missing]='render-hysteria के बाद hysteria.yaml गायब/खाली'
MSG_hi[mux_ipv4_failed]='UDP 53 multiplexer के लिए interface IPv4 पता नहीं चल सका'
MSG_hi[udp53_config_unreadable]='%s पढ़ा नहीं जा सकता (%s); इसे overwrite करके इसमें मौजूद संभावित DNSTT zone खोने से इनकार'
MSG_hi[udp53_zone_not_text]='%s में ऐसा zone है जो पाठ नहीं है; इनकार किया जा रहा है'
MSG_hi[udp53_mux_status]='%s:53 पर UDP 53 multiplexer, DNSTT zone %s'
MSG_hi[udp53_zone_none]='(अभी कोई नहीं)'
MSG_hi[iodine_disabled]='iodine SlowDNS ने UDP 53 रखा था; इसे अक्षम किया जा रहा है, क्योंकि अब Hysteria2/DNSTT multiplexer पोर्ट का मालिक है (उपयोग करें: menu dnstt setup)। %s/slowdns.env रखा गया है।'
MSG_hi[installing_timers]='Timers और सेवा units स्थापित किए जा रहे हैं'
MSG_hi[service_died]='%s शुरू होने पर बंद हो गया; देखें: journalctl -u %s'
MSG_hi[verifying]='कॉन्फ़िगरेशन, सेवाएँ और पोर्ट सत्यापित किए जा रहे हैं'
MSG_hi[config_label]='%s config'
MSG_hi[xray_config_missing]='xray config गायब'
MSG_hi[tls_label]='TLS %s'
MSG_hi[tls_missing_label]='TLS %s गायब/खाली'
MSG_hi[openvpn_download_label]='OpenVPN download %s'
MSG_hi[port_listening]='%s/%s listening'
MSG_hi[port_not_listening]='%s/%s listening नहीं'
MSG_hi[port_listening_loopback]='%s/%s loopback पर listening'
MSG_hi[port_not_listening_loopback]='%s/%s loopback पर listening नहीं'
MSG_hi[mux_listening]='%s पर 53/udp multiplexer'
MSG_hi[mux_not_listening]='%s पर 53/udp multiplexer listening नहीं'
MSG_hi[hopping_redirect]='Hysteria2 hopping redirect 20000-30000 -> 443'
MSG_hi[ufw_ports_setting]='UFW पोर्ट सेटिंग लागू (TCP + UDP)'
MSG_hi[hysteria_binary_ok]='Hysteria2 %s binary, pinned hash'
MSG_hi[hysteria_binary_missing]='Hysteria2 binary गायब या pinned %s नहीं'
MSG_hi[binary_label]='%s binary'
MSG_hi[binary_missing]='%s binary गायब'
MSG_hi[speedtest_binary_ok]='Ookla Speedtest %s binary, pinned hash'
MSG_hi[speedtest_not_installed]='Ookla Speedtest स्थापित नहीं (ऊपर चेतावनी देखें); पहला speed test download फिर आज़माएगा'
MSG_hi[dnstt_not_setup]='DNSTT अभी सेट अप नहीं (menu dnstt setup)'
MSG_hi[web_panel_installed]='web_panel.py स्थापित'
MSG_hi[web_panel_missing]='web_panel.py गायब'
MSG_hi[web_panel_disabled_check]='वेब पैनल operator द्वारा अक्षम (menu web-panel start)'
MSG_hi[verification_failed]='ऊपर सत्यापन विफल; स्थापना पूर्ण नहीं है। देखें: systemctl --failed, और %s'
MSG_hi[panel_url]='वेब पैनल: https://%s:%s'
MSG_hi[panel_code]='एक-बार का setup कोड: %s'
MSG_hi[panel_open_url]='URL खोलें और उस कोड से अपना admin खाता बनाएँ।'
MSG_hi[panel_lost_code]='(खो गया? menu -> 14 वेब पैनल -> स्थिति उपयोग होने तक इसे दिखाती है।)'
MSG_hi[panel_summary_configured]='https://%s:%s  (menu web-panel status)'
MSG_hi[panel_summary_disabled]='अक्षम; इसे चालू करें: menu web-panel start'
MSG_hi[panel_summary_awaiting]='https://%s:%s  पहली यात्रा के setup की प्रतीक्षा;
               menu 14 में एक-बार का कोड (कोई डिफ़ॉल्ट पासवर्ड नहीं)'
MSG_hi[install_complete]='स्थापना पूर्ण और सत्यापित'
MSG_hi[dnstt_summary_configured]='कॉन्फ़िगर; विवरण और सार्वजनिक कुंजी: menu dnstt status'
MSG_hi[dnstt_summary_off]='बंद; binary स्थापित है और UDP 53 पर Hysteria2
               इसके बिना पहले से काम करता है। इसे जोड़ने के लिए, बनाएँ
                 A   tns.%s  ->  %s
                 NS  t.%s    ->  tns.%s
               फिर चलाएँ: menu dnstt setup'
MSG_hi[summary_domain]='डोमेन:        %s  (%s)'
MSG_hi[summary_xray_ws_tls]='Xray WS TLS:   443, 8443, 2096, 2087   /vmess /vless /trojan /ss'
MSG_hi[summary_xray_ws_plain]='Xray WS सादा: 80, 8080, 8880          वही पथ'
MSG_hi[summary_xray_grpc]='Xray gRPC:     443 TLS, 80 plain (no TLS), 2053 TLS
               vmess-grpc vless-grpc trojan-grpc'
MSG_hi[summary_shadowsocks]='Shadowsocks:   8388 TCP/UDP सीधा, और ऊपर /ss'
MSG_hi[summary_ssh_payload]='SSH payload:   हर HAProxy पोर्ट पर कोई भी payload -- कोई भी method, path,
               Host/SNI, headers या pipelined blocks की संख्या को एक
               101 और Dropbear SSH मिलता है। केवल /vmess /vless /trojan /ss /ssh-ws
               /ovpn-ws, ACME और download पथ आरक्षित हैं।
               80/443 पर ठीक PRI * HTTP/2.0 वाली पहली लाइन SSH नहीं, gRPC को जाती है।'
MSG_hi[summary_ssh_ws]='SSH-WS:        हर HAProxy पोर्ट पर /ssh-ws (वास्तविक WebSocket framing)'
MSG_hi[summary_ovpn_ws]='OpenVPN-WS:    हर HAProxy पोर्ट पर /ovpn-ws'
MSG_hi[summary_openssh]='OpenSSH:       22, 2222, 2223'
MSG_hi[summary_dropbear]='Dropbear:      109, 143'
MSG_hi[summary_ssh_ssl]='SSH-SSL:       445, 777 (Dropbear को stunnel)'
MSG_hi[summary_socks5]='SOCKS5:        1080 TCP+UDP, SOCKS4 1081, HTTP 3128, केवल tunnel खाते'
MSG_hi[summary_openvpn]='OpenVPN:       TCP/UDP 1194'
MSG_hi[summary_udpgw]='UDP gateway:   127.0.0.1:7100, 7200, 7300 (SSH tunnel के माध्यम से)'
MSG_hi[summary_hysteria]='Hysteria2:     UDP 443 सीधा, UDP 20000-30000 port hopping, और
               multiplexer के माध्यम से UDP 53 -- सभी एक साथ। कोई भी SNI
               स्वीकार किया जाता है; क्लाइंट में Allow Insecure ON रखें।
               कोई खाता seeded नहीं है: menu add-hysteria NAME DAYS'
MSG_hi[summary_dnstt]='DNSTT:         %s'
MSG_hi[summary_slowdns]='SlowDNS:       iodine सेवानिवृत्त है; UDP 53 ऊपर वाला multiplexer है'
MSG_hi[summary_web_panel]='वेब पैनल:     %s'
MSG_hi[summary_telegram]='Telegram bot:  मेनू में token सेट होने तक बंद'
MSG_hi[summary_auto_reboot]='स्वतः रीबूट:   %s'
MSG_hi[summary_downloads]='Downloads:     https://%s/clients-%s/client-tcp.ovpn
               https://%s/clients-%s/client-udp.ovpn
               (token %s/download-token में रखा गया; ऊपर के
               URLs को secrets मानें, वे %s में हैं)'
MSG_hi[summary_manage]='प्रबंधित करें:        menu'
MSG_hi[summary_log]='Log:           %s'
MSG_hi[summary_seeded]='Seeded Xray admin खाते (उन्हें हटाएँ या बदलें):'
MSG_zh_CN[warning_prefix]='警告'
MSG_zh_CN[error_prefix]='错误'
MSG_zh_CN[install_failed]='安装在第 %s 行失败：%s'
MSG_zh_CN[install_failed_log]='此点之后没有任何内容运行。完整日志：%s'
MSG_zh_CN[step_of]='第 %s 步，共 %s 步 — %s'
MSG_zh_CN[checking_server]='检查服务器和域名'
MSG_zh_CN[dropbear_reapply_failed]='无法重新应用所选 Dropbear 版本；已保留之前的 Dropbear'
MSG_zh_CN[unknown_argument]='未知参数：%s'
MSG_zh_CN[run_as_root]='以 root 运行'
MSG_zh_CN[language_label]='语言：%s'
MSG_zh_CN[unsupported_os]='不支持的操作系统：%s。仅支持 Ubuntu 20.04、22.04、24.04 和 26.04 以及 Debian 10、11、12 和 13；干净地拒绝，而不是安装一半。'
MSG_zh_CN[eol_os]='%s 已达到或接近生命周期结束：它不再获得定期安全更新。安装可以完成，但较新的操作系统对隧道服务器更安全。'
MSG_zh_CN[archived_sources]='%s 已归档：%s 现在指向 archive.debian.org（原件保留为 %s）'
MSG_zh_CN[archived_sources_added]='%s 已归档：已在 %s 中添加缺失的 archive.debian.org 套件（保留服务商镜像；原文件保留为 %s）'
MSG_zh_CN[dropbear_no_ed25519]='此 Dropbear 太旧，不支持 ed25519 主机密钥；仅 rsa/ecdsa'
MSG_zh_CN[dropbear_key_failed]='无法生成 Dropbear %s 主机密钥'
MSG_zh_CN[certbot_rsa]='此 certbot 太旧，不支持 ECDSA 证书；改发 RSA（相同的 TLS，握手稍大）'
MSG_zh_CN[ubuntu_confirmed]='%s 已确认（版本 %s）'
MSG_zh_CN[unsupported_arch]='不支持的架构：%s。此仅支持 x86_64（固定的 Hysteria2 二进制文件是 amd64）；未更改任何内容。'
MSG_zh_CN[domain_prompt]='指向此服务器的域名（其 A 记录必须是此 VPS）：'
MSG_zh_CN[no_domain_entered]='未输入域名'
MSG_zh_CN[domain_invalid_retry]='这看起来不像域名：%s
请重试，例如 vpn.example.com'
MSG_zh_CN[no_domain_no_tty]='未给出域名且没有终端可询问；请交互式重新运行或传入 --domain NAME'
MSG_zh_CN[domain_invalid]='这看起来不像域名：%s'
MSG_zh_CN[domain_label]='域名：%s'
MSG_zh_CN[installing_packages]='正在安装发行版软件包'
MSG_zh_CN[sysstat_warn]='sysstat 服务无法启动；sar 历史是可选的，继续'
MSG_zh_CN[no_ipv4]='无法检测服务器 IPv4'
MSG_zh_CN[no_iface]='无法检测默认网络接口'
MSG_zh_CN[server_ipv4]='服务器 IPv4：%s，在 %s 上'
MSG_zh_CN[dns_passed]='DNS 检查通过：%s -> %s'
MSG_zh_CN[none_word]='无'
MSG_zh_CN[dns_wrong_no_tty]='%s 的 DNS A 记录是 '\''%s'\''，不是 %s。请修复 DNS 并等待其生效，或如果您清楚情况，加 --skip-dns-check 重新运行。DNS 正确前 TLS 签发会失败。'
MSG_zh_CN[dns_wrong]='%s 的 DNS A 记录是 %s，不是此服务器（%s）。'
MSG_zh_CN[dns_choice_prompt]='修复 A 记录，然后选择：[r] 重试  [d] 不同域名  [s] 跳过 DNS 检查  [q] 退出：'
MSG_zh_CN[install_cancelled]='安装已取消'
MSG_zh_CN[dns_skipped]='应操作员要求跳过 DNS 检查；如果 DNS 错误，TLS 会失败'
MSG_zh_CN[dns_cancelled]='安装已取消；请修复 DNS 并重新运行 ./install.sh'
MSG_zh_CN[dns_enter_choice]='请输入 r、d、s 或 q。'
MSG_zh_CN[configuring_ufw]='正在配置 UFW 端口（TCP + UDP；默认全部开放）'
MSG_zh_CN[component_empty]='%s 下载为空'
MSG_zh_CN[component_hash]='%s 哈希不匹配（得到 %s）。如果您编辑了组件，请在同一提交中更新 install.sh 中其 sha256。'
MSG_zh_CN[download_install_failed]='无法安装 %s，已安装的内容没有任何改变。错误在上方；请重新运行安装程序。'
MSG_zh_CN[fetching_components]='正在获取和验证组件'
MSG_zh_CN[download_token_unusable]='%s/download-token 中的下载令牌不可用'
MSG_zh_CN[adding_swap]='正在添加 1G swapfile'
MSG_zh_CN[applying_sysctl]='正在应用 sysctl 设置'
MSG_zh_CN[no_bbr]='内核不提供 BBR；保留默认拥塞控制'
MSG_zh_CN[systemd_jobs_queued]='30s 后 systemd 作业仍在排队；小心继续'
MSG_zh_CN[ssh_socket_keeping]='SSH 是套接字激活的；为 22/2222/2223 保留 ssh.socket'
MSG_zh_CN[ssh_socket_failed]='ssh.socket 无法重启；您的当前会话未受影响，请查看：journalctl -u ssh.socket'
MSG_zh_CN[ssh_start_failed]='无法启动 SSH；请查看：journalctl -u ssh'
MSG_zh_CN[ssh_not_answering]='重启后 SSH 在 22/2222/2223 上无响应；您的当前会话未受影响，请查看：journalctl -u ssh -u ssh.socket'
MSG_zh_CN[ssh_answering]='SSH 在 22/2222/2223 上响应'
MSG_zh_CN[configuring_dropbear]='正在 109/143 上配置 Dropbear'
MSG_zh_CN[installing_xray]='正在安装 Xray'
MSG_zh_CN[xray_installer_empty]='Xray 安装程序下载为空'
MSG_zh_CN[xray_binary_missing]='官方安装后 Xray 二进制文件缺失'
MSG_zh_CN[existing_state]='发现现有状态；保留账号，更新域名'
MSG_zh_CN[xray_died]='xray 启动时退出；请查看：journalctl -u xray'
MSG_zh_CN[starting_nginx_haproxy]='正在为 ACME 启动 nginx 后端和 HAProxy HTTP 前端'
MSG_zh_CN[requesting_tls]='正在为 %s 请求 TLS 证书'
MSG_zh_CN[certbot_rate_limit]='%s 的 Let'\''s Encrypt 速率限制。'
MSG_zh_CN[certbot_rate_limit_retry]='%s 的 Let'\''s Encrypt 速率限制；%s 后重试。'
MSG_zh_CN[certbot_rate_limit_body]='这不是损坏的安装：Let'\''s Encrypt 尚不会为此域名签发
另一张证书（其上方消息说明哪个限制；
用同一域名反复重建 VPS 是常见原因）。
安装在 TLS 服务前停止，因此菜单会显示它们
为红色或琥珀色，直到它完成。在重试时间后重新运行同一安装命令
-- 软件包、账号和状态保留，因此它从中断处继续
-- 或使用指向此服务器的不同子域名。
在此之前重试无济于事。'
MSG_zh_CN[certbot_failed]='certbot 为 %s 失败；其消息在上方。
请检查域名的 A 记录是此服务器且端口 80 可从
互联网到达，然后重新运行同一安装命令：软件包、账号和
状态保留。TLS 阶段之后尚没有任何内容运行，因此菜单会
显示这些服务为红色或琥珀色，直到安装完成。'
MSG_zh_CN[certbot_missing]='certbot 已完成但证书或其密钥缺失/为空；在此停止'
MSG_zh_CN[tls_file_missing]='tls-refresh 后 %s 缺失/为空'
MSG_zh_CN[switching_tls]='正在将 HAProxy 和 nginx 切换到完整 TLS 配置'
MSG_zh_CN[configuring_stunnel]='正在 445/777 上配置 stunnel SSH-SSL'
MSG_zh_CN[installing_udpgw]='正在 127.0.0.1:7100/7200/7300 上安装 UDP 网关'
MSG_zh_CN[setting_openvpn]='正在用本地 PKI 设置 OpenVPN TCP/UDP 1194'
MSG_zh_CN[openvpn_file_missing]='OpenVPN 文件 %s 缺失/为空'
MSG_zh_CN[openvpn_pam_missing]='发行版软件包中未找到 OpenVPN PAM 插件'
MSG_zh_CN[openvpn_download_missing]='OpenVPN 下载 %s 缺失/为空'
MSG_zh_CN[configuring_socks5]='正在 1080 上配置已认证 SOCKS5'
MSG_zh_CN[installing_hysteria]='正在安装 Hysteria2 %s、UDP 53 多路复用器和 DNSTT'
MSG_zh_CN[hysteria_present]='Hysteria2 %s 已存在且哈希已验证；不再下载'
MSG_zh_CN[hysteria_download_failed]='Hysteria2 下载失败：%s'
MSG_zh_CN[hysteria_hash]='Hysteria2 %s 与固定的 sha256 哈希不匹配；拒绝该二进制文件'
MSG_zh_CN[dnstt_built]='DNSTT %s 已构建；不再构建'
MSG_zh_CN[dnstt_building]='正在从其固定提交构建 DNSTT %s（Go 模块需要网络）'
MSG_zh_CN[go_missing]='Go 工具链已安装但 %s 缺失'
MSG_zh_CN[dnstt_commit_mismatch]='DNSTT 标签 %s 是提交 %s，不是固定的 %s；拒绝构建'
MSG_zh_CN[dnstt_no_dir]='DNSTT 源码没有 %s 目录；上游布局已更改'
MSG_zh_CN[dnstt_build_no_binary]='DNSTT 构建未生成 %s'
MSG_zh_CN[installing_speedtest]='正在安装官方 Ookla Speedtest CLI %s'
MSG_zh_CN[speedtest_present]='Ookla Speedtest %s 已存在且哈希已验证；不再下载'
MSG_zh_CN[speedtest_download_failed]='Ookla Speedtest 下载失败：%s -- 安装在没有它时继续，首次速度测试会重试下载'
MSG_zh_CN[speedtest_tarball_hash]='Ookla Speedtest tarball 与固定的 sha256 哈希不匹配；已拒绝。安装在没有它时继续，首次速度测试会重试'
MSG_zh_CN[speedtest_unpack_failed]='已验证的 Ookla Speedtest tarball 无法解包；安装在没有它时继续，首次速度测试会重试'
MSG_zh_CN[speedtest_binary_hash]='Ookla tarball 内的 speedtest 二进制文件与其固定的 sha256 不匹配；已拒绝。安装在没有它时继续'
MSG_zh_CN[speedtest_installed]='Ookla Speedtest %s 已安装，固定哈希已验证'
MSG_zh_CN[speedtest_install_failed]='Ookla Speedtest 已下载并验证，但无法安装到 %s/speedtest；安装在没有它时继续'
MSG_zh_CN[speedtest_removed_unverified]='已移除未验证的 %s/speedtest，因此首次速度测试下载固定的那个'
MSG_zh_CN[hysteria_yaml_missing]='render-hysteria 后 hysteria.yaml 缺失/为空'
MSG_zh_CN[mux_ipv4_failed]='无法检测 UDP 53 多路复用器的接口 IPv4'
MSG_zh_CN[udp53_config_unreadable]='%s 无法读取（%s）；拒绝覆盖它并丢失它可能包含的 DNSTT 区域'
MSG_zh_CN[udp53_zone_not_text]='%s 有不是文本的区域；已拒绝'
MSG_zh_CN[udp53_mux_status]='UDP 53 多路复用器在 %s:53 上，DNSTT 区域 %s'
MSG_zh_CN[udp53_zone_none]='（尚无）'
MSG_zh_CN[iodine_disabled]='iodine SlowDNS 占用 UDP 53；正在禁用它，因为 Hysteria2/DNSTT 多路复用器现在拥有该端口（使用：menu dnstt setup）。%s/slowdns.env 保留。'
MSG_zh_CN[installing_timers]='正在安装定时器和服务单元'
MSG_zh_CN[service_died]='%s 启动时退出；请查看：journalctl -u %s'
MSG_zh_CN[verifying]='正在验证配置、服务和端口'
MSG_zh_CN[config_label]='%s 配置'
MSG_zh_CN[xray_config_missing]='xray 配置缺失'
MSG_zh_CN[tls_label]='TLS %s'
MSG_zh_CN[tls_missing_label]='TLS %s 缺失/为空'
MSG_zh_CN[openvpn_download_label]='OpenVPN 下载 %s'
MSG_zh_CN[port_listening]='%s/%s 监听中'
MSG_zh_CN[port_not_listening]='%s/%s 未监听'
MSG_zh_CN[port_listening_loopback]='%s/%s 在回环上监听中'
MSG_zh_CN[port_not_listening_loopback]='%s/%s 未在回环上监听'
MSG_zh_CN[mux_listening]='53/udp 多路复用器在 %s 上'
MSG_zh_CN[mux_not_listening]='53/udp 多路复用器未在 %s 上监听'
MSG_zh_CN[hopping_redirect]='Hysteria2 跳跃重定向 20000-30000 -> 443'
MSG_zh_CN[ufw_ports_setting]='UFW 端口设置已应用（TCP + UDP）'
MSG_zh_CN[hysteria_binary_ok]='Hysteria2 %s 二进制文件，固定哈希'
MSG_zh_CN[hysteria_binary_missing]='Hysteria2 二进制文件缺失或不是固定的 %s'
MSG_zh_CN[binary_label]='%s 二进制文件'
MSG_zh_CN[binary_missing]='%s 二进制文件缺失'
MSG_zh_CN[speedtest_binary_ok]='Ookla Speedtest %s 二进制文件，固定哈希'
MSG_zh_CN[speedtest_not_installed]='Ookla Speedtest 未安装（见上方警告）；首次速度测试会重试下载'
MSG_zh_CN[dnstt_not_setup]='DNSTT 尚未设置（menu dnstt setup）'
MSG_zh_CN[web_panel_installed]='web_panel.py 已安装'
MSG_zh_CN[web_panel_missing]='web_panel.py 缺失'
MSG_zh_CN[web_panel_disabled_check]='网页版面板被操作员禁用（menu web-panel start）'
MSG_zh_CN[verification_failed]='上方验证失败；安装未完成。请查看：systemctl --failed，和 %s'
MSG_zh_CN[panel_url]='网页版面板：https://%s:%s'
MSG_zh_CN[panel_code]='一次性设置代码：%s'
MSG_zh_CN[panel_open_url]='打开 URL 并用该代码创建您的管理员账号。'
MSG_zh_CN[panel_lost_code]='（丢失了？menu -> 14 网页版面板 -> 状态在使用前显示它。）'
MSG_zh_CN[panel_summary_configured]='https://%s:%s  (menu web-panel status)'
MSG_zh_CN[panel_summary_disabled]='已禁用；开启：menu web-panel start'
MSG_zh_CN[panel_summary_awaiting]='https://%s:%s  等待首次访问设置；
               一次性代码在菜单 14（无默认密码）'
MSG_zh_CN[install_complete]='安装完成并已验证'
MSG_zh_CN[dnstt_summary_configured]='已配置；详情和公钥：menu dnstt status'
MSG_zh_CN[dnstt_summary_off]='关；二进制文件已安装，UDP 53 上的 Hysteria2
               没有它已可工作。要添加它，请创建
                 A   tns.%s  ->  %s
                 NS  t.%s    ->  tns.%s
               然后运行：menu dnstt setup'
MSG_zh_CN[summary_domain]='域名：        %s  (%s)'
MSG_zh_CN[summary_xray_ws_tls]='Xray WS TLS:   443, 8443, 2096, 2087   /vmess /vless /trojan /ss'
MSG_zh_CN[summary_xray_ws_plain]='Xray WS 明文: 80, 8080, 8880          相同路径'
MSG_zh_CN[summary_xray_grpc]='Xray gRPC:     443 TLS, 80 plain (no TLS), 2053 TLS
               vmess-grpc vless-grpc trojan-grpc'
MSG_zh_CN[summary_shadowsocks]='Shadowsocks:   8388 TCP/UDP 直连，和上方的 /ss'
MSG_zh_CN[summary_ssh_payload]='SSH 负载：   每个 HAProxy 端口上的任意负载 -- 任意方法、路径、
               Host/SNI、标头或流水线块数都得到一个
               101 和 Dropbear SSH。仅 /vmess /vless /trojan /ss /ssh-ws
               /ovpn-ws、ACME 和下载路径保留。
               在 80/443 上，首行恰好为 PRI * HTTP/2.0 时走 gRPC，不走 SSH。'
MSG_zh_CN[summary_ssh_ws]='SSH-WS:        每个 HAProxy 端口上的 /ssh-ws（真实 WebSocket 帧）'
MSG_zh_CN[summary_ovpn_ws]='OpenVPN-WS:    每个 HAProxy 端口上的 /ovpn-ws'
MSG_zh_CN[summary_openssh]='OpenSSH:       22, 2222, 2223'
MSG_zh_CN[summary_dropbear]='Dropbear:      109, 143'
MSG_zh_CN[summary_ssh_ssl]='SSH-SSL:       445, 777（stunnel 到 Dropbear）'
MSG_zh_CN[summary_socks5]='SOCKS5:        1080 TCP+UDP，仅隧道账号'
MSG_zh_CN[summary_openvpn]='OpenVPN:       TCP/UDP 1194'
MSG_zh_CN[summary_udpgw]='UDP 网关：   127.0.0.1:7100, 7200, 7300（经 SSH 隧道）'
MSG_zh_CN[summary_hysteria]='Hysteria2:     UDP 443 直连、UDP 20000-30000 端口跳跃，和
               经多路复用器的 UDP 53 -- 全部同时。接受任意 SNI；
               在客户端保持 Allow Insecure ON。
               未预置账号：menu add-hysteria NAME DAYS'
MSG_zh_CN[summary_dnstt]='DNSTT:         %s'
MSG_zh_CN[summary_slowdns]='SlowDNS:       iodine 已退役；UDP 53 是上方多路复用器'
MSG_zh_CN[summary_web_panel]='网页版面板：     %s'
MSG_zh_CN[summary_telegram]='Telegram 机器人：  关，直到在菜单中设置令牌'
MSG_zh_CN[summary_auto_reboot]='自动重启：   %s'
MSG_zh_CN[summary_downloads]='下载：     https://%s/clients-%s/client-tcp.ovpn
               https://%s/clients-%s/client-udp.ovpn
               （令牌保留在 %s/download-token；将上方
               URL 视为秘密，它们在 %s 中）'
MSG_zh_CN[summary_manage]='管理：        menu'
MSG_zh_CN[summary_log]='日志：           %s'
MSG_zh_CN[summary_seeded]='预置的 Xray 管理员账号（删除或替换它们）：'
MSG_ko[warning_prefix]='경고'
MSG_ko[error_prefix]='오류'
MSG_ko[install_failed]='%s행에서 설치 실패: %s'
MSG_ko[install_failed_log]='이 지점 이후 아무것도 실행되지 않았습니다. 전체 로그: %s'
MSG_ko[step_of]='%s단계 중 %s단계 — %s'
MSG_ko[checking_server]='서버 및 도메인 확인'
MSG_ko[dropbear_reapply_failed]='선택한 Dropbear 버전을 다시 적용할 수 없어 이전 Dropbear를 유지했습니다'
MSG_ko[unknown_argument]='알 수 없는 인수: %s'
MSG_ko[run_as_root]='root로 실행'
MSG_ko[language_label]='언어: %s'
MSG_ko[unsupported_os]='지원되지 않는 OS: %s. Ubuntu 20.04, 22.04, 24.04, 26.04 및 Debian 10, 11, 12, 13만 지원합니다. 절반만 설치하지 않고 깨끗하게 거부합니다.'
MSG_ko[eol_os]='%s은(는) 지원 종료 상태이거나 그에 가깝습니다. 더 이상 정기 보안 업데이트를 받지 못합니다. 설치는 되지만, 터널 서버에는 더 새로운 OS가 더 안전합니다.'
MSG_ko[archived_sources]='%s은(는) 아카이브되었습니다. %s이(가) 이제 archive.debian.org를 가리킵니다(원본은 %s로 보관됨)'
MSG_ko[archived_sources_added]='%s은(는) 아카이브되었습니다. 누락된 archive.debian.org 스위트를 %s에 추가했습니다(제공업체 미러 유지; 이전 파일은 %s로 보관)'
MSG_ko[dropbear_no_ed25519]='이 Dropbear는 ed25519 호스트 키를 지원하기에는 너무 오래되었습니다. rsa/ecdsa만 사용합니다'
MSG_ko[dropbear_key_failed]='Dropbear %s 호스트 키를 생성할 수 없습니다'
MSG_ko[certbot_rsa]='이 certbot은 ECDSA 인증서를 지원하기에는 너무 오래되었습니다. 대신 RSA를 발급합니다(같은 TLS, 약간 더 큰 핸드셰이크)'
MSG_ko[ubuntu_confirmed]='%s 확인됨 (버전 %s)'
MSG_ko[unsupported_arch]='지원되지 않는 아키텍처: %s. x86_64만 지원합니다(고정된 Hysteria2 바이너리는 amd64). 아무것도 변경되지 않았습니다.'
MSG_ko[domain_prompt]='이 서버를 가리키는 도메인(A 레코드가 이 VPS여야 함):'
MSG_ko[no_domain_entered]='도메인 입력 안 됨'
MSG_ko[domain_invalid_retry]='도메인처럼 보이지 않습니다: %s
다시 시도하세요. 예: vpn.example.com'
MSG_ko[no_domain_no_tty]='도메인이 제공되지 않았고 물어볼 터미널이 없습니다. 대화형으로 다시 실행하거나 --domain NAME을 전달하세요'
MSG_ko[domain_invalid]='도메인처럼 보이지 않습니다: %s'
MSG_ko[domain_label]='도메인: %s'
MSG_ko[installing_packages]='배포판 패키지 설치 중'
MSG_ko[sysstat_warn]='sysstat 서비스가 시작되지 않았습니다. sar 기록은 선택 사항이므로 계속합니다'
MSG_ko[no_ipv4]='서버 IPv4를 감지할 수 없습니다'
MSG_ko[no_iface]='기본 네트워크 인터페이스를 감지할 수 없습니다'
MSG_ko[server_ipv4]='서버 IPv4: %s, %s에서'
MSG_ko[dns_passed]='DNS 검사 통과: %s -> %s'
MSG_ko[none_word]='없음'
MSG_ko[dns_wrong_no_tty]='%s의 DNS A 레코드는 '\''%s'\''이며 %s가 아닙니다. DNS를 수정하고 전파를 기다리거나, 확신이 있으면 --skip-dns-check로 다시 실행하세요. DNS가 올바르기 전까지 TLS 발급은 실패합니다.'
MSG_ko[dns_wrong]='%s의 DNS A 레코드는 %s이며 이 서버(%s)가 아닙니다.'
MSG_ko[dns_choice_prompt]='A 레코드를 수정한 뒤 선택하세요: [r] 재시도  [d] 다른 도메인  [s] DNS 검사 건너뛰기  [q] 종료:'
MSG_ko[install_cancelled]='설치 취소됨'
MSG_ko[dns_skipped]='운영자 요청으로 DNS 검사를 건너뛰었습니다. DNS가 잘못되면 TLS가 실패합니다'
MSG_ko[dns_cancelled]='설치 취소됨. DNS를 수정하고 ./install.sh를 다시 실행하세요'
MSG_ko[dns_enter_choice]='r, d, s 또는 q를 입력하세요.'
MSG_ko[configuring_ufw]='UFW 포트 구성 중(TCP + UDP; 기본값 모두 열림)'
MSG_ko[component_empty]='%s 다운로드 비어 있음'
MSG_ko[component_hash]='%s 해시 불일치(받음 %s). 구성 요소를 편집했다면 같은 커밋에서 install.sh의 sha256을 업데이트하세요.'
MSG_ko[download_install_failed]='%s을(를) 설치할 수 없었고, 이미 설치된 것은 아무것도 변경되지 않았습니다. 오류는 위에 있습니다. 설치 프로그램을 다시 실행하세요.'
MSG_ko[fetching_components]='구성 요소 가져오기 및 검증 중'
MSG_ko[download_token_unusable]='%s/download-token의 다운로드 토큰을 사용할 수 없습니다'
MSG_ko[adding_swap]='1G 스왑 파일 추가 중'
MSG_ko[applying_sysctl]='sysctl 설정 적용 중'
MSG_ko[no_bbr]='커널이 BBR을 제공하지 않습니다. 기본 혼잡 제어를 유지합니다'
MSG_ko[systemd_jobs_queued]='30초 후에도 systemd 작업이 대기 중입니다. 조심히 계속합니다'
MSG_ko[ssh_socket_keeping]='SSH는 소켓 활성화입니다. 22/2222/2223용 ssh.socket 유지'
MSG_ko[ssh_socket_failed]='ssh.socket가 재시작되지 않았습니다. 현재 세션은 그대로입니다. 확인: journalctl -u ssh.socket'
MSG_ko[ssh_start_failed]='SSH를 시작할 수 없습니다. 확인: journalctl -u ssh'
MSG_ko[ssh_not_answering]='재시작 후 SSH가 22/2222/2223에서 응답하지 않습니다. 현재 세션은 그대로입니다. 확인: journalctl -u ssh -u ssh.socket'
MSG_ko[ssh_answering]='SSH가 22/2222/2223에서 응답 중'
MSG_ko[configuring_dropbear]='109/143에서 Dropbear 구성 중'
MSG_ko[installing_xray]='Xray 설치 중'
MSG_ko[xray_installer_empty]='Xray 설치 프로그램 다운로드 비어 있음'
MSG_ko[xray_binary_missing]='공식 설치 후 Xray 바이너리 없음'
MSG_ko[existing_state]='기존 상태 발견. 계정 유지, 도메인 업데이트'
MSG_ko[xray_died]='xray가 시작 시 종료됨. 확인: journalctl -u xray'
MSG_ko[starting_nginx_haproxy]='ACME용 nginx 백엔드와 HAProxy HTTP 프런트 시작 중'
MSG_ko[requesting_tls]='%s의 TLS 인증서 요청 중'
MSG_ko[certbot_rate_limit]='%s에 대한 Let'\''s Encrypt 속도 제한.'
MSG_ko[certbot_rate_limit_retry]='%s에 대한 Let'\''s Encrypt 속도 제한. %s 이후 재시도.'
MSG_ko[certbot_rate_limit_body]='이는 깨진 설치가 아닙니다: Let'\''s Encrypt가 아직 이 도메인에 다른
인증서를 발급하지 않습니다(위 메시지에 어떤 제한인지 나옵니다.
같은 도메인으로 VPS를 반복 재구축하는 것이 일반적인 원인입니다).
설치가 TLS 서비스 전에 멈춰 완료될 때까지 메뉴에 빨간색이나
황색으로 표시됩니다. 재시도 시간 이후 같은 설치 명령을 다시 실행하세요 --
패키지, 계정, 상태가 유지되어 중단된 곳부터 이어집니다 -- 또는 이 서버를
가리키는 다른 하위 도메인을 사용하세요.
그 전에 재시도해도 도움이 되지 않습니다.'
MSG_ko[certbot_failed]='%s에 대해 certbot 실패. 메시지는 위에 있습니다.
도메인 A 레코드가 이 서버이고 포트 80에 인터넷에서 접근 가능한지
확인한 뒤 같은 설치 명령을 다시 실행하세요: 패키지, 계정,
상태가 유지됩니다. TLS 단계 이후 아무것도 아직 실행되지 않아 설치가
끝날 때까지 메뉴에 해당 서비스가 빨간색이나 황색으로 표시됩니다.'
MSG_ko[certbot_missing]='certbot이 끝났지만 인증서나 키가 없거나 비어 있습니다. 여기서 중지합니다'
MSG_ko[tls_file_missing]='tls-refresh 후 %s 없음/비어 있음'
MSG_ko[switching_tls]='HAProxy와 nginx를 전체 TLS 구성으로 전환 중'
MSG_ko[configuring_stunnel]='445/777에서 stunnel SSH-SSL 구성 중'
MSG_ko[installing_udpgw]='127.0.0.1:7100/7200/7300에서 UDP 게이트웨이 설치 중'
MSG_ko[setting_openvpn]='로컬 PKI로 OpenVPN TCP/UDP 1194 설정 중'
MSG_ko[openvpn_file_missing]='OpenVPN 파일 %s 없음/비어 있음'
MSG_ko[openvpn_pam_missing]='배포판 패키지에서 OpenVPN PAM 플러그인을 찾을 수 없음'
MSG_ko[openvpn_download_missing]='OpenVPN 다운로드 %s 없음/비어 있음'
MSG_ko[configuring_socks5]='1080에서 인증 SOCKS5 구성 중'
MSG_ko[installing_hysteria]='Hysteria2 %s, UDP 53 멀티플렉서, DNSTT 설치 중'
MSG_ko[hysteria_present]='Hysteria2 %s가 이미 있고 해시 검증됨. 다시 다운로드하지 않음'
MSG_ko[hysteria_download_failed]='Hysteria2 다운로드 실패: %s'
MSG_ko[hysteria_hash]='Hysteria2 %s 해시가 고정된 sha256과 불일치. 바이너리를 거부합니다'
MSG_ko[dnstt_built]='DNSTT %s가 이미 빌드됨. 다시 빌드하지 않음'
MSG_ko[dnstt_building]='고정된 커밋에서 DNSTT %s 빌드 중(Go 모듈용 네트워크 필요)'
MSG_ko[go_missing]='Go 도구 체인이 설치되었지만 %s가 없습니다'
MSG_ko[dnstt_commit_mismatch]='DNSTT 태그 %s는 커밋 %s이며 고정된 %s가 아닙니다. 빌드를 거부합니다'
MSG_ko[dnstt_no_dir]='DNSTT 소스에 %s 디렉터리가 없습니다. 업스트림 레이아웃이 바뀌었습니다'
MSG_ko[dnstt_build_no_binary]='DNSTT 빌드가 %s를 만들지 못했습니다'
MSG_ko[installing_speedtest]='공식 Ookla Speedtest CLI %s 설치 중'
MSG_ko[speedtest_present]='Ookla Speedtest %s가 이미 있고 해시 검증됨. 다시 다운로드하지 않음'
MSG_ko[speedtest_download_failed]='Ookla Speedtest 다운로드 실패: %s -- 없이 설치를 계속하며 첫 속도 테스트가 다운로드를 재시도합니다'
MSG_ko[speedtest_tarball_hash]='Ookla Speedtest 타르볼 해시가 고정된 sha256과 불일치. 거부합니다. 없이 설치를 계속하며 첫 속도 테스트가 재시도합니다'
MSG_ko[speedtest_unpack_failed]='검증된 Ookla Speedtest 타르볼을 풀 수 없습니다. 없이 설치를 계속하며 첫 속도 테스트가 재시도합니다'
MSG_ko[speedtest_binary_hash]='Ookla 타르볼 내 speedtest 바이너리가 고정된 sha256과 일치하지 않습니다. 거부합니다. 없이 설치를 계속합니다'
MSG_ko[speedtest_installed]='Ookla Speedtest %s 설치됨, 고정 해시 검증됨'
MSG_ko[speedtest_install_failed]='Ookla Speedtest를 다운로드하고 검증했지만 %s/speedtest에 설치할 수 없습니다. 없이 설치를 계속합니다'
MSG_ko[speedtest_removed_unverified]='검증되지 않은 %s/speedtest를 제거했습니다. 첫 속도 테스트가 고정된 것을 다운로드합니다'
MSG_ko[hysteria_yaml_missing]='render-hysteria 후 hysteria.yaml 없음/비어 있음'
MSG_ko[mux_ipv4_failed]='UDP 53 멀티플렉서용 인터페이스 IPv4를 감지할 수 없습니다'
MSG_ko[udp53_config_unreadable]='%s을(를) 읽을 수 없습니다 (%s). 보유할 수 있는 DNSTT 영역을 잃지 않도록 덮어쓰기를 거부합니다'
MSG_ko[udp53_zone_not_text]='%s에 텍스트가 아닌 영역이 있습니다. 거부합니다'
MSG_ko[udp53_mux_status]='%s:53의 UDP 53 멀티플렉서, DNSTT 영역 %s'
MSG_ko[udp53_zone_none]='(아직 없음)'
MSG_ko[iodine_disabled]='iodine SlowDNS가 UDP 53을 점유했습니다. 이제 Hysteria2/DNSTT 멀티플렉서가 포트를 소유하므로 비활성화합니다(사용: menu dnstt setup). %s/slowdns.env는 유지됩니다.'
MSG_ko[installing_timers]='타이머와 서비스 유닛 설치 중'
MSG_ko[service_died]='%s가 시작 시 종료됨. 확인: journalctl -u %s'
MSG_ko[verifying]='구성, 서비스, 포트 검증 중'
MSG_ko[config_label]='%s 설정'
MSG_ko[xray_config_missing]='xray 설정 없음'
MSG_ko[tls_label]='TLS %s'
MSG_ko[tls_missing_label]='TLS %s 없음/비어 있음'
MSG_ko[openvpn_download_label]='OpenVPN 다운로드 %s'
MSG_ko[port_listening]='%s/%s 수신 중'
MSG_ko[port_not_listening]='%s/%s 수신 중 아님'
MSG_ko[port_listening_loopback]='%s/%s 루프백에서 수신 중'
MSG_ko[port_not_listening_loopback]='%s/%s 루프백에서 수신 중 아님'
MSG_ko[mux_listening]='%s의 53/udp 멀티플렉서'
MSG_ko[mux_not_listening]='%s에서 53/udp 멀티플렉서 수신 중 아님'
MSG_ko[hopping_redirect]='Hysteria2 호핑 리디렉션 20000-30000 -> 443'
MSG_ko[ufw_ports_setting]='UFW 포트 설정 적용됨(TCP + UDP)'
MSG_ko[hysteria_binary_ok]='Hysteria2 %s 바이너리, 고정 해시'
MSG_ko[hysteria_binary_missing]='Hysteria2 바이너리가 없거나 고정된 %s가 아님'
MSG_ko[binary_label]='%s 바이너리'
MSG_ko[binary_missing]='%s 바이너리 없음'
MSG_ko[speedtest_binary_ok]='Ookla Speedtest %s 바이너리, 고정 해시'
MSG_ko[speedtest_not_installed]='Ookla Speedtest 설치 안 됨(위 경고 확인). 첫 속도 테스트가 다운로드를 재시도합니다'
MSG_ko[dnstt_not_setup]='DNSTT 아직 설정 안 됨 (menu dnstt setup)'
MSG_ko[web_panel_installed]='web_panel.py 설치됨'
MSG_ko[web_panel_missing]='web_panel.py 없음'
MSG_ko[web_panel_disabled_check]='운영자가 웹 패널 비활성화 (menu web-panel start)'
MSG_ko[verification_failed]='위 검증 실패. 설치가 완료되지 않았습니다. 확인: systemctl --failed, 그리고 %s'
MSG_ko[panel_url]='웹 패널: https://%s:%s'
MSG_ko[panel_code]='일회용 설정 코드: %s'
MSG_ko[panel_open_url]='URL을 열고 해당 코드로 관리자 계정을 만드세요.'
MSG_ko[panel_lost_code]='(잃었나요? menu -> 14 웹 패널 -> 상태에 사용 전까지 표시됩니다.)'
MSG_ko[panel_summary_configured]='https://%s:%s  (menu web-panel status)'
MSG_ko[panel_summary_disabled]='비활성화됨. 켜기: menu web-panel start'
MSG_ko[panel_summary_awaiting]='https://%s:%s  첫 방문 설정 대기 중;
               메뉴 14의 일회용 코드(기본 비밀번호 없음)'
MSG_ko[install_complete]='설치 완료 및 검증됨'
MSG_ko[dnstt_summary_configured]='구성됨. 세부 정보와 공개 키: menu dnstt status'
MSG_ko[dnstt_summary_off]='끄기. 바이너리가 설치되었고 UDP 53의 Hysteria2는
               없이도 이미 작동합니다. 추가하려면 만들세요
                 A   tns.%s  ->  %s
                 NS  t.%s    ->  tns.%s
               그런 다음 실행: menu dnstt setup'
MSG_ko[summary_domain]='도메인:        %s  (%s)'
MSG_ko[summary_xray_ws_tls]='Xray WS TLS:   443, 8443, 2096, 2087   /vmess /vless /trojan /ss'
MSG_ko[summary_xray_ws_plain]='Xray WS 일반: 80, 8080, 8880          동일한 경로'
MSG_ko[summary_xray_grpc]='Xray gRPC:     443 TLS, 80 plain (no TLS), 2053 TLS
               vmess-grpc vless-grpc trojan-grpc'
MSG_ko[summary_shadowsocks]='Shadowsocks:   8388 TCP/UDP 직접, 위 /ss'
MSG_ko[summary_ssh_payload]='SSH 페이로드:   모든 HAProxy 포트에서 모든 페이로드 -- 모든 방식, 경로,
               Host/SNI, 헤더 또는 파이프라인 블록 수로 하나의
               101과 Dropbear SSH를 받습니다. /vmess /vless /trojan /ss /ssh-ws
               /ovpn-ws, ACME, 다운로드 경로만 예약됨.
               80/443에서는 첫 줄이 정확히 PRI * HTTP/2.0이면 SSH가 아닌 gRPC로 갑니다.'
MSG_ko[summary_ssh_ws]='SSH-WS:        모든 HAProxy 포트의 /ssh-ws (실제 WebSocket 프레이밍)'
MSG_ko[summary_ovpn_ws]='OpenVPN-WS:    모든 HAProxy 포트의 /ovpn-ws'
MSG_ko[summary_openssh]='OpenSSH:       22, 2222, 2223'
MSG_ko[summary_dropbear]='Dropbear:      109, 143'
MSG_ko[summary_ssh_ssl]='SSH-SSL:       445, 777 (Dropbear로 stunnel)'
MSG_ko[summary_socks5]='SOCKS5:        1080 TCP+UDP, SOCKS4 1081, HTTP 3128, 터널 계정만'
MSG_ko[summary_openvpn]='OpenVPN:       TCP/UDP 1194'
MSG_ko[summary_udpgw]='UDP 게이트웨이:   127.0.0.1:7100, 7200, 7300 (SSH 터널 경유)'
MSG_ko[summary_hysteria]='Hysteria2:     UDP 443 직접, UDP 20000-30000 포트 호핑,
               멀티플렉서를 통한 UDP 53 -- 모두 동시에. 모든 SNI가
               허용됩니다. 클라이언트에서 Allow Insecure를 ON으로 유지하세요.
               시드된 계정 없음: menu add-hysteria NAME DAYS'
MSG_ko[summary_dnstt]='DNSTT:         %s'
MSG_ko[summary_slowdns]='SlowDNS:       iodine은 은퇴했습니다. UDP 53은 위 멀티플렉서입니다'
MSG_ko[summary_web_panel]='웹 패널:     %s'
MSG_ko[summary_telegram]='Telegram 봇:  메뉴에서 토큰 설정 전까지 끄기'
MSG_ko[summary_auto_reboot]='자동 재부팅:   %s'
MSG_ko[summary_downloads]='다운로드:     https://%s/clients-%s/client-tcp.ovpn
               https://%s/clients-%s/client-udp.ovpn
               (토큰은 %s/download-token에 유지. 위
               URL을 비밀로 취급하세요, %s에 있습니다)'
MSG_ko[summary_manage]='관리:        menu'
MSG_ko[summary_log]='로그:           %s'
MSG_ko[summary_seeded]='시드된 Xray 관리자 계정(삭제하거나 교체하세요):'
MSG_ja[warning_prefix]='警告'
MSG_ja[error_prefix]='エラー'
MSG_ja[install_failed]='インストール失敗（行 %s）: %s'
MSG_ja[install_failed_log]='この時点以降は何も実行されていません。完全なログ: %s'
MSG_ja[step_of]='ステップ %s / %s — %s'
MSG_ja[checking_server]='サーバーとドメインを確認中'
MSG_ja[dropbear_reapply_failed]='選択した Dropbear バージョンを再適用できなかったため、以前の Dropbear を維持しました'
MSG_ja[unknown_argument]='不明な引数: %s'
MSG_ja[run_as_root]='root で実行してください'
MSG_ja[language_label]='言語: %s'
MSG_ja[unsupported_os]='サポートされていないOS: %s。Ubuntu 20.04、22.04、24.04、26.04とDebian 10、11、12、13のみをサポートします。中途半端にインストールせず、きれいに拒否します。'
MSG_ja[eol_os]='%s はサポート終了か、その近くです。通常のセキュリティ更新はもう受けられません。インストールはできますが、トンネルサーバーには新しいOSの方が安全です。'
MSG_ja[archived_sources]='%s はアーカイブされています。%s は archive.debian.org を指すようになりました（元のファイルは %s として保持）'
MSG_ja[archived_sources_added]='%s はアーカイブされています。不足している archive.debian.org スイートを %s に追加しました（プロバイダーのミラーは維持；以前のファイルは %s として保持）'
MSG_ja[dropbear_no_ed25519]='このDropbearは古すぎてed25519ホストキーをサポートしません。rsa/ecdsaのみです'
MSG_ja[dropbear_key_failed]='Dropbear %s ホストキーを生成できませんでした'
MSG_ja[certbot_rsa]='このcertbotは古すぎてECDSA証明書に対応していません。代わりにRSAを発行します（同じTLS、ハンドシェイクが少し大きくなります）'
MSG_ja[ubuntu_confirmed]='%s を確認しました（バージョン %s）'
MSG_ja[unsupported_arch]='対応していないアーキテクチャ: %s。これは x86_64 のみ対応します（固定された Hysteria2 バイナリは amd64）。何も変更していません。'
MSG_ja[domain_prompt]='このサーバーを指すドメイン（A レコードがこの VPS でなければなりません）:'
MSG_ja[no_domain_entered]='ドメインが入力されていません'
MSG_ja[domain_invalid_retry]='ドメインのようではありません: %s
再試行してください。例: vpn.example.com'
MSG_ja[no_domain_no_tty]='ドメインが指定されず、尋ねるターミナルもありません。対話的に再実行するか --domain NAME を渡してください'
MSG_ja[domain_invalid]='ドメインのようではありません: %s'
MSG_ja[domain_label]='ドメイン: %s'
MSG_ja[installing_packages]='ディストリビューションのパッケージをインストール中'
MSG_ja[sysstat_warn]='sysstat サービスを開始できませんでした。sar 履歴は任意なので続行します'
MSG_ja[no_ipv4]='サーバー IPv4 を検出できませんでした'
MSG_ja[no_iface]='デフォルトネットワークインターフェースを検出できませんでした'
MSG_ja[server_ipv4]='サーバー IPv4: %s（%s 上）'
MSG_ja[dns_passed]='DNS チェック合格: %s -> %s'
MSG_ja[none_word]='なし'
MSG_ja[dns_wrong_no_tty]='%s の DNS A レコードは '\''%s'\'' で、%s ではありません。DNS を修正して伝播を待つか、確信がある場合は --skip-dns-check で再実行してください。DNS が正しくなるまで TLS 発行は失敗します。'
MSG_ja[dns_wrong]='%s の DNS A レコードは %s で、このサーバー (%s) ではありません。'
MSG_ja[dns_choice_prompt]='A レコードを修正してから選んでください: [r] 再試行  [d] 別のドメイン  [s] DNS チェックをスキップ  [q] 終了:'
MSG_ja[install_cancelled]='インストールをキャンセルしました'
MSG_ja[dns_skipped]='管理者の要求で DNS チェックをスキップしました。DNS が間違っていると TLS は失敗します'
MSG_ja[dns_cancelled]='インストールをキャンセルしました。DNS を修正して ./install.sh を再実行してください'
MSG_ja[dns_enter_choice]='r、d、s、q のいずれかを入力してください。'
MSG_ja[configuring_ufw]='UFW のポートを設定中（TCP + UDP；デフォルトですべて開放）'
MSG_ja[component_empty]='%s のダウンロードが空でした'
MSG_ja[component_hash]='%s のハッシュが一致しません（取得: %s）。コンポーネントを編集した場合は、同じコミットで install.sh の sha256 を更新してください。'
MSG_ja[download_install_failed]='%s をインストールできず、すでにインストールされているものは何も変更されていません。エラーは上にあります。インストーラーを再実行してください。'
MSG_ja[fetching_components]='コンポーネントを取得して検証中'
MSG_ja[download_token_unusable]='%s/download-token のダウンロードトークンは使えません'
MSG_ja[adding_swap]='1G スワップファイルを追加中'
MSG_ja[applying_sysctl]='sysctl 設定を適用中'
MSG_ja[no_bbr]='カーネルは BBR を提供していません。デフォルトの輻輳制御のままにします'
MSG_ja[systemd_jobs_queued]='30s 後も systemd ジョブがキューされています。慎重に続行します'
MSG_ja[ssh_socket_keeping]='SSH はソケット有効化です。22/2222/2223 用に ssh.socket を保持します'
MSG_ja[ssh_socket_failed]='ssh.socket を再起動できませんでした。現在のセッションはそのままです。参照: journalctl -u ssh.socket'
MSG_ja[ssh_start_failed]='SSH を開始できませんでした。参照: journalctl -u ssh'
MSG_ja[ssh_not_answering]='再起動後、SSH が 22/2222/2223 で応答していません。現在のセッションはそのままです。参照: journalctl -u ssh -u ssh.socket'
MSG_ja[ssh_answering]='SSH は 22/2222/2223 で応答しています'
MSG_ja[configuring_dropbear]='109/143 で Dropbear を設定中'
MSG_ja[installing_xray]='Xray をインストール中'
MSG_ja[xray_installer_empty]='Xray インストーラーのダウンロードが空でした'
MSG_ja[xray_binary_missing]='公式インストール後、Xray バイナリがありません'
MSG_ja[existing_state]='既存の状態が見つかりました。アカウントを保持し、ドメインを更新します'
MSG_ja[xray_died]='xray が起動時に停止しました。参照: journalctl -u xray'
MSG_ja[starting_nginx_haproxy]='ACME 用に nginx バックエンドと HAProxy HTTP フロントを開始中'
MSG_ja[requesting_tls]='%s の TLS 証明書を要求中'
MSG_ja[certbot_rate_limit]='%s に対する Let'\''s Encrypt レート制限。'
MSG_ja[certbot_rate_limit_retry]='%s に対する Let'\''s Encrypt レート制限。%s 以降に再試行してください。'
MSG_ja[certbot_rate_limit_body]='これは壊れたインストールではありません: Let'\''s Encrypt はこのドメインに
まだ別の証明書を発行しません（上のメッセージにどの制限か書かれています。
同じドメインで VPS を繰り返し再構築するのが通常の原因です）。
インストールは TLS サービスの前で停止したため、終了するまでメニューでは
赤または黄で表示されます。再試行時刻の後に同じインストールコマンドを
再実行してください -- パッケージ、アカウント、状態は保持されるため、
続きから再開します -- またはこのサーバーを指す別のサブドメインを
使ってください。それより前に再試行しても役に立ちません。'
MSG_ja[certbot_failed]='%s の certbot に失敗しました。メッセージは上にあります。
ドメインの A レコードがこのサーバーで、ポート 80 がインターネットから
到達可能か確認し、同じインストールコマンドを再実行してください: パッケージ、
アカウント、状態は保持されます。TLS 段階以降はまだ何も実行されていないため、
インストールが終了するまでメニューではそれらのサービスが赤または黄で表示されます。'
MSG_ja[certbot_missing]='certbot は終了しましたが、証明書または鍵がない/空です。ここで停止します'
MSG_ja[tls_file_missing]='tls-refresh 後、%s がない/空です'
MSG_ja[switching_tls]='HAProxy と nginx を完全な TLS 設定に切り替え中'
MSG_ja[configuring_stunnel]='445/777 で stunnel SSH-SSL を設定中'
MSG_ja[installing_udpgw]='127.0.0.1:7100/7200/7300 に UDP ゲートウェイをインストール中'
MSG_ja[setting_openvpn]='ローカル PKI で OpenVPN TCP/UDP 1194 を設定中'
MSG_ja[openvpn_file_missing]='OpenVPN ファイル %s がない/空です'
MSG_ja[openvpn_pam_missing]='ディストリビューションのパッケージに OpenVPN PAM プラグインが見つかりません'
MSG_ja[openvpn_download_missing]='OpenVPN ダウンロード %s がない/空です'
MSG_ja[configuring_socks5]='1080 で認証付き SOCKS5 を設定中'
MSG_ja[installing_hysteria]='Hysteria2 %s、UDP 53 マルチプレクサー、DNSTT をインストール中'
MSG_ja[hysteria_present]='Hysteria2 %s はすでにあり、ハッシュ検証済みです。再ダウンロードしません'
MSG_ja[hysteria_download_failed]='Hysteria2 ダウンロードに失敗しました: %s'
MSG_ja[hysteria_hash]='Hysteria2 %s のハッシュが固定された sha256 と一致しません。バイナリを拒否します'
MSG_ja[dnstt_built]='DNSTT %s はすでにビルド済みです。再ビルドしません'
MSG_ja[dnstt_building]='固定されたコミットから DNSTT %s をビルド中（Go モジュール用にネットワークが必要）'
MSG_ja[go_missing]='Goツールチェーンをインストールしましたが %s がありません'
MSG_ja[dnstt_commit_mismatch]='DNSTT タグ %s はコミット %s で、固定された %s ではありません。ビルドを拒否します'
MSG_ja[dnstt_no_dir]='DNSTT ソースに %s ディレクトリがありません。アップストリームの構成が変わっています'
MSG_ja[dnstt_build_no_binary]='DNSTT ビルドで %s が生成されませんでした'
MSG_ja[installing_speedtest]='公式 Ookla Speedtest CLI %s をインストール中'
MSG_ja[speedtest_present]='Ookla Speedtest %s はすでにあり、ハッシュ検証済みです。再ダウンロードしません'
MSG_ja[speedtest_download_failed]='Ookla Speedtest ダウンロードに失敗しました: %s -- インストールはなしで続行し、最初の速度テストでダウンロードを再試行します'
MSG_ja[speedtest_tarball_hash]='Ookla Speedtest tarball のハッシュが固定された sha256 と一致しません。拒否します。インストールはなしで続行し、最初の速度テストで再試行します'
MSG_ja[speedtest_unpack_failed]='検証済みの Ookla Speedtest tarball を展開できませんでした。インストールはなしで続行し、最初の速度テストで再試行します'
MSG_ja[speedtest_binary_hash]='Ookla tarball 内の speedtest バイナリが固定された sha256 と一致しません。拒否します。インストールはなしで続行します'
MSG_ja[speedtest_installed]='Ookla Speedtest %s をインストールし、固定ハッシュを検証しました'
MSG_ja[speedtest_install_failed]='Ookla Speedtest をダウンロードして検証しましたが、%s/speedtest にインストールできませんでした。インストールはなしで続行します'
MSG_ja[speedtest_removed_unverified]='未検証の %s/speedtest を削除しました。最初の速度テストで固定されたものをダウンロードします'
MSG_ja[hysteria_yaml_missing]='render-hysteria 後、hysteria.yaml がない/空です'
MSG_ja[mux_ipv4_failed]='UDP 53 マルチプレクサー用のインターフェース IPv4 を検出できませんでした'
MSG_ja[udp53_config_unreadable]='%s を読めません (%s)。保持している可能性のある DNSTT ゾーンを失うため、上書きを拒否します'
MSG_ja[udp53_zone_not_text]='%s にはテキストでないゾーンがあります。拒否します'
MSG_ja[udp53_mux_status]='UDP 53 マルチプレクサー（%s:53 上）、DNSTT ゾーン %s'
MSG_ja[udp53_zone_none]='（まだなし）'
MSG_ja[iodine_disabled]='iodine SlowDNS が UDP 53 を占有していました。Hysteria2/DNSTT マルチプレクサーが今ポートを所有するため無効化します（使用: menu dnstt setup）。%s/slowdns.env は保持されます。'
MSG_ja[installing_timers]='タイマーとサービスユニットをインストール中'
MSG_ja[service_died]='%s が起動時に停止しました。参照: journalctl -u %s'
MSG_ja[verifying]='設定、サービス、ポートを検証中'
MSG_ja[config_label]='%s 設定'
MSG_ja[xray_config_missing]='xray 設定がありません'
MSG_ja[tls_label]='TLS %s'
MSG_ja[tls_missing_label]='TLS %s がない/空'
MSG_ja[openvpn_download_label]='OpenVPN ダウンロード %s'
MSG_ja[port_listening]='%s/%s 待受中'
MSG_ja[port_not_listening]='%s/%s 待受していません'
MSG_ja[port_listening_loopback]='%s/%s ループバックで待受中'
MSG_ja[port_not_listening_loopback]='%s/%s ループバックで待受していません'
MSG_ja[mux_listening]='53/udp マルチプレクサー（%s 上）'
MSG_ja[mux_not_listening]='53/udp マルチプレクサーが %s で待受していません'
MSG_ja[hopping_redirect]='Hysteria2 ホッピングリダイレクト 20000-30000 -> 443'
MSG_ja[ufw_ports_setting]='UFW のポート設定を適用しました（TCP + UDP）'
MSG_ja[hysteria_binary_ok]='Hysteria2 %s バイナリ、固定ハッシュ'
MSG_ja[hysteria_binary_missing]='Hysteria2 バイナリがないか、固定された %s ではありません'
MSG_ja[binary_label]='%s バイナリ'
MSG_ja[binary_missing]='%s バイナリがありません'
MSG_ja[speedtest_binary_ok]='Ookla Speedtest %s バイナリ、固定ハッシュ'
MSG_ja[speedtest_not_installed]='Ookla Speedtest が未インストールです（上の警告を参照）。最初の速度テストでダウンロードを再試行します'
MSG_ja[dnstt_not_setup]='DNSTT は未設定です (menu dnstt setup)'
MSG_ja[web_panel_installed]='web_panel.py インストール済み'
MSG_ja[web_panel_missing]='web_panel.py がありません'
MSG_ja[web_panel_disabled_check]='Web パネルは管理者により無効化されています (menu web-panel start)'
MSG_ja[verification_failed]='上の検証に失敗しました。インストールは完了していません。参照: systemctl --failed、および %s'
MSG_ja[panel_url]='Web パネル: https://%s:%s'
MSG_ja[panel_code]='ワンタイム設定コード: %s'
MSG_ja[panel_open_url]='URL を開き、そのコードで管理者アカウントを作成してください。'
MSG_ja[panel_lost_code]='（紛失しましたか？menu -> 14 Web パネル -> 状態に、使用するまで表示されます。）'
MSG_ja[panel_summary_configured]='https://%s:%s  (menu web-panel status)'
MSG_ja[panel_summary_disabled]='無効。オンにするには: menu web-panel start'
MSG_ja[panel_summary_awaiting]='https://%s:%s  初回アクセス設定待ち。
               ワンタイムコードはメニュー 14（デフォルトパスワードなし）'
MSG_ja[install_complete]='インストール完了、検証済み'
MSG_ja[dnstt_summary_configured]='設定済み。詳細と公開鍵: menu dnstt status'
MSG_ja[dnstt_summary_off]='オフ。バイナリはインストール済みで、UDP 53 の Hysteria2 は
               なしでもすでに動作します。追加するには次を作成し、
                 A   tns.%s  ->  %s
                 NS  t.%s    ->  tns.%s
               次を実行してください: menu dnstt setup'
MSG_ja[summary_domain]='ドメイン:        %s  (%s)'
MSG_ja[summary_xray_ws_tls]='Xray WS TLS:   443, 8443, 2096, 2087   /vmess /vless /trojan /ss'
MSG_ja[summary_xray_ws_plain]='Xray WS 通常: 80, 8080, 8880          同じパス'
MSG_ja[summary_xray_grpc]='Xray gRPC:     443 TLS, 80 plain (no TLS), 2053 TLS
               vmess-grpc vless-grpc trojan-grpc'
MSG_ja[summary_shadowsocks]='Shadowsocks:   8388 TCP/UDP 直接、および上の /ss'
MSG_ja[summary_ssh_payload]='SSH ペイロード:   すべての HAProxy ポートで任意のペイロード -- 任意のメソッド、パス、
               Host/SNI、ヘッダー、パイプライン ブロック数で 101 が1つと
               Dropbear SSH を取得します。予約は /vmess /vless /trojan /ss /ssh-ws
               /ovpn-ws、ACME、ダウンロードパスのみです。
               80/443 では、最初の行がちょうど PRI * HTTP/2.0 の場合は SSH ではなく gRPC へ行きます。'
MSG_ja[summary_ssh_ws]='SSH-WS:        すべての HAProxy ポートで /ssh-ws（実際の WebSocket フレーミング）'
MSG_ja[summary_ovpn_ws]='OpenVPN-WS:    すべての HAProxy ポートで /ovpn-ws'
MSG_ja[summary_openssh]='OpenSSH:       22, 2222, 2223'
MSG_ja[summary_dropbear]='Dropbear:      109, 143'
MSG_ja[summary_ssh_ssl]='SSH-SSL:       445, 777 (Dropbear への stunnel)'
MSG_ja[summary_socks5]='SOCKS5:        1080 TCP+UDP、トンネルアカウントのみ'
MSG_ja[summary_openvpn]='OpenVPN:       TCP/UDP 1194'
MSG_ja[summary_udpgw]='UDP ゲートウェイ:   127.0.0.1:7100, 7200, 7300（SSH トンネル経由）'
MSG_ja[summary_hysteria]='Hysteria2:     UDP 443 直接、UDP 20000-30000 ポートホッピング、
               マルチプレクサー経由の UDP 53 -- すべて同時。任意の SNI を
               受け付けます。クライアントで Allow Insecure を ON のままにしてください。
               アカウントは初期作成されません: menu add-hysteria NAME DAYS'
MSG_ja[summary_dnstt]='DNSTT:         %s'
MSG_ja[summary_slowdns]='SlowDNS:       iodine は廃止されました。UDP 53 は上のマルチプレクサーです'
MSG_ja[summary_web_panel]='Web パネル:     %s'
MSG_ja[summary_telegram]='Telegram ボット:  メニューでトークンを設定するまでオフ'
MSG_ja[summary_auto_reboot]='自動再起動:   %s'
MSG_ja[summary_downloads]='ダウンロード:     https://%s/clients-%s/client-tcp.ovpn
               https://%s/clients-%s/client-udp.ovpn
               （トークンは %s/download-token に保持。上の
               URL はシークレットとして扱ってください。%s にあります）'
MSG_ja[summary_manage]='管理:        menu'
MSG_ja[summary_log]='ログ:           %s'
MSG_ja[summary_seeded]='初期作成された Xray 管理者アカウント（削除または置換してください）:'
# --- END GENERATED TRANSLATIONS ---

msg_template() {
    local key="$1" suffix="${LANGUAGE:-en}"
    suffix="${suffix//-/_}"
    local -n _msg_table="MSG_${suffix}"
    printf '%s' "${_msg_table[$key]:-${MSG_en[$key]:-$key}}"
}
msg() {
    local key="$1"; shift
    local template
    template="$(msg_template "$key")"
    # shellcheck disable=SC2059  # the catalog template is the format
    printf -- "$template" "$@"
}
msgln() { msg "$@"; printf '\n'; }

# Accept pt_BR / PT-br / zh / zh_CN / zh-Hans / en-US and friends, and
# print the one canonical code; print nothing and fail for anything else
# (pt-PT and zh-TW included: they are not languages this ships).
normalize_language() {
    local code="${1:-}"
    code="${code//[[:space:]]/}"
    code="${code,,}"
    code="${code//_/-}"
    case "$code" in
        en|en-*) printf 'en' ;;
        es|es-*) printf 'es' ;;
        id|id-*) printf 'id' ;;
        ms|ms-*) printf 'ms' ;;
        fr|fr-*) printf 'fr' ;;
        pt|pt-br|ptbr) printf 'pt-BR' ;;
        ru|ru-*) printf 'ru' ;;
        ar|ar-*) printf 'ar' ;;
        tr|tr-*) printf 'tr' ;;
        ur|ur-*) printf 'ur' ;;
        hi|hi-*) printf 'hi' ;;
        zh|zh-cn|zh-hans|zh-hans-cn|cn) printf 'zh-CN' ;;
        ko|ko-*) printf 'ko' ;;
        ja|ja-*) printf 'ja' ;;
        *) return 1 ;;
    esac
}

# Opening it is the test, not its mode bits: /dev/tty is 0666 even with
# no controlling terminal (ssh without a tty, cloud-init, a detached
# run), where -r/-w pass and the first real write dies with ENXIO.
have_tty() { ( : <> /dev/tty ) 2>/dev/null; }

# The language already in state.json, if any. python3 may not be
# installed yet at prompt time on a fresh box, but an existing state
# file means a previous install put it there, so python3 is the normal
# path; the grep/sed fallback covers a box where it was removed. The
# fallback takes the first "language": "..." in the file, which is the
# top-level one manage.py writes; a value that does not normalize is
# ignored by the caller either way.
read_state_language() {
    local file="$1" value=""
    if command -v python3 >/dev/null 2>&1; then
        value="$(python3 -c '
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8") as fh:
        state = json.load(fh)
    lang = state.get("language") if isinstance(state, dict) else None
    print(lang if isinstance(lang, str) else "")
except Exception:
    pass
' "$file" 2>/dev/null || true)"
    fi
    if [[ -z "$value" ]]; then
        value="$(grep -o '"language"[[:space:]]*:[[:space:]]*"[^"]*"' "$file" 2>/dev/null \
            | awk 'NR == 1' | sed -E 's/.*"([^"]*)"$/\1/' || true)"
    fi
    printf '%s' "$value"
}

# Number-based selection, 1-14, each language named in itself. Enter
# alone is 1 English. Anything else -- 0, 15, text, a code -- re-prompts:
# never a crash, never a silent guess. Input/output paths are arguments
# only so tests can feed it files; the installer passes /dev/tty, so the
# list is seen and answered on the terminal even once output is logged.
# The heading and the re-prompt are English by necessity: no language
# has been chosen yet.
prompt_language() {
    local input="${1:-/dev/tty}" output="${2:-/dev/tty}"
    local in_fd out_fd choice number i
    exec {in_fd}<"$input"
    exec {out_fd}>>"$output"
    while true; do
        printf '\nSelect language / Seleccione idioma / Pilih bahasa:\n' >&"$out_fd"
        for i in "${!LANGUAGE_CODES[@]}"; do
            printf '  %2d  %s\n' "$((i + 1))" "${LANGUAGE_NAMES[$i]}" >&"$out_fd"
        done
        printf 'Enter a number 1-14 [1]: ' >&"$out_fd"
        if ! IFS= read -r -u "$in_fd" choice; then
            exec {in_fd}<&- {out_fd}>&-
            return 1
        fi
        choice="${choice//[[:space:]]/}"
        [[ -z "$choice" ]] && choice=1
        if [[ "$choice" =~ ^[0-9]{1,2}$ ]]; then
            number=$((10#$choice))
            if (( number >= 1 && number <= ${#LANGUAGE_CODES[@]} )); then
                LANGUAGE="${LANGUAGE_CODES[$((number - 1))]}"
                exec {in_fd}<&- {out_fd}>&-
                return 0
            fi
        fi
        printf 'Please enter a number from 1 to 14.\n' >&"$out_fd"
    done
}

# Precedence: explicit --lang, then the language in an existing
# state.json, then the preseed file an earlier (possibly failed) run
# left, then the numbered prompt, then English when there is no
# terminal to ask on -- automation without --lang never hangs. The
# result is persisted to the preseed at once, before anything can fail,
# so even an early-failure rerun does not ask again. manage.py reads the
# same preseed (and VPS_AUTOSCRIPT_LANGUAGE) at init.
select_language() {
    local candidate=""
    if [[ $LANGUAGE_EXPLICIT -ne 1 ]]; then
        if [[ -s "$STATE_DIR/state.json" ]]; then
            candidate="$(normalize_language "$(read_state_language "$STATE_DIR/state.json")" || true)"
        fi
        if [[ -z "$candidate" && -s "$STATE_DIR/language" ]]; then
            candidate="$(normalize_language "$(cat "$STATE_DIR/language")" || true)"
        fi
        if [[ -n "$candidate" ]]; then
            LANGUAGE="$candidate"
        elif have_tty; then
            prompt_language /dev/tty /dev/tty || die "no language selected"
        else
            LANGUAGE="en"
        fi
    fi
    mkdir -p "$STATE_DIR"
    chmod 751 "$STATE_DIR"
    printf '%s\n' "$LANGUAGE" > "$STATE_DIR/.language.$$"
    chmod 644 "$STATE_DIR/.language.$$"
    mv "$STATE_DIR/.language.$$" "$STATE_DIR/language"
    export VPS_AUTOSCRIPT_LANGUAGE="$LANGUAGE"
}
# === END INSTALLER I18N ==============================================


log()  { printf '\n==> %s\n' "$*"; }

# Step-by-step screens on a real terminal only: each phase clears the
# screen and shows the header, Step N of 19 and a progress bar, with
# only that step's live log under it. The full log still goes to
# LOG_FILE through tee exactly as before; detached/non-tty runs and
# TERM=dumb get the plain log with no escape codes at all. A failure
# never clears: on_error prints on the step screen that failed.
STEP_N=0
STEP_TOTAL=19
STEP_TTY=0
if [[ -t 1 && "${TERM:-}" != "dumb" ]] && ( : <> /dev/tty ) 2>/dev/null; then
    STEP_TTY=1
fi
step() {
    STEP_N=$((STEP_N + 1))
    if [[ $STEP_TTY -eq 1 ]]; then
        local filled=$((STEP_N * 30 / STEP_TOTAL)) bar="" i
        for ((i = 0; i < 30; i++)); do
            if (( i < filled )); then bar+="█"; else bar+="░"; fi
        done
        printf '\033[2J\033[H' > /dev/tty
        printf '© TECHCLIN · UNIFIED VPS GLOBAL [ v%s ]\n' "$SCRIPT_VERSION" > /dev/tty
        printf '\n  %s\n  [%s] %s/%s\n' "$(msg step_of "$STEP_N" "$STEP_TOTAL" "$*")" "$bar" \
            "$STEP_N" "$STEP_TOTAL" > /dev/tty
    fi
    log "$*"
}
warn() { printf '%s: %s\n' "$(msg warning_prefix)" "$*" >&2; }
die()  { printf '%s: %s\n' "$(msg error_prefix)" "$*" >&2; exit 1; }
on_error() {
    printf '\n%s\n' "$(msg install_failed "$1" "$2")" >&2
    printf '%s\n' "$(msg install_failed_log "$LOG_FILE")" >&2
}
trap 'on_error "$LINENO" "$BASH_COMMAND"' ERR

# Argument errors before a language is chosen (and --help) are English:
# there is no selected language to say them in yet. Once --lang has been
# parsed, later errors use it.
set_language_arg() {
    if ! LANGUAGE="$(normalize_language "$1")"; then
        LANGUAGE="en"
        die "invalid language code: $1. Valid codes: en es id ms fr pt-BR ru ar tr ur hi zh-CN ko ja"
    fi
    LANGUAGE_EXPLICIT=1
}
while [[ $# -gt 0 ]]; do
    case "$1" in
        --domain) DOMAIN="${2:?--domain needs a value}"; shift 2 ;;
        --email)  EMAIL="${2:?--email needs a value}"; shift 2 ;;
        --lang)   [[ $# -ge 2 ]] || die "--lang needs a value: en es id ms fr pt-BR ru ar tr ur hi zh-CN ko ja"
                  set_language_arg "$2"; shift 2 ;;
        --lang=*) set_language_arg "${1#--lang=}"; shift ;;
        --skip-dns-check) SKIP_DNS_CHECK=1; shift ;;
        -h|--help) awk 'NR > 1 && /^set -Eeuo pipefail$/ {exit} NR > 1 {print}' "$0"; exit 0 ;;
        *) die "$(msg unknown_argument "$1")" ;;
    esac
done

[[ $EUID -eq 0 ]] || die "$(msg run_as_root)"

# OS and architecture are checked before anything is written -- no
# language preseed, no state/lib directories, no install log -- so a
# refusal really does leave the box exactly as found. One OS check,
# from ID + VERSION_ID (never the pretty name, so point releases
# like 22.04.5 still match 22.04). x86_64 only: the Hysteria2 binary
# above is pinned by hash for amd64. Before select_language this
# speaks English unless --lang was given, like argument errors.
# shellcheck disable=SC1091
source /etc/os-release
OS_ID="${ID:-}"
OS_VERSION="${VERSION_ID:-}"
case "$OS_ID:$OS_VERSION" in
    ubuntu:20.04|ubuntu:22.04|ubuntu:24.04|ubuntu:26.04|debian:10|debian:11|debian:12|debian:13) ;;
    *) die "$(msg unsupported_os "${PRETTY_NAME:-unknown}")" ;;
esac
if [[ "$(uname -m)" != "x86_64" ]]; then
    die "$(msg unsupported_arch "$(uname -m)")"
fi

# Language first, before the domain and before any translatable message:
# root is checked before it only because an existing state.json is 0600
# and the preseed is written under /etc. The prompt itself goes to
# /dev/tty, so it works before installer output is redirected to the log.
select_language
mkdir -p "$(dirname "$LOG_FILE")" "$STATE_DIR" "$LIB_DIR"
# 0751: nginx workers may traverse to the downloads directory (which has
# its own group), but nobody can list the state directory, and the state
# file, token and keys inside keep their own tight modes.
chmod 751 "$STATE_DIR"
exec > >(tee -a "$LOG_FILE") 2>&1
log "© TECHCLIN · UNIFIED VPS GLOBAL [ v$SCRIPT_VERSION ]"
log "$(msg language_label "$LANGUAGE")"
step "$(msg checking_server)"

log "$(msg ubuntu_confirmed "${PRETTY_NAME}" "$OS_VERSION")"
case "$OS_ID:$OS_VERSION" in
    ubuntu:20.04|debian:10|debian:11)
        warn "$(msg eol_os "${PRETTY_NAME}")" ;;
esac

# No editing the install command: with no arguments the domain is asked
# for here, on the terminal even though installer output is being logged.
valid_domain() {
    [[ "$1" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$ ]]
}
prompt_domain() {
    while true; do
        printf '\n%s ' "$(msg domain_prompt)" > /dev/tty
        IFS= read -r DOMAIN < /dev/tty || die "$(msg no_domain_entered)"
        DOMAIN="${DOMAIN//[[:space:]]/}"
        DOMAIN="${DOMAIN%.}"
        if valid_domain "$DOMAIN"; then
            return
        fi
        printf '%s\n' "$(msg domain_invalid_retry "$DOMAIN")" > /dev/tty
    done
}
if [[ -z "$DOMAIN" ]]; then
    have_tty || die "$(msg no_domain_no_tty)"
    prompt_domain
elif ! valid_domain "$DOMAIN"; then
    if have_tty; then
        printf '%s\n' "$(msg domain_invalid "$DOMAIN")" > /dev/tty
        prompt_domain
    else
        die "$(msg domain_invalid "$DOMAIN")"
    fi
fi
log "$(msg domain_label "$DOMAIN")"

# --- Packages: non-interactive, correct Ubuntu names, no full upgrade,
# --- no timezone change --------------------------------------------------
# Notes on names other scripts get wrong: the time daemon is "chrony"
# (not chronyd), Python is python3, stunnel is stunnel4, Dante is
# dante-server, and there is no badvpn package in Ubuntu at all.
# dig is bind9-dnsutils: the real package on 22.04/24.04, and the only
# one on 26.04, where dnsutils is merely a virtual name it provides.
# iodine (the old SlowDNS) installs disabled and stays that way: UDP 53
# belongs to the Hysteria2/DNSTT multiplexer now, and slowdns-setup.sh
# refuses while that unit exists. dante starts only once its real
# config is written below. ssl-cert provides the ssl-cert group the TLS
# keys are shared through. openssh-server is named so an old image's
# sshd (and its socket generator) is current before the SSH drop-in
# below is written; see the Match note there.
export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE=l
# Debian 10 and 11 are archived: their suites left deb.debian.org,
# so a stock image's sources cannot install current packages. Point
# Debian hosts at archive.debian.org, once, with the original kept
# beside each file -- said out loud, never a silent rewrite. That
# alone is not enough: a provider mirror is the trap (Linode ships
# mirrors.linode.com bullseye + bullseye-updates with the security
# suite commented out), rewriting *.debian.org hosts never touches
# it, and libc6-dev then lags the installed libc6
# (2.31-13+deb11u11 vs u14), so build-essential is uninstallable and
# the Dropbear 2019.78 default build falls back to the distro
# version. So also add any archive suite still missing -- main,
# updates and security -- in our own sources file, whatever mirror
# the provider shipped; provider sources are kept and any previous
# file of ours is backed up. Newer releases still live on the
# normal mirrors and are not touched.
if [[ "$OS_ID:$OS_VERSION" == "debian:10" || "$OS_ID:$OS_VERSION" == "debian:11" ]]; then
    for src in /etc/apt/sources.list /etc/apt/sources.list.d/*.list; do
        [[ -f "$src" ]] || continue
        if grep -qE '(deb|security|ftp[0-9]*\.[a-z]+)\.debian\.org' "$src"; then
            [[ -e "$src.vps-autoscript.bak" ]] || cp "$src" "$src.vps-autoscript.bak"
            sed -i -E 's#(deb|security|ftp[0-9]*\.[a-z]+)\.debian\.org#archive.debian.org#g' "$src"
            warn "$(msg archived_sources "$PRETTY_NAME" "$src" "$src.vps-autoscript.bak")"
        fi
    done
    case "$OS_VERSION" in
        10) ARCHIVE_CODENAME="buster"
            ARCHIVE_SECURITY_SUITE="buster/updates" ;;
        11) ARCHIVE_CODENAME="bullseye"
            ARCHIVE_SECURITY_SUITE="bullseye-security" ;;
    esac
    ARCHIVE_LIST="/etc/apt/sources.list.d/vps-autoscript-archive.list"
    ARCHIVE_SUITES=("$ARCHIVE_CODENAME" "$ARCHIVE_CODENAME-updates"
                    "$ARCHIVE_SECURITY_SUITE")
    ARCHIVE_LINES=(
        "deb [check-valid-until=no] http://archive.debian.org/debian $ARCHIVE_CODENAME main contrib non-free"
        "deb [check-valid-until=no] http://archive.debian.org/debian $ARCHIVE_CODENAME-updates main contrib non-free"
        "deb [check-valid-until=no] http://archive.debian.org/debian-security $ARCHIVE_SECURITY_SUITE main contrib non-free"
    )
    ARCHIVE_MISSING=()
    for i in 0 1 2; do
        suite="${ARCHIVE_SUITES[$i]}"
        found=0
        for src in /etc/apt/sources.list \
                /etc/apt/sources.list.d/*.list \
                /etc/apt/sources.list.d/*.sources; do
            [[ -f "$src" && "$src" != "$ARCHIVE_LIST" ]] || continue
            # Whole-file check (deb822 puts URIs and Suites on
            # separate lines); commented lines never count -- a
            # commented security suite is exactly the Linode trap.
            if awk -v suite="$suite" '
                    !/^[[:space:]]*#/ {
                        if ($0 ~ /archive\.debian\.org/) host = 1
                        for (j = 1; j <= NF; j++) {
                            word = $j; sub(/:$/, "", word)
                            if (word == suite) found = 1
                        }
                    }
                    END { exit !(host && found) }' "$src"; then
                found=1
                break
            fi
        done
        [[ $found -eq 1 ]] || ARCHIVE_MISSING+=("${ARCHIVE_LINES[$i]}")
    done
    if [[ ${#ARCHIVE_MISSING[@]} -gt 0 ]]; then
        ARCHIVE_CONTENT="# Added by vps-autoscript: Debian $OS_VERSION is archived, and the
# provider sources were missing archive.debian.org suites (without the
# security suite, libc6-dev lags the installed libc6 and build tools
# cannot install). Provider sources are kept; delete this file to undo.
$(printf '%s\n' "${ARCHIVE_MISSING[@]}")"
        if [[ ! -f "$ARCHIVE_LIST" ]] \
                || [[ "$(cat "$ARCHIVE_LIST")" != "$ARCHIVE_CONTENT" ]]; then
            if [[ -f "$ARCHIVE_LIST" \
                    && ! -e "$ARCHIVE_LIST.vps-autoscript.bak" ]]; then
                cp "$ARCHIVE_LIST" "$ARCHIVE_LIST.vps-autoscript.bak"
            fi
            printf '%s\n' "$ARCHIVE_CONTENT" > "$ARCHIVE_LIST"
            warn "$(msg archived_sources_added "$PRETTY_NAME" "$ARCHIVE_LIST" "$ARCHIVE_LIST.vps-autoscript.bak")"
        fi
    fi
fi
step "$(msg installing_packages)"
apt-get -o DPkg::Lock::Timeout=600 update -y
# dig is bind9-dnsutils everywhere supported except Debian 10, whose
# BIND 9.11 still calls it dnsutils (and Debian 13 has no dnsutils at
# all). Dante is packaged everywhere except Debian 13, which dropped
# it; there the SOCKS5 port is served by this script's own
# socks5_proxy.py instead (same accounts, same rules, same log).
DNS_PKG="bind9-dnsutils"
[[ "$OS_ID:$OS_VERSION" == "debian:10" ]] && DNS_PKG="dnsutils"
DANTE_PKG="dante-server"
if ! apt-cache policy dante-server 2>/dev/null | grep 'Candidate: [0-9]' >/dev/null; then
    DANTE_PKG=""
fi
apt-get -o DPkg::Lock::Timeout=600 install -y \
    ca-certificates curl wget unzip jq openssl python3 ssl-cert \
    nginx certbot haproxy dropbear openssh-server openvpn stunnel4 \
    $DANTE_PKG iodine rclone vnstat fail2ban chrony haveged sysstat \
    iptables iproute2 $DNS_PKG cron ufw logrotate rsyslog
# easy-rsa Recommends opensc, which Recommends pcscd (smart-card daemon):
# nothing here uses a smart card, and pcscd's setup failure is the one
# red herring in an otherwise clean install log. easy-rsa only Depends
# on openssl (already installed above), so install it without Recommends.
apt-get -o DPkg::Lock::Timeout=600 install -y --no-install-recommends easy-rsa

systemctl enable --now chrony haveged rsyslog
# sysstat ships with collection switched off in its defaults file.
if [[ -f /etc/default/sysstat ]]; then
    sed -i 's/^ENABLED=.*/ENABLED="true"/' /etc/default/sysstat
fi
systemctl enable --now sysstat || warn "$(msg sysstat_warn)"
# iodine must not run just because its package arrived: UDP 53 is the
# multiplexer, and the distro iodined unit is never used here. (Our own
# legacy unit, if an older install left it running, is switched off in
# the Hysteria2 section, once its replacement is ready.)
systemctl disable --now iodined.service >/dev/null 2>&1 || true
# The distro unit starts once on package install, fails for want of a
# domain, and stays in "systemctl --failed" forever unless reset.
systemctl reset-failed iodined.service >/dev/null 2>&1 || true

# --- IPv4, forced (a dual-stack VPS must not end up configured for IPv6) --
SERVER_IPV4="$(curl -4 -fsS --max-time 10 https://api.ipify.org || true)"
if [[ ! "$SERVER_IPV4" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    SERVER_IPV4="$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')"
fi
[[ "$SERVER_IPV4" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "$(msg no_ipv4)"
IFACE="$(ip -4 route show default | awk '{print $5; exit}')"
[[ -n "$IFACE" ]] || die "$(msg no_iface)"
log "$(msg server_ipv4 "$SERVER_IPV4" "$IFACE")"

while [[ $SKIP_DNS_CHECK -eq 0 ]]; do
    mapfile -t A_RECORDS < <(dig +short A "$DOMAIN" | grep -E '^[0-9.]+$' || true)
    FOUND=0
    for record in "${A_RECORDS[@]:-}"; do
        [[ "$record" == "$SERVER_IPV4" ]] && FOUND=1
    done
    if [[ $FOUND -eq 1 ]]; then
        log "$(msg dns_passed "$DOMAIN" "$SERVER_IPV4")"
        break
    fi
    if ! have_tty; then
        die "$(msg dns_wrong_no_tty "$DOMAIN" "${A_RECORDS[*]:-$(msg none_word)}" "$SERVER_IPV4")"
    fi
    printf '\n%s\n' "$(msg dns_wrong "$DOMAIN" "${A_RECORDS[*]:-$(msg none_word)}" "$SERVER_IPV4")" > /dev/tty
    printf '%s ' "$(msg dns_choice_prompt)" > /dev/tty
    IFS= read -r DNS_CHOICE < /dev/tty || die "$(msg install_cancelled)"
    case "${DNS_CHOICE,,}" in
        r|retry|"") ;;
        d|different) prompt_domain ;;
        s|skip) SKIP_DNS_CHECK=1; warn "$(msg dns_skipped)" ;;
        q|quit) die "$(msg dns_cancelled)" ;;
        *) printf '%s\n' "$(msg dns_enter_choice)" > /dev/tty ;;
    esac
done

# --- Component files: local copies if present, else this repo, always
# --- hash-verified (an empty or 404 download can never slip through).
# --- Each one lands in a temp file beside its destination and is only
# --- moved over the live file once its pinned hash and Python syntax
# --- have both checked out, so a download cut halfway, a wrong hash
# --- or code this Python cannot run changes nothing already installed
# --- (the old menu keeps working; rerunning is the whole fix). -------
fetch_component() {
    local name="$1" expected="$2" dest="$3"
    local script_dir tmp actual
    script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    # Same directory as the destination, so the final mv is a rename
    # on one filesystem, never a copy that can stop halfway.
    tmp="$(mktemp "$(dirname "$dest")/.$name.XXXXXX")"
    if [[ -s "$script_dir/$name" ]]; then
        if ! cp "$script_dir/$name" "$tmp"; then
            rm -f "$tmp"
            die "$(msg download_install_failed "$name")"
        fi
    elif ! curl -fsSL "$REPO_RAW/$name" -o "$tmp"; then
        rm -f "$tmp"
        die "$(msg download_install_failed "$name")"
    fi
    if [[ ! -s "$tmp" ]]; then
        rm -f "$tmp"
        die "$(msg component_empty "$name")"
    fi
    if ! actual="$(sha256sum "$tmp" | awk '{print $1}')"; then
        rm -f "$tmp"
        die "$(msg download_install_failed "$name")"
    fi
    if [[ "$actual" != "$expected" ]]; then
        rm -f "$tmp"
        die "$(msg component_hash "$name" "$actual")"
    fi
    # python3 was installed with the distro packages above. compile()
    # on the bytes, named as the destination so a syntax error names
    # the real file, and no __pycache__ is left beside either file.
    if ! python3 -c 'import sys; compile(open(sys.argv[1], "rb").read(), sys.argv[2], "exec")' "$tmp" "$dest"; then
        rm -f "$tmp"
        die "$(msg download_install_failed "$name")"
    fi
    if ! chmod 755 "$tmp" || ! mv -f "$tmp" "$dest"; then
        rm -f "$tmp"
        die "$(msg download_install_failed "$name")"
    fi
}
step "$(msg fetching_components)"
fetch_component i18n.py "$I18N_SHA256" "$LIB_DIR/i18n.py"
fetch_component manage.py "$MANAGE_SHA256" "$LIB_DIR/manage.py"
fetch_component ssh_ws_proxy.py "$WS_SHA256" "$LIB_DIR/ssh_ws_proxy.py"
fetch_component telegram_bot.py "$TELEGRAM_SHA256" "$LIB_DIR/telegram_bot.py"
fetch_component udp53_mux.py "$UDP53_SHA256" "$LIB_DIR/udp53_mux.py"
fetch_component socks5_proxy.py "$SOCKS_SHA256" "$LIB_DIR/socks5_proxy.py"
fetch_component ssh_payload_proxy.py "$PAYLOAD_SHA256" "$LIB_DIR/ssh_payload_proxy.py"
fetch_component openvpn_dns.py "$OPENVPN_DNS_SHA256" "$LIB_DIR/openvpn_dns.py"
fetch_component web_panel.py "$PANEL_SHA256" "$LIB_DIR/web_panel.py"
chmod 755 "$LIB_DIR/i18n.py" "$LIB_DIR/manage.py" "$LIB_DIR/ssh_ws_proxy.py" "$LIB_DIR/telegram_bot.py" "$LIB_DIR/udp53_mux.py" "$LIB_DIR/ssh_payload_proxy.py" "$LIB_DIR/socks5_proxy.py" "$LIB_DIR/openvpn_dns.py" "$LIB_DIR/web_panel.py"
ln -sf "$LIB_DIR/manage.py" /usr/local/sbin/menu

# --- Firewall: the saved Ports choice, all open where there is none.
# --- Components came first on purpose, so this is manage.py's one
# --- backend (the Ports menu's own), never a second copy in bash:
# --- a fresh install gets every incoming and outgoing TCP/UDP port
# --- open, IPv4 and IPv6, and a rerun or update preserves a closed
# --- or specific-port choice without briefly opening the box on
# --- the way through. Incoming only is ever closed: outgoing always
# --- stays open and forwarding ACCEPT (OpenVPN clients are NATed
# --- through this box), or tunnels and updates would break. UFW
# --- stays enabled -- fail2ban, the NAT unit's boot ordering and
# --- netfilter persistence all lean on it -- with no ufw reset and
# --- no erasing of the operator's own rules, so an explicit operator
# --- rule can still override the default. Closing adds this
# --- script's allows (2083 and the hopping range included) before
# --- the default becomes deny, so the session running this can
# --- never be cut off; opening flips the default first, then
# --- deletes the redundant allows, so fail2ban bans and the SOCKS
# --- limit DROP keep winning. Internal backends are loopback-bound
# --- in every mode, never UFW-hidden, and the verification below
# --- checks that by address and the saved policy itself. The NAT
# --- rules and hopping redirect live in nat.sh, reapplied by the
# --- backend where it exists and on boot by
# --- vps-autoscript-nat.service after UFW. ports apply needs no
# --- account state, which is why it can run this early. -------------
step "$(msg configuring_ufw)"
"$LIB_DIR/manage.py" ports apply

# Random path segment for client downloads, generated once and kept.
# The file is 0600; the nginx site that names it is 0640 root, so local
# tunnel accounts (nologin anyway) cannot read the token off disk.
if [[ ! -s "$STATE_DIR/download-token" ]]; then
    openssl rand -hex 16 > "$STATE_DIR/download-token"
fi
chmod 600 "$STATE_DIR/download-token"
DOWNLOAD_TOKEN="$(tr -d '[:space:]' < "$STATE_DIR/download-token")"
[[ "$DOWNLOAD_TOKEN" =~ ^[A-Za-z0-9_-]{16,}$ ]] || die "$(msg download_token_unusable "$STATE_DIR")"
mkdir -p "$STATE_DIR/clients"
chown root:www-data "$STATE_DIR/clients"
chmod 750 "$STATE_DIR/clients"

# --- Swap on small VPS, 0600 from the start --------------------------------
RAM_KB="$(awk '/MemTotal/ {print $2}' /proc/meminfo)"
if [[ "$RAM_KB" -lt 2097152 && -z "$(swapon --show --noheadings)" && ! -e /swapfile ]]; then
    log "$(msg adding_swap)"
    fallocate -l 1G /swapfile
    chmod 600 /swapfile
    mkswap /swapfile
    swapon /swapfile
    grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

# --- Kernel tuning: forwarding always, BBR only when the kernel really
# --- offers it (a missing congestion module is a warning, not a reason
# --- to abandon an otherwise good install) -------------------------------
step "$(msg applying_sysctl)"
modprobe tcp_bbr 2>/dev/null || true
{
    echo 'net.ipv4.ip_forward=1'
    echo 'net.ipv4.tcp_fastopen=3'
    echo 'net.core.somaxconn=8192'
    echo 'fs.file-max=1048576'
    # QUIC (Hysteria2) and the UDP 53 multiplexer ask for large socket
    # buffers; without these the kernel silently caps them far lower and
    # bursty UDP is dropped in the socket instead of delivered.
    echo 'net.core.rmem_max=16777216'
    echo 'net.core.wmem_max=16777216'
    # Sockets that never ask for a size (DNSTT behind the multiplexer,
    # the UDP gateway's flows) get 1 MiB instead of the small kernel
    # default. A ceiling, not an allocation: memory follows what is
    # actually queued.
    echo 'net.core.rmem_default=1048576'
    echo 'net.core.wmem_default=1048576'
    # At most 256 KiB unsent per TCP socket, so interactive data in a
    # shared tunnel is not stuck behind megabytes already handed to
    # the kernel in strict FIFO -- the proxy keeps the bulk in
    # userspace, where it can still interleave a ping. Dumazet's own
    # suggested order; the cost is more wakeups, which is why it is
    # 256 KiB and not 16. 128 KiB was tried live first: on a
    # 1-vCPU box it drains in tens of ms at phone speedtest rates, so
    # scheduling delays across HAProxy/Python/Dropbear showed as dips.
    echo 'net.ipv4.tcp_notsent_lowat=262144'
    # Recover from a silent PMTU black hole (1 = only once one is
    # detected; never 2, which probes from the base MSS every time).
    echo 'net.ipv4.tcp_mtu_probing=1'
    # Autotuning ceilings for a fast, far phone path (the stock 6/4 MiB
    # caps sit below its bandwidth-delay product). Ceilings, not
    # allocations -- tcp_mem still bounds the total -- and the min and
    # default fields stay at the kernel's, because inflating those
    # wastes memory on every idle socket.
    echo 'net.ipv4.tcp_rmem=4096 131072 16777216'
    echo 'net.ipv4.tcp_wmem=4096 16384 16777216'
    # A tunnel that paused resumes at its old window instead of
    # re-ramping from slow start; BBR pacing softens the burst. The
    # trade is a first flight that can overshoot if the carrier path
    # changed while idle.
    echo 'net.ipv4.tcp_slow_start_after_idle=0'
    # DNSTT: a recursive resolver uses a fresh source port per query
    # and a replied UDP flow lives 120 s, so one phone was measured
    # at 27,120 of the old 32,768 entries. 65536 is about 21 MB of
    # slab only when actually full (320 B an entry); it is insurance,
    # not a cure, and the global UDP stream timeout is deliberately
    # not lowered -- that would also hit Hysteria2, OpenVPN and the
    # UDP gateway for a DNSTT problem.
    echo 'net.netfilter.nf_conntrack_max=65536'
    if sysctl -n net.ipv4.tcp_available_congestion_control | grep -w bbr >/dev/null; then
        echo 'net.core.default_qdisc=fq'
        echo 'net.ipv4.tcp_congestion_control=bbr'
    else
        warn "$(msg no_bbr)"
    fi
} > /etc/sysctl.d/99-vps-autoscript.conf
modprobe nf_conntrack 2>/dev/null || true
mkdir -p /etc/modules-load.d
echo nf_conntrack > /etc/modules-load.d/vps-autoscript.conf
sysctl -p /etc/sysctl.d/99-vps-autoscript.conf
# Hash buckets to match, best effort only: the key exists once
# nf_conntrack is loaded, but a kernel or container that refuses the
# resize must not fail the install over an optimisation. Written into
# the sysctl file only after the live write worked, so a rerun or a
# reboot re-applies exactly what this box accepted.
if [[ -w /proc/sys/net/netfilter/nf_conntrack_buckets ]] \
        && sysctl -q -w net.netfilter.nf_conntrack_buckets=16384 2>/dev/null; then
    echo 'net.netfilter.nf_conntrack_buckets=16384' >> /etc/sysctl.d/99-vps-autoscript.conf
fi

cat > /etc/security/limits.d/99-vps-autoscript.conf <<'EOF'
* soft nofile 65535
* hard nofile 65535
root soft nofile 65535
root hard nofile 65535
EOF
mkdir -p /etc/systemd/system.conf.d
cat > /etc/systemd/system.conf.d/99-vps-autoscript.conf <<'EOF'
[Manager]
DefaultLimitNOFILE=65535
EOF

# --- SSH accounts group, banner and OpenSSH --------------------------------
# Root login is left exactly as found. Tunnel users get /bin/false.
getent group vps-tunnel >/dev/null || groupadd vps-tunnel
grep -qx '/bin/false' /etc/shells || echo '/bin/false' >> /etc/shells
# Default premium connection banner, owned by manage.py so installer,
# menu and Telegram can never disagree. Tunnel apps render the server
# message as HTML (plain newlines collapse), so banner.txt is coloured
# HTML with <br> per line for Dropbear, and banner.plain.txt is the same
# text stripped for an admin terminal on port 22. OpenSSH's tunnel ports
# (2222/2223, DNSTT included) get the coloured HTML file by Match
# LocalPort below, because tunnel apps render it exactly as they do
# Dropbear's; a custom banner is the same file, and a disabled one is
# empty in both, so neither needs a special case. A rerun keeps a custom or disabled
# banner; only a missing file or an exact old default is upgraded.
python3 "$LIB_DIR/manage.py" banner ensure
chmod 644 "$STATE_DIR/banner.txt" "$STATE_DIR/banner.plain.txt"
# DNSTT lands on OpenSSH at 127.0.0.1:2223 (SSH-WS, any-payload and
# SSH-SSL stay on Dropbear 143). Dropbear ran with -w, no root at all,
# so the DNS tunnel must not become a root login route: root is denied
# only for loopback connections to 2223, and public root login is left
# exactly as found. "Match all" ends the block inside this drop-in, so
# nothing after it can be swallowed. Ubuntu's sshd-socket-generator
# once choked on Match LocalPort (LP #2076023, fixed in noble openssh
# 1:9.6p1-3ubuntu13.7); openssh-server is in the package list above so
# an old image is brought current before this file is written.
# OpenSSH 9.8+ turns PerSourcePenalties on by default and does
# not exempt loopback: every DNSTT user shares 127.0.0.1, so a few
# failed tunnel logins would refuse the tunnel for everyone. Exempt
# loopback only there -- older sshd does not know the keyword and
# would refuse to start -- and leave penalties on for the public
# ports. LoginGraceTime (120s), MaxStartups (10:30:100) and MaxSessions
# (10) keep their defaults: live DNSTT auth took 1-2s, and there is no
# evidence any of them is the limit.
SSHD_PENALTY_EXEMPT=""
# Keyed to the OpenSSH version, not the distro: PerSourcePenalties
# arrived in 9.8 (Ubuntu 26.04, Debian 13) and older sshd refuses the
# keyword outright.
SSHD_VERSION="$(ssh -V 2>&1 | sed -nE 's/.*OpenSSH_([0-9]+)\.([0-9]+).*/\1 \2/p')"
if [[ -n "$SSHD_VERSION" ]]; then
    read -r SSHD_MAJOR SSHD_MINOR <<<"$SSHD_VERSION"
    if (( SSHD_MAJOR > 9 || (SSHD_MAJOR == 9 && SSHD_MINOR >= 8) )); then
        SSHD_PENALTY_EXEMPT="PerSourcePenaltyExemptList 127.0.0.1/32,::1/128"
    fi
fi
mkdir -p /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/99-vps-autoscript.conf <<EOF
Port 22
Port 2222
Port 2223
PasswordAuthentication yes
AllowTcpForwarding yes
ClientAliveInterval 60
ClientAliveCountMax 3
Banner $STATE_DIR/banner.plain.txt
$SSHD_PENALTY_EXEMPT
# One block per port: 22.04 sshd rejects a comma list here.
Match LocalPort 2222
    Banner $STATE_DIR/banner.txt
Match LocalPort 2223
    Banner $STATE_DIR/banner.txt
Match Address 127.0.0.1 LocalPort 2223
    PermitRootLogin no
Match all
EOF
# How the drop-in reaches sshd depends on the OpenSSH version.
# Include in sshd_config arrived in 8.2: Ubuntu 20.04 (8.2) may ship
# no sshd_config.d and no Include line, so add the Include at the
# top, where newer distros already have it. Debian 10's 7.9 rejects
# Include outright, so there the same block goes into sshd_config
# itself, between markers at the top (first value wins in sshd, and
# Port lines accumulate), replaced cleanly on every rerun and
# stripped again by uninstall.
if [[ -n "$SSHD_VERSION" ]] && (( SSHD_MAJOR < 8 || (SSHD_MAJOR == 8 && SSHD_MINOR < 2) )); then
    SSHD_MAIN_TMP="$(mktemp)"
    awk '/^# BEGIN vps-autoscript sshd$/{skip=1} !skip{print} /^# END vps-autoscript sshd$/{skip=0}' \
        /etc/ssh/sshd_config > "$SSHD_MAIN_TMP"
    { echo "# BEGIN vps-autoscript sshd"
      cat /etc/ssh/sshd_config.d/99-vps-autoscript.conf
      echo "# END vps-autoscript sshd"
      cat "$SSHD_MAIN_TMP"; } > /etc/ssh/sshd_config.new
    cat /etc/ssh/sshd_config.new > /etc/ssh/sshd_config
    rm -f "$SSHD_MAIN_TMP" /etc/ssh/sshd_config.new
elif ! grep -qE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config; then
    sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
fi
sshd -t
# Ubuntu 24.04 and 26.04 socket-activate SSH, and it stays that way here.
# An earlier version switched it to the traditional service (disable and
# stop ssh.socket, enable ssh, stop ssh, kill the old listener, start
# ssh). On 11 Dec 2026 that sequence crashed systemd itself on a fresh
# 24.04 box -- PID 1 caught <ABRT> and froze execution, leaving every
# later systemctl call at "Transport endpoint is not connected" -- while
# the identical install an hour earlier was clean. PID 1 aborting is a
# systemd bug, not something an installer can retry its way out of, so
# the fix is to never make that sequence of unit changes at all.
# It is also unnecessary: both ship sshd-socket-generator, which reads
# the Port lines above on every daemon-reload and boot and gives them to
# ssh.socket. sshd still reads the rest of the drop-in (banner, password
# auth, forwarding) itself; only the listening sockets come from systemd.
# This is Ubuntu's own documented way to change SSH ports there.
# Existing sessions survive a socket restart (KillMode=process), and no
# daemon-reexec is added anywhere here: re-execing PID 1 has its own
# freeze bugs on 24.04, and needrestart is list-only in this install.
# 22.04, and boxes an older version of this script already switched,
# simply keep the traditional service.
wait_for_systemd_jobs() {
    # Let apt's unit work fully settle before touching SSH, so no reload
    # or restart here ever overlaps a unit that is still stopping.
    local i
    for i in $(seq 1 30); do
        [[ -z "$(systemctl list-jobs --no-legend 2>/dev/null)" ]] && return 0
        sleep 1
    done
    warn "$(msg systemd_jobs_queued)"
}
ssh_ports_listening() {
    local port listening
    listening="$(ss -tln | awk '{print $4}')"
    for port in 22 2222 2223; do
        grep -E "[:.]${port}$" <<<"$listening" >/dev/null || return 1
    done
}
ssh_answers() {
    # A listening socket is not proof: in socket mode systemd holds the
    # ports even if sshd would die on start. Connect and require the SSH
    # protocol banner, which also activates ssh.service.
    python3 -c '
import socket, sys
try:
    with socket.create_connection(("127.0.0.1", 22), timeout=5) as s:
        sys.exit(0 if s.recv(64).startswith(b"SSH-") else 1)
except OSError:
    sys.exit(1)
'
}
SSH_SOCKET=0
wait_for_systemd_jobs
if systemctl is-enabled --quiet ssh.socket 2>/dev/null; then
    SSH_SOCKET=1
    log "$(msg ssh_socket_keeping)"
    systemctl daemon-reload
    if ! systemctl restart ssh.socket; then
        systemctl start ssh.socket || true
        die "$(msg ssh_socket_failed)"
    fi
else
    systemctl enable ssh >/dev/null 2>&1 || true
    systemctl restart ssh \
        || die "$(msg ssh_start_failed)"
fi
SSH_OK=0
for _ in 1 2 3 4 5; do
    if ssh_ports_listening && ssh_answers; then SSH_OK=1; break; fi
    sleep 2
done
[[ $SSH_OK -eq 1 ]] \
    || die "$(msg ssh_not_answering)"
log "$(msg ssh_answering)"

# --- Dropbear: distro package, not an old source build ---------------------
step "$(msg configuring_dropbear)"
set_default() {  # file key value, whether or not the line exists yet
    local file="$1" key="$2" value="$3"
    if grep -q "^${key}=" "$file"; then
        sed -i "s|^${key}=.*|${key}=${value}|" "$file"
    else
        echo "${key}=${value}" >> "$file"
    fi
}
set_default /etc/default/dropbear NO_START 0
set_default /etc/default/dropbear DROPBEAR_PORT 109
# Tunnel daemon, not admin SSH: no root login at all (-w), few auth
# tries, keepalives so dead phone tunnels are reaped. Password auth
# and TCP forwarding stay on (no -s/-j/-k); accounts are /bin/false
# in vps-tunnel. OpenSSH on 22/2222/2223 keeps admin as found and
# takes DNSTT on loopback 2223, root denied on that route only.
set_default /etc/default/dropbear DROPBEAR_EXTRA_ARGS "\"-p 143 -w -T 5 -K 60 -b $STATE_DIR/banner.txt\""
# Per-channel receive window (phone upload; download is the client's
# window). Credit returns after a third is drained, so 256 KiB capped
# one channel near 9 Mbit/s at 150 ms; 512 KiB doubles it without the
# RAM risk of 1 MiB x 100 channels on a 1 GB box.
set_default /etc/default/dropbear DROPBEAR_RECEIVE_WINDOW 524288
for keytype in rsa ecdsa ed25519; do
    key="/etc/dropbear/dropbear_${keytype}_host_key"
    if [[ ! -s "$key" ]] && ! dropbearkey -t "$keytype" -f "$key"; then
        # Dropbear before 2020.79 (Debian 10, Ubuntu 20.04) has no
        # ed25519 host keys at all; rsa/ecdsa still serve every client.
        if [[ "$keytype" == "ed25519" ]]; then
            rm -f "$key"
            warn "$(msg dropbear_no_ed25519)"
        else
            die "$(msg dropbear_key_failed "$keytype")"
        fi
    fi
done
# Dropbear before Debian 12 ships no systemd unit, only an init
# script; systemd's generated unit cannot be enabled, so write the
# same unit Debian 12 packages (same /etc/default/dropbear inputs)
# where the distro has none. Identified by its marker comment so
# uninstall removes exactly this file.
if [[ ! -e /lib/systemd/system/dropbear.service \
        && ! -e /usr/lib/systemd/system/dropbear.service ]]; then
    cat > /etc/systemd/system/dropbear.service <<'EOF'
# vps-autoscript: distro Dropbear has no systemd unit on this OS
[Unit]
Description=Lightweight SSH server
Documentation=man:dropbear(8)
After=network.target

[Service]
Environment=DROPBEAR_PORT=22 DROPBEAR_RECEIVE_WINDOW=65536
EnvironmentFile=-/etc/default/dropbear
ExecStart=/usr/sbin/dropbear -EF -p "$DROPBEAR_PORT" -W "$DROPBEAR_RECEIVE_WINDOW" $DROPBEAR_EXTRA_ARGS
KillMode=process
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
fi
# Dropbear 2019.78 is the default; a version explicitly chosen
# in the menu (or a manual override already on the box) survives
# reruns/updates and is never overridden. Apply before the
# restart below; if the default cannot be built/verified, the
# system Latest is used so the install never breaks.
"$LIB_DIR/manage.py" dropbear-version apply --no-restart \
    || warn "$(msg dropbear_reapply_failed)"
# A pre-systemd (sysv) Dropbear daemon can outlive updates and
# keep holding 109/143: the unit then fails to bind, verification
# fails and the update never completes. Stop the unit, kill any
# leftover dropbear listener still on 109/143 (only the listener;
# the restart can drop established Dropbear sessions, as any
# update restart does), clear the failed state, then start clean.
systemctl stop dropbear >/dev/null 2>&1 || true
for _db_sig in TERM KILL; do
    _db_pids="$(ss -tlnp '( sport = :109 or sport = :143 )' 2>/dev/null \
        | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u || true)"
    [[ -n "$_db_pids" ]] || break
    for _db_pid in $_db_pids; do
        if [[ "$(cat "/proc/$_db_pid/comm" 2>/dev/null)" == "dropbear" ]]; then
            kill -"$_db_sig" "$_db_pid" 2>/dev/null || true
        fi
    done
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        _db_listen="$(ss -tln '( sport = :109 or sport = :143 )' \
            2>/dev/null || true)"
        case "$_db_listen" in *LISTEN*) sleep 0.5 ;; *) break ;; esac
    done
done
systemctl reset-failed dropbear >/dev/null 2>&1 || true
systemctl enable --now dropbear
systemctl restart dropbear

# --- Xray: pinned official release, hash-verified, atomic swap. Done
# --- before TLS so the state file (which names the domain) already
# --- exists when the certbot deploy hook first runs; every Xray
# --- inbound is plain loopback or Shadowsocks, so none of them needs
# --- a certificate. The unit, user and paths below are the official
# --- installer's own layout, kept so existing boxes see no move. ----
step "$(msg installing_xray)"
sha256_of() { sha256sum "$1" | awk '{print $1}'; }
# The service user and layout the official installer creates.
if ! id xray >/dev/null 2>&1; then
    if command -v systemd-sysusers >/dev/null 2>&1; then
        systemd-sysusers - <<'EOF'
u xray - "Xray" /var/empty
EOF
    else
        useradd --system --no-create-home --home-dir /var/empty \
            --shell /usr/sbin/nologin xray
    fi
fi
[[ "$(id -u xray)" -ne 0 && "$(id -g xray)" -ne 0 ]] \
    || die "the xray user and its primary group must be non-root"
install -d -m 755 -o xray -g xray /usr/local/share/xray
install -d -m 750 -o root -g xray /usr/local/etc/xray
if [[ ! -e /usr/local/etc/xray/config.json ]]; then
    printf '{}
' > /usr/local/etc/xray/config.json
    chown root:xray /usr/local/etc/xray/config.json
    chmod 640 /usr/local/etc/xray/config.json
fi
install -d -m 700 -o xray -g xray /var/log/xray
if [[ -x /usr/local/bin/xray \
        && "$(sha256_of /usr/local/bin/xray)" == "$XRAY_BIN_SHA256" \
        && -s /usr/local/share/xray/geoip.dat \
        && "$(sha256_of /usr/local/share/xray/geoip.dat)" == "$XRAY_GEOIP_SHA256" \
        && -s /usr/local/share/xray/geosite.dat \
        && "$(sha256_of /usr/local/share/xray/geosite.dat)" == "$XRAY_GEOSITE_SHA256" ]]; then
    log "Xray $XRAY_VERSION already present and hash-verified; not downloading it again"
else
    XRAY_TMP="$(mktemp -d)"
    if ! curl -fsSL --retry 3 "$XRAY_URL" -o "$XRAY_TMP/Xray-linux-64.zip"; then
        rm -rf "$XRAY_TMP"
        die "$(msg download_install_failed "Xray")"
    fi
    if [[ ! -s "$XRAY_TMP/Xray-linux-64.zip" \
            || "$(sha256_of "$XRAY_TMP/Xray-linux-64.zip")" != "$XRAY_ZIP_SHA256" ]]; then
        rm -rf "$XRAY_TMP"
        die "$(msg download_install_failed "Xray")"
    fi
    if ! unzip -q -o "$XRAY_TMP/Xray-linux-64.zip" \
            xray geoip.dat geosite.dat -d "$XRAY_TMP"; then
        rm -rf "$XRAY_TMP"
        die "$(msg download_install_failed "Xray")"
    fi
    if [[ "$(sha256_of "$XRAY_TMP/xray")" != "$XRAY_BIN_SHA256" \
            || "$(sha256_of "$XRAY_TMP/geoip.dat")" != "$XRAY_GEOIP_SHA256" \
            || "$(sha256_of "$XRAY_TMP/geosite.dat")" != "$XRAY_GEOSITE_SHA256" ]]; then
        rm -rf "$XRAY_TMP"
        die "$(msg download_install_failed "Xray")"
    fi
    chmod 755 "$XRAY_TMP/xray"
    # The candidate must run and report the pinned version before it
    # replaces anything live.
    XRAY_CANDIDATE_VERSION="$("$XRAY_TMP/xray" version | awk 'NR == 1')"
    case "$XRAY_CANDIDATE_VERSION" in
        "Xray ${XRAY_VERSION#v} "*) ;;
        *) rm -rf "$XRAY_TMP"
        die "$(msg download_install_failed "Xray")"
            ;;
    esac
    # Rename, never truncate in place: a rerun may be replacing the
    # binary a running daemon is executing. Temp files sit in the
    # destination directories so each rename is atomic.
    XRAY_BIN_TMP="$(mktemp /usr/local/bin/.xray.XXXXXX)"
    cp "$XRAY_TMP/xray" "$XRAY_BIN_TMP"
    chmod 755 "$XRAY_BIN_TMP"
    mv "$XRAY_BIN_TMP" /usr/local/bin/xray
    for geo in geoip.dat geosite.dat; do
        GEO_TMP="$(mktemp "/usr/local/share/xray/.$geo.XXXXXX")"
        cp "$XRAY_TMP/$geo" "$GEO_TMP"
        chown xray:xray "$GEO_TMP"
        chmod 644 "$GEO_TMP"
        mv "$GEO_TMP" "/usr/local/share/xray/$geo"
    done
    rm -rf "$XRAY_TMP"
fi
[[ -x /usr/local/bin/xray ]] || die "$(msg xray_binary_missing)"
/usr/local/bin/xray version | awk 'NR == 1'  # not head: pipefail+SIGPIPE
# The official installer's units, rewritten every run exactly as it
# rewrote them, drop-ins included, so a stale confdir drop-in from
# some other install cannot point the service at another config.
install -d -m 755 /etc/systemd/system/xray.service.d
install -d -m 755 /etc/systemd/system/xray@.service.d
cat > /etc/systemd/system/xray.service <<'EOF'
[Unit]
Description=Xray Service
Documentation=https://xtls.github.io/
After=network.target nss-lookup.target

[Service]
User=xray
Group=xray
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
NoNewPrivileges=yes
UMask=0077
ExecStart=/usr/local/bin/xray run -config /usr/local/etc/xray/config.json
Restart=on-failure
RestartPreventExitStatus=23
LimitNPROC=10000
LimitNOFILE=1000000
RuntimeDirectory=xray
RuntimeDirectoryMode=0755

[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/xray@.service <<'EOF'
[Unit]
Description=Xray Service
Documentation=https://xtls.github.io/
After=network.target nss-lookup.target

[Service]
User=xray
Group=xray
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
NoNewPrivileges=yes
UMask=0077
ExecStart=/usr/local/bin/xray run -config /usr/local/etc/xray/%i.json
Restart=on-failure
RestartPreventExitStatus=23
LimitNPROC=10000
LimitNOFILE=1000000
RuntimeDirectory=xray-%i
RuntimeDirectoryMode=0755

[Install]
WantedBy=multi-user.target
EOF
chmod 644 /etc/systemd/system/xray.service /etc/systemd/system/xray@.service
for dropin in /etc/systemd/system/xray.service.d/10-donot_touch_single_conf.conf \
        /etc/systemd/system/xray@.service.d/10-donot_touch_single_conf.conf; do
    case "$dropin" in
        *xray@*) conf=/usr/local/etc/xray/%i.json ;;
        *) conf=/usr/local/etc/xray/config.json ;;
    esac
    printf '[Service]
ExecStart=
ExecStart=/usr/local/bin/xray run -config %s
' \
        "$conf" > "$dropin"
    chmod 644 "$dropin"
done
rm -f /etc/systemd/system/xray.service.d/10-donot_touch_multi_conf.conf \
    /etc/systemd/system/xray@.service.d/10-donot_touch_multi_conf.conf
systemctl daemon-reload

# The access log the limit enforcer reads lives here, so the directory
# must be writable by whoever the xray unit actually runs as.
XRAY_USER="$(systemctl show xray -p User --value 2>/dev/null || true)"
[[ -n "$XRAY_USER" ]] || XRAY_USER="nobody"
id "$XRAY_USER" >/dev/null 2>&1 || XRAY_USER="nobody"
install -d -m 750 -o "$XRAY_USER" -g root /var/log/vps-autoscript
# Root-run "xray -test" would otherwise create this root-owned and the
# service user could not open it (proven on a fresh VPS).
touch /var/log/vps-autoscript/xray-access.log
chown "$XRAY_USER:root" /var/log/vps-autoscript/xray-access.log
chmod 640 /var/log/vps-autoscript/xray-access.log

if [[ -s "$STATE_DIR/state.json" ]]; then
    log "$(msg existing_state)"
    DOMAIN="$DOMAIN" LANGUAGE="$LANGUAGE" LANGUAGE_EXPLICIT="$LANGUAGE_EXPLICIT" python3 - <<'PY'
import json, os
path = "/etc/vps-autoscript/state.json"
with open(path, encoding="utf-8") as fh:
    state = json.load(fh)
state["domain"] = os.environ["DOMAIN"]
# An explicit --lang on a rerun changes the global language; a state
# file with none yet (an original-edition install) takes the selected
# one. Otherwise the saved language is left exactly as found.
if os.environ.get("LANGUAGE_EXPLICIT") == "1" or not state.get("language"):
    state["language"] = os.environ["LANGUAGE"]
with open(path, "w", encoding="utf-8") as fh:
    json.dump(state, fh, indent=2)
PY
    chmod 600 "$STATE_DIR/state.json"
    "$LIB_DIR/manage.py" render --no-restart
else
    VPS_AUTOSCRIPT_LANGUAGE="$LANGUAGE" "$LIB_DIR/manage.py" init "$DOMAIN"
fi
systemctl enable --now xray
systemctl restart xray
sleep 2  # Type=simple: restart succeeds even if xray exits immediately
systemctl is-active --quiet xray || die "$(msg xray_died)"

# --- Stable TLS files and the refresh script certbot calls on renewal ----
# HAProxy and nginx masters start as root and read keys before dropping
# privileges, but HAProxy reloads and stunnel restarts are not the place
# to rely on that alone: keys are 0640 root:ssl-cert and the daemons that
# need them are in ssl-cert, never world-readable.
for tls_user in haproxy stunnel4; do
    id "$tls_user" >/dev/null 2>&1 && usermod -aG ssl-cert "$tls_user"
done
cat > "$LIB_DIR/tls-refresh.sh" <<'EOF'
#!/usr/bin/env bash
# Rebuild the stable TLS files from the certbot lineage and reload the
# daemons that serve them. Used by the installer and as certbot's deploy
# hook, so a renewal can never leave HAProxy holding an expired bundle.
set -Eeuo pipefail
STATE_DIR="/etc/vps-autoscript"
TLS_DIR="$STATE_DIR/tls"
DOMAIN="${1:-}"
if [ -z "$DOMAIN" ]; then
    DOMAIN="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["domain"])' "$STATE_DIR/state.json")"
fi
SRC="/etc/letsencrypt/live/$DOMAIN"
[ -s "$SRC/fullchain.pem" ] || { echo "missing $SRC/fullchain.pem" >&2; exit 1; }
[ -s "$SRC/privkey.pem" ] || { echo "missing $SRC/privkey.pem" >&2; exit 1; }
install -d -m 750 -o root -g ssl-cert "$TLS_DIR"
install -m 644 -o root -g ssl-cert "$SRC/fullchain.pem" "$TLS_DIR/fullchain.pem"
install -m 640 -o root -g ssl-cert "$SRC/privkey.pem" "$TLS_DIR/privkey.pem"
TMP="$(mktemp "$TLS_DIR/.haproxy.pem.XXXXXX")"
trap 'rm -f "$TMP"' EXIT
cat "$TLS_DIR/fullchain.pem" "$TLS_DIR/privkey.pem" > "$TMP"
chown root:ssl-cert "$TMP"
chmod 640 "$TMP"
[ -s "$TMP" ] || { echo "HAProxy TLS bundle came out empty" >&2; exit 1; }
mv "$TMP" "$TLS_DIR/haproxy.pem"
trap - EXIT
if systemctl is-active --quiet haproxy; then systemctl reload haproxy; fi
if systemctl is-active --quiet nginx; then systemctl reload nginx; fi
# stunnel reads its certificate only at startup.
if systemctl is-active --quiet vps-autoscript-stunnel; then
    systemctl restart vps-autoscript-stunnel
fi
# The web panel reads its TLS certificate only at startup, like stunnel.
# Only when it is actually running: an unconfigured or disabled panel
# must not be switched on by a certificate renewal.
if systemctl is-active --quiet vps-autoscript-web-panel; then
    systemctl restart vps-autoscript-web-panel
fi
# Hysteria2 is deliberately not restarted here: it re-reads the
# certificate files on each handshake, so a renewal reaches it by
# itself and no live Hysteria2 connection has to drop for one.
EOF
chmod 755 "$LIB_DIR/tls-refresh.sh"
mkdir -p /etc/letsencrypt/renewal-hooks/deploy
cat > /etc/letsencrypt/renewal-hooks/deploy/vps-autoscript.sh <<EOF
#!/bin/sh
exec $LIB_DIR/tls-refresh.sh
EOF
chmod 755 /etc/letsencrypt/renewal-hooks/deploy/vps-autoscript.sh

# --- nginx: loopback backends always, gRPC TLS front once a certificate
# --- exists ---------------------------------------------------------------
# The three gRPC locations, once, for both gRPC servers (2053 TLS and
# the loopback h2c server behind HAProxy), so they cannot drift. The
# argument is the nginx variable holding the real client address:
# $remote_addr on 2053, $proxy_protocol_addr behind HAProxy's PROXY v2.
# grpc_set_header overwrites any client-supplied X-Forwarded-For /
# X-Real-IP, which is what makes Xray trusting X-Forwarded-For
# (sockopt.trustedXForwardedFor in manage.py) safe from the internet:
# the inbounds are loopback-only and only nginx can write the header.
nginx_grpc_locations() {
    local real_ip="$1"
    cat <<EOF
    location /vmess-grpc {
        grpc_pass grpc://127.0.0.1:10005;
        grpc_buffer_size 64k;
        grpc_read_timeout 86400s;
        grpc_send_timeout 86400s;
        grpc_set_header X-Forwarded-For $real_ip;
        grpc_set_header X-Real-IP $real_ip;
    }
    location /vless-grpc {
        grpc_pass grpc://127.0.0.1:10006;
        grpc_buffer_size 64k;
        grpc_read_timeout 86400s;
        grpc_send_timeout 86400s;
        grpc_set_header X-Forwarded-For $real_ip;
        grpc_set_header X-Real-IP $real_ip;
    }
    location /trojan-grpc {
        grpc_pass grpc://127.0.0.1:10007;
        grpc_buffer_size 64k;
        grpc_read_timeout 86400s;
        grpc_send_timeout 86400s;
        grpc_set_header X-Forwarded-For $real_ip;
        grpc_set_header X-Real-IP $real_ip;
    }
EOF
}

write_nginx_config() {
    # nginx 1.25.1+ deprecates "listen ... http2" for "http2 on";
    # older nginx (Debian 10-12, Ubuntu 20.04-24.04) does not know the
    # new directive. Keyed to the nginx version, not the distro.
    local grpc_listen='listen 2053 ssl http2;'
    local h2c_listen='listen 127.0.0.1:10008 http2 proxy_protocol;'
    local nginx_version nginx_major nginx_minor nginx_patch
    nginx_version="$(nginx -v 2>&1 | sed -nE 's#.*nginx/([0-9]+)\.([0-9]+)\.([0-9]+).*#\1 \2 \3#p')"
    if [[ -n "$nginx_version" ]]; then
        read -r nginx_major nginx_minor nginx_patch <<<"$nginx_version"
        if (( nginx_major > 1 || nginx_minor > 25 \
                || (nginx_minor == 25 && nginx_patch >= 1) )); then
            grpc_listen=$'listen 2053 ssl;\n    http2 on;'
            h2c_listen=$'listen 127.0.0.1:10008 proxy_protocol;\n    http2 on;'
        fi
    fi
    mkdir -p /var/www/html
    if [[ ! -s /var/www/html/index.html ]]; then
        printf '<!doctype html><title>%s</title><p>OK</p>\n' "$DOMAIN" > /var/www/html/index.html
    fi
    cat > /etc/nginx/sites-available/vps-autoscript <<EOF
# vps-autoscript: HAProxy is the public front; this server is loopback
# only, for the ACME webroot, the plain site and client downloads.
server {
    listen 127.0.0.1:10080 default_server;
    server_name $DOMAIN _;
    root /var/www/html;

    location /.well-known/acme-challenge/ { try_files \$uri =404; }
    location / { try_files \$uri \$uri/ =404; }

    # Unguessable token path. A generated index.html (not autoindex)
    # makes the directory URL on account cards list the profiles;
    # without it nginx answers 403 even though the files exist.
    location /clients-$DOWNLOAD_TOKEN/ {
        alias $STATE_DIR/clients/;
        index index.html;
        autoindex off;
        add_header Cache-Control "no-store";
    }
}
EOF
    # gRPC behind HAProxy: 443 (TLS already terminated there) and 80
    # (clear h2c). HAProxy recognised the HTTP/2 preface and sends
    # PROXY v2, so $proxy_protocol_addr is the real client. No
    # certificate is needed, so this is emitted always -- the HAProxy
    # backend exists even in pre-cert http mode, and ACME is untouched.
    # Same 512k per-stream window as 2053 (measured there; see below).
    {
        cat <<EOF

# Xray gRPC behind HAProxy (443 TLS / 80 plain): loopback h2c only.
server {
    $h2c_listen
    server_name $DOMAIN;

    tcp_nodelay on;
    http2_body_preread_size 512k;

    root /var/www/html;
    client_max_body_size 0;
    location / { return 404; }

EOF
        nginx_grpc_locations '$proxy_protocol_addr'
        printf '}\n'
    } >> /etc/nginx/sites-available/vps-autoscript
    if [[ -s "$TLS_DIR/fullchain.pem" && -s "$TLS_DIR/privkey.pem" ]]; then
        {
        cat <<EOF

# Xray gRPC inbounds are plain loopback; TLS and HTTP/2 end here.
server {
    $grpc_listen
    server_name $DOMAIN;

    ssl_certificate $TLS_DIR/fullchain.pem;
    ssl_certificate_key $TLS_DIR/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers off;
    # tcp_nodelay already defaults on in nginx; written out so nobody
    # has to wonder. ssl_buffer_size 4k is nginx's own smaller-record
    # suggestion for time to first byte (the trade is slightly more
    # record overhead on bulk), grpc_buffer_size 64k below is fewer
    # reads and syscalls on one vCPU -- a read returns what is there,
    # it never waits to fill -- and a shared session cache, which
    # Ubuntu ships none of here, lets a reconnecting phone skip a full
    # TLS 1.2 handshake. Plain directives, valid on 1.18 to 1.28.
    # http2_body_preread_size is the one that was costing real speed:
    # despite the name it is also the HTTP/2 per-stream receive window
    # nginx advertises, and its 64k default caps a single gRPC upload
    # at about 3.3 Mbit/s at 150 ms (measured with real Xray through
    # this nginx shape: 3.32 at the default, 24.4 at 512k, download
    # unchanged either way -- that window is the phone client's).
    # grpc_buffer_size below never moved it. 512k, not 1m or 2m: the
    # buffer is per stream with a body, 128 streams a connection by
    # default, so 512k bounds a hostile connection at 64 MiB of
    # window on a 1 GB box and still puts one upload above most phone
    # uplinks. A server-context directive since long before 1.18; the
    # 26.04 gate above is only the listen form 1.25 deprecated.
    tcp_nodelay on;
    ssl_buffer_size 4k;
    ssl_session_cache shared:vps_grpc:5m;
    ssl_session_timeout 4h;
    http2_body_preread_size 512k;

    root /var/www/html;
    client_max_body_size 0;
    location / { return 404; }

EOF
        nginx_grpc_locations '$remote_addr'
        printf '}\n'
        } >> /etc/nginx/sites-available/vps-autoscript
    fi
    chmod 640 /etc/nginx/sites-available/vps-autoscript
    ln -sf /etc/nginx/sites-available/vps-autoscript /etc/nginx/sites-enabled/vps-autoscript
    rm -f /etc/nginx/sites-enabled/default
    nginx -t
}

# --- HAProxy: the public HTTP/TLS front, in TCP mode ----------------------
# HTTP mode was the bug this replaces. It parsed injector payloads as
# HTTP and answered each pipelined block in turn (200 from nginx, then
# 405, then 400 -- since 2.4 HAProxy also rejects a bare
# "Upgrade: websocket" with no Sec-WebSocket-Key, and no option turns
# that off), so a DarkTunnel / HTTP Injector payload with any other
# path, host or method, or more than one block, could never reach SSH.
#
# TCP mode parses nothing. Inspection ends as soon as the first line is
# complete -- no added latency for Xray, whose request line arrives at
# once, and a request line split across packets is still waited for --
# or after 5s for a client that says nothing. The reserved paths are
# then recognised from that first line alone, with a path boundary so
# /vlessXYZ is a payload and not Xray (a query string is fine:
# /vless?ed=2048), and routed exactly as before, PROXY protocol v2 and
# all, so Xray and the WebSocket proxies still see the real client
# address that IP limits are counted from. ACME and the client
# downloads go to nginx; the download pattern is generic on purpose,
# because this config is 0644 and the token must never be written into
# it (nginx, whose site is 0640, is the only thing that knows it, and a
# wrong token is its 404). Everything else -- any method, path, host,
# version, headers or number of blocks, CONNECT, a bare SSH banner, or
# silence -- is the SSH payload proxy's, never the web site. The one
# exception, on 80 and 443 only: a first line that is exactly the
# HTTP/2 client preface ("PRI * HTTP/2.0") is gRPC, not SSH. Routing
# is by those decrypted bytes, never by ALPN, so a payload app that
# negotiates h2 and then writes an HTTP/1.1 payload still reaches SSH,
# and a gRPC client that negotiates http/1.1 or nothing still reaches
# gRPC. The preface's first newline is byte 16, so the accept rule
# below already fires on it: no new delay for any connection.
#
# req.payload(0,0), not a length: a length longer than what has
# arrived extracts nothing at all, which was tested the slow way.
# Case-sensitive, like the paths themselves. What TCP mode gives up:
# HAProxy no longer adds X-Real-IP / X-Forwarded-For, so nginx's own
# log shows loopback for ACME and downloads (HAProxy's tcp log has the
# real client), and there is no HTTP keep-alive to manage -- nginx
# still speaks it end to end on the two paths that reach it.
haproxy_routes() {
    cat <<'EOF'
    tcp-request inspect-delay 5s
    tcp-request content accept if { req.payload(0,0) -m reg \n }
    acl p_ssh_ws  req.payload(0,0) -m reg ^[^[:space:]]+[[:space:]]+/ssh-ws([/?]|[[:space:]]|$)
    acl p_ovpn_ws req.payload(0,0) -m reg ^[^[:space:]]+[[:space:]]+/ovpn-ws([/?]|[[:space:]]|$)
    acl p_vmess   req.payload(0,0) -m reg ^[^[:space:]]+[[:space:]]+/vmess([/?]|[[:space:]]|$)
    acl p_vless   req.payload(0,0) -m reg ^[^[:space:]]+[[:space:]]+/vless([/?]|[[:space:]]|$)
    acl p_trojan  req.payload(0,0) -m reg ^[^[:space:]]+[[:space:]]+/trojan([/?]|[[:space:]]|$)
    acl p_ss      req.payload(0,0) -m reg ^[^[:space:]]+[[:space:]]+/ss([/?]|[[:space:]]|$)
    acl p_web     req.payload(0,0) -m reg ^[^[:space:]]+[[:space:]]+/(clients-[A-Za-z0-9_-]+/|\.well-known/acme-challenge/)
    # HTTP/2 client preface, first line only: "PRI * HTTP/2.0\r\n".
    # 16 bytes, not the full 24: inspection ends at that first \n, so a
    # preface split across packets may have nothing after it yet.
    # Binary, not regex: SETTINGS frames with NULs may follow in the
    # same packet. Shorter openings extract nothing and never match.
    acl p_h2      req.payload(0,16) -m bin 505249202a20485454502f322e300d0a
    # /ssh-ws before /ss, reserved paths before the payload proxy.
    use_backend ssh_ws  if p_ssh_ws
    use_backend ovpn_ws if p_ovpn_ws
    use_backend vmess   if p_vmess
    use_backend vless   if p_vless
    use_backend trojan  if p_trojan
    use_backend ss      if p_ss
    use_backend web     if p_web
    # Last, before the payload default: the preface's second token is
    # "*", so no reserved-path ACL can match it, and WS/ACME/download
    # connections never even evaluate this rule. 443 and 80 only.
    use_backend grpc_h2c if p_h2 { dst_port 80 443 }
    default_backend ssh_payload
EOF
}

# No Nagle knob is written here because HAProxy 2.4 has none: there is
# no nodelay keyword in defaults, bind or server (a config carrying one
# fails haproxy -c), and none is needed -- in pure TCP mode HAProxy
# already disables Nagle itself. option http-no-delay is HTTP-body only
# and tcp-smart-accept would fight the inspect-delay above, so neither
# belongs in this config either.
write_haproxy_config() {
    local mode="$1"   # http (before a certificate exists) or full
    {
        cat <<'EOF'
# vps-autoscript HAProxy front. Regenerated by install.sh.
global
    log /dev/log local0
    log /dev/log local1 notice
    user haproxy
    group haproxy
    maxconn 8192
    tune.bufsize 32768
    # Session resumption stays on (no no-tls-tickets): tunnel apps
    # reconnect constantly, and a resumed TLS 1.2 handshake is a round
    # trip and a certificate verify saved on a far phone. Ticket keys
    # are this process's own and die with it.
    ssl-default-bind-options ssl-min-ver TLSv1.2
    tune.ssl.lifetime 3600

defaults
    log global
    mode tcp
    option tcplog
    option dontlognull
    option tcpka
    retries 3
    timeout connect 10s
    timeout queue 1m
    timeout client 86400s
    timeout server 86400s

frontend http_in
    bind :80
    bind :8080
    bind :8880
EOF
        haproxy_routes
        if [[ "$mode" == "full" ]]; then
            cat <<EOF

frontend https_in
    # http/1.1 first on purpose: ALPN is server preference, so
    # clients offering both (browsers, downloads, payload apps) keep
    # http/1.1 exactly as before; only h2-only gRPC clients negotiate
    # h2. Routing is by preface bytes, never ALPN.
    bind :443 ssl crt $TLS_DIR/haproxy.pem alpn http/1.1,h2
    bind :8443 ssl crt $TLS_DIR/haproxy.pem alpn http/1.1
    bind :2096 ssl crt $TLS_DIR/haproxy.pem alpn http/1.1
    bind :2087 ssl crt $TLS_DIR/haproxy.pem alpn http/1.1
EOF
            haproxy_routes
        fi
        cat <<'EOF'

backend vmess
    server xray 127.0.0.1:10001 send-proxy-v2

backend vless
    server xray 127.0.0.1:10002 send-proxy-v2

backend trojan
    server xray 127.0.0.1:10003 send-proxy-v2

backend ss
    server xray 127.0.0.1:10004 send-proxy-v2

backend ssh_ws
    server ws 127.0.0.1:10015 send-proxy-v2

backend ovpn_ws
    server ws 127.0.0.1:10012 send-proxy-v2

backend web
    server nginx 127.0.0.1:10080

backend grpc_h2c
    server nginx 127.0.0.1:10008 send-proxy-v2

backend ssh_payload
    server payload 127.0.0.1:10016 send-proxy-v2
EOF
    } > /etc/haproxy/haproxy.cfg
    chmod 644 /etc/haproxy/haproxy.cfg
    haproxy -c -f /etc/haproxy/haproxy.cfg
}

# maxconn 8192 needs the file descriptors to go with it, whatever the
# manager default on this box happens to be.
mkdir -p /etc/systemd/system/haproxy.service.d
cat > /etc/systemd/system/haproxy.service.d/99-vps-autoscript.conf <<'EOF'
[Service]
LimitNOFILE=65535
EOF
systemctl daemon-reload

# --- TLS: nginx backend and HAProxy HTTP first, so webroot issuance and
# --- every later renewal work through the real front door, then the full
# --- configuration. ECDSA P-384, and the result is checked before any
# --- daemon is pointed at it. ---------------------------------------------
step "$(msg starting_nginx_haproxy)"
write_nginx_config
systemctl enable --now nginx
systemctl reload nginx
write_haproxy_config http
systemctl enable --now haproxy
systemctl restart haproxy

step "$(msg requesting_tls "$DOMAIN")"
CERTBOT_ARGS=(certonly --webroot -w /var/www/html -d "$DOMAIN"
              --non-interactive --agree-tos --keep-until-expiring)
# --key-type arrived in certbot 1.10; Debian 10 (0.31) and Ubuntu
# 20.04 (0.40) reject it, so there the certificate is RSA.
if certbot --help all 2>/dev/null | grep -- '--key-type' >/dev/null; then
    CERTBOT_ARGS+=(--key-type ecdsa --elliptic-curve secp384r1)
else
    warn "$(msg certbot_rsa)"
fi
if [[ -n "$EMAIL" ]]; then
    CERTBOT_ARGS+=(--email "$EMAIL")
else
    CERTBOT_ARGS+=(--register-unsafely-without-email)
fi
# Certbot's own output is shown and logged as before, and kept just long
# enough to name the common failure plainly. Rebuilding a VPS a few times
# with the same domain hits Let's Encrypt's duplicate-certificate limit
# (5 for the same name in 7 days); without this, the operator who missed
# two lines of Certbot output opens the menu, sees every TLS service red,
# and reasonably concludes the script is broken. It is not finished, which
# is a different thing, and a rerun is the whole fix.
CERTBOT_OUT="$(mktemp)"
if ! certbot "${CERTBOT_ARGS[@]}" 2>&1 | tee "$CERTBOT_OUT"; then
    if grep -qiE 'too many (certificates|failed|new orders|accounts)|rate.?limit' "$CERTBOT_OUT"; then
        CERTBOT_RETRY="$(sed -nE 's/.*retry after ([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} UTC).*/\1/p' "$CERTBOT_OUT" | awk 'NR == 1')"
        rm -f "$CERTBOT_OUT"
        if [[ -n "$CERTBOT_RETRY" ]]; then
            CERTBOT_HEAD="$(msg certbot_rate_limit_retry "$DOMAIN" "$CERTBOT_RETRY")"
        else
            CERTBOT_HEAD="$(msg certbot_rate_limit "$DOMAIN")"
        fi
        die "$CERTBOT_HEAD"$'\n'"$(msg certbot_rate_limit_body)"
    fi
    rm -f "$CERTBOT_OUT"
    die "$(msg certbot_failed "$DOMAIN")"
fi
rm -f "$CERTBOT_OUT"
[[ -s "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" && -s "/etc/letsencrypt/live/$DOMAIN/privkey.pem" ]] \
    || die "$(msg certbot_missing)"
"$LIB_DIR/tls-refresh.sh" "$DOMAIN"
for tls_file in fullchain.pem privkey.pem haproxy.pem; do
    [[ -s "$TLS_DIR/$tls_file" ]] || die "$(msg tls_file_missing "$TLS_DIR/$tls_file")"
done
openssl x509 -in "$TLS_DIR/fullchain.pem" -noout -subject -enddate

step "$(msg switching_tls)"
write_nginx_config
systemctl reload nginx
write_haproxy_config full
systemctl reload haproxy

# --- SSH over SSL: Ubuntu's stunnel4 binary under our own unit. The
# --- legacy stunnel4 init script is left disabled and the package's
# --- per-config template is not used, so exactly one thing owns these
# --- ports and the manager knows its name. foreground=yes because the
# --- unit is Type=simple. --------------------------------------------------
step "$(msg configuring_stunnel)"
systemctl disable stunnel4.service >/dev/null 2>&1 || true
mkdir -p /etc/stunnel
cat > /etc/stunnel/vps-autoscript.conf <<EOF
foreground = yes
pid =
setuid = stunnel4
setgid = stunnel4
cert = $TLS_DIR/fullchain.pem
key = $TLS_DIR/privkey.pem
sslVersionMin = TLSv1.2
socket = a:SO_REUSEADDR=1
socket = l:TCP_NODELAY=1
socket = r:TCP_NODELAY=1

[ssh-ssl-445]
accept = 445
connect = 127.0.0.1:109

[ssh-ssl-777]
accept = 777
connect = 127.0.0.1:109
EOF
cat > /etc/systemd/system/vps-autoscript-stunnel.service <<'EOF'
[Unit]
Description=SSH over SSL (vps-autoscript stunnel)
After=network.target dropbear.service openvpn-server@server-tcp.service
Wants=dropbear.service openvpn-server@server-tcp.service

[Service]
Type=simple
ExecStart=/usr/bin/stunnel4 /etc/stunnel/vps-autoscript.conf
Restart=on-failure
RestartSec=3
PrivateTmp=yes
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

# --- WebSocket proxies: one program, two units -----------------------------
write_ws_unit() {
    local unit="$1" what="$2" port="$3" upstream="$4" after="$5"
    cat > "/etc/systemd/system/${unit}.service" <<EOF
[Unit]
Description=$what over WebSocket proxy (vps-autoscript)
After=network.target $after
Wants=$after

[Service]
Environment=WS_LISTEN_HOST=127.0.0.1
Environment=WS_LISTEN_PORT=$port
Environment=WS_UPSTREAM_HOST=127.0.0.1
Environment=WS_UPSTREAM_PORT=$upstream
ExecStart=/usr/bin/python3 $LIB_DIR/ssh_ws_proxy.py
Restart=on-failure
RestartSec=3
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
}
write_ws_unit ssh-ws SSH 10015 143 dropbear.service
write_ws_unit ovpn-ws OpenVPN 10012 1194 openvpn-server@server-tcp.service

# --- Payload proxy: every non-reserved payload HAProxy sees ----------------
# Loopback only, fixed upstreams (Dropbear 143, OpenVPN TCP 1194),
# DynamicUser like the WebSocket proxies. It absorbs however many
# header blocks the app sent, answers one 101 to waiting apps
# (silent if the protocol already started), then routes by the
# first protocol bytes: SSH banner to Dropbear, OpenVPN packet to
# OpenVPN; see ssh_payload_proxy.py.
cat > /etc/systemd/system/vps-autoscript-ssh-payload.service <<EOF
[Unit]
Description=Any-payload SSH/OpenVPN injector proxy (vps-autoscript)
After=network.target dropbear.service openvpn-server@server-tcp.service
Wants=dropbear.service openvpn-server@server-tcp.service

[Service]
Environment=PAYLOAD_LISTEN_HOST=127.0.0.1
Environment=PAYLOAD_LISTEN_PORT=10016
Environment=PAYLOAD_UPSTREAM_HOST=127.0.0.1
Environment=PAYLOAD_UPSTREAM_PORT=143
Environment=PAYLOAD_OPENVPN_HOST=127.0.0.1
Environment=PAYLOAD_OPENVPN_PORT=1194
ExecStart=/usr/bin/python3 $LIB_DIR/ssh_payload_proxy.py
Restart=on-failure
RestartSec=3
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

# --- UDP gateway (7100/7200/7300) ------------------------------------------
# Ubuntu has no badvpn package, and the usual alternative in these
# scripts is an unlabelled binary pulled from somebody's GitHub. This is
# an original implementation of the same wire protocol tunnel apps
# speak (2-byte little-endian length, flags, little-endian connection
# id, address in network order, payload), so clients need no changes.
# Loopback only: it is reachable through an authenticated SSH tunnel,
# and it refuses private destinations so it cannot be used to poke at
# services on this box.
step "$(msg installing_udpgw)"
cat > "$LIB_DIR/udpgw.py" <<'PYEOF'
#!/usr/bin/env python3
"""UDP gateway for vps-autoscript: UDP datagrams over one TCP stream.

Original code, standard library only, wire-compatible with the
badvpn-udpgw protocol tunnel clients already speak:

  uint16le length of everything after it
  uint8    flags (1 keepalive, 2 rebind, 4 DNS, 8 IPv6)
  uint16le connection id
  address  4 or 16 bytes of IP plus a big-endian port (data only)
  payload  the UDP datagram

Usage: udpgw.py <port>   (always bound to 127.0.0.1)
"""
import ipaddress
import socket
import struct
import sys
import threading
from collections import OrderedDict

KEEPALIVE, REBIND, DNS, IPV6 = 0x01, 0x02, 0x04, 0x08
DNS_V4 = ("1.1.1.1", 53)
DNS_V6 = ("2606:4700:4700::1111", 53)
MAX_CONNECTIONS = 256          # UDP flows per TCP client
MAX_MESSAGE = 65535


def read_exact(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise ConnectionError("client closed")
        data += chunk
    return data


def message(flags, conid, host, port, payload):
    if ":" in host:
        address = socket.inet_pton(socket.AF_INET6, host)
        flags |= IPV6
    else:
        address = socket.inet_aton(host)
    body = (struct.pack("<BH", flags, conid) + address
            + struct.pack("!H", port) + payload)
    return struct.pack("<H", len(body)) + body


class Flow:
    """One UDP socket for one connection id, with its reply thread."""

    def __init__(self, client, send_lock, conid, family):
        self.client = client
        self.send_lock = send_lock
        self.conid = conid
        self.sock = socket.socket(family, socket.SOCK_DGRAM)
        # A timeout, because close() does not wake a thread blocked in
        # recvfrom: live, one phone left 695 threads and 694 leaked UDP
        # sockets here. The reply thread rechecks closed and exits.
        self.sock.settimeout(5)
        self.requested = None      # (host, port) the client asked for
        self.transparent_dns = False
        self.closed = False
        threading.Thread(target=self._replies, daemon=True).start()

    def _replies(self):
        while not self.closed:
            try:
                payload, sender = self.sock.recvfrom(65535)
            except (socket.timeout, TimeoutError):
                continue
            except OSError:
                return
            # A DNS query redirected to our resolver must look as if the
            # address the client named answered it.
            host, port = (self.requested if self.transparent_dns
                          and self.requested else (sender[0], sender[1]))
            try:
                with self.send_lock:
                    self.client.sendall(
                        message(0, self.conid, host, port, payload))
            except OSError:
                return

    def close(self):
        self.closed = True
        self.sock.close()


def handle(client):
    flows = OrderedDict()
    send_lock = threading.Lock()
    try:
        # Datagrams over one TCP stream: Nagle would hold a small DNS
        # reply behind an unacknowledged segment for no gain.
        try:
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        client.settimeout(300)
        while True:
            length = struct.unpack("<H", read_exact(client, 2))[0]
            if length < 3 or length > MAX_MESSAGE:
                return
            body = read_exact(client, length)
            flags, conid = struct.unpack("<BH", body[:3])
            if flags & KEEPALIVE:
                continue
            ipv6 = bool(flags & IPV6)
            addr_len = 16 if ipv6 else 4
            if len(body) < 3 + addr_len + 2:
                return
            raw = body[3:3 + addr_len]
            host = (socket.inet_ntop(socket.AF_INET6, raw) if ipv6
                    else socket.inet_ntoa(raw))
            port = struct.unpack("!H", body[3 + addr_len:5 + addr_len])[0]
            payload = body[5 + addr_len:]
            if flags & REBIND and conid in flows:
                flows.pop(conid).close()
            destination = (DNS_V6 if ipv6 else DNS_V4) if flags & DNS \
                else (host, port)
            if not ipaddress.ip_address(destination[0]).is_global:
                continue           # never relay into this box or its LAN
            flow = flows.get(conid)
            if flow is None:
                if len(flows) >= MAX_CONNECTIONS:
                    flows.popitem(last=False)[1].close()
                flow = Flow(client, send_lock, conid,
                            socket.AF_INET6 if ipv6 else socket.AF_INET)
                flows[conid] = flow
            flows.move_to_end(conid)
            flow.requested = (host, port)
            flow.transparent_dns = bool(flags & DNS)
            try:
                flow.sock.sendto(payload, destination)
            except OSError:
                continue
    except (ConnectionError, OSError, ValueError, struct.error):
        pass
    finally:
        for flow in flows.values():
            flow.close()
        client.close()


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 7300
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", port))
    server.listen(128)
    print(f"udpgw listening on 127.0.0.1:{port}", flush=True)
    while True:
        client, _ = server.accept()
        threading.Thread(target=handle, args=(client,), daemon=True).start()


if __name__ == "__main__":
    main()
PYEOF
chmod 755 "$LIB_DIR/udpgw.py"
python3 -m py_compile "$LIB_DIR/udpgw.py"
cat > /etc/systemd/system/vps-autoscript-udpgw@.service <<EOF
[Unit]
Description=UDP gateway on 127.0.0.1:%i (vps-autoscript)
After=network.target

[Service]
ExecStart=/usr/bin/python3 $LIB_DIR/udpgw.py %i
Restart=on-failure
RestartSec=3
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

# --- OpenVPN: PKI generated locally, PAM username/password auth -----------
step "$(msg setting_openvpn)"
if [[ ! -s "$STATE_DIR/pki/pki/ca.crt" || ! -s "$STATE_DIR/pki/pki/issued/server.crt" \
        || ! -s "$STATE_DIR/pki/pki/private/server.key" || ! -s "$STATE_DIR/pki/ta.key" ]]; then
    rm -rf "$STATE_DIR/pki"
    make-cadir "$STATE_DIR/pki"
    (
        cd "$STATE_DIR/pki"
        export EASYRSA_BATCH=1
        ./easyrsa init-pki
        # CN only for the CA: Easy-RSA 3.1 (24.04) refuses an external
        # commonName on build-server-full, whose CN is the name given.
        EASYRSA_REQ_CN="vps-autoscript" ./easyrsa build-ca nopass
        ./easyrsa build-server-full server nopass
    )
    # --genkey secret is OpenVPN 2.5+ syntax; 2.4 (Debian 10, Ubuntu
    # 20.04) wants --genkey --secret.
    if [[ "$(openvpn --version 2>/dev/null)" =~ OpenVPN\ 2\.[0-4]\. ]]; then
        openvpn --genkey --secret "$STATE_DIR/pki/ta.key"
    else
        openvpn --genkey secret "$STATE_DIR/pki/ta.key"
    fi
fi
install -m 644 "$STATE_DIR/pki/pki/ca.crt" /etc/openvpn/server/ca.crt
install -m 644 "$STATE_DIR/pki/pki/issued/server.crt" /etc/openvpn/server/server.crt
install -m 600 "$STATE_DIR/pki/pki/private/server.key" /etc/openvpn/server/server.key
install -m 600 "$STATE_DIR/pki/ta.key" /etc/openvpn/server/ta.key
for f in ca.crt server.crt server.key ta.key; do
    [[ -s "/etc/openvpn/server/$f" ]] || die "$(msg openvpn_file_missing "$f")"
done
PAM_PLUGIN="$(dpkg -L openvpn | grep 'openvpn-plugin-auth-pam.so$' | awk 'NR == 1')"
[[ -n "$PAM_PLUGIN" && -e "$PAM_PLUGIN" ]] || die "$(msg openvpn_pam_missing)"

write_openvpn() {
    local proto="$1" subnet="$2" mgmt=10020
    # data-ciphers is OpenVPN 2.5+; 2.4 calls the same list ncp-ciphers
    # and refuses the unknown option.
    local cipher_directive="data-ciphers"
    if [[ "$(openvpn --version 2>/dev/null)" =~ OpenVPN\ 2\.[0-4]\. ]]; then
        cipher_directive="ncp-ciphers"
    fi
    [[ "$proto" == "udp" ]] && mgmt=10021
    local gateway="${subnet%.0}.1"
    # Explicit routes covering all IPv4 EXCEPT this server's own
    # /32, instead of redirect-gateway + a net_gateway exclusion.
    # Live 2026-12-17: HTTP Custom ignored the pushed exclusion
    # (zero panel hits after two reconnects, push reply correct),
    # and its core dropped inner packets to the server IP. An
    # explicit included-route list needs no exclusion support:
    # Android VpnService simply never routes the server IP into
    # the tunnel, so panel traffic goes direct. Fall back to
    # redirect-gateway only if the public IPv4 is unknown.
    local route_pushes=""
    if [[ "$SERVER_IPV4" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        local -a octets
        IFS=. read -ra octets <<< "$SERVER_IPV4"
        local ip_int=$(( (octets[0]<<24) | (octets[1]<<16) | (octets[2]<<8) | octets[3] ))
        local prefix bit keep sibling mask
        for ((prefix=1; prefix<=32; prefix++)); do
            bit=$((1 << (32-prefix)))
            keep=$(( prefix == 1 ? 0 : (0xFFFFFFFF << (33-prefix)) & 0xFFFFFFFF ))
            sibling=$(( (ip_int & (keep | bit)) ^ bit ))
            mask=$(( (0xFFFFFFFF << (32-prefix)) & 0xFFFFFFFF ))
            route_pushes+="push \"route $((sibling>>24&255)).$((sibling>>16&255)).$((sibling>>8&255)).$((sibling&255)) $((mask>>24&255)).$((mask>>16&255)).$((mask>>8&255)).$((mask&255))\""$'\n'
        done
    else
        route_pushes='push "redirect-gateway def1 bypass-dhcp"'$'\n'
    fi
    cat > "/etc/openvpn/server/server-${proto}.conf" <<EOF
port 1194
proto ${proto}
dev tun-${proto}
topology subnet
server ${subnet} 255.255.255.0
ca ca.crt
cert server.crt
key server.key
dh none
ecdh-curve prime256v1
tls-crypt ta.key
plugin $PAM_PLUGIN login
verify-client-cert none
username-as-common-name
duplicate-cn
$route_pushes# Panel/domain live on this same public IP, and injector client
# cores silently drop inner packets addressed to their own server
# IP. allow-recursive-routing fixes that only inside the imported
# profile; pushed, it is rejected ("cannot be used in this context
# ([PUSH-OPTIONS])", seen live in HTTP Custom), and mssfix pushed
# is rejected the same way -- both stay profile-only. The pushed
# fix is DNS: the tunnel gateway resolver (openvpn_dns.py) answers
# the script domain with the gateway address, so the browser
# connects inside the tunnel to a different IP and the panel
# loads even when the app strips the profile line. It applies on
# reconnect, no profile re-download needed.
mssfix 1360
# Push ONLY the gateway resolver. OpenVPN clients accept at most
# 4 DNS servers total (profile + app defaults + pushed), and
# HTTP Custom already adds its own: pushing gateway + 1.1.1.1 +
# 8.8.8.8 overflowed the limit live ("maximum of 4 DNS servers")
# and the gateway entry was rejected, so the panel domain still
# resolved to the dropped public IP. The gateway resolver
# forwards everything else upstream (1.1.1.1/8.8.8.8), so no
# pushed fallback is needed and the one pushed slot is ours.
push "dhcp-option DNS $gateway"
# Belt and braces that does not depend on client DNS at all:
# route this server's own public IP via the client's physical
# gateway, so panel/domain traffic bypasses the tunnel and
# connects direct (TLS still encrypted; the endpoint IP is
# already visible to the carrier as the VPN server). Live
# proof 2026-12-17: HTTP Custom + Chrome/Android DNS bypassed
# the tunnel resolver entirely, the domain resolved to the
# public IP inside the tunnel, and the client core dropped
# those inner packets -- no panel hit ever reached the box.
# A pushed route applies on reconnect with the existing
# profile; the fresh profile carries the same line in case an
# app ignores pushed routes. IPv6 needs no line: the tunnel
# is IPv4-only, so AAAA traffic already goes direct.
push "route $SERVER_IPV4 255.255.255.255 net_gateway"
keepalive 10 60
$cipher_directive AES-256-GCM
# fallback for old clients that only send cipher; no auth line:
# AEAD ciphers authenticate themselves, and an auth digest here only
# produced inconsistent auth/keysize/link-mtu warnings.
cipher AES-256-GCM
persist-key
persist-tun
status /var/log/openvpn-${proto}-status.log 1
status-version 2
management 127.0.0.1 $mgmt
script-security 2
client-connect "$LIB_DIR/manage.py openvpn-client-connect"
verb 3
EOF
}
write_openvpn tcp 10.8.0.0
write_openvpn udp 10.9.0.0

# Tunnel-gateway DNS (see the push comment above). Binds only
# 10.8.0.1/10.9.0.1 and answers only tunnel clients; the public
# UDP 53 multiplexer is a different address and process.
cat > "$STATE_DIR/openvpn-dns.json" <<EOF
{"domain": "$DOMAIN", "listeners": [{"address": "10.8.0.1", "network": "10.8.0.0/24"}, {"address": "10.9.0.1", "network": "10.9.0.0/24"}], "upstreams": ["1.1.1.1", "8.8.8.8"], "port": 53}
EOF
chmod 644 "$STATE_DIR/openvpn-dns.json"
cat > /etc/systemd/system/vps-autoscript-openvpn-dns.service <<EOF
[Unit]
Description=DNS for OpenVPN clients on the tunnel gateways (vps-autoscript)
After=network-online.target openvpn-server@server-tcp.service openvpn-server@server-udp.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 $LIB_DIR/openvpn_dns.py $STATE_DIR/openvpn-dns.json
Restart=on-failure
RestartSec=3
DynamicUser=yes
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

# One generator, shared with account creation, writes client-tcp.ovpn,
# client-udp.ovpn and the download index.html.
"$LIB_DIR/manage.py" refresh-openvpn-clients
for f in client-tcp.ovpn client-udp.ovpn index.html; do
    [[ -s "$STATE_DIR/clients/$f" ]] || die "$(msg openvpn_download_missing "$f")"
done

# NAT for OpenVPN, plus the Hysteria2 port-hopping redirect. Idempotent,
# run on boot after UFW, and run again by the Hysteria2 section below
# (a rerun's nat unit is already active, so enable --now alone would
# never apply a rule this version added).
cat > "$LIB_DIR/nat.sh" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
# Every -C check silences stdout too: iptables-nft prints the matching
# rule there, so each ports change used to print ten iptables lines.
IFACE="$(ip -4 route show default | awk '{print $5; exit}')"
[ -n "$IFACE" ] || { echo "no default interface" >&2; exit 1; }
for net in 10.8.0.0/24 10.9.0.0/24 10.10.0.0/24; do
    iptables -t nat -C POSTROUTING -s "$net" -o "$IFACE" -j MASQUERADE >/dev/null 2>&1 \
        || iptables -t nat -A POSTROUTING -s "$net" -o "$IFACE" -j MASQUERADE
    iptables -C FORWARD -s "$net" -j ACCEPT >/dev/null 2>&1 \
        || iptables -A FORWARD -s "$net" -j ACCEPT
    iptables -C FORWARD -d "$net" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT >/dev/null 2>&1 \
        || iptables -A FORWARD -d "$net" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    # Clamp inner TCP MSS to the tunnel path MTU both ways, plus
    # locally generated replies to tunnel clients (hairpin panel
    # traffic), so big TLS flights never stall on fragmentation.
    for chain in FORWARD OUTPUT; do
        iptables -t mangle -C "$chain" -d "$net" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu >/dev/null 2>&1 \
            || iptables -t mangle -A "$chain" -d "$net" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
    done
    iptables -t mangle -C FORWARD -s "$net" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu >/dev/null 2>&1 \
        || iptables -t mangle -A FORWARD -s "$net" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
done
# Hysteria2 port hopping: UDP 20000-30000 addressed to this box lands
# on the one daemon on 443, so a client can hop ports without the server
# holding ten thousand sockets. The destination must be local: the old
# rule had no such match, so an OpenVPN client sending UDP through this
# box to an internet host on 20000-30000 was redirected here too, which
# would break the all-outgoing-ports-open promise for forwarded clients.
# Add the narrow rule first, then remove every copy of the old broad
# one, so hopping never has a gap on a rerun. Locally generated traffic
# never sees PREROUTING either way.
iptables -t nat -C PREROUTING -p udp -m addrtype --dst-type LOCAL --dport 20000:30000 -j REDIRECT --to-ports 443 >/dev/null 2>&1 \
    || iptables -t nat -A PREROUTING -p udp -m addrtype --dst-type LOCAL --dport 20000:30000 -j REDIRECT --to-ports 443
while iptables -t nat -D PREROUTING -p udp --dport 20000:30000 -j REDIRECT --to-ports 443 2>/dev/null; do
    :
done
EOF
chmod 755 "$LIB_DIR/nat.sh"
cat > /etc/systemd/system/vps-autoscript-nat.service <<EOF
[Unit]
Description=NAT and Hysteria2 hopping redirect for vps-autoscript
After=network-online.target ufw.service
Wants=network-online.target
Before=openvpn-server@server-tcp.service openvpn-server@server-udp.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$LIB_DIR/nat.sh

[Install]
WantedBy=multi-user.target
EOF

# --- SOCKS5 on 1080, authenticated -----------------------------------------
# Ubuntu's dante-server is built with PAM, so the same tunnel accounts
# work here, and only those: pam_succeed_if keeps root and any other
# system account out. Private destinations are blocked before the pass
# rule, so a SOCKS login cannot be turned into a route to the loopback
# Xray API or the UDP gateway. No open proxy, ever.
step "$(msg configuring_socks5)"
if [[ -n "$DANTE_PKG" ]]; then
# A rerun after an OS upgrade may find our own danted.service from a
# distro without Dante; it would shadow the distro unit, so remove
# exactly that file (identified by what it runs) and nothing else.
if grep -qs 'socks5_proxy.py' /etc/systemd/system/danted.service; then
    rm -f /etc/systemd/system/danted.service
    systemctl daemon-reload
fi
cat > /etc/pam.d/danted <<'EOF' 
auth required pam_succeed_if.so user ingroup vps-tunnel
auth include common-auth
account include common-account
EOF
SERVER_IPV6="$(ip -6 addr show "$IFACE" scope global 2>/dev/null | awk '/inet6/{split($2,a,"/"); print a[1]; exit}')"
DANTE_EXTERNAL6=""
[[ -n "$SERVER_IPV6" ]] && DANTE_EXTERNAL6="external: $SERVER_IPV6"
cat > /etc/danted.conf <<EOF
# vps-autoscript SOCKS5. Regenerated by install.sh.
logoutput: /var/log/vps-autoscript/danted.log
internal: 0.0.0.0 port = 1080
external: $SERVER_IPV4
$DANTE_EXTERNAL6
udp.connectdst: no
timeout.io.udp: 600
# 5s: most tracker-listed peers are dead/NATed; failing fast
# frees the client slot to try the next peer (was 10s, 79% timeouts).
timeout.connect: 5
socksmethod: pam.username none
clientmethod: none
user.privileged: root
user.unprivileged: nobody

client pass {
    from: 0.0.0.0/0 to: 0.0.0.0/0
    log: error
}

socks pass {
    from: 0.0.0.0/0 to: 0.0.0.0/0
    command: udpreply
    socksmethod: none
    log: connect
}
socks block {
    from: 0.0.0.0/0 to: 127.0.0.0/8
}
socks block {
    from: 0.0.0.0/0 to: 10.0.0.0/8
}
socks block {
    from: 0.0.0.0/0 to: 172.16.0.0/12
}
socks block {
    from: 0.0.0.0/0 to: 192.168.0.0/16
}
socks block {
    from: 0.0.0.0/0 to: 169.254.0.0/16
}
socks pass {
    from: 0.0.0.0/0 to: 0.0.0.0/0
    command: connect udpassociate
    socksmethod: pam.username
    udp.portrange: 40000-40999
    log: connect disconnect
}
EOF
install -d -m 750 -o "$XRAY_USER" -g root /var/log/vps-autoscript
touch /var/log/vps-autoscript/danted.log
# Owned like the Xray log beside it: logrotate runs as that user
# (su $XRAY_USER), and a root-owned 640 danted.log made every
# daily logrotate fail with Permission denied. Dante's
# privileged process is root, so it still writes the log.
chown "$XRAY_USER":root /var/log/vps-autoscript/danted.log
chmod 640 /var/log/vps-autoscript/danted.log
# Ubuntu's danted unit mounts /var read-only; the watcher needs its
# connect log, so allow exactly that directory back.
install -d /etc/systemd/system/danted.service.d
# Dante resolves SOCKS domain destinations with getaddrinfo and
# takes the first answer. Trackers publish AAAA records, so the
# first answer is IPv6, but a UDP association from an IPv4 client
# binds the IPv4 external address and every such datagram dies
# ("could not bind udp address ... Invalid argument") - UDP
# trackers time out while the same tracker by IPv4 works. Give
# danted (only danted, via a bind mount) a gai.conf that prefers
# IPv4 answers; IPv6-only names still resolve to their AAAA.
printf 'precedence ::ffff:0:0/96  100\n' > /etc/vps-autoscript/gai.conf
touch /etc/gai.conf
cat > /etc/systemd/system/danted.service.d/vps-autoscript.conf <<'EOF2'
[Service]
ReadWritePaths=/var/log/vps-autoscript
BindReadOnlyPaths=/etc/vps-autoscript/gai.conf:/etc/gai.conf
EOF2
systemctl daemon-reload
danted -V -f /etc/danted.conf
else
# No Dante in this distro (Debian 13 dropped it): the same port, the
# same tunnel accounts, the same private-destination refusal and the
# same log file, served by this script's own socks5_proxy.py under
# the same unit name, so status, limits and verification do not care
# which implementation is running.
install -d -m 750 -o "$XRAY_USER" -g root /var/log/vps-autoscript
touch /var/log/vps-autoscript/danted.log
chown "$XRAY_USER":root /var/log/vps-autoscript/danted.log
chmod 640 /var/log/vps-autoscript/danted.log
cat > /etc/systemd/system/danted.service <<EOF
[Unit]
Description=Authenticated SOCKS5 on 1080 (vps-autoscript)
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 $LIB_DIR/socks5_proxy.py 1080
Restart=on-failure
RestartSec=3
PrivateTmp=yes
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
fi

# SOCKS4 (1081) + HTTP proxy (3128): same tunnel accounts, same log.
# SOCKS4 userid must be username:password (protocol has no password
# field; a bare username is refused, never an open proxy). HTTP proxy
# takes Proxy-Authorization Basic, for APN/browser use.
cat > /etc/systemd/system/vps-autoscript-proxy.service <<EOF
[Unit]
Description=Authenticated SOCKS4 1081 + HTTP proxy 3128 (vps-autoscript)
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 $LIB_DIR/socks5_proxy.py proxy
Restart=on-failure
RestartSec=3
PrivateTmp=yes
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload

# --- SlowDNS (iodine), legacy and off ---------------------------------------
# UDP 53 belongs to the Hysteria2/DNSTT multiplexer below, and one port
# cannot be bound twice, so iodine is no longer a thing this installer
# offers: the unit and setup script stay only so an older install can be
# switched off cleanly, and the setup script refuses to set iodine up
# while the multiplexer unit exists -- the same refusal the menu makes.
# The DNS tunnel here is DNSTT, set up with "menu dnstt setup".
cat > /etc/systemd/system/vps-autoscript-slowdns.service <<EOF
[Unit]
Description=SlowDNS iodine tunnel (vps-autoscript, legacy)
After=network-online.target vps-autoscript-nat.service
Wants=network-online.target
ConditionPathExists=$STATE_DIR/slowdns.env

[Service]
Type=simple
EnvironmentFile=$STATE_DIR/slowdns.env
RuntimeDirectory=iodine
ExecStart=/usr/sbin/iodined -f -u iodine -t /run/iodine \$IODINED_ARGS -P \${IODINED_PASSWORD}
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
cat > "$LIB_DIR/slowdns-setup.sh" <<'EOF'
#!/usr/bin/env bash
# Legacy SlowDNS setup for vps-autoscript, using Ubuntu's iodine.
# UDP 53 is the Hysteria2/DNSTT multiplexer on any current install, so
# setup refuses while that unit exists; --disable still works, and the
# DNS tunnel to use instead is DNSTT (menu dnstt setup).
#
# Before running this, delegate a subdomain to this server in DNS, e.g.
#   ns.example.com.      A    <this server IPv4>
#   t.example.com.       NS   ns.example.com.
# then run, as root:
#   slowdns-setup.sh --ns t.example.com
# The password is prompted for (or read from $SLOWDNS_PASSWORD), never
# taken on the command line. --disable stops and disables the tunnel.
set -Eeuo pipefail
STATE_DIR="/etc/vps-autoscript"
NS_DOMAIN=""
DISABLE=0
while [ $# -gt 0 ]; do
    case "$1" in
        --ns) NS_DOMAIN="${2:?--ns needs the delegated subdomain}"; shift 2 ;;
        --disable) DISABLE=1; shift ;;
        -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 1 ;;
    esac
done
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
if [ "$DISABLE" -eq 1 ]; then
    systemctl disable --now vps-autoscript-slowdns
    # 53/udp stays open on purpose: it is the Hysteria2/DNSTT
    # multiplexer now, not iodine's rule to take away.
    echo "SlowDNS disabled. $STATE_DIR/slowdns.env kept; delete it to forget the password."
    exit 0
fi
if [ -e /etc/systemd/system/vps-autoscript-udp53.service ]; then
    echo "UDP 53 is the Hysteria2/DNSTT multiplexer on this server, so iodine cannot have the port as well." >&2
    echo "Use DNSTT for a DNS tunnel: menu dnstt setup" >&2
    echo "(Removing the multiplexer on purpose first is the only way back to iodine.)" >&2
    exit 1
fi
if [ -z "$NS_DOMAIN" ]; then
    read -r -p "Delegated NS subdomain (e.g. t.example.com): " NS_DOMAIN
fi
case "$NS_DOMAIN" in
    *[!A-Za-z0-9.-]*|.*|*..*|*.)
        echo "that does not look like a domain: $NS_DOMAIN" >&2; exit 1 ;;
esac
case "$NS_DOMAIN" in *.*) ;; *) echo "give a full subdomain" >&2; exit 1 ;; esac
PASSWORD="${SLOWDNS_PASSWORD:-}"
if [ -z "$PASSWORD" ]; then
    read -r -s -p "iodine password (max 32 chars): " PASSWORD; echo
fi
# iodine uses at most 32 characters, and the value lives in a systemd
# environment file, so keep it to characters that need no quoting.
case "$PASSWORD" in
    ""|*[!A-Za-z0-9._-]*)
        echo "password must be 1-32 characters of A-Za-z0-9._-" >&2; exit 1 ;;
esac
[ "${#PASSWORD}" -le 32 ] || { echo "password is longer than 32 characters" >&2; exit 1; }
# Listen on the interface address only: systemd-resolved owns
# 127.0.0.53:53, and 0.0.0.0:53 would collide with it.
LISTEN_IP="$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')"
PUBLIC_IP="$(curl -4 -fsS --max-time 10 https://api.ipify.org || true)"
case "$PUBLIC_IP" in *[!0-9.]*|"") PUBLIC_IP="$LISTEN_IP" ;; esac
[ -n "$LISTEN_IP" ] || { echo "could not detect the interface IPv4" >&2; exit 1; }
umask 077
cat > "$STATE_DIR/slowdns.env" <<ENVEOF
IODINED_ARGS=-c -d dns0 -l $LISTEN_IP -n $PUBLIC_IP 10.10.0.1/24 $NS_DOMAIN
IODINED_PASSWORD=$PASSWORD
ENVEOF
chmod 600 "$STATE_DIR/slowdns.env"
# All incoming TCP and UDP ports are open; still make sure the
# NAT rules are there.
if [ -x /usr/local/lib/vps-autoscript/nat.sh ]; then
    /usr/local/lib/vps-autoscript/nat.sh
fi
systemctl daemon-reload
systemctl enable --now vps-autoscript-slowdns
sleep 2
if ! ss -uln | awk '{print $4}' | grep -E '[:.]53$' >/dev/null; then
    echo "iodined is not listening on 53/udp; see: journalctl -u vps-autoscript-slowdns" >&2
    exit 1
fi
echo "SlowDNS up: iodine on $LISTEN_IP:53/udp for $NS_DOMAIN, tunnel 10.10.0.1/24."
echo "Clients need an iodine client, that subdomain and the password."
echo "Check the delegation from elsewhere with: dig +short NS $NS_DOMAIN"
EOF
chmod 755 "$LIB_DIR/slowdns-setup.sh"

# --- Hysteria2, the UDP 53 multiplexer and DNSTT ---------------------------
# Three Hysteria2 routes to the one daemon, all up at the same time:
# UDP 443 direct, UDP 20000-30000 redirected to 443 for port hopping
# (nat.sh above), and UDP 53 through udp53_mux.py. The multiplexer owns
# 53 because DNSTT wants it too: strictly validated TXT queries for the
# delegated DNSTT zone go to dnstt-server on 127.0.0.1:10053 (upstream
# OpenSSH on 127.0.0.1:2223), every other DNS query is dropped, so this is
# never an open resolver, and non-DNS traffic -- QUIC -- goes to
# Hysteria2 on 127.0.0.1:443. That is why iodine cannot have the port
# any more.
#
# No extra prompt here. Hysteria2 on 53 works before any delegation
# exists, and DNSTT needs DNS records only the operator can create, so
# the binary and unit are installed now and "menu dnstt setup" switches
# it on later; the summary at the end prints the records it will need.
# This section runs after TLS and the state file on purpose: the config
# the menu renders names the certificate and the accounts.
step "$(msg installing_hysteria "$HYSTERIA_VERSION")"


if [[ -s "$LIB_DIR/hysteria" && "$(sha256_of "$LIB_DIR/hysteria")" == "$HYSTERIA_SHA256" ]]; then
    log "$(msg hysteria_present "$HYSTERIA_VERSION")"
else
    HYSTERIA_TMP="$(mktemp "$LIB_DIR/.hysteria.XXXXXX")"
    if ! curl -fsSL --retry 3 "$HYSTERIA_URL" -o "$HYSTERIA_TMP"; then
        rm -f "$HYSTERIA_TMP"
        die "$(msg hysteria_download_failed "$HYSTERIA_URL")"
    fi
    if [[ ! -s "$HYSTERIA_TMP" || "$(sha256_of "$HYSTERIA_TMP")" != "$HYSTERIA_SHA256" ]]; then
        rm -f "$HYSTERIA_TMP"
        die "$(msg hysteria_hash "$HYSTERIA_VERSION")"
    fi
    chmod 755 "$HYSTERIA_TMP"
    # Rename, never truncate in place: a rerun may be replacing the
    # binary a running daemon is executing.
    mv "$HYSTERIA_TMP" "$LIB_DIR/hysteria"
fi
chmod 755 "$LIB_DIR/hysteria"

# DNSTT from source, and only when it is actually missing or the pin has
# moved: git and a Go toolchain are a few hundred megabytes a 1 GB VPS
# should not be given on every rerun for nothing. Both binaries are
# built -- the client costs one more small build and is what an admin
# tests the tunnel with. Toolchain choice is at the build below.
DNSTT_MARKER="$LIB_DIR/dnstt.version"
if [[ -x "$LIB_DIR/dnstt-server" && -x "$LIB_DIR/dnstt-client" ]] \
        && [[ "$(cat "$DNSTT_MARKER" 2>/dev/null || true)" == "$DNSTT_TAG $DNSTT_COMMIT" ]]; then
    log "$(msg dnstt_built "$DNSTT_TAG")"
else
    log "$(msg dnstt_building "$DNSTT_TAG")"
    apt-get -o DPkg::Lock::Timeout=600 install -y git
    DNSTT_TMP="$(mktemp -d)"
    trap 'rm -rf "$DNSTT_TMP"' EXIT
    # DNSTT's go.mod needs Go 1.21+. Use the distro package where one
    # is new enough (golang-1.23 on Ubuntu 22.04+, 1.22 on Ubuntu
    # 20.04, 1.24 on Debian 13); Debian 10/11/12 package nothing new
    # enough, so there the official Go tarball is downloaded pinned
    # by sha256 into the temp directory, used for this build only,
    # and removed with it. GOTOOLCHAIN=local below still stops Go
    # fetching a different toolchain than the one chosen here.
    GO_BIN=""
    for go_pkg in golang-1.24 golang-1.23 golang-1.22 golang-1.21; do
        if apt-cache policy "$go_pkg" 2>/dev/null | grep 'Candidate: [0-9]' >/dev/null; then
            apt-get -o DPkg::Lock::Timeout=600 install -y "$go_pkg"
            GO_BIN="/usr/lib/go-${go_pkg#golang-}/bin/go"
            break
        fi
    done
    if [[ -z "$GO_BIN" ]]; then
        if ! curl -fsSL --retry 3 "$GO_TARBALL_URL" -o "$DNSTT_TMP/go.tgz"; then
            die "Go $GO_VERSION download failed: $GO_TARBALL_URL"
        fi
        if [[ "$(sha256_of "$DNSTT_TMP/go.tgz")" != "$GO_TARBALL_SHA256" ]]; then
            die "Go $GO_VERSION tarball hash mismatch against the pinned sha256; refusing it"
        fi
        tar -xzf "$DNSTT_TMP/go.tgz" -C "$DNSTT_TMP"
        GO_BIN="$DNSTT_TMP/go/bin/go"
    fi
    [[ -x "$GO_BIN" ]] || die "$(msg go_missing "$GO_BIN")"
    # Upstream is dumb HTTP git: no shallow clones. Full clone, then the tag.
    git clone --quiet "$DNSTT_REPO" "$DNSTT_TMP/src"
    git -C "$DNSTT_TMP/src" checkout --quiet "$DNSTT_TAG"
    DNSTT_GOT="$(git -C "$DNSTT_TMP/src" rev-parse HEAD)"
    [[ "$DNSTT_GOT" == "$DNSTT_COMMIT" ]] \
        || die "$(msg dnstt_commit_mismatch "$DNSTT_TAG" "$DNSTT_GOT" "$DNSTT_COMMIT")"
    for dnstt_part in dnstt-server dnstt-client; do
        [[ -d "$DNSTT_TMP/src/$dnstt_part" ]] \
            || die "$(msg dnstt_no_dir "$dnstt_part")"
    done
    # One CPU, one binary at a time, caches in the temp directory: this
    # has to build on a 1 GB box (the swapfile above is the backstop),
    # not be killed by parallel compilers. GOTOOLCHAIN=local so Go can
    # never quietly download a different toolchain than the distro one.
    (
        export HOME="$DNSTT_TMP/home" GOPATH="$DNSTT_TMP/gopath" \
            GOCACHE="$DNSTT_TMP/gocache" CGO_ENABLED=0 GOMAXPROCS=1 \
            GOMEMLIMIT=512MiB GOTOOLCHAIN=local
        mkdir -p "$HOME"
        for dnstt_part in dnstt-server dnstt-client; do
            (cd "$DNSTT_TMP/src/$dnstt_part" \
                && "$GO_BIN" build -trimpath -o "$DNSTT_TMP/$dnstt_part" .)
        done
    )
    for dnstt_part in dnstt-server dnstt-client; do
        [[ -s "$DNSTT_TMP/$dnstt_part" ]] || die "$(msg dnstt_build_no_binary "$dnstt_part")"
        install -m 755 "$DNSTT_TMP/$dnstt_part" "$LIB_DIR/.$dnstt_part.new"
        mv "$LIB_DIR/.$dnstt_part.new" "$LIB_DIR/$dnstt_part"
    done
    printf '%s %s\n' "$DNSTT_TAG" "$DNSTT_COMMIT" > "$DNSTT_MARKER"
    chmod 644 "$DNSTT_MARKER"
    rm -rf "$DNSTT_TMP"
    trap - EXIT
fi

# Official Ookla Speedtest CLI. Proprietary, under Ookla's own terms
# (not GPL; running a test accepts Ookla's licence and GDPR terms), so
# it is downloaded from Ookla here and never bundled in the repo. This
# one stage is allowed to fail: a speed test is a tool, not the stack,
# so a network that cannot reach install.speedtest.net gets a clear
# warning and a working server, and manage.py retries this same pinned
# download on the first test. A hash mismatch is refused either way --
# never installed, and an unverified binary already sitting there is
# removed rather than quietly trusted by that retry.
step "$(msg installing_speedtest "$SPEEDTEST_VERSION")"
if [[ -x "$LIB_DIR/speedtest" && "$(sha256_of "$LIB_DIR/speedtest")" == "$SPEEDTEST_BIN_SHA256" ]]; then
    log "$(msg speedtest_present "$SPEEDTEST_VERSION")"
else
    SPEEDTEST_TMP="$(mktemp -d)"
    if ! curl -fsSL --retry 3 --max-time 120 "$SPEEDTEST_URL" -o "$SPEEDTEST_TMP/speedtest.tgz"; then
        warn "$(msg speedtest_download_failed "$SPEEDTEST_URL")"
    elif [[ "$(sha256_of "$SPEEDTEST_TMP/speedtest.tgz")" != "$SPEEDTEST_SHA256" ]]; then
        warn "$(msg speedtest_tarball_hash)"
    elif ! tar -xzf "$SPEEDTEST_TMP/speedtest.tgz" -C "$SPEEDTEST_TMP" speedtest; then
        warn "$(msg speedtest_unpack_failed)"
    elif [[ ! -s "$SPEEDTEST_TMP/speedtest" || "$(sha256_of "$SPEEDTEST_TMP/speedtest")" != "$SPEEDTEST_BIN_SHA256" ]]; then
        warn "$(msg speedtest_binary_hash)"
    elif install -m 755 "$SPEEDTEST_TMP/speedtest" "$LIB_DIR/.speedtest.new" \
            && mv "$LIB_DIR/.speedtest.new" "$LIB_DIR/speedtest"; then
        log "$(msg speedtest_installed "$SPEEDTEST_VERSION")"
    else
        warn "$(msg speedtest_install_failed "$LIB_DIR")"
    fi
    rm -rf "$SPEEDTEST_TMP"
    if [[ -e "$LIB_DIR/speedtest" && "$(sha256_of "$LIB_DIR/speedtest")" != "$SPEEDTEST_BIN_SHA256" ]]; then
        rm -f "$LIB_DIR/speedtest"
        warn "$(msg speedtest_removed_unverified "$LIB_DIR")"
    fi
fi

# The menu owns hysteria.yaml (accounts, the stats secret, any-SNI TLS);
# render it here, without restarting, so a fresh install and a rerun
# both start the daemon on a config that matches the state file. It is
# started with the rest of the stack below.
"$LIB_DIR/manage.py" render-hysteria --no-restart
[[ -s "$STATE_DIR/hysteria.yaml" ]] || die "$(msg hysteria_yaml_missing)"

# The multiplexer binds the interface address, never the wildcard
# (systemd-resolved holds 127.0.0.53:53) and never necessarily the public
# address ipify reported, which on a NATed VPS is not an address this
# box can bind at all.
MUX_IPV4="$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')"
[[ "$MUX_IPV4" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ && "$MUX_IPV4" != "0.0.0.0" ]] \
    || die "$(msg mux_ipv4_failed)"
# A reinstall must not forget a delegation. An existing udp53.json keeps
# its zone exactly (only the listen address is refreshed, and the two
# loopback backends restated); with no config yet, the zone comes from
# the state file if DNSTT was set up, and is empty otherwise -- empty is
# a working state, not an error: DNS is dropped and Hysteria2 on 53
# still works. A corrupt config is refused rather than overwritten,
# because overwriting it is exactly how a zone would be lost.
MUX_IPV4="$MUX_IPV4" STATE_DIR="$STATE_DIR" \
    I18N_UNREADABLE="$(msg_template udp53_config_unreadable)" \
    I18N_ZONE_NOT_TEXT="$(msg_template udp53_zone_not_text)" \
    I18N_MUX_STATUS="$(msg_template udp53_mux_status)" \
    I18N_ZONE_NONE="$(msg udp53_zone_none)" python3 - <<'PY' 
import json, os, sys
state_dir = os.environ["STATE_DIR"]
path = f"{state_dir}/udp53.json"
zone = ""
if os.path.exists(path):
    try:
        with open(path, encoding="utf-8") as fh:
            zone = json.load(fh).get("zone", "")
    except (OSError, ValueError, AttributeError) as exc:
        sys.exit(os.environ["I18N_UNREADABLE"] % (path, exc))
    if not isinstance(zone, str):
        sys.exit(os.environ["I18N_ZONE_NOT_TEXT"] % (path,))
else:
    with open(f"{state_dir}/state.json", encoding="utf-8") as fh:
        info = json.load(fh).get("dnstt") or {}
    if isinstance(info, dict) and info.get("enabled") \
            and isinstance(info.get("domain"), str):
        zone = info["domain"]
config = {"listen_ip": os.environ["MUX_IPV4"], "listen_port": 53,
          "zone": zone, "dnstt": "127.0.0.1:10053",
          "hysteria": "127.0.0.1:443"}
tmp = f"{path}.new"
with open(tmp, "w", encoding="utf-8") as fh:
    json.dump(config, fh, indent=2)
    fh.write("\n")
os.chmod(tmp, 0o644)   # no secret in here; the mux does not run as root
os.replace(tmp, path)
print(os.environ["I18N_MUX_STATUS"]
      % (config["listen_ip"], zone or os.environ["I18N_ZONE_NONE"]))
PY

# Root, because hysteria.yaml is 0600 (every account password is in it),
# the TLS key is 0640 and 443 is a privileged port.
cat > /etc/systemd/system/vps-autoscript-hysteria.service <<EOF
[Unit]
Description=Hysteria2 UDP 443 and port hopping (vps-autoscript)
After=network-online.target vps-autoscript-nat.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=$LIB_DIR/hysteria server -c $STATE_DIR/hysteria.yaml
Restart=on-failure
RestartSec=3
PrivateTmp=yes
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
# The multiplexer parses whatever the internet sends to UDP 53, so it
# gets a dynamic user and the one capability binding 53 needs, not root.
# network-online, not network: it binds one specific interface address,
# which has to have been assigned first.
cat > /etc/systemd/system/vps-autoscript-udp53.service <<EOF
[Unit]
Description=UDP 53 multiplexer, Hysteria2 and DNSTT (vps-autoscript)
After=network-online.target vps-autoscript-hysteria.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 $LIB_DIR/udp53_mux.py $STATE_DIR/udp53.json
Restart=on-failure
RestartSec=3
DynamicUser=yes
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
# -mtu is the largest DNS response payload dnstt-server will send,
# and it does not clamp per query -- a resolver advertising less than
# -mtu gets FORMERR and no tunnel at all. The selector offers only
# 1231 first (this project's default, because a real resolver class
# advertises exactly that and its queries are rejected at 1232),
# upstream's own 1232 default (the DNS Flag Day size, 1 byte more
# per response), and the slower 1024/512 compatibility fallbacks;
# never higher, because a few percent where every resolver allows it
# is not worth a tunnel that stops working on carrier resolvers.
# Missing/invalid state (published v1.0.1 saved no dnstt.mtu) means
# 1231; an explicit valid value is never overridden -- see the
# migration note at DNSTT_MTUS in manage.py.
# The saved value lives in state and manage.py writes it into
# dnstt.env. This rerun call rewrites an existing env file from state
# before the unit can start (an env from before the selector gains
# DNSTT_MTU; an absent one stays absent, so off stays off), and the
# unit's Environment=1231 sits under the file as a second belt:
# systemd documents that EnvironmentFile settings override
# Environment=, and ExecStart has no shell ${VAR:-default} at all, so
# a domain-only env can never expand to an empty -mtu.
"$LIB_DIR/manage.py" render-dnstt-env
# Installed always, started only when the menu has set DNSTT up: the
# condition is the env file "menu dnstt setup" writes (and "disable"
# removes), so an enabled-but-unconfigured unit can never crash-loop.
# No ssh unit dependency: OpenSSH may be socket- or service-
# activated, and dnstt-server dials 127.0.0.1:2223 per session.
cat > /etc/systemd/system/vps-autoscript-dnstt.service <<EOF
[Unit]
Description=DNSTT DNS tunnel to OpenSSH (vps-autoscript)
After=network-online.target
Wants=network-online.target
ConditionPathExists=$STATE_DIR/dnstt.env

[Service]
Type=simple
Environment=DNSTT_MTU=1231
EnvironmentFile=$STATE_DIR/dnstt.env
ExecStart=$LIB_DIR/dnstt-server -udp 127.0.0.1:10053 -mtu \${DNSTT_MTU} -privkey-file $STATE_DIR/dnstt/server.key \$DNSTT_DOMAIN 127.0.0.1:2223
Restart=on-failure
RestartSec=5
PrivateTmp=yes
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

# Apply the hopping redirect now as well as on boot, and take UDP 53 off
# iodine if an older install left it there: the multiplexer cannot bind
# a port iodined is holding, and failing the whole install over a tunnel
# this version replaces would help nobody. Its env file is kept.
"$LIB_DIR/nat.sh"
if systemctl is-active --quiet vps-autoscript-slowdns 2>/dev/null \
        || systemctl is-enabled --quiet vps-autoscript-slowdns 2>/dev/null; then
    warn "$(msg iodine_disabled "$STATE_DIR")"
    systemctl disable --now vps-autoscript-slowdns
fi

# --- Timers and boot units (the cron jobs of other scripts, as systemd) ---
step "$(msg installing_timers)"
cat > /etc/systemd/system/vps-autoscript-enforce.service <<EOF
[Unit]
Description=Enforce vps-autoscript quotas and IP limits
After=network.target xray.service

[Service]
Type=oneshot
ExecStart=$LIB_DIR/manage.py enforce
EOF
cat > /etc/systemd/system/vps-autoscript-enforce.timer <<'EOF'
[Unit]
Description=Check vps-autoscript quotas and IP limits every 15 seconds

[Timer]
OnBootSec=1min
OnUnitActiveSec=15s
AccuracySec=1s

[Install]
WantedBy=timers.target
EOF
cat > /etc/systemd/system/vps-autoscript-session-watch.service <<EOF
[Unit]
Description=Enforce SSH session limits within a second of login
After=network.target dropbear.service

[Service]
Type=simple
ExecStart=$LIB_DIR/manage.py watch-sessions
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/vps-autoscript-prune.service <<EOF
[Unit]
Description=Remove expired vps-autoscript accounts
After=network.target

[Service]
Type=oneshot
ExecStart=$LIB_DIR/manage.py prune
EOF
cat > /etc/systemd/system/vps-autoscript-prune.timer <<'EOF'
[Unit]
Description=Daily vps-autoscript expiry check

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
EOF
cat > /etc/systemd/system/vps-autoscript-autobackup.service <<EOF
[Unit]
Description=Daily vps-autoscript backup (local, plus rclone if configured)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=$LIB_DIR/manage.py backup --auto
EOF
cat > /etc/systemd/system/vps-autoscript-autobackup.timer <<'EOF'
[Unit]
Description=Daily vps-autoscript autobackup

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
EOF
# Speed limit and fq pacing: tc state does not survive a reboot, the
# stored rate does. "limit-speed apply" reapplies a stored HTB limit,
# and with no limit set puts fq pacing on the default interface --
# default_qdisc=fq alone never reached it, because the device exists
# before the sysctl file is applied. fq is best effort and exits 0, so
# a kernel without it cannot fail the boot; a custom qdisc tree is left
# alone either way. The same call puts initcwnd 20 on the one
# main-table default route per family, replaying that route exactly
# (see initcwnd_command in manage.py); it is a route attribute, not a
# sysctl, so it needs this unit, and the enforce timer repeats the
# check for a DHCP/RA route that arrives after network-online or a
# renewal that replaces it. Best effort like fq, custom or multiple
# defaults left alone, and nothing written to netplan/networkd.
cat > /etc/systemd/system/vps-autoscript-tc.service <<EOF
[Unit]
Description=Reapply the vps-autoscript speed limit
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$LIB_DIR/manage.py limit-speed apply

[Install]
WantedBy=multi-user.target
EOF
# Web panel (HTTPS on $PANEL_PORT). Runs even unconfigured, serving only
# the first-visit setup page guarded by a random one-time code. There is
# no default password. An operator who disabled it keeps it disabled on a
# rerun: that choice is read before the unit is rewritten, below.
PANEL_DISABLED=0
if [[ -f /etc/systemd/system/vps-autoscript-web-panel.service ]] \
        && ! systemctl is-enabled --quiet vps-autoscript-web-panel 2>/dev/null; then
    PANEL_DISABLED=1
fi
cat > /etc/systemd/system/vps-autoscript-web-panel.service <<EOF
[Unit]
Description=unified-vps-panel-multi-language web panel (HTTPS $PANEL_PORT)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$LIB_DIR
ExecStart=/usr/bin/python3 $LIB_DIR/web_panel.py serve
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
# The Telegram bot exists but is NOT enabled: it needs a token the
# operator supplies. Auto reboot units are not written here at all --
# manage.py owns them dynamically (see "auto-reboot ensure" below), so
# a rerun can never overwrite the operator's interval with a default.
cat > /etc/systemd/system/vps-autoscript-telegram.service <<EOF
[Unit]
Description=vps-autoscript Telegram bot
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=-$STATE_DIR/telegram.env
ExecStart=/usr/bin/python3 $LIB_DIR/telegram_bot.py
Restart=on-failure
RestartSec=5
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
EOF

# Log cleaning, the logrotate way. copytruncate because Xray keeps the
# access log open; su matches the directory owner logrotate insists on.
cat > /etc/logrotate.d/vps-autoscript <<EOF
/var/log/vps-autoscript/*.log {
    daily
    rotate 14
    compress
    missingok
    notifempty
    copytruncate
    su $XRAY_USER root
}
/var/log/vps-autoscript-install.log {
    monthly
    rotate 6
    compress
    missingok
    notifempty
    copytruncate
}
EOF

systemctl daemon-reload
# Auto reboot, through manage.py: fresh box stays off with no units, a
# rerun keeps the stored 6h/12h/24h/30d choice and a healthy timer's
# countdown, and an enabled legacy daily timer migrates to 24h.
AUTO_REBOOT_SUMMARY="$("$LIB_DIR/manage.py" auto-reboot ensure)"
systemctl enable --now vps-autoscript-stunnel ssh-ws ovpn-ws \
    vps-autoscript-ssh-payload \
    vps-autoscript-udpgw@7100 vps-autoscript-udpgw@7200 \
    vps-autoscript-udpgw@7300 vps-autoscript-nat \
    openvpn-server@server-tcp openvpn-server@server-udp \
    vps-autoscript-openvpn-dns \
    vps-autoscript-tc vps-autoscript-enforce.timer \
    vps-autoscript-session-watch \
    vps-autoscript-prune.timer vps-autoscript-autobackup.timer
# Restarted as well as enabled, for the same rerun reason as Hysteria2
# below: enable --now leaves a running Python proxy on the old code.
systemctl restart ssh-ws ovpn-ws vps-autoscript-ssh-payload vps-autoscript-session-watch
# OpenVPN too: enable --now left the servers running the old
# config since before the update, so pushed options (the
# tunnel-gateway DNS for the panel) never reached clients. A restart
# drops current OpenVPN sessions; they reconnect on new config.
systemctl restart openvpn-server@server-tcp openvpn-server@server-udp
systemctl restart vps-autoscript-openvpn-dns
# The UDP gateway for the same old-code reason, and the tc oneshot
# because RemainAfterExit means enable --now never reruns it -- without
# this a rerun would keep the old qdisc until the next reboot. A failed
# tc unit is named by the verification below instead of killing the
# install here with no summary; the no-limit fq path cannot fail it.
systemctl restart vps-autoscript-udpgw@7100 vps-autoscript-udpgw@7200 vps-autoscript-udpgw@7300
systemctl restart vps-autoscript-tc || true
systemctl enable danted vps-autoscript-proxy
systemctl restart danted vps-autoscript-proxy
# Hysteria2 and the multiplexer always, now that the certificate, the
# rendered config and udp53.json all exist. Restarted as well as enabled:
# on a rerun enable --now leaves an already-running daemon on the old
# binary and config. DNSTT only when the menu has configured it; with no
# env file it is switched off rather than left enabled over a condition
# that will never be met.
systemctl enable --now vps-autoscript-hysteria vps-autoscript-udp53
systemctl restart vps-autoscript-hysteria vps-autoscript-udp53
if [[ -s "$STATE_DIR/dnstt.env" ]]; then
    systemctl enable --now vps-autoscript-dnstt
    systemctl restart vps-autoscript-dnstt
else
    systemctl disable --now vps-autoscript-dnstt >/dev/null 2>&1 || true
fi
sleep 2  # Type=simple again: a daemon that exits at once still returns 0
for svc in vps-autoscript-hysteria vps-autoscript-udp53; do
    systemctl is-active --quiet "$svc" \
        || die "$(msg service_died "$svc" "$svc")"
done
if [[ -s "$STATE_DIR/dnstt.env" ]]; then
    systemctl is-active --quiet vps-autoscript-dnstt \
        || die "$(msg service_died vps-autoscript-dnstt vps-autoscript-dnstt)"
fi
# Web panel: enabled and running, configured or awaiting first-visit
# setup (code minted now, never logged); disabled means leave it alone.
if [[ $PANEL_DISABLED -eq 0 ]]; then
    if [[ ! -s "$PANEL_AUTH" ]]; then
        /usr/bin/python3 "$LIB_DIR/web_panel.py" setup-code >/dev/null
    fi
    systemctl enable vps-autoscript-web-panel >/dev/null
    systemctl restart vps-autoscript-web-panel
fi

# Telegram bot: never enabled here (no token), but a bot already running
# must pick up the new code -- it once kept serving the pre-update DNSTT
# screen for hours because nothing restarted it. try-restart is a no-op
# when it is off.
systemctl try-restart vps-autoscript-telegram || true

# --- vnstat (distro package, current syntax) and fail2ban -------------------
systemctl enable --now vnstat
# ignoreip is explicit, not assumed: the live box ignored nothing at
# all, and every DNSTT login arrives from 127.0.0.1, so five failed
# tunnel passwords would ban the whole DNS tunnel for an hour. Public
# SSH guessing is still banned exactly as before.
cat > /etc/fail2ban/jail.d/vps-autoscript.local <<'EOF'
[sshd]
enabled = true
backend = systemd
port = 22,2222,2223
ignoreip = 127.0.0.1/8 ::1
maxretry = 5
bantime = 1h
findtime = 10m
EOF
systemctl enable --now fail2ban
systemctl restart fail2ban

# --- Verify everything before claiming success ------------------------------
# Debian 13: polkit is pulled in during apt and dbus tries to start
# it before the polkitd user exists, leaving one failed unit that
# starts fine afterwards (seen on every Debian 13 fresh install).
# Clear that specific stale failure; a real polkit problem still
# shows because the restart would fail again.
if systemctl is-failed --quiet polkit.service 2>/dev/null; then
    systemctl reset-failed polkit.service 2>/dev/null || true
    systemctl start polkit.service 2>/dev/null || true
fi
step "$(msg verifying)"
FAILED=0
check_cmd() {
    local what="$1"; shift
    local out
    if out="$("$@" 2>&1)"; then
        printf '  ok      %s\n' "$what"
    else
        printf '  FAILED  %s\n' "$what"; FAILED=1
        # The reason belongs in the log, not swallowed: a bare FAILED
        # with no cause is undebuggable after the fact.
        [[ -n "$out" ]] && printf '%s\n' "$out" | sed 's/^/          /'
    fi
}
# UFW status can transiently fail while fail2ban/UFW settle right
# after enable (seen live on Ubuntu 20.04: verify failed once at
# install, passed immediately after). Retry briefly before failing.
ports_verify_retry() {
    local i
    for i in 1 2 3 4 5; do
        "$LIB_DIR/manage.py" ports verify && return 0
        sleep 2
    done
    return 1
}
# The saved policy itself, judged by the backend that applied it:
# UFW active, incoming per ports.json, outgoing allow, IPv6 on,
# forwarding ACCEPT. A closed box verifying as open, or the other
# way round, is a failed install, not a shrug.
check_cmd "$(msg ufw_ports_setting)" ports_verify_retry
check_cmd "$(msg config_label haproxy)" haproxy -c -f /etc/haproxy/haproxy.cfg
check_cmd "$(msg config_label nginx)" nginx -t
check_cmd "$(msg config_label sshd)" sshd -t
if [[ -n "$DANTE_PKG" ]]; then
    check_cmd "$(msg config_label danted)" danted -V -f /etc/danted.conf
else
    check_cmd "$(msg config_label danted)" python3 -c 'import sys; compile(open(sys.argv[1], "rb").read(), sys.argv[1], "exec")' "$LIB_DIR/socks5_proxy.py"
fi
if [[ -x /usr/local/bin/xray && "$(sha256_of /usr/local/bin/xray)" == "$XRAY_BIN_SHA256" ]]; then
    printf '  ok      Xray %s binary, pinned hash\n' "$XRAY_VERSION"
else
    printf '  FAILED  Xray binary missing or not the pinned %s\n' "$XRAY_VERSION"; FAILED=1
fi
if [[ -s /usr/local/etc/xray/config.json ]]; then
    check_cmd "$(msg config_label xray)" /usr/local/bin/xray run -test -config /usr/local/etc/xray/config.json
else
    printf '  FAILED  %s\n' "$(msg xray_config_missing)"; FAILED=1
fi
for tls_file in fullchain.pem privkey.pem haproxy.pem; do
    if [[ -s "$TLS_DIR/$tls_file" ]]; then
        printf '  ok      %s\n' "$(msg tls_label "$tls_file")"
    else
        printf '  FAILED  %s\n' "$(msg tls_missing_label "$tls_file")"; FAILED=1
    fi
done

for download in client-tcp.ovpn client-udp.ovpn index.html; do
    if [[ -s "$STATE_DIR/clients/$download" ]]; then
        printf '  ok      %s\n' "$(msg openvpn_download_label "$download")"
    else
        printf '  FAILED  %s\n' "$(msg openvpn_download_missing "$download")"; FAILED=1
    fi
done

# In socket mode ssh.service may be inactive until the first login;
# ssh.socket is the unit that must be up (the port checks below prove
# 22/2222/2223 either way).
if [[ $SSH_SOCKET -eq 1 ]]; then SSH_UNIT=ssh.socket; else SSH_UNIT=ssh; fi
if systemctl is-active --quiet "$SSH_UNIT"; then
    printf '  ok      %s\n' "$SSH_UNIT"
else
    printf '  FAILED  %s\n' "$SSH_UNIT"; FAILED=1
fi
for svc in dropbear haproxy nginx xray ssh-ws ovpn-ws \
           vps-autoscript-ssh-payload \
           vps-autoscript-stunnel vps-autoscript-udpgw@7100 \
           vps-autoscript-udpgw@7200 vps-autoscript-udpgw@7300 \
           vps-autoscript-nat vps-autoscript-tc \
           openvpn-server@server-tcp openvpn-server@server-udp \
           vps-autoscript-openvpn-dns \
           danted vps-autoscript-proxy vnstat fail2ban chrony haveged cron \
           vps-autoscript-hysteria vps-autoscript-udp53 \
           vps-autoscript-enforce.timer vps-autoscript-session-watch \
           vps-autoscript-prune.timer vps-autoscript-autobackup.timer; do
    if systemctl is-active --quiet "$svc"; then
        printf '  ok      %s\n' "$svc"
    else
        printf '  FAILED  %s\n' "$svc"; FAILED=1
    fi
done

check_port() {   # proto port [loopback]
    local proto="$1" port="$2" where="${3:-}" flags="-tln" pattern
    [[ "$proto" == "udp" ]] && flags="-uln"
    pattern="[:.]${port}$"
    [[ "$where" == "loopback" ]] && pattern="^127\\.0\\.0\\.1:${port}$"
    local ok_key=port_listening bad_key=port_not_listening
    if [[ "$where" == "loopback" ]]; then
        ok_key=port_listening_loopback; bad_key=port_not_listening_loopback
    fi
    if ss "$flags" | awk '{print $4}' | grep -E "$pattern" >/dev/null; then
        printf '  ok      %s\n' "$(msg "$ok_key" "$port" "$proto")"
    else
        printf '  FAILED  %s\n' "$(msg "$bad_key" "$port" "$proto")"; FAILED=1
    fi
}
for port in "${PUBLIC_TCP[@]}"; do
    # 2083 is checked below, unless the operator disabled the panel.
    [[ "$port" == "$PANEL_PORT" ]] || check_port tcp "$port"
done
for port in "${PUBLIC_UDP[@]}"; do
    # 53 is checked by address below: systemd-resolved's 127.0.0.53:53
    # would make a bare port check pass with the multiplexer dead.
    [[ "$port" == "53" ]] || check_port udp "$port"
done
if ss -uln | awk '{print $4}' | grep -Fx "$MUX_IPV4:53" >/dev/null; then
    printf '  ok      %s\n' "$(msg mux_listening "$MUX_IPV4")"
else
    printf '  FAILED  %s\n' "$(msg mux_not_listening "$MUX_IPV4")"
    FAILED=1
fi
for port in 7100 7200 7300 10001 10002 10003 10004 10005 10006 10007 10008 \
            10012 10014 10015 10016 10020 10021 10080 10085; do
    check_port tcp "$port" loopback
done
# 10014 above is Hysteria2's traffic-stats API: loopback only, and the
# quota/device-limit enforcer is blind without it. The hopping range has
# no socket, so the NAT table is the only honest place to look for it.
check_cmd "$(msg hopping_redirect)" \
    iptables -t nat -C PREROUTING -p udp -m addrtype --dst-type LOCAL \
        --dport 20000:30000 -j REDIRECT --to-ports 443
if [[ -x "$LIB_DIR/hysteria" && "$(sha256_of "$LIB_DIR/hysteria")" == "$HYSTERIA_SHA256" ]]; then
    printf '  ok      %s\n' "$(msg hysteria_binary_ok "$HYSTERIA_VERSION")"
else
    printf '  FAILED  %s\n' "$(msg hysteria_binary_missing "$HYSTERIA_VERSION")"
    FAILED=1
fi
for dnstt_part in dnstt-server dnstt-client; do
    if [[ -x "$LIB_DIR/$dnstt_part" ]]; then
        printf '  ok      %s\n' "$(msg binary_label "$dnstt_part")"
    else
        printf '  FAILED  %s\n' "$(msg binary_missing "$dnstt_part")"; FAILED=1
    fi
done
# Warn, never FAILED: the download above is allowed to fail without
# taking the stack with it, and the first test retries it.
if [[ -x "$LIB_DIR/speedtest" && "$(sha256_of "$LIB_DIR/speedtest")" == "$SPEEDTEST_BIN_SHA256" ]]; then
    printf '  ok      %s\n' "$(msg speedtest_binary_ok "$SPEEDTEST_VERSION")"
else
    printf '  warn    %s\n' "$(msg speedtest_not_installed)"
fi
# DNSTT is required only once it has been configured; unconfigured is a
# normal fresh install, and claiming otherwise would fail every one.
if [[ -s "$STATE_DIR/dnstt.env" ]]; then
    if systemctl is-active --quiet vps-autoscript-dnstt; then
        printf '  ok      vps-autoscript-dnstt\n'
    else
        printf '  FAILED  vps-autoscript-dnstt\n'; FAILED=1
    fi
    check_port udp 10053 loopback
else
    printf '  ok      %s\n' "$(msg dnstt_not_setup)"
fi
if [[ -x "$LIB_DIR/web_panel.py" ]]; then
    printf '  ok      %s\n' "$(msg web_panel_installed)"
else
    printf '  FAILED  %s\n' "$(msg web_panel_missing)"; FAILED=1
fi
# The panel is required unless the operator disabled it: unconfigured
# still serves the setup page, so a fresh install proves the listener.
if [[ $PANEL_DISABLED -eq 0 ]]; then
    if systemctl is-active --quiet vps-autoscript-web-panel; then
        printf '  ok      vps-autoscript-web-panel\n'
    else
        printf '  FAILED  vps-autoscript-web-panel\n'; FAILED=1
    fi
    check_port tcp "$PANEL_PORT"
else
    printf '  ok      %s\n' "$(msg web_panel_disabled_check)"
fi
[[ $FAILED -eq 0 ]] || die "$(msg verification_failed "$LOG_FILE")"
write_version_marker

# --- Web panel first visit. The one-time setup code goes to /dev/tty
# --- only, never the install log; menu 14 can show it again until used.
if [[ ! -s "$PANEL_AUTH" ]] && have_tty; then
    PANEL_CODE="$(/usr/bin/python3 "$LIB_DIR/web_panel.py" setup-code)"
    {
        printf '\n%s\n' "$(msg panel_url "$DOMAIN" "$PANEL_PORT")"
        printf '%s\n' "$(msg panel_code "$PANEL_CODE")"
        printf '%s\n' "$(msg panel_open_url)"
        printf '%s\n' "$(msg panel_lost_code)"
    } > /dev/tty
    unset PANEL_CODE
fi
if [[ -s "$PANEL_AUTH" && $PANEL_DISABLED -eq 0 ]]; then
    PANEL_SUMMARY="$(msg panel_summary_configured "$DOMAIN" "$PANEL_PORT")"
elif [[ $PANEL_DISABLED -ne 0 ]]; then
    PANEL_SUMMARY="$(msg panel_summary_disabled)"
else
    PANEL_SUMMARY="$(msg panel_summary_awaiting "$DOMAIN" "$PANEL_PORT")"
fi

step "$(msg install_complete)"
if [[ -s "$STATE_DIR/dnstt.env" ]]; then
    DNSTT_SUMMARY="$(msg dnstt_summary_configured)"
else
    DNSTT_SUMMARY="$(msg dnstt_summary_off "$DOMAIN" "$SERVER_IPV4" "$DOMAIN" "$DOMAIN")"
fi
msgln summary_domain "$DOMAIN" "$SERVER_IPV4"
msgln summary_xray_ws_tls
msgln summary_xray_ws_plain
msgln summary_xray_grpc
msgln summary_shadowsocks
msgln summary_ssh_payload
msgln summary_ssh_ws
msgln summary_ovpn_ws
msgln summary_openssh
msgln summary_dropbear
msgln summary_ssh_ssl
msgln summary_socks5
msgln summary_openvpn
msgln summary_udpgw
msgln summary_hysteria
msgln summary_dnstt "$DNSTT_SUMMARY"
msgln summary_slowdns
msgln summary_web_panel "$PANEL_SUMMARY"
msgln summary_telegram
msgln summary_auto_reboot "$AUTO_REBOOT_SUMMARY"
msgln summary_downloads "$DOMAIN" "$DOWNLOAD_TOKEN" "$DOMAIN" "$DOWNLOAD_TOKEN" "$STATE_DIR" "$LOG_FILE"
msgln summary_manage
msgln summary_log "$LOG_FILE"
printf '\n'
msgln summary_seeded
"$LIB_DIR/manage.py" list --brief 2>/dev/null || "$LIB_DIR/manage.py" list
