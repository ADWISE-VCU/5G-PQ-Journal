#!/bin/bash
# collect_5g_info.sh - read-only snapshot of one 5G testbed machine, so the new PQ tunnel
# can be wired into the existing Open5GS / UERANSIM set-up exactly as it is.
# Changes nothing. Private keys (*.key, *.pem, *.pqkey) are never copied.
#
#   bash collect_5g_info.sh <role> [extra folder to search ...]
#   role: nrf | cp | gnb | ue   (what this machine runs in the testbed)
#
# Writes ~/5ginfo_<role>_<hostname>.tar.gz - send that file back.
set -u
ROLE="${1:?role: nrf | cp | gnb | ue}"
shift
EXTRA=("$@")
H="$(hostname)"
OUT="$HOME/5ginfo_${ROLE}_${H}"
rm -rf "$OUT"; mkdir -p "$OUT/files"
R="$OUT/report.txt"
sec() { printf '\n===== %s\n' "$1" >> "$R"; }
run() { printf '$ %s\n' "$*" >> "$R"; timeout 30 bash -c "$*" >> "$R" 2>&1; }

echo "role=$ROLE host=$H date=$(date -Is)" > "$R"
sec "system";      run "cat /etc/os-release | head -4"; run "uname -r"; run "lscpu | grep -E 'Model name|^CPU\(s\)'"; run "free -h | head -2"
sec "network";     run "ip -br addr"; run "ip route"; run "ip -br link | grep -i tun"
sec "capture tools"; run "which tshark tcpdump wireshark"; run "tshark -v 2>/dev/null | head -1"
sec "tpm";         run "ls -l /dev/tpm* 2>/dev/null"
sec "python";      run "which -a python3"; run "python3 --version"; run "python3 -c 'import pytun; print(\"pytun ok\")'"
sec "open5gs packages / binaries"
run "dpkg -l 2>/dev/null | grep -i -E 'open5gs|mongodb' | awk '{print \$2, \$3}'"
run "which open5gs-nrfd open5gs-amfd open5gs-scpd open5gs-smfd open5gs-upfd"
run "systemctl list-units 'open5gs*' --all --no-pager --plain | head -30"
run "systemctl is-active mongod mongodb 2>/dev/null"
for b in $(compgen -c open5gs- 2>/dev/null | sort -u | head -1); do run "$b -v 2>&1 | head -2"; done
sec "uerANSIM"
run "which nr-gnb nr-ue"

# search places for configs and binaries (prune big / irrelevant folders)
SEARCH=("$HOME" /etc/open5gs /opt /usr/local/etc "${EXTRA[@]}")
PRUNE='-name node_modules -o -name .cache -o -name .git -o -name pkgs -o -name site-packages -o -name ossl-modules -o -name .local -o -name snap'
LIST="$OUT/found.txt"; : > "$LIST"
for d in "${SEARCH[@]}"; do
  [ -d "$d" ] || continue
  timeout 180 find "$d" -maxdepth 9 \( $PRUNE \) -prune -o -type f \( \
      -name 'nrf.yaml' -o -name 'amf.yaml' -o -name 'scp.yaml' -o -name 'smf.yaml' -o -name 'upf.yaml' \
      -o -name 'ausf.yaml' -o -name 'udm.yaml' -o -name 'udr.yaml' -o -name 'pcf.yaml' -o -name 'nssf.yaml' \
      -o -name 'bsf.yaml' -o -name 'sepp*.yaml' -o -name '*gnb*.yaml' -o -name 'ue*.yaml' -o -name '*-ue*.yaml' -o -name '*_ue*.yaml' \
      -o -name 'nr-gnb' -o -name 'nr-ue' -o -name 'open5gs-nrfd' \
      -o \( -name 'config.py' -path '*vpn*' \) -o \( -name '*.sh' -path '*vpn*' \) \
      -o -name '*.pcap' -o -name '*.pcapng' \) -print 2>/dev/null >> "$LIST"
done
sort -u -o "$LIST" "$LIST"
sec "found files (configs, binaries, captures)"; cat "$LIST" >> "$R"

# copy text configs (never keys; captures listed only, not copied)
n=0
while IFS= read -r f; do
  case "$f" in *.pcap|*.pcapng|*/nr-gnb|*/nr-ue|*/open5gs-nrfd) continue;; esac
  [ "$(stat -c %s "$f" 2>/dev/null || echo 999999)" -lt 200000 ] || continue
  dst="$OUT/files$(dirname "$f")"; mkdir -p "$dst"; cp -p "$f" "$dst/" 2>/dev/null && n=$((n+1))
done < "$LIST"
sec "copied $n config files into files/"

for b in $(grep -E '/nr-gnb$|/nr-ue$' "$LIST" | head -2); do run "'$b' --version 2>&1 | head -2"; done
for b in $(grep -E '/open5gs-nrfd$' "$LIST" | head -1); do run "'$b' -v 2>&1 | head -2"; done

# how things were started before: only history lines about the testbed tools
sec "shell history lines about the testbed (filtered)"
for hf in "$HOME/.bash_history" "$HOME/.zsh_history"; do
  [ -f "$hf" ] && grep -a -E 'open5gs|nr-gnb|nr-ue|UERANSIM|server\.py|client\.py|server_pq|client_pq|vpn_over_tls|tshark|tcpdump|wireshark|ip route|iptables|mongo' "$hf" \
     | grep -a -v -i -E 'passw|token|secret' | tail -300 >> "$R"
done

tar -czf "$OUT.tar.gz" -C "$HOME" "$(basename "$OUT")" && rm -rf "$OUT"
echo "wrote $OUT.tar.gz ($(du -h "$OUT.tar.gz" | cut -f1)) - send this file"
