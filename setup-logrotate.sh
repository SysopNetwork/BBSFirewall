#!/bin/bash
#
# BBSFirewall - keep pm2's log files from filling the disk
# https://github.com/SysopNetwork/BBSFirewall
#
# pm2 keeps everything BBSFirewall prints in /root/.pm2/logs and never trims
# it. This installs bbsfirewall.logrotate as /etc/logrotate.d/bbsfirewall so
# the system's logrotate rotates those files (weekly or past 50 MB, four
# compressed copies). Nothing restarts. install.sh runs this; on an existing
# install run it once:
#
#   sudo bash setup-logrotate.sh
#
# Safe to run again (it just rewrites the same file).

set -euo pipefail
cd "$(dirname "$0")"

[[ $EUID -eq 0 ]] || { echo "Run this as root: sudo bash setup-logrotate.sh" >&2; exit 1; }
[[ -r bbsfirewall.logrotate ]] || { echo "bbsfirewall.logrotate is missing from $(pwd)" >&2; exit 1; }
if ! command -v logrotate >/dev/null; then
  if command -v apt-get >/dev/null; then
    echo "Installing logrotate"
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq logrotate >/dev/null
  else
    echo "logrotate is not installed. Install it with your package manager, then run this again." >&2
    exit 1
  fi
fi

TARGET=/etc/logrotate.d/bbsfirewall
install -m 644 -o root -g root bbsfirewall.logrotate "$TARGET"
# Dry run: proves logrotate reads the rule without changing any file. It exits
# 0 on some mistakes (an unknown option is only reported as "error: ..."), so
# any error line counts as a failure too.
if ! out="$(logrotate -d "$TARGET" 2>&1)" || grep -q '^error:' <<<"$out"; then
  rm -f "$TARGET"
  echo "logrotate rejected the rule, so it was removed again:" >&2
  echo "$out" | tail -5 >&2
  exit 1
fi
echo "Installed $TARGET - pm2's BBSFirewall logs are now rotated by the system's daily logrotate."
