#!/usr/bin/env bash
# linux-lpe-checker.sh — Check system for known Linux Local Privilege Escalation vulnerabilities
# Covers major 2024–2026 kernel LPEs plus classic userspace LPEs still seen in the wild.
# Run as any user. No exploitation attempted — detection only.
# For authorized security testing and auditing purposes only.

set -uo pipefail

RED='\033[0;31m'
YEL='\033[0;33m'
GRN='\033[0;32m'
CYN='\033[0;36m'
BLD='\033[1m'
RST='\033[0m'

VULN_COUNT=0
WARN_COUNT=0
SAFE_COUNT=0

vuln()  { ((VULN_COUNT++)); echo -e "  ${RED}[VULNERABLE]${RST} $*"; }
warn()  { ((WARN_COUNT++)); echo -e "  ${YEL}[WARNING]${RST} $*"; }
safe()  { ((SAFE_COUNT++)); echo -e "  ${GRN}[OK]${RST} $*"; }
info()  { echo -e "  ${CYN}[INFO]${RST} $*"; }
header(){ echo -e "\n${BLD}=== $* ===${RST}"; }

# ── Helpers ──────────────────────────────────────────────────────────────────

kernel_version_raw=$(uname -r)
kernel_version=$(echo "$kernel_version_raw" | grep -oP '^\d+\.\d+(\.\d+)?' || echo "0.0.0")

version_ge() {
    # returns 0 if $1 >= $2 (dotted version compare)
    printf '%s\n%s' "$2" "$1" | sort -V -C
}

version_lt() {
    ! version_ge "$1" "$2"
}

module_loaded() {
    lsmod 2>/dev/null | grep -qw "$1"
}

module_available() {
    modinfo "$1" &>/dev/null
}

config_enabled() {
    local cfg="$1"
    if [[ -f /proc/config.gz ]]; then
        zcat /proc/config.gz 2>/dev/null | grep -qE "^${cfg}=[ym]"
    elif [[ -f "/boot/config-${kernel_version_raw}" ]]; then
        grep -qE "^${cfg}=[ym]" "/boot/config-${kernel_version_raw}"
    else
        return 2 # unknown
    fi
}

# ── Banner ───────────────────────────────────────────────────────────────────

echo -e "${BLD}"
echo "╔══════════════════════════════════════════════════════════════╗"
echo "║          Linux LPE Vulnerability Checker v1.0               ║"
echo "║      Detection only — no exploitation attempted             ║"
echo "╚══════════════════════════════════════════════════════════════╝"
echo -e "${RST}"

header "System Information"
echo "  Hostname : $(hostname)"
echo "  Kernel   : $kernel_version_raw"
echo "  Arch     : $(uname -m)"
echo "  Distro   : $(cat /etc/os-release 2>/dev/null | grep -m1 PRETTY_NAME | cut -d= -f2 | tr -d '"' || echo "Unknown")"
echo "  Date     : $(date -u '+%Y-%m-%d %H:%M UTC')"

# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 1: 2026 Kernel LPEs
# ═══════════════════════════════════════════════════════════════════════════════

header "2026 Kernel LPEs"

# ── CVE-2026-31431 — Copy Fail (algif_aead AF_ALG) ──────────────────────────
# CVSS 7.8 | CISA KEV | Public exploit
# Fixed: 6.18.22, 6.19.12, 7.0+
# Affects algif_aead module (userspace crypto API)
echo -e "\n${BLD}[CVE-2026-31431] Copy Fail — AF_ALG algif_aead LPE${RST}"
echo "  Severity: HIGH (7.8) | CISA KEV | Public PoC"
if module_loaded algif_aead || module_available algif_aead 2>/dev/null; then
    if version_lt "$kernel_version" "7.0"; then
        # Check specific stable branches
        if version_ge "$kernel_version" "6.19" && version_ge "$kernel_version" "6.19.12"; then
            safe "Kernel $kernel_version — patched stable branch"
        elif version_ge "$kernel_version" "6.18" && version_ge "$kernel_version" "6.18.22"; then
            safe "Kernel $kernel_version — patched stable branch"
        else
            vuln "Kernel $kernel_version with algif_aead available — likely vulnerable"
            info "Fix: update to >= 6.18.22 / 6.19.12 / 7.0, or blacklist algif_aead"
        fi
    else
        safe "Kernel $kernel_version >= 7.0 — patched"
    fi
else
    safe "algif_aead module not loaded/available — not exploitable"
fi

# ── CVE-2026-43284 / CVE-2026-43500 — Dirty Frag (xfrm + rxrpc) ────────────
# Public exploit chain | rxrpc component was unpatched upstream as of May 2026
echo -e "\n${BLD}[CVE-2026-43284/43500] Dirty Frag — xfrm ESP + RxRPC chain${RST}"
echo "  Severity: HIGH | Public PoC chain"
dirty_frag_risk=0
if module_loaded esp4 || module_loaded esp6 || module_available esp4 2>/dev/null; then
    info "ESP (xfrm) module available — first link in chain present"
    dirty_frag_risk=1
fi
if module_loaded rxrpc || module_available rxrpc 2>/dev/null; then
    info "rxrpc module available — second link in chain present"
    dirty_frag_risk=$((dirty_frag_risk + 1))
fi
if [[ $dirty_frag_risk -ge 2 ]]; then
    if version_lt "$kernel_version" "6.19"; then
        vuln "Both esp and rxrpc available on kernel $kernel_version — Dirty Frag chain likely exploitable"
        info "Fix: blacklist rxrpc module or update kernel. CSA recommends: echo 'blacklist rxrpc' > /etc/modprobe.d/disable-rxrpc.conf"
    else
        warn "Modules present but kernel $kernel_version may have xfrm fix (CVE-2026-43284). Check rxrpc patch status with your distro."
    fi
elif [[ $dirty_frag_risk -eq 1 ]]; then
    safe "Only one of two required modules present — chain incomplete"
else
    safe "Neither esp nor rxrpc modules available"
fi

# ── CVE-2026-31635 — Dirty Decrypt ──────────────────────────────────────────
# Copy Fail variant | Public PoC
echo -e "\n${BLD}[CVE-2026-31635] Dirty Decrypt — AF_ALG variant${RST}"
echo "  Severity: HIGH | Public PoC (Copy Fail family)"
if module_loaded af_alg || config_enabled CONFIG_CRYPTO_USER_API 2>/dev/null; then
    if version_lt "$kernel_version" "6.18.22"; then
        vuln "AF_ALG subsystem active on kernel $kernel_version — Dirty Decrypt likely exploitable"
    else
        safe "Kernel $kernel_version likely patched (same fix as Copy Fail)"
    fi
else
    safe "AF_ALG crypto API not active"
fi

# ── CVE-2026-145930 — Dirty Wrap (kTLS) ─────────────────────────────────────
# Public PoC
echo -e "\n${BLD}[CVE-2026-145930] Dirty Wrap — kTLS subsystem LPE${RST}"
echo "  Severity: HIGH | Public PoC"
if module_loaded tls || module_available tls 2>/dev/null; then
    if version_lt "$kernel_version" "6.19"; then
        vuln "kTLS module available on kernel $kernel_version — potentially vulnerable"
        info "Fix: update kernel or blacklist tls module if not needed"
    else
        warn "kTLS present on $kernel_version — verify patch with your distro tracker"
    fi
else
    safe "kTLS module not loaded/available"
fi

# ── CVE-2026-64600 — RefluXFS (XFS reflink race) ────────────────────────────
# Qualys emergency | No public PoC yet
echo -e "\n${BLD}[CVE-2026-64600] RefluXFS — XFS copy-on-write race condition${RST}"
echo "  Severity: CRITICAL (Qualys emergency) | No public PoC"
if mount | grep -q 'type xfs'; then
    xfs_reflink=$(xfs_info / 2>/dev/null | grep -c "reflink=1" || echo 0)
    if [[ "$xfs_reflink" -gt 0 ]] || mount | grep -q xfs; then
        if version_lt "$kernel_version" "7.0"; then
            warn "XFS filesystem mounted — verify RefluXFS patch with distro"
            info "High impact if reflink enabled on XFS root"
        else
            safe "Kernel >= 7.0 likely patched"
        fi
    fi
else
    safe "No XFS filesystems mounted"
fi

# ── CVE-2026-143204 / CVE-2026-143466 — TCP/IP UAF ──────────────────────────
echo -e "\n${BLD}[CVE-2026-143204/143466] TCP/IP Use-After-Free LPE${RST}"
echo "  Severity: HIGH (7.8) | No user namespaces required"
if version_lt "$kernel_version" "6.12.117"; then
    vuln "Kernel $kernel_version < 6.12.117 — TCP/IP UAF exploitable without user namespaces"
    info "Fix: update to >= 6.12.117 / 6.18.61 / 7.3.2"
elif version_ge "$kernel_version" "6.18" && version_lt "$kernel_version" "6.18.61"; then
    vuln "Kernel $kernel_version < 6.18.61 — TCP/IP UAF likely vulnerable"
elif version_ge "$kernel_version" "7.3" && version_lt "$kernel_version" "7.3.2"; then
    vuln "Kernel $kernel_version < 7.3.2 — TCP/IP UAF likely vulnerable"
else
    safe "Kernel $kernel_version — likely patched"
fi

# ── CVE-2026-23111 — Logic Inversion ────────────────────────────────────────
echo -e "\n${BLD}[CVE-2026-23111] Logic Inversion — Exodus Intelligence${RST}"
echo "  Severity: HIGH | Full working exploit reported"
if version_lt "$kernel_version" "6.18"; then
    warn "Kernel $kernel_version may be affected — check distro advisory (Red Hat, SUSE, Amazon Linux noted slow to patch)"
else
    safe "Kernel $kernel_version likely includes fix"
fi

# ── CVE-2026-62840 — TOCTOU Race ────────────────────────────────────────────
echo -e "\n${BLD}[CVE-2026-62840] TOCTOU Race Condition${RST}"
echo "  Severity: HIGH (7.0) | No public exploit"
if version_lt "$kernel_version" "6.19"; then
    warn "Kernel $kernel_version may be affected — no public exploit but Microsoft tracks this"
else
    safe "Kernel $kernel_version likely patched"
fi

# ── CVE-2026-99507 — hugetlb userfaultfd ────────────────────────────────────
echo -e "\n${BLD}[CVE-2026-99507] hugetlb userfaultfd LPE${RST}"
echo "  Severity: HIGH (7.8)"
if config_enabled CONFIG_USERFAULTFD 2>/dev/null; then
    if version_lt "$kernel_version" "6.12.117"; then
        vuln "userfaultfd enabled on kernel $kernel_version — hugetlb LPE likely exploitable"
    else
        safe "Kernel $kernel_version likely patched"
    fi
elif [[ $? -eq 2 ]]; then
    warn "Cannot determine CONFIG_USERFAULTFD — check manually"
else
    safe "userfaultfd not enabled in kernel config"
fi

# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 2: 2024-2025 Kernel LPEs (still common on unpatched systems)
# ═══════════════════════════════════════════════════════════════════════════════

header "2024-2025 Kernel LPEs"

# ── CVE-2024-1086 — nf_tables UAF ───────────────────────────────────────────
echo -e "\n${BLD}[CVE-2024-1086] nf_tables Use-After-Free${RST}"
echo "  Severity: HIGH (7.8) | Reliable public exploit"
if version_ge "$kernel_version" "3.15" && version_lt "$kernel_version" "6.8"; then
    if module_loaded nf_tables || config_enabled CONFIG_NF_TABLES 2>/dev/null; then
        vuln "nf_tables active on kernel $kernel_version — CVE-2024-1086 likely exploitable"
        info "Fix: update kernel to >= 6.8 or apply distro patch"
    else
        safe "nf_tables not active"
    fi
else
    safe "Kernel $kernel_version outside vulnerable range"
fi

# ── CVE-2024-36971 — net route UAF ──────────────────────────────────────────
echo -e "\n${BLD}[CVE-2024-36971] Net Route Use-After-Free${RST}"
echo "  Severity: HIGH (7.8) | Exploited in the wild (Android/Linux)"
if version_lt "$kernel_version" "6.10"; then
    warn "Kernel $kernel_version may be affected — check distro patches"
else
    safe "Kernel $kernel_version likely patched"
fi

# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 3: Classic Userspace LPEs (still found on many systems)
# ═══════════════════════════════════════════════════════════════════════════════

header "Classic Userspace LPEs"

# ── CVE-2022-0847 — Dirty Pipe ───────────────────────────────────────────────
echo -e "\n${BLD}[CVE-2022-0847] Dirty Pipe${RST}"
if version_ge "$kernel_version" "5.8" && version_lt "$kernel_version" "5.16.11"; then
    vuln "Kernel $kernel_version in Dirty Pipe range (5.8 - 5.16.11)"
elif version_ge "$kernel_version" "5.17" && version_lt "$kernel_version" "5.17.0"; then
    vuln "Kernel 5.17-rc affected"
else
    safe "Kernel $kernel_version not in Dirty Pipe range"
fi

# ── CVE-2021-4034 — PwnKit (polkit pkexec) ──────────────────────────────────
echo -e "\n${BLD}[CVE-2021-4034] PwnKit — polkit pkexec${RST}"
if command -v pkexec &>/dev/null; then
    pkexec_version=$(pkexec --version 2>/dev/null | grep -oP '[\d.]+' || echo "unknown")
    if [[ "$pkexec_version" != "unknown" ]] && version_lt "$pkexec_version" "0.120"; then
        vuln "pkexec version $pkexec_version < 0.120 — PwnKit exploitable"
    else
        safe "pkexec version $pkexec_version — likely patched"
    fi
else
    safe "pkexec not installed"
fi

# ── CVE-2021-3156 — Baron Samedit (sudo heap overflow) ──────────────────────
echo -e "\n${BLD}[CVE-2021-3156] Baron Samedit — sudo heap overflow${RST}"
if command -v sudo &>/dev/null; then
    sudo_ver=$(sudo -V 2>/dev/null | head -1 | grep -oP '[\d.]+p?\d*' || echo "unknown")
    if [[ "$sudo_ver" != "unknown" ]]; then
        sudo_major=$(echo "$sudo_ver" | grep -oP '^\d+\.\d+\.\d+')
        if version_ge "$sudo_major" "1.8.2" && version_lt "$sudo_major" "1.8.32"; then
            vuln "sudo $sudo_ver — Baron Samedit range (1.8.2 - 1.8.31p2)"
        elif version_ge "$sudo_major" "1.9.0" && version_lt "$sudo_major" "1.9.5"; then
            vuln "sudo $sudo_ver — Baron Samedit range (1.9.0 - 1.9.5p1)"
        else
            safe "sudo $sudo_ver — not in vulnerable range"
        fi
    else
        warn "Could not determine sudo version"
    fi
else
    safe "sudo not installed"
fi

# ═══════════════════════════════════════════════════════════════════════════════
# SECTION 4: System Hardening Checks
# ═══════════════════════════════════════════════════════════════════════════════

header "System Hardening Checks"

# User namespaces (attack surface for many kernel LPEs)
echo -e "\n${BLD}User Namespaces${RST}"
ns_val=$(cat /proc/sys/user/max_user_namespaces 2>/dev/null || echo "unknown")
if [[ "$ns_val" == "0" ]]; then
    safe "Unprivileged user namespaces disabled (reduces kernel LPE attack surface)"
elif [[ "$ns_val" != "unknown" ]] && [[ "$ns_val" -gt 0 ]]; then
    warn "Unprivileged user namespaces enabled (max=$ns_val) — many kernel LPEs require this"
    info "Disable: sysctl -w user.max_user_namespaces=0"
else
    info "Could not read user namespace setting"
fi

# SUID binaries
echo -e "\n${BLD}SUID Binaries${RST}"
suid_count=$(find /usr /bin /sbin /opt /snap 2>/dev/null -perm -4000 -type f 2>/dev/null | wc -l)
info "$suid_count SUID binaries found in standard paths"
if [[ $suid_count -gt 30 ]]; then
    warn "High SUID binary count ($suid_count) — review with: find /usr /bin /sbin -perm -4000 -type f 2>/dev/null"
fi

# Kernel lockdown
echo -e "\n${BLD}Kernel Lockdown${RST}"
lockdown=$(cat /sys/kernel/security/lockdown 2>/dev/null || echo "unknown")
if [[ "$lockdown" == *"[none]"* ]] || [[ "$lockdown" == "unknown" ]]; then
    warn "Kernel lockdown not active — kernel memory accessible to root exploits"
else
    safe "Kernel lockdown: $lockdown"
fi

# KASLR
echo -e "\n${BLD}KASLR${RST}"
if grep -q "nokaslr" /proc/cmdline 2>/dev/null; then
    warn "KASLR disabled via boot parameter — kernel address randomization off"
else
    safe "KASLR not explicitly disabled"
fi

# Writable paths in PATH
echo -e "\n${BLD}PATH Hijack Risk${RST}"
path_risk=0
IFS=: read -ra path_dirs <<< "$PATH"
for d in "${path_dirs[@]}"; do
    if [[ -d "$d" ]] && [[ -w "$d" ]] && [[ "$d" != "$HOME"* ]]; then
        warn "Writable directory in PATH: $d"
        path_risk=1
    fi
done
if [[ $path_risk -eq 0 ]]; then
    safe "No unexpected writable directories in PATH"
fi

# ═══════════════════════════════════════════════════════════════════════════════
# Summary
# ═══════════════════════════════════════════════════════════════════════════════

header "Summary"
echo ""
echo -e "  ${RED}Vulnerable : $VULN_COUNT${RST}"
echo -e "  ${YEL}Warnings   : $WARN_COUNT${RST}"
echo -e "  ${GRN}Safe       : $SAFE_COUNT${RST}"
echo ""

if [[ $VULN_COUNT -gt 0 ]]; then
    echo -e "${RED}${BLD}  ACTION REQUIRED: $VULN_COUNT vulnerability/ies detected. Update kernel and affected packages.${RST}"
elif [[ $WARN_COUNT -gt 0 ]]; then
    echo -e "${YEL}${BLD}  REVIEW NEEDED: $WARN_COUNT warning(s). Verify patch status with your distribution.${RST}"
else
    echo -e "${GRN}${BLD}  System appears patched against checked vulnerabilities.${RST}"
fi

echo ""
echo "Disclaimer: This checks known CVEs by version/module presence only."
echo "Always verify with your distribution's security tracker for definitive patch status."
echo ""
