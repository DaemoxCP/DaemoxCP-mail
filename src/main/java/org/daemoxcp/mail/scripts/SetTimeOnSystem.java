package org.daemoxcp.mail.scripts;

import java.nio.file.*;

/**
 * System Time and DNS Configuration Script for DaemoxCP Mail
 * Sets the time zone chosen in the menu (first argument, finding 242; before: always Europe/Rome), configures NTP,
 * and the DNS resolver (1.1.1.1 until the installation turns on the local recursive resolver).
 */
public class SetTimeOnSystem {

    private final String data;

    public SetTimeOnSystem() {
        this.data = """
            #!/bin/sh
            # System Time and DNS Configuration for DaemoxCP Mail
            # Sets timezone, configures NTP, and sets Cloudflare DNS

            echo "=== System Time and DNS Configuration ==="
            echo ""

            # Check root
            if [ "$(id -u)" -ne 0 ]; then
                echo "Error: Must run as root"
                exit 1
            fi

            # The time zone chosen in the menu (SystemTimeZone checks it too): an IANA name present in
            # /usr/share/zoneinfo as a plain file. Never a path with "..", never a link.
            TZ_NAME="${1:-}"
            if [ -z "$TZ_NAME" ]; then
                echo "Error: no time zone given (the menu passes it, for example Europe/Rome or UTC)"
                exit 1
            fi
            case "$TZ_NAME" in
                *..*|/*|*[!A-Za-z0-9_+/-]*)
                    echo "Error: \"$TZ_NAME\" is not a time zone name"
                    exit 1 ;;
            esac
            if [ ! -f "/usr/share/zoneinfo/$TZ_NAME" ] || [ -L "/usr/share/zoneinfo/$TZ_NAME" ]; then
                echo "Error: /usr/share/zoneinfo/$TZ_NAME does not exist"
                exit 1
            fi

            echo "Current time:"
            date

            echo ""
            echo "[1/5] Setting timezone to $TZ_NAME..."
            # With FreeBSD's own tool, never cp: /etc/localtime is a link into /usr/share/zoneinfo (FreeBSD's installer
            # makes it so), and cp writes THROUGH the link, overwriting the old zone's file with the new one's data
            # (from UTC to Europe/Rome, /usr/share/zoneinfo/UTC became Rome's time; measured on 20/11/2026). tzsetup
            # makes the link again and records the name in /var/db/zoneinfo; -s skips the question about the CMOS clock.
            if ! tzsetup -s "$TZ_NAME"; then
                echo "Error: tzsetup did not set $TZ_NAME"
                exit 1
            fi

            echo "New time after timezone setting:"
            date

            echo ""
            echo "[2/5] Configuring NTP service..."
            sysrc ntpd_enable="YES"
            sysrc ntpd_sync_on_start="YES"

            echo ""
            echo "[3/5] Starting NTP service..."
            service ntpd stop 2>/dev/null || true
            service ntpd start

            echo ""
            echo "[4/5] Synchronizing time with NTP server..."
            ntpdate -u 2.freebsd.pool.ntp.org 2>/dev/null || echo "Warning: Could not sync with NTP (will sync on next boot)"

            echo ""
            echo "Final time after synchronization:"
            date

            echo ""
            echo "[5/5] Configuring DNS settings (Cloudflare)..."

            # With the local recursive resolver on (LocalResolverScript, the installation
            # turns it on) DNS stays as it is: putting 1.1.1.1 back would make Spamhaus refuse
            # every query of rspamd (DBL_BLOCKED_OPENRESOLVER, measured on 29/10/2026).
            DNS1=1.1.1.1
            DNS2=1.0.0.1
            # A server with IPv6 only cannot reach those two: the same resolvers by their IPv6 addresses.
            if ! route -n get -inet default > /dev/null 2>&1 && route -n get -inet6 default > /dev/null 2>&1; then
                DNS1=2606:4700:4700::1111
                DNS2=2606:4700:4700::1001
            fi
            DNS_SUMMARY="$DNS1, $DNS2 (Cloudflare)"
            if sysrc -n local_unbound_enable 2>/dev/null | grep -qiE '^(yes|true|on|1)$' && grep -q "^nameserver 127.0.0.1" /etc/resolv.conf; then
                DNS_SUMMARY="127.0.0.1 (local_unbound, left as it is)"
                echo "Local recursive resolver in use: resolv.conf and dhclient.conf left as they are."
            else

            # Update resolv.conf
            if grep -q "nameserver $DNS1" /etc/resolv.conf && grep -q "nameserver $DNS2" /etc/resolv.conf; then
                echo "resolv.conf already contains Cloudflare DNS servers."
            else
                echo "Updating /etc/resolv.conf..."
                printf 'nameserver %s\\nnameserver %s\\n' "$DNS1" "$DNS2" > /etc/resolv.conf
                echo "resolv.conf updated with Cloudflare DNS servers."
            fi

            # Update dhclient.conf to persist DNS settings
            if grep -q "supersede domain-name-servers 1.1.1.1, 1.0.0.1;" /etc/dhclient.conf 2>/dev/null; then
                echo "dhclient.conf already contains correct DNS configuration."
            else
                if grep -q "supersede domain-name-servers" /etc/dhclient.conf 2>/dev/null; then
                    sed -i '' 's/supersede domain-name-servers.*$/supersede domain-name-servers 1.1.1.1, 1.0.0.1;/' /etc/dhclient.conf
                    echo "Updated existing DNS configuration in dhclient.conf"
                else
                    echo 'supersede domain-name-servers 1.1.1.1, 1.0.0.1;' >> /etc/dhclient.conf
                    echo "Added DNS configuration to dhclient.conf"
                fi
            fi

            fi

            echo ""
            echo "=== Configuration Complete ==="
            echo ""
            echo "Timezone:  $TZ_NAME"
            echo "NTP:       Enabled (syncs on boot)"
            echo "DNS:       $DNS_SUMMARY"
            echo ""
            """;
    }

    public String getScriptContent() {
        return this.data;
    }
}
