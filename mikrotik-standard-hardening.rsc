# ==============================================================================
# MikroTik RouterOS 7 (7.17+ / tested on 7.25.1) — Standard Hardening Script
#
# Original baseline tested on RouterOS 7.25.1; validate this revision on the target
# with /import verbose=yes dry-run=yes before applying (local tests are static only).
#   1. Services, SSH, MAC-Server & Neighbor hardening (no hardcoded ports)
#   2. Dynamic BF_Allowlist (auto-detected from non-WAN subnets) + My_IP hook
#   3. Tested working DoH servers + Bootstrap A-records + Apple Relay NXDOMAIN
#   4. GeoIP RU (ru_nets) + RU TLDs (.ru/.su/.рф) & RU services -> DNS RF (Yandex DoH)
#   5. Mangle direct-bypass rule for geoip:ru (ru_nets -> ISP main, FastTrack safe)
#   6. Firewall RAW (before conntrack): early drop + TCP stealth & PSD port-scan ban
#   7. Firewall Filter: Anti-BF (mgmt ports + HTTPS guard), egress malware hygiene,
#      and standard defconf-compatible WAN drop & unmarked FastTrack
#   8. Event-driven log Anti-BF (BF_Log_Monitor: 5x auth fail in 15m -> 1d ban)
#
# Firewall replacement: retain old [STD-SEC] rules until each new section is added.
# A failed import can leave duplicates; it does not remove the previous firewall first.
# Relies only on standard RouterOS interface lists: WAN and LAN.
# My_IP is an optional, manually maintained management-address allowlist.
# ==============================================================================

:log info "[STD-SEC] Starting universal security, DoH & firewall configuration..."

# ------------------------------------------------------------------------------
# 0. Interface lists check (do NOT bind physical ports — uses existing WAN/LAN)
# ------------------------------------------------------------------------------
:if ([:len [/interface list find where name="WAN"]] = 0) do={ /interface list add name="WAN" }
:if ([:len [/interface list find where name="LAN"]] = 0) do={ /interface list add name="LAN" }

# ------------------------------------------------------------------------------
# 1. Router Services, Neighbor & SSH Hardening (without breaking WinBox/WebFig)
# ------------------------------------------------------------------------------
:do { /ip service disable telnet } on-error={}
:do { /ip service disable ftp } on-error={}
# Preserve api-ssl/www-ssl state: either may carry the current MCP management session.
# Configure certificates and restrict service addresses separately; never downgrade to plaintext.
:do {
    :local wwwSslCert [/ip service get www-ssl certificate]
    :if ($wwwSslCert = "none" || [:len $wwwSslCert] = 0) do={
        :log warning "[STD-SEC] www-ssl has no configured certificate; service state preserved to avoid management lockout"
    }
} on-error={}

:do { /ip socks set enabled=no } on-error={}
:do { /ip proxy set enabled=no } on-error={}
:do { /ip upnp set enabled=no } on-error={}
:do { /ip smb set enabled=no } on-error={}
:do { /tool bandwidth-server set enabled=no } on-error={}
:do { /tool romon set enabled=no } on-error={}

:do { /tool mac-server set allowed-interface-list=LAN } on-error={}
:do { /tool mac-server mac-winbox set allowed-interface-list=LAN } on-error={}
:do { /ip neighbor discovery-settings set discover-interface-list=LAN } on-error={}
:do { /ip ssh set strong-crypto=yes forwarding-enabled=no } on-error={}

# Prevent ISP DHCP from overriding router DoH DNS
:foreach dc in=[/ip dhcp-client find] do={
    :do { /ip dhcp-client set $dc use-peer-dns=no } on-error={}
}

# ------------------------------------------------------------------------------
# 2. BF_Allowlist (auto-populated from router's active non-WAN IP subnets)
# ------------------------------------------------------------------------------
:foreach addrId in=[/ip address find where !disabled && !invalid] do={
    :local iface [/ip address get $addrId interface]
    :local isWan [:len [/interface list member find where list="WAN" && interface=$iface && !disabled]]
    :if ($isWan = 0) do={
        :local netIp [/ip address get $addrId network]
        :local rawAddr [/ip address get $addrId address]
        :local slash [:find $rawAddr "/"]
        :if ([:typeof $slash] = "num") do={
            :local prefix [:pick $rawAddr ($slash + 1) [:len $rawAddr]]
            :local cidr ($netIp . "/" . $prefix)
            :if ($cidr != "0.0.0.0/0" && [:len [/ip firewall address-list find where list="BF_Allowlist" && address=$cidr]] = 0) do={
                /ip firewall address-list add list="BF_Allowlist" address=$cidr comment="[STD-SEC] Auto non-WAN subnet ($iface)"
            }
        }
    }
}

# ------------------------------------------------------------------------------
# 3. Actual DoH Servers + RU Domains + DNS RF (Yandex DoH)
#    Wrapped in { ... } so :local variables persist cleanly across /import
# ------------------------------------------------------------------------------
{
    /ip dns static remove [find where comment~"^\\[STD-SEC\\]"]

    # Adaptive DNS cache size based on total RAM
    :local totalMem [/system resource get total-memory]
    :local dnsCacheKB 8192
    :if ($totalMem >= 536870912) do={ :set dnsCacheKB 65536 } else={
        :if ($totalMem >= 268435456) do={ :set dnsCacheKB 32768 }
    }

    # Bootstrap A-records for DoH endpoints (prevents "DoH server resolving error")
    /ip dns static add name="security.cloudflare-dns.com" address=1.1.1.2 ttl=1d comment="[STD-SEC] DoH bootstrap"
    /ip dns static add name="security.cloudflare-dns.com" address=1.0.0.2 ttl=1d comment="[STD-SEC] DoH bootstrap"
    /ip dns static add name="cloudflare-dns.com" address=104.16.248.249 ttl=1d comment="[STD-SEC] DoH bootstrap"
    /ip dns static add name="dns.google" address=8.8.8.8 ttl=1d comment="[STD-SEC] DoH bootstrap"
    /ip dns static add name="dns.google" address=8.8.4.4 ttl=1d comment="[STD-SEC] DoH bootstrap"
    /ip dns static add name="dns.adguard-dns.com" address=94.140.15.15 ttl=1d comment="[STD-SEC] DoH bootstrap"
    /ip dns static add name="dns.adguard-dns.com" address=94.140.14.14 ttl=1d comment="[STD-SEC] DoH bootstrap"
    /ip dns static add name="safe.dot.dns.yandex.net" address=77.88.8.2 ttl=1d comment="[STD-SEC] DoH bootstrap"
    /ip dns static add name="common.dot.dns.yandex.net" address=77.88.8.1 ttl=1d comment="[STD-SEC] DoH bootstrap"
    /ip dns static add name="dns.comss.one" address=141.133.184.24 ttl=1d comment="[STD-SEC] DoH bootstrap"
    /ip dns static add name="xbox-dns.ru" address=111.88.96.56 ttl=1d comment="[STD-SEC] DoH bootstrap"

    # Upsert /ip/dns/forwarders (RouterOS 7.17+)
    :local fwSpecs {
        "Yandex"={"https://safe.dot.dns.yandex.net/dns-query,https://common.dot.dns.yandex.net/dns-query";"77.88.8.88,77.88.8.8,195.208.4.1";"DNS RF (Yandex Safe/Common DoH + NSDI fallback)"};
        "CF_Security_DoH"={"https://security.cloudflare-dns.com/dns-query,https://cloudflare-dns.com/dns-query";"1.1.1.2,1.0.0.2";"Cloudflare Security Malware-Blocking DoH"};
        "Google"={"https://dns.google/dns-query";"8.8.8.8,8.8.4.4";"Google DoH"};
        "AdGuard_DoH"={"https://dns.adguard-dns.com/dns-query";"94.140.15.15,94.140.14.14";"AdGuard DoH (adblock + malware)"};
        "Comss_DoH"={"https://dns.comss.one/dns-query";"141.133.184.24";"Comss.one RU DoH"};
        "XBOX"={"https://xbox-dns.ru/dns-query,https://dns.comss.one/dns-query";"176.99.11.77,80.78.247.254";"XBOX RU DoH"};
        "ControlD_Malware_DoH"={"https://freedns.controld.com/p2";"";"Control D Malware+Ads DoH"}
    }
    :foreach fname,fcfg in=$fwSpecs do={
        :local doh ($fcfg->0)
        :local plain ($fcfg->1)
        :local fcmt ($fcfg->2)
        :local existing [/ip dns forwarders find where name=$fname]
        :if ([:len $existing] > 0) do={
            /ip dns forwarders set $existing doh-servers=$doh dns-servers=$plain verify-doh-cert=yes disabled=no comment=$fcmt
        } else={
            /ip dns forwarders add name=$fname doh-servers=$doh dns-servers=$plain verify-doh-cert=yes comment=$fcmt
        }
    }

    # Disable iCloud Private Relay & Apple DoH bypass so LAN clients use router DoH
    :foreach appleDom in={"mask.icloud.com";"mask-h2.icloud.com";"doh.dns.apple.com";"dns.apple.com"} do={
        :if ([:len [/ip dns static find where name=$appleDom]] = 0) do={
            /ip dns static add name=$appleDom type=NXDOMAIN comment="[STD-SEC] Disable external Apple DNS/Relay bypass"
        }
    }

    # Core non-.ru Russian services -> DNS RF (Yandex DoH)
    :local ruServices {
        "vk.com";"vk.me";"vk.cc";"vk-cdn.net";"vk-cdn.me";"vkuser.net";"userapi.com";"mvk.com";"ok.ru";
        "yandex.com";"yandex.net";"yastatic.net";"yastat.net";"yandexcloud.net";"yandexwebcache.net";
        "sberbank.com";"sber.pro";"sbercloud.tech";"tbank-online.com";"tinkoff-group.com";
        "ozon.com";"ozonru.me";"ozonusercontent.com";"wbstatic.net";"wbcontent.net";"paywb.com";
        "aviasales.com";"avs.io";"2gis.com";"okko.tv";"okko.sport";"24h.tv";"beeline.tv";
        "boosty.to";"kinorium.com";"premier.one";"smotreshka.tv";"giga.chat";"lenta.com";
        "perekrestok.com";"x5.com";"x5.digital";"moscow";"tatar";"xn--p1acf";"xn--80adxhks"
    }
    :foreach rdom in=$ruServices do={
        :if ([:len [/ip dns static find where name=$rdom]] = 0) do={
            /ip dns static add name=$rdom type=FWD forward-to="Yandex" match-subdomain=yes ttl=1d comment="[STD-SEC] RU service -> DNS RF"
        }
    }

    # Catch-all for all .ru / .su / .рф zones -> DNS RF (exact entries above still take precedence)
    /ip dns static add regexp=".*\\.(ru|su|xn--p1ai)\$" type=FWD forward-to="Yandex" ttl=1d comment="[STD-SEC] RU/SU/RF zones -> DNS RF"

    # Configure system DNS with verified malware-blocking DoH & clean bootstrap fallback
    /ip dns set allow-remote-requests=yes cache-size=$dnsCacheKB cache-max-ttl=30m servers="1.1.1.2,77.88.8.88,8.8.8.8,77.88.8.8" use-doh-server="https://security.cloudflare-dns.com/dns-query" verify-doh-cert=yes
}

# ------------------------------------------------------------------------------
# 4. GeoIP RU (ru_nets) updater script & direct-routing Mangle rule
# ------------------------------------------------------------------------------
:do { /system script remove [find where name="update_ru_nets"] } on-error={}
/system script add name="update_ru_nets" policy=read,write,test source={
    :local url "https://www.ipdeny.com/ipblocks/data/aggregated/ru-aggregated.zone"
    :local res [/tool fetch url=$url mode=https check-certificate=yes output=user as-value]
    :if (($res->"status") != "finished") do={ :error "Failed to fetch RU IP list" }
    :local content ($res->"data")
    :if ([:len $content] < 1024) do={ :error "RU IP list unexpectedly small" }
    /ip firewall address-list remove [find where list="ru_nets"]
    :local pos 0
    :local len [:len $content]
    :while ($pos < $len) do={
        :local end [:find $content "\n" $pos]
        :if ([:typeof $end] != "num") do={ :set end $len }
        :local line [:pick $content $pos $end]
        :local cr [:find $line "\r"]
        :if ([:typeof $cr] = "num") do={ :set line [:pick $line 0 $cr] }
        :if ([:len $line] > 6) do={
            :do { /ip firewall address-list add list="ru_nets" address=$line timeout=8d } on-error={}
        }
        :set pos ($end + 1)
    }
    :log info ("[STD-SEC] ru_nets updated: " . [:len [/ip firewall address-list find where list="ru_nets"]] . " CIDRs")
}

/system scheduler remove [find where comment~"^\\[STD-SEC\\]"]
/system scheduler add name="update_ru_nets_weekly" interval=7d start-time=04:30:00 policy=read,write,test on-event="update_ru_nets" comment="[STD-SEC] Weekly GeoIP RU (ru_nets) refresh"
/system scheduler add name="update_ru_nets_boot" start-time=startup policy=read,write,test on-event=":delay 30s; :if ([:len [/ip firewall address-list find where list=\"ru_nets\"]] = 0) do={ /system script run update_ru_nets }" comment="[STD-SEC] Boot GeoIP RU (ru_nets) loader"
:if ([:len [/ip firewall address-list find where list="ru_nets"]] = 0) do={
    :do { /system script run update_ru_nets } on-error={ :log warning "[STD-SEC] update_ru_nets skipped (no WAN yet); scheduler will retry." }
}

{
    :local oldMangle [/ip firewall mangle find where comment~"^\\[STD-SEC\\]"]
    :local vpnMarkRule [/ip firewall mangle find where chain="prerouting" && action="mark-connection" && !disabled]
    :if ([:len $vpnMarkRule] > 0) do={
        /ip firewall mangle add chain=prerouting in-interface-list=LAN dst-address-list="ru_nets" dst-address-type=!local action=accept place-before=($vpnMarkRule->0) comment="[STD-SEC] Direct geoip:ru (ru_nets -> ISP main, bypass VPN marking)"
    } else={
        /ip firewall mangle add chain=prerouting in-interface-list=LAN dst-address-list="ru_nets" dst-address-type=!local action=accept comment="[STD-SEC] Direct geoip:ru (ru_nets -> ISP main, bypass VPN marking)"
    }
    :foreach oldId in=$oldMangle do={ /ip firewall mangle remove $oldId }
}

# ------------------------------------------------------------------------------
# 5. Firewall RAW (Before Conntrack): Early Drop + Stealth & Port-Scan Detection
# ------------------------------------------------------------------------------
{
:local oldRaw [/ip firewall raw find where comment~"^\\[STD-SEC\\]"]
:local scanSuffix 1
:local scanChain ("std-portscan-" . $scanSuffix)
:while ([:len [/ip firewall raw find where chain=$scanChain || jump-target=$scanChain]] > 0) do={
    :set scanSuffix ($scanSuffix + 1)
    :set scanChain ("std-portscan-" . $scanSuffix)
}
:local scanHook ""
:local scanHooks [/ip firewall raw find where comment="[STD-SEC] Anti-Scan: inspect WAN TCP (except BF_Allowlist)" && action="jump" && !disabled]
:if ([:len $scanHooks] > 0) do={ :set scanHook ($scanHooks->0) }

:if ([:len [:tostr $scanHook]] > 0) do={
    /ip firewall raw add chain=prerouting in-interface-list=WAN src-address-list="Port_Scan_Drop" action=drop place-before=$scanHook comment="[STD-SEC] Anti-Scan: drop Port_Scan_Drop before conntrack"
    /ip firewall raw add chain=prerouting in-interface-list=WAN src-address-list="Bruteforce_Drop" action=drop place-before=$scanHook comment="[STD-SEC] Anti-BF: drop Bruteforce_Drop before conntrack"
} else={
    /ip firewall raw add chain=prerouting in-interface-list=WAN src-address-list="Port_Scan_Drop" action=drop comment="[STD-SEC] Anti-Scan: drop Port_Scan_Drop before conntrack"
    /ip firewall raw add chain=prerouting in-interface-list=WAN src-address-list="Bruteforce_Drop" action=drop comment="[STD-SEC] Anti-BF: drop Bruteforce_Drop before conntrack"
}

/ip firewall raw add chain=$scanChain src-address-list="My_IP" action=return comment="[STD-SEC] Anti-Scan: exempt My_IP"
/ip firewall raw add chain=$scanChain protocol=tcp tcp-flags=fin,psh,urg,!syn,!rst,!ack action=add-src-to-address-list address-list="Port_Scan_Drop" address-list-timeout=4h log=yes log-prefix="PORTSCAN_XMAS" comment="[STD-SEC] Anti-Scan: TCP XMAS scan -> Port_Scan_Drop (4h)"
/ip firewall raw add chain=$scanChain protocol=tcp tcp-flags=!fin,!syn,!rst,!psh,!ack,!urg action=add-src-to-address-list address-list="Port_Scan_Drop" address-list-timeout=4h log=yes log-prefix="PORTSCAN_NULL" comment="[STD-SEC] Anti-Scan: TCP NULL scan -> Port_Scan_Drop (4h)"
/ip firewall raw add chain=$scanChain protocol=tcp tcp-flags=syn,fin action=add-src-to-address-list address-list="Port_Scan_Drop" address-list-timeout=4h log=yes log-prefix="PORTSCAN_SYNFIN" comment="[STD-SEC] Anti-Scan: TCP SYN+FIN scan -> Port_Scan_Drop (4h)"
/ip firewall raw add chain=$scanChain protocol=tcp tcp-flags=syn,rst action=add-src-to-address-list address-list="Port_Scan_Drop" address-list-timeout=4h log=yes log-prefix="PORTSCAN_SYNRST" comment="[STD-SEC] Anti-Scan: TCP SYN+RST scan -> Port_Scan_Drop (4h)"
/ip firewall raw add chain=$scanChain protocol=tcp tcp-flags=fin,!syn,!rst,!psh,!ack,!urg action=add-src-to-address-list address-list="Port_Scan_Drop" address-list-timeout=4h log=yes log-prefix="PORTSCAN_FIN" comment="[STD-SEC] Anti-Scan: TCP FIN stealth scan -> Port_Scan_Drop (4h)"
/ip firewall raw add chain=$scanChain protocol=tcp tcp-flags=syn,!ack dst-port=!80,443 psd=15,10s,3,1 action=add-src-to-address-list address-list="Port_Scan_Drop" address-list-timeout=4h log=yes log-prefix="PORTSCAN_PSD" comment="[STD-SEC] Anti-Scan: TCP SYN port scan (psd 15,10s,3,1 excl 80/443) -> Port_Scan_Drop (4h)"
/ip firewall raw add chain=$scanChain src-address-list="Port_Scan_Drop" action=drop comment="[STD-SEC] Anti-Scan: drop detected port scanner immediately"
# Expose the complete new detector by switching ONE hook, not adding a second jump.
:if ([:len [:tostr $scanHook]] > 0) do={
    /ip firewall raw set $scanHook jump-target=$scanChain
} else={
    /ip firewall raw add chain=prerouting in-interface-list=WAN protocol=tcp src-address-list="!BF_Allowlist" action=jump jump-target=$scanChain comment="[STD-SEC] Anti-Scan: inspect WAN TCP (except BF_Allowlist)"
}
:foreach oldId in=$oldRaw do={
    :if ($oldId != $scanHook) do={ /ip firewall raw remove $oldId }
}
}

# ------------------------------------------------------------------------------
# 6. Firewall Filter: Standard Base Protection, Anti-BF & Malware Egress Hygiene
# ------------------------------------------------------------------------------
{
    :local oldFilter [/ip firewall filter find where comment~"^\\[STD-SEC\\]"]
    :local bfSuffix 1
    :local mgmtChain ("std-bf-mgmt-" . $bfSuffix)
    :local httpsChain ("std-bf-https-" . $bfSuffix)
    :while ([:len [/ip firewall filter find where chain=$mgmtChain || jump-target=$mgmtChain || chain=$httpsChain || jump-target=$httpsChain]] > 0) do={
        :set bfSuffix ($bfSuffix + 1)
        :set mgmtChain ("std-bf-mgmt-" . $bfSuffix)
        :set httpsChain ("std-bf-https-" . $bfSuffix)
    }
    :local mgmtHook ""
    :local mgmtHooks [/ip firewall filter find where comment="[STD-SEC] Anti-BF: protect WAN management ports (except BF_Allowlist)" && action="jump" && !disabled]
    :if ([:len $mgmtHooks] > 0) do={ :set mgmtHook ($mgmtHooks->0) }
    :local httpsHook ""
    :local httpsHooks [/ip firewall filter find where comment="[STD-SEC] Anti-BF: rate/flood guard for WAN HTTPS 443" && action="jump" && !disabled]
    :if ([:len $httpsHooks] > 0) do={ :set httpsHook ($httpsHooks->0) }

    # 6a. Anti-BF sub-chain for WAN probes targeting router management ports
    /ip firewall filter add chain=$mgmtChain src-address-list="My_IP" action=return comment="[STD-SEC] Anti-BF: exempt My_IP"
    /ip firewall filter add chain=$mgmtChain dst-limit=4/1m,8,src-address/2m action=return comment="[STD-SEC] Anti-BF: ignore brief single-attempt SYN bursts (<=8)"
    /ip firewall filter add chain=$mgmtChain src-address-list="BF_Mgmt_Stage" action=add-src-to-address-list address-list="Bruteforce_Drop" address-list-timeout=4h log=yes log-prefix="BF_MGMT_BAN" comment="[STD-SEC] Anti-BF: repeated mgmt port probe -> Bruteforce_Drop (4h)"
    /ip firewall filter add chain=$mgmtChain src-address-list="!Bruteforce_Drop" action=add-src-to-address-list address-list="BF_Mgmt_Stage" address-list-timeout=2m comment="[STD-SEC] Anti-BF: stage excessive mgmt port probe (2m)"
    /ip firewall filter add chain=$mgmtChain src-address-list="Bruteforce_Drop" action=drop comment="[STD-SEC] Anti-BF: drop banned mgmt brute-forcer"

    # 6b. Anti-BF / Anti-Flood sub-chain ready for any exposed HTTPS (443/tcp) service
    /ip firewall filter add chain=$httpsChain src-address-list="My_IP" action=return comment="[STD-SEC] Anti-BF: exempt My_IP"
    /ip firewall filter add chain=$httpsChain dst-limit=30/10s,60,src-address/1m action=return comment="[STD-SEC] Anti-BF: allow normal HTTPS bursts (<=3/s, burst 60)"
    /ip firewall filter add chain=$httpsChain dst-limit=60/10s,140,src-address/1m action=drop comment="[STD-SEC] Anti-BF: soft-drop excess HTTPS bursts (61..200) without ban"
    /ip firewall filter add chain=$httpsChain action=add-src-to-address-list address-list="Bruteforce_Drop" address-list-timeout=4h log=yes log-prefix="BF_HTTPS_BAN" comment="[STD-SEC] Anti-BF: sustained HTTPS flood/BF (>200) -> Bruteforce_Drop (4h)"
    /ip firewall filter add chain=$httpsChain action=drop comment="[STD-SEC] Anti-BF: drop banned HTTPS flooder immediately"

    # 6c. Switch existing hooks only after their new, isolated detectors are complete.
    :if ([:len [:tostr $mgmtHook]] > 0) do={ /ip firewall filter set $mgmtHook jump-target=$mgmtChain }
    :if ([:len [:tostr $httpsHook]] > 0) do={ /ip firewall filter set $httpsHook jump-target=$httpsChain }
    # Wire into input chain (respect existing defconf if present, or create clean base).
    # Do not anchor to old baseline rules: those are removed after replacement.
    :local wanInDrop [/ip firewall filter find where chain="input" && action="drop" && (in-interface-list="WAN" || in-interface-list="!LAN") && !disabled && !(comment~"^\\[STD-SEC\\]")]
    :if ([:len $wanInDrop] > 0) do={
        :if ([:len [:tostr $mgmtHook]] = 0) do={
            /ip firewall filter add chain=input in-interface-list=WAN connection-state=new protocol=tcp dst-port=21,22,23,8291,8728,8729 src-address-list="!BF_Allowlist" action=jump jump-target=$mgmtChain place-before=($wanInDrop->0) comment="[STD-SEC] Anti-BF: protect WAN management ports (except BF_Allowlist)"
        }
        # Uncomment next line ONLY if you expose HTTPS (443/tcp) on WAN:
        # :if ([:len [:tostr $httpsHook]] = 0) do={ /ip firewall filter add chain=input in-interface-list=WAN connection-state=new protocol=tcp dst-port=443 src-address-list="!BF_Allowlist" action=jump jump-target=$httpsChain place-before=($wanInDrop->0) comment="[STD-SEC] Anti-BF: rate/flood guard for WAN HTTPS 443" }
    } else={
        :local baseHook $mgmtHook
        :if ([:len [:tostr $baseHook]] = 0) do={ :set baseHook $httpsHook }
        :if ([:len [:tostr $baseHook]] > 0) do={
            /ip firewall filter add chain=input connection-state=established,related,untracked action=accept place-before=$baseHook comment="[STD-SEC] accept established,related,untracked"
            /ip firewall filter add chain=input connection-state=invalid action=drop place-before=$baseHook comment="[STD-SEC] drop invalid"
            /ip firewall filter add chain=input in-interface-list=LAN action=accept place-before=$baseHook comment="[STD-SEC] accept LAN"
        } else={
            /ip firewall filter add chain=input connection-state=established,related,untracked action=accept comment="[STD-SEC] accept established,related,untracked"
            /ip firewall filter add chain=input connection-state=invalid action=drop comment="[STD-SEC] drop invalid"
            /ip firewall filter add chain=input in-interface-list=LAN action=accept comment="[STD-SEC] accept LAN"
        }
        :if ([:len [:tostr $mgmtHook]] = 0) do={
            /ip firewall filter add chain=input in-interface-list=WAN connection-state=new protocol=tcp dst-port=21,22,23,8291,8728,8729 src-address-list="!BF_Allowlist" action=jump jump-target=$mgmtChain comment="[STD-SEC] Anti-BF: protect WAN management ports (except BF_Allowlist)"
        }
        # Uncomment next two lines ONLY if you expose HTTPS (443/tcp) on WAN:
        # :if ([:len [:tostr $httpsHook]] = 0) do={ /ip firewall filter add chain=input in-interface-list=WAN connection-state=new protocol=tcp dst-port=443 src-address-list="!BF_Allowlist" action=jump jump-target=$httpsChain comment="[STD-SEC] Anti-BF: rate/flood guard for WAN HTTPS 443" }
        # /ip firewall filter add chain=input in-interface-list=WAN protocol=tcp dst-port=443 action=accept comment="[STD-SEC] accept WAN HTTPS"
        /ip firewall filter add chain=input in-interface-list=WAN protocol=icmp dst-limit=10/1s,20,src-address/1m action=accept comment="[STD-SEC] accept rate-limited WAN ICMP"
        /ip firewall filter add chain=input in-interface-list=WAN action=drop comment="[STD-SEC] drop all from WAN"
    }

    # 6d. Forward chain: Malware Egress Hygiene + Base FastTrack / WAN NAT drop if missing
    :local fwdAnchor [/ip firewall filter find where chain="forward" && action!="fasttrack-connection" && connection-state!="established,related" && connection-state!="established,related,untracked" && connection-state!="invalid" && !disabled && !(comment~"^\\[STD-SEC\\]")]
    :if ([:len $fwdAnchor] > 0) do={
        /ip firewall filter add chain=forward in-interface-list=LAN out-interface-list=WAN connection-state=new protocol=tcp dst-port=23,25,135-139,445 action=drop place-before=($fwdAnchor->0) comment="[STD-SEC] Malware hygiene: block outbound Telnet/SMTP/SMB to WAN"
        /ip firewall filter add chain=forward in-interface-list=LAN out-interface-list=WAN connection-state=new protocol=udp dst-port=135-139,445 action=drop place-before=($fwdAnchor->0) comment="[STD-SEC] Malware hygiene: block outbound NetBIOS/SMB UDP to WAN"
    } else={
        /ip firewall filter add chain=forward connection-state=established,related connection-mark=no-mark action=fasttrack-connection hw-offload=yes comment="[STD-SEC] FastTrack unmarked"
        /ip firewall filter add chain=forward connection-state=established,related,untracked action=accept comment="[STD-SEC] accept established,related,untracked"
        /ip firewall filter add chain=forward connection-state=invalid action=drop comment="[STD-SEC] drop invalid forward"
        /ip firewall filter add chain=forward in-interface-list=LAN out-interface-list=WAN connection-state=new protocol=tcp dst-port=23,25,135-139,445 action=drop comment="[STD-SEC] Malware hygiene: block outbound Telnet/SMTP/SMB to WAN"
        /ip firewall filter add chain=forward in-interface-list=LAN out-interface-list=WAN connection-state=new protocol=udp dst-port=135-139,445 action=drop comment="[STD-SEC] Malware hygiene: block outbound NetBIOS/SMB UDP to WAN"
        /ip firewall filter add chain=forward in-interface-list=WAN connection-state=new connection-nat-state=!dstnat action=drop comment="[STD-SEC] drop all from WAN not DSTNATed"
    }
    :foreach oldId in=$oldFilter do={
        :if ($oldId != $mgmtHook && $oldId != $httpsHook) do={ /ip firewall filter remove $oldId }
    }
}

# Ensure WAN masquerade NAT exists on standard routers without deleting existing NAT
:if ([:len [/ip firewall nat find where chain="srcnat" && out-interface-list="WAN" && !disabled]] = 0) do={
    /ip firewall nat add chain=srcnat out-interface-list=WAN ipsec-policy=out,none action=masquerade comment="[STD-SEC] defconf: masquerade WAN"
}

# ------------------------------------------------------------------------------
# 7. Event-Driven Log Anti-BF (BF_Log_Monitor: 5x auth fail in 15m -> 1d ban)
# ------------------------------------------------------------------------------
:do { /system script remove [find where name="BF_Log_Monitor"] } on-error={}
/system script add name="BF_Log_Monitor" dont-require-permissions=yes policy=read,write,policy,test comment="[STD-SEC] Event-driven target=script handler: 5x in 15m -> Bruteforce_Drop (1d)" source={
    :global bfAllowCache
    :global bfAllowAt
    :global bfOwnCache
    :global bfOwnAt
    :global bfStageCnt
    :global bfStageTs
    :global bfStageId

    :local now [:timestamp]
    :if ([:typeof $bfAllowCache] != "array") do={ :set bfAllowCache ({}) }
    :if ([:typeof $bfAllowAt] != "time") do={ :set bfAllowAt 0s }
    :if ([:typeof $bfOwnCache] != "array") do={ :set bfOwnCache ({}) }
    :if ([:typeof $bfOwnAt] != "time") do={ :set bfOwnAt 0s }
    :if ([:typeof $bfStageCnt] != "array") do={ :set bfStageCnt ({}) }
    :if ([:typeof $bfStageTs] != "array") do={ :set bfStageTs ({}) }
    :if ([:typeof $bfStageId] != "array") do={ :set bfStageId ({}) }

    :local msg [:tostr $message]
    :local isDenied ([:typeof [:find $msg "denied "]] = "num")
    :local isLoginFail ([:typeof [:find $msg "login failure"]] = "num")
    :local isAuthFail ([:typeof [:find $msg "authentication failed"]] = "num")
    :local fromPos [:find $msg " from "]

    :if (($isDenied || $isLoginFail || $isAuthFail) && [:typeof $fromPos] = "num") do={
        :local banList "Bruteforce_Drop"
        :local stageList "BF_Stage"
        :local allowList "BF_Allowlist"
        :local myIpList "My_IP"
        :local maxAttempts 5
        :local stageTimeout 15m
        :local banTimeout 1d

        :local ipStart ($fromPos + 6)
        :local endPos [:len $msg]
        :local sp [:find $msg " " $ipStart]
        :if ([:typeof $sp] = "num" && $sp < $endPos) do={ :set endPos $sp }
        :local cl [:find $msg ":" $ipStart]
        :if ([:typeof $cl] = "num" && $cl < $endPos) do={ :set endPos $cl }
        :local cm [:find $msg "," $ipStart]
        :if ([:typeof $cm] = "num" && $cm < $endPos) do={ :set endPos $cm }
        :local rp [:find $msg ")" $ipStart]
        :if ([:typeof $rp] = "num" && $rp < $endPos) do={ :set endPos $rp }

        :local rawIP [:pick $msg $ipStart $endPos]
        :local cleanIP 0.0.0.0
        :do { :set cleanIP [:toip $rawIP] } on-error={}

        :if ([:typeof $cleanIP] = "ip" && $cleanIP != 0.0.0.0) do={
            :local cleanStr [:tostr $cleanIP]
            :local skip false

            :if (($cleanIP in 10.0.0.0/8) || ($cleanIP in 172.16.0.0/12) || ($cleanIP in 192.168.0.0/16) || ($cleanIP in 127.0.0.0/8) || ($cleanIP in 100.64.0.0/10) || ($cleanIP in 169.254.0.0/16) || ($cleanIP in 224.0.0.0/4)) do={
                :set skip true
            }

            :if (!$skip) do={
                :if (($now - $bfOwnAt) > 5m || [:len $bfOwnCache] = 0) do={
                    :local tmpOwn ({})
                    :foreach ipId in=[/ip address find where !disabled] do={
                        :local aStr [/ip address get $ipId address]
                        :local sl [:find $aStr "/"]
                        :local ownIP 0.0.0.0
                        :if ([:typeof $sl] = "num") do={
                            :do { :set ownIP [:toip [:pick $aStr 0 $sl]] } on-error={}
                        } else={
                            :do { :set ownIP [:toip $aStr] } on-error={}
                        }
                        :if ([:typeof $ownIP] = "ip" && $ownIP != 0.0.0.0) do={
                            :set ($tmpOwn->[:tostr $ownIP]) 1
                        }
                    }
                    :set bfOwnCache $tmpOwn
                    :set bfOwnAt $now
                }
                :if (($bfOwnCache->$cleanStr) = 1) do={ :set skip true }
            }

            :if (!$skip) do={
                :if (($now - $bfAllowAt) > 5m || [:len $bfAllowCache] = 0) do={
                    :local tmpAllow ({})
                    :foreach aid in=[/ip firewall address-list find where (list=$allowList || list=$myIpList) and !disabled] do={
                        :set tmpAllow ($tmpAllow , [/ip firewall address-list get $aid address])
                    }
                    :set bfAllowCache $tmpAllow
                    :set bfAllowAt $now
                }
                :foreach entry in=$bfAllowCache do={
                    :if (!$skip) do={
                        :local slash [:find $entry "/"]
                        :if ([:typeof $slash] = "num") do={
                            :local netIP 0.0.0.0
                            :do { :set netIP [:toip [:pick $entry 0 $slash]] } on-error={}
                            :local bits [:tonum [:pick $entry ($slash + 1) [:len $entry]]]
                            :if ([:typeof $netIP] = "ip" && [:typeof $bits] = "num" && $bits > 0 && $bits <= 32) do={
                                :local mask (255.255.255.255 << (32 - $bits))
                                :if (($cleanIP & $mask) = ($netIP & $mask)) do={ :set skip true }
                            }
                        } else={
                            :local exactIP 0.0.0.0
                            :do { :set exactIP [:toip $entry] } on-error={}
                            :if ([:typeof $exactIP] = "ip" && $cleanIP = $exactIP) do={ :set skip true }
                        }
                    }
                }
            }

            :if (!$skip) do={
                :local firstTs ($bfStageTs->$cleanStr)
                :local prevCnt ($bfStageCnt->$cleanStr)
                :local cnt 1
                :if ([:typeof $firstTs] = "time" && [:typeof $prevCnt] = "num" && ($now - $firstTs) <= $stageTimeout) do={
                    :set cnt ($prevCnt + 1)
                } else={
                    :set ($bfStageTs->$cleanStr) $now
                }

                :if ($cnt < $maxAttempts) do={
                    :set ($bfStageCnt->$cleanStr) $cnt
                    :local oldId ($bfStageId->$cleanStr)
                    :local updated false
                    :if ([:typeof $oldId] != "nothing" && [:len [:tostr $oldId]] > 0) do={
                        :do {
                            /ip firewall address-list set $oldId timeout=$stageTimeout comment=("bf_cnt=" . $cnt)
                            :set updated true
                        } on-error={}
                    }
                    :if (!$updated) do={
                        :do {
                            :local newId [/ip firewall address-list add list=$stageList address=$cleanStr timeout=$stageTimeout comment=("bf_cnt=" . $cnt)]
                            :set ($bfStageId->$cleanStr) $newId
                        } on-error={}
                    }
                } else={
                    :local freshAllow false
                    :local alreadyBanned false
                    :foreach aid in=[/ip firewall address-list find where (list=$allowList || list=$myIpList || list=$banList)] do={
                        :local l [/ip firewall address-list get $aid list]
                        :local a [/ip firewall address-list get $aid address]
                        :local dis [/ip firewall address-list get $aid disabled]
                        :if ($l = $banList && $a = $cleanStr) do={ :set alreadyBanned true }
                        :if (($l = $allowList || $l = $myIpList) && !$dis && !$freshAllow) do={
                            :local slash [:find $a "/"]
                            :if ([:typeof $slash] = "num") do={
                                :local netIP 0.0.0.0
                                :do { :set netIP [:toip [:pick $a 0 $slash]] } on-error={}
                                :local bits [:tonum [:pick $a ($slash + 1) [:len $a]]]
                                :if ([:typeof $netIP] = "ip" && [:typeof $bits] = "num" && $bits > 0 && $bits <= 32) do={
                                    :local mask (255.255.255.255 << (32 - $bits))
                                    :if (($cleanIP & $mask) = ($netIP & $mask)) do={ :set freshAllow true }
                                }
                            } else={
                                :local exactIP 0.0.0.0
                                :do { :set exactIP [:toip $a] } on-error={}
                                :if ([:typeof $exactIP] = "ip" && $cleanIP = $exactIP) do={ :set freshAllow true }
                            }
                        }
                    }

                    :local oldId ($bfStageId->$cleanStr)
                    :if ([:typeof $oldId] != "nothing" && [:len [:tostr $oldId]] > 0) do={
                        :do { /ip firewall address-list remove $oldId } on-error={}
                    }
                    :set ($bfStageCnt->$cleanStr)
                    :set ($bfStageTs->$cleanStr)
                    :set ($bfStageId->$cleanStr)

                    :if (!$freshAllow && !$alreadyBanned) do={
                        :do {
                            /ip firewall address-list add list=$banList address=$cleanStr timeout=$banTimeout comment=("Auto-ban (" . $cnt . "x in 15m): " . $msg)
                            :log warning ("BF_AutoBan: " . $cleanStr . " -> " . $banList . " (" . $banTimeout . ", " . $cnt . "x)")
                        } on-error={}
                    }
                }

                :if ([:len $bfStageTs] > 64) do={
                    :local nCnt ({})
                    :local nTs ({})
                    :local nId ({})
                    :foreach k,v in=$bfStageTs do={
                        :if (($now - $v) <= $stageTimeout) do={
                            :set ($nTs->$k) $v
                            :set ($nCnt->$k) ($bfStageCnt->$k)
                            :set ($nId->$k) ($bfStageId->$k)
                        }
                    }
                    :set bfStageCnt $nCnt
                    :set bfStageTs $nTs
                    :set bfStageId $nId
                }
            }
        }
    }
}

:if ([:len [/system logging action find where name="bflog"]] = 0) do={
    /system logging action add name="bflog" target=script script="BF_Log_Monitor"
} else={
    /system logging action set [find where name="bflog"] target=script script="BF_Log_Monitor"
}

/system logging remove [find where comment~"^\\[STD-SEC\\]"]
/system logging add topics=warning regex="denied |login failure|authentication failed" action="bflog" comment="[STD-SEC] Triggers bflog (BF_Log_Monitor)"
/system logging add topics=error regex="denied |login failure|authentication failed" action="bflog" comment="[STD-SEC] Triggers bflog (BF_Log_Monitor)"

:log info "[STD-SEC] Configuration applied successfully."
