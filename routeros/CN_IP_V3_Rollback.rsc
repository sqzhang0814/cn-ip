# =============================================================================
# CN_IP V3 FINAL ROLLBACK (local candidate; not deployed)
# Connection-mark single-dynamic-rule architecture.
#   * No address-list writes; no FWD/static/NAT/CN_IP changes.
#   * Only moves MNG_PRE_090* to the other (older, complete) route buffer after
#     verifying actual rules, actual full-set digests, immutable index, and that
#     the target release publication time is earlier than the current active.
#   * No conntrack clear; existing connections keep their established marks.
#   * No switch intent, no state file, no auto rebuild.
# =============================================================================

:local pBaseUrl "https://raw.githubusercontent.com/sqzhang0814/cn-ip/refs/heads/main/"
:local pIndexRel "cn_ip_monthly/cn_ip_monthly_manifest.json"
:local pIndexShaRel "cn_ip_monthly/cn_ip_monthly_manifest.sha512"
:local pCertCheck "yes-without-crl"
:local pListA "CN_IP_ROUTE_A"
:local pListB "CN_IP_ROUTE_B"
:local pDynPrefix "MNG_PRE_090"
:local pStaticMarkPrefix "MNG_PRE_091"
:local pStaticRoutePrefix "MNG_PRE_092"
:local pFwdPrefix "FWD_030"
:local pDigestMod 281474976710656
:local pDigestAlgo "sha512-4x48-sum-mod-2^48"
:local pManifestTmp "cnipv3_rb_manifest.json.tmp"
:local pShaTmp "cnipv3_rb_manifest.sha512.tmp"

:if ([:len [/system script job find where script=[:jobname]]] > 1) do={
    :error "CN_IP_V3_BUSY: another instance of this script is already running"
}

:local fetchVerified do={
    :local pRel [:tostr $pRelArg]
    :local pLocal [:tostr $pLocalArg]
    :local pWantBytes [:tonum $pWantBytesArg]
    :local pWantSha [:tostr $pWantShaArg]
    :local pMax [:tonum $pMaxArg]
    :local pBase [:tostr $pBaseArg]
    :local pCert [:tostr $pCertArg]
    :local allowed "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/-"
    :if (([:len $pRel] < 1) or ([:len $pRel] > 180) or ([:pick $pRel 0 1] = "/") or ([:typeof ([:find $pRel ".."])] = "num")) do={ :error "CN_IP_V3 PATH_REJECT" }
    :for ci from=0 to=([:len $pRel] - 1) do={
        :local ch [:pick $pRel $ci ($ci + 1)]
        :if ([:typeof ([:find $allowed $ch])] != "num") do={ :error "CN_IP_V3 PATH_REJECT character" }
    }
    :local old [/file find where name=$pLocal]
    :if ([:len $old] > 0) do={ /file remove $old }
    :local urlBase ($pBase . $pRel)
    :local dnsOverride false
    :if ([:len [/ip dns forwarders find where name="github-real"]] > 0) do={
        :local oldDns [/ip dns static find where name="raw.githubusercontent.com" and comment~"^CN_IP updater:"]
        :if ([:len $oldDns] > 0) do={ /ip dns static remove $oldDns }
        /ip dns static add name="raw.githubusercontent.com" type=FWD forward-to="github-real" match-subdomain=no comment="CN_IP updater: temporary real DNS for GitHub Raw"
        /ip dns cache flush
        :delay 200ms
        :set dnsOverride true
    }
    :local fetchOk false
    :local lastFetchErr ""
    :for attempt from=1 to=4 do={
        :if ($fetchOk != true) do={
            :onerror fetchErr in={
                :local tm [:tostr [/system clock get time]]
                :local secs (([:tonum [:pick $tm 0 2]] * 3600) + ([:tonum [:pick $tm 3 5]] * 60) + [:tonum [:pick $tm 6 8]])
                :local url ($urlBase . "?v=" . [:tostr $secs] . "." . [:tostr $attempt])
                /tool fetch url=$url dst-path=$pLocal check-certificate=$pCert idle-timeout=10s duration=30s
                :set fetchOk true
            } do={
                :set lastFetchErr [:tostr $fetchErr]
                :delay 2s
            }
        }
    }
    :if ($dnsOverride = true) do={
        :local restoreDns [/ip dns static find where name="raw.githubusercontent.com" and comment~"^CN_IP updater:"]
        :if ([:len $restoreDns] > 0) do={ /ip dns static remove $restoreDns }
        /ip dns cache flush
    }
    :if ($fetchOk != true) do={
        :local rem [/file find where name=$pLocal]
        :if ([:len $rem] > 0) do={ /file remove $rem }
        :error ("CN_IP_V3 DOWNLOAD_FAILED " . $lastFetchErr)
    }
    :local ids [/file find where name=$pLocal]
    :if ([:len $ids] != 1) do={ :error "CN_IP_V3 DOWNLOAD_MISSING" }
    :local fid [:pick $ids 0]
    :local actualBytes [:tonum [/file get $fid size]]
    :if (($actualBytes <= 0) or ($actualBytes > $pMax)) do={ /file remove $fid; :error "CN_IP_V3 DOWNLOAD_SIZE" }
    :if (($pWantBytes > 0) and ($actualBytes != $pWantBytes)) do={ /file remove $fid; :error "CN_IP_V3 DOWNLOAD_SIZE mismatch" }
    :local txt [:tostr [/file get $fid contents]]
    :if ([:len $txt] != $actualBytes) do={ /file remove $fid; :error "CN_IP_V3 DOWNLOAD_BYTES mismatch" }
    :if (($pWantSha != "") and ([:convert to=hex transform=sha512 $txt] != $pWantSha)) do={ /file remove $fid; :error "CN_IP_V3 DOWNLOAD_SHA512 mismatch" }
    :file remove $fid
    :return $txt
}

:local setInfo do={
    :local pList [:tostr $pListArg]
    :local m [:tonum $pModArg]
    :local arr [/ip firewall address-list print as-value where list=$pList]
    :local l0 0
    :local l1 0
    :local l2 0
    :local l3 0
    :local cidrPat "^[0-9]{1,3}[.][0-9]{1,3}[.][0-9]{1,3}[.][0-9]{1,3}/[0-9]{1,2}\$"
    :local rangePat "^[0-9]{1,3}[.][0-9]{1,3}[.][0-9]{1,3}[.][0-9]{1,3}-[0-9]{1,3}[.][0-9]{1,3}[.][0-9]{1,3}[.][0-9]{1,3}\$"
    :local hostPat "^[0-9]{1,3}[.][0-9]{1,3}[.][0-9]{1,3}[.][0-9]{1,3}\$"
    :foreach e in=$arr do={
        :if (($e->"disabled" != false) or ($e->"dynamic" != false)) do={ :error "CN_IP_V3 ACTUAL_LIST_INVALID disabled/dynamic" }
        :if ([:len [:tostr ($e->"timeout")]] > 0) do={ :error "CN_IP_V3 ACTUAL_LIST_INVALID timeout" }
        :local a [:tostr ($e->"address")]
        :if ((($a ~ $cidrPat) != true) and (($a ~ $rangePat) != true) and (($a ~ $hostPat) != true)) do={ :error "CN_IP_V3 ACTUAL_LIST_INVALID address syntax" }
        :local h [:convert to=hex transform=sha512 $a]
        :set l0 (($l0 + [:tonum ("0x" . [:pick $h 0 12])]) % $m)
        :set l1 (($l1 + [:tonum ("0x" . [:pick $h 12 24])]) % $m)
        :set l2 (($l2 + [:tonum ("0x" . [:pick $h 24 36])]) % $m)
        :set l3 (($l3 + [:tonum ("0x" . [:pick $h 36 48])]) % $m)
    }
    :return {"count"=[:len $arr]; "limbs"=($l0 . "," . $l1 . "," . $l2 . "," . $l3)}
}

:local getDigestKey do={
    :local d $pDArg
    :if ([:tostr ($d->"algorithm")] != [:tostr $pAlgoArg]) do={ :return "" }
    :local a ($d->"limbs")
    :if ([:len $a] != 4) do={ :return "" }
    :return ([:tostr ($a->0)] . "," . [:tostr ($a->1)] . "," . [:tostr ($a->2)] . "," . [:tostr ($a->3)])
}

:local findRelease do={
    :local pInfo $pInfoArg
    :local rels $pRelsArg
    :local algo [:tostr $pAlgoArg]
    :local found
    :foreach r in=$rels do={
        :if ([:tonum ($r->"record_count")] = [:tonum ($pInfo->"count")]) do={
            :local d ($r->"set_digest_sha512")
            :if (([:tostr ($d->"algorithm")] = $algo) and ([:tonum ($d->"count")] = [:tonum ($pInfo->"count")])) do={
                :local a ($d->"limbs")
                :local k ([:tostr ($a->0)] . "," . [:tostr ($a->1)] . "," . [:tostr ($a->2)] . "," . [:tostr ($a->3)])
                :if ($k = [:tostr ($pInfo->"limbs")]) do={ :set found $r }
            }
        }
    }
    :if ([:typeof $found] = "nothing") do={ :local z; :return $z }
    :return $found
}

:local listRefCount do={
    :local pList [:tostr $pListArg]
    :local pNeg ("!" . $pList)
    :local n 0
    :foreach r in=[/ip firewall mangle print as-value] do={
        :if (([:tostr ($r->"src-address-list")] = $pList) or ([:tostr ($r->"src-address-list")] = $pNeg) or ([:tostr ($r->"dst-address-list")] = $pList) or ([:tostr ($r->"dst-address-list")] = $pNeg) or ([:tostr ($r->"address-list")] = $pList) or ([:tostr ($r->"address-list")] = $pNeg)) do={ :set n ($n + 1) }
    }
    :foreach r in=[/ip firewall filter print as-value] do={
        :if (([:tostr ($r->"src-address-list")] = $pList) or ([:tostr ($r->"src-address-list")] = $pNeg) or ([:tostr ($r->"dst-address-list")] = $pList) or ([:tostr ($r->"dst-address-list")] = $pNeg) or ([:tostr ($r->"address-list")] = $pList) or ([:tostr ($r->"address-list")] = $pNeg)) do={ :set n ($n + 1) }
    }
    :foreach r in=[/ip firewall nat print as-value] do={
        :if (([:tostr ($r->"src-address-list")] = $pList) or ([:tostr ($r->"src-address-list")] = $pNeg) or ([:tostr ($r->"dst-address-list")] = $pList) or ([:tostr ($r->"dst-address-list")] = $pNeg) or ([:tostr ($r->"address-list")] = $pList) or ([:tostr ($r->"address-list")] = $pNeg)) do={ :set n ($n + 1) }
    }
    :foreach r in=[/ip firewall raw print as-value] do={
        :if (([:tostr ($r->"src-address-list")] = $pList) or ([:tostr ($r->"src-address-list")] = $pNeg) or ([:tostr ($r->"dst-address-list")] = $pList) or ([:tostr ($r->"dst-address-list")] = $pNeg) or ([:tostr ($r->"address-list")] = $pList) or ([:tostr ($r->"address-list")] = $pNeg)) do={ :set n ($n + 1) }
    }
    :return $n
}

:local dynIds [/ip firewall mangle find where comment~"^MNG_PRE_090"]
:local smIds [/ip firewall mangle find where comment~"^MNG_PRE_091"]
:local srIds [/ip firewall mangle find where comment~"^MNG_PRE_092"]
:local fwdIds [/ip firewall filter find where comment~"^FWD_030"]
:if (([:len $dynIds] != 1) or ([:len $smIds] != 1) or ([:len $srIds] != 1) or ([:len $fwdIds] != 1)) do={ :error "CN_IP_V3 RULE_ABNORMAL lookup" }
:local dynId [:pick $dynIds 0]
:local smId [:pick $smIds 0]
:local srId [:pick $srIds 0]
:local fwdId [:pick $fwdIds 0]
:if (([/ip firewall mangle get $dynId disabled] != false) or ([/ip firewall mangle get $smId disabled] != false) or ([/ip firewall mangle get $srId disabled] != false) or ([/ip firewall filter get $fwdId disabled] != false)) do={ :error "CN_IP_V3 RULE_ABNORMAL disabled" }
:if (([:tostr [/ip firewall mangle get $dynId action]] != "mark-connection") or ([:tostr [/ip firewall mangle get $dynId new-connection-mark]] != "cn_direct") or ([:tostr [/ip firewall mangle get $dynId connection-mark]] != "no-mark")) do={ :error "CN_IP_V3 RULE_ABNORMAL dynamic properties" }
:if (([:tostr [/ip firewall mangle get $smId new-connection-mark]] != "overseas_cnip") or ([:tostr [/ip firewall mangle get $srId connection-mark]] != "overseas_cnip") or ([:tostr [/ip firewall filter get $fwdId connection-mark]] != "cn_direct")) do={ :error "CN_IP_V3 RULE_ABNORMAL static/FWD properties" }
:if ([:tostr [/ip firewall filter get $fwdId dst-address-list]] != "") do={ :error "CN_IP_V3 RULE_ABNORMAL FWD has dynamic list" }
:local activeName [:tostr [/ip firewall mangle get $dynId dst-address-list]]
:if (($activeName != $pListA) and ($activeName != $pListB)) do={ :error "CN_IP_V3 RULE_ABNORMAL active list" }
:local targetName $pListA
:if ($activeName = $pListA) do={ :set targetName $pListB }
:if (([:tonum [$listRefCount pListArg=$activeName]] != 1) or ([:tonum [$listRefCount pListArg=$targetName]] != 0)) do={ :error "CN_IP_V3 REFERENCE_GATE before rollback" }

# Verified companion + index download (SHA-512/bytes before JSON parse).
:local comp [$fetchVerified pRelArg=$pIndexShaRel pLocalArg=$pShaTmp pWantBytesArg=0 pWantShaArg="" pMaxArg=512 pBaseArg=$pBaseUrl pCertArg=$pCertCheck]
:local sp [:find [:tostr $comp] " "]
:if ([:typeof $sp] != "num") do={ :error "CN_IP_V3 INDEX_CHECKSUM_FORMAT" }
:local wantSha [:tostr [:pick [:tostr $comp] 0 $sp]]
:local rest [:tostr [:pick [:tostr $comp] ($sp + 1) [:len [:tostr $comp]]]]
:local nl [:find $rest "\n"]
:local bytesPart $rest
:if ([:typeof $nl] = "num") do={ :set bytesPart [:tostr [:pick $rest 0 $nl]] }
:if ([:len $wantSha] != 128) do={ :error "CN_IP_V3 INDEX_CHECKSUM_FORMAT" }
:if (([:len $bytesPart] < 1) or ([:len $bytesPart] > 8)) do={ :error "CN_IP_V3 INDEX_CHECKSUM_FORMAT" }
:local wantBytes [:tonum $bytesPart]
:if (($wantBytes <= 0) or ($wantBytes > 60000)) do={ :error "CN_IP_V3 INDEX_SIZE" }
:local idxText [$fetchVerified pRelArg=$pIndexRel pLocalArg=$pManifestTmp pWantBytesArg=$wantBytes pWantShaArg=$wantSha pMaxArg=60000 pBaseArg=$pBaseUrl pCertArg=$pCertCheck]
:local idx [:deserialize from=json value=$idxText options=json.no-string-conversion]
:if (([:tonum ($idx->"schema_version")] != 1) or ([:tostr ($idx->"representation")] != "mixed")) do={ :error "CN_IP_V3 UNSUPPORTED_SCHEMA" }
:local rels ($idx->"releases")
:local activeInfo [$setInfo pListArg=$activeName pModArg=$pDigestMod]
:local targetInfo [$setInfo pListArg=$targetName pModArg=$pDigestMod]
:local activeRel [$findRelease pInfoArg=$activeInfo pRelsArg=$rels pAlgoArg=$pDigestAlgo]
:local targetRel [$findRelease pInfoArg=$targetInfo pRelsArg=$rels pAlgoArg=$pDigestAlgo]
:if ([:typeof $activeRel] = "nil") do={ :error "CN_IP_V3 ACTIVE_SET_UNKNOWN" }
:if ([:typeof $targetRel] = "nil") do={ :error "CN_IP_V3 STANDBY_BASELINE_UNKNOWN" }
:local activeId [:tostr ($activeRel->"release_id")]
:local targetId [:tostr ($targetRel->"release_id")]
:local actIdx -1
:local tgtIdx -1
:local pos 0
:foreach r in=$rels do={
    :if ([:tostr ($r->"release_id")] = $activeId) do={ :set actIdx $pos }
    :if ([:tostr ($r->"release_id")] = $targetId) do={ :set tgtIdx $pos }
    :set pos ($pos + 1)
}
:if (($actIdx < 0) or ($tgtIdx < 0) or ($tgtIdx >= $actIdx)) do={ :error "CN_IP_V3 ROLLBACK_TARGET_NOT_OLDER: rollback target must precede active release in index order" }
:local activeRefs [:tonum [$listRefCount pListArg=$activeName]]
:local targetRefs [:tonum [$listRefCount pListArg=$targetName]]
:if (($activeRefs != 1) or ($targetRefs != 0)) do={ :error "CN_IP_V3 REFERENCE_GATE before switch" }
/ip firewall mangle set $dynId dst-address-list=$targetName
:if ([:tostr [/ip firewall mangle get $dynId dst-address-list]] != $targetName) do={ :error "CN_IP_V3 ROLLBACK_VERIFY failed" }
:if (([/ip firewall mangle get $dynId disabled] != false) or ([/ip firewall mangle get $smId disabled] != false) or ([/ip firewall mangle get $srId disabled] != false) or ([/ip firewall filter get $fwdId disabled] != false)) do={ :error "CN_IP_V3 RULE_ABNORMAL disabled after rollback" }
:if ([:tonum [$listRefCount pListArg=$targetName]] != 1) do={ :error "CN_IP_V3 REFERENCE_GATE target ref count after rollback" }
:log info ("CN_IP v3 rolled back dynamic rule " . $dynId . " " . $activeName . " (" . [:tostr ($activeRel->"release_id")] . ") -> " . $targetName . " (" . [:tostr ($targetRel->"release_id")] . "); no list writes, no conntrack clear")
:return "rolledback"
