# =============================================================================
# CN_IP V3 FINAL SINGLE-DYNAMIC-RULE UPDATER (local candidate; not deployed)
#
# Formal architecture: connection-mark eligibility, one dynamic rule only.
#   * MNG_PRE_090* is the ONLY rule that references CN_IP_ROUTE_A/B.
#     It marks new connections cn_direct when dst is in the active CN route list.
#   * MNG_PRE_091* / MNG_PRE_092* are static rules: remaining unmarked eligible
#     connections get overseas_cnip, then routing-mark overseas.
#   * FWD_030* is static FastTrack based on connection-mark=cn_direct only.
# This updater NEVER touches FWD_030*/MNG_PRE_091*/MNG_PRE_092*; it only changes
# MNG_PRE_090*'s dst-address-list reference from A to B after standby is verified.
# No switch-intent file, no two-rule switch, no state file, no auto rebuild.
#
# Safety:
#   * HTTPS only, check-certificate=yes-without-crl, fixed base URL and fixed
#     relative paths; validate raw bytes + SHA-512 before JSON parse.
#   * Check companion index checksum and every downloaded delta bytes/SHA-512.
#   * Verify actual active/standby sets (count, flags, address syntax, SHA-512
#     full-set digest), rule layout, reference isolation, immutable versions.
#   * Any anomaly stops with :error; no automatic full rebuild; no rule disable;
#     no conntrack clear; no production secrets.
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
:local pMaxIndexBytes 60000
:local pMaxDeltaBytes 64512
:local pMaxDeltaOps 1000
:local pMaxAddedIpv4Pct 5
:local pMaxRemovedIpv4Pct 5
:local pMaxRecordChangePct 15
:local pMaxCoverageChangePct 10
:local pMinOriginalCidr 3500
:local pMaxOriginalCidr 6000
:local pDigestMod 281474976710656
:local pDigestAlgo "sha512-4x48-sum-mod-2^48"
:local pManifestTmp "cnipv3_manifest.json.tmp"
:local pShaTmp "cnipv3_manifest.sha512.tmp"
:local pDeltaTmp "cnipv3_delta.json.tmp"
:local pApplyTmp "cnipv3_apply.rsc.tmp"

# 0) Concurrency guard: official RouterOS :jobname single-instance pattern.
:if ([:len [/system script job find where script=[:jobname]]] > 1) do={
    :error "CN_IP_V3_BUSY: another instance of this script is already running"
}

# 1) Helpers (each self-contained; no reliance on outer script locals).
:local fetchVerifiedJson do={
    :local pRel [:tostr $pRelArg]
    :local pLocal [:tostr $pLocalArg]
    :local pWantBytes [:tonum $pWantBytesArg]
    :local pWantSha [:tostr $pWantShaArg]
    :local pMax [:tonum $pMaxArg]
    :local pBase [:tostr $pBaseArg]
    :local pCert [:tostr $pCertArg]
    :local allowed "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/-"
    :if (([:len $pRel] < 1) or ([:len $pRel] > 180)) do={ :error "CN_IP_V3 PATH_REJECT length" }
    :if ([:pick $pRel 0 1] = "/") do={ :error "CN_IP_V3 PATH_REJECT absolute" }
    :if ([:typeof ([:find $pRel ".."])] = "num") do={ :error "CN_IP_V3 PATH_REJECT traversal" }
    :for ci from=0 to=([:len $pRel] - 1) do={
        :local ch [:pick $pRel $ci ($ci + 1)]
        :if ([:typeof ([:find $allowed $ch])] != "num") do={ :error "CN_IP_V3 PATH_REJECT character" }
    }
    :local old [/file find where name=$pLocal]
    :if ([:len $old] > 0) do={ /file remove $old }
    :local urlBase ($pBase . $pRel)
    # Production has OpenClash fake-IP DNS for foreign domains. Temporarily
    # forward raw.githubusercontent.com to the existing github-real forwarder
    # (same pattern as the legacy CN_IP_Stage script), then restore DNS.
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
    :if ([:len $ids] != 1) do={ :error "CN_IP_V3 DOWNLOAD_MISSING local file" }
    :local fid [:pick $ids 0]
    :local actualBytes [:tonum [/file get $fid size]]
    :if (($actualBytes <= 0) or ($actualBytes > $pMax)) do={ /file remove $fid; :error "CN_IP_V3 DOWNLOAD_SIZE limit" }
    :if (($pWantBytes > 0) and ($actualBytes != $pWantBytes)) do={ /file remove $fid; :error ("CN_IP_V3 DOWNLOAD_SIZE mismatch expected " . $pWantBytes . " actual " . $actualBytes) }
    :local txt [:tostr [/file get $fid contents]]
    :if ([:len $txt] != $actualBytes) do={ /file remove $fid; :error "CN_IP_V3 DOWNLOAD_BYTES text/raw mismatch" }
    :if ($pWantSha != "") do={
        :local got [:convert to=hex transform=sha512 $txt]
        :if ($got != $pWantSha) do={ /file remove $fid; :error "CN_IP_V3 DOWNLOAD_SHA512 mismatch" }
    }
    :file remove $fid
    :return $txt
}

:local validateIndex do={
    :local idx $pIdxArg
    :local minOrig [:tonum $pMinArg]
    :local maxOrig [:tonum $pMaxArg]
    :local algo [:tostr $pAlgoArg]
    :if ([:typeof $idx] = "nil") do={ :error "CN_IP_V3 index nil" }
    :if ([:tonum ($idx->"schema_version")] != 1) do={ :error "CN_IP_V3 UNSUPPORTED_SCHEMA" }
    :if ([:tostr ($idx->"representation")] != "mixed") do={ :error "CN_IP_V3 UNSUPPORTED_REPRESENTATION" }
    :local latest ($idx->"latest")
    :local cnt ($idx->"counts")
    :local original [:tonum ($cnt->"original_cidr_count")]
    :local recCount [:tonum ($cnt->"record_count")]
    :local interval [:tonum ($cnt->"minimal_interval_count")]
    :local cidrRec [:tonum ($cnt->"mixed_cidr_records")]
    :local rangeRec [:tonum ($cnt->"mixed_range_records")]
    :local singleRec [:tonum ($cnt->"mixed_single_records")]
    :local cov [:tonum ($cnt->"ipv4_address_coverage")]
    :if (($original < $minOrig) or ($original > $maxOrig)) do={ :error "CN_IP_V3 COUNT_GATE original_cidr_count" }
    :if (($recCount <= 0) or ($recCount > $original)) do={ :error "CN_IP_V3 COUNT_GATE record_count" }
    :if (($recCount * 5) < $original) do={ :error "CN_IP_V3 COUNT_GATE record_count implausibly small" }
    :if ($interval != $recCount) do={ :error "CN_IP_V3 COUNT_GATE interval/record mismatch" }
    :if ((($cidrRec + $rangeRec + $singleRec) != $recCount) or ($cidrRec < 0) or ($rangeRec < 0) or ($singleRec < 0)) do={ :error "CN_IP_V3 COUNT_GATE type counts" }
    :if ($cov <= 0) do={ :error "CN_IP_V3 COVERAGE_GATE" }
    :if ([:tostr ($latest->"release_id")] = "") do={ :error "CN_IP_V3 VERSION_GATE latest release_id" }
    :if ([:tostr ($latest->"published_at_utc")] = "") do={ :error "CN_IP_V3 VERSION_GATE latest published_at_utc" }
    :if ([:tostr ($latest->"generation_id")] = "") do={ :error "CN_IP_V3 VERSION_GATE latest generation_id" }
    :if ([:tonum ($latest->"record_count")] != $recCount) do={ :error "CN_IP_V3 COUNT_GATE latest.record_count" }
    :if ([:tonum ($latest->"ipv4_address_coverage")] != $cov) do={ :error "CN_IP_V3 COVERAGE_GATE latest" }
    :if ([:tostr ($latest->"records_sha512")] != [:tostr ($idx->"hashes"->"records_sha512")]) do={ :error "CN_IP_V3 HASH_GATE records_sha512" }
    :local d1 ($idx->"hashes"->"set_digest_sha512")
    :local d2 ($latest->"set_digest_sha512")
    :if (([:tostr ($d1->"algorithm")] != $algo) or ([:tostr ($d2->"algorithm")] != $algo)) do={ :error "CN_IP_V3 HASH_GATE digest algorithm" }
    :local a1 ($d1->"limbs")
    :local a2 ($d2->"limbs")
    :if (([:len $a1] != 4) or ([:len $a2] != 4)) do={ :error "CN_IP_V3 HASH_GATE limbs" }
    :local k1 ([:tostr ($a1->0)] . "," . [:tostr ($a1->1)] . "," . [:tostr ($a1->2)] . "," . [:tostr ($a1->3)])
    :local k2 ([:tostr ($a2->0)] . "," . [:tostr ($a2->1)] . "," . [:tostr ($a2->2)] . "," . [:tostr ($a2->3)])
    :if (($k1 != $k2) or ([:tonum ($d1->"count")] != $recCount) or ([:tonum ($d2->"count")] != $recCount)) do={ :error "CN_IP_V3 HASH_GATE digest mismatch" }
    :if ([:tostr ($idx->"published_at_utc")] != [:tostr ($latest->"published_at_utc")]) do={ :error "CN_IP_V3 VERSION_GATE index/latest published_at_utc" }
    :if ([:tostr ($idx->"release_id")] != [:tostr ($latest->"release_id")]) do={ :error "CN_IP_V3 VERSION_GATE index/latest release_id" }
    :if ([:tostr ($idx->"generation_id")] != [:tostr ($latest->"generation_id")]) do={ :error "CN_IP_V3 VERSION_GATE index/latest generation_id" }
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
        :if (($e->"disabled" != false) or ($e->"dynamic" != false)) do={ :error "CN_IP_V3 ACTUAL_LIST_INVALID disabled/dynamic entry" }
        :local tmo [:tostr ($e->"timeout")]
        :if ([:len $tmo] > 0) do={ :error "CN_IP_V3 ACTUAL_LIST_INVALID timeout entry" }
        :local a [:tostr ($e->"address")]
        :local isCidr ($a ~ $cidrPat)
        :local isRange ($a ~ $rangePat)
        :local isHost ($a ~ $hostPat)
        :if (($isCidr != true) and ($isRange != true) and ($isHost != true)) do={ :error ("CN_IP_V3 ACTUAL_LIST_INVALID address syntax " . $a) }
        :local h [:convert to=hex transform=sha512 $a]
        :set l0 (($l0 + [:tonum ("0x" . [:pick $h 0 12])]) % $m)
        :set l1 (($l1 + [:tonum ("0x" . [:pick $h 12 24])]) % $m)
        :set l2 (($l2 + [:tonum ("0x" . [:pick $h 24 36])]) % $m)
        :set l3 (($l3 + [:tonum ("0x" . [:pick $h 36 48])]) % $m)
    }
    :return {"count"=[:len $arr]; "limbs"=($l0 . "," . $l1 . "," . $l2 . "," . $l3)}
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

:local getDigestKey do={
    :local d $pDArg
    :local algo [:tostr $pAlgoArg]
    :if ([:tostr ($d->"algorithm")] != $algo) do={ :return "" }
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

# 2) Precondition checks: rule layout / single dynamic rule / reference isolation.
:local dynIds [/ip firewall mangle find where comment~"^MNG_PRE_090"]
:local smIds [/ip firewall mangle find where comment~"^MNG_PRE_091"]
:local srIds [/ip firewall mangle find where comment~"^MNG_PRE_092"]
:local fwdIds [/ip firewall filter find where comment~"^FWD_030"]
:if (([:len $dynIds] != 1) or ([:len $smIds] != 1) or ([:len $srIds] != 1) or ([:len $fwdIds] != 1)) do={
    :error "CN_IP_V3 RULE_ABNORMAL: dynamic/static/FWD rule lookup not unique"
}
:local dynId [:pick $dynIds 0]
:local smId [:pick $smIds 0]
:local srId [:pick $srIds 0]
:local fwdId [:pick $fwdIds 0]
:if (([/ip firewall mangle get $dynId disabled] != false) or ([/ip firewall mangle get $smId disabled] != false) or ([/ip firewall mangle get $srId disabled] != false) or ([/ip firewall filter get $fwdId disabled] != false)) do={
    :error "CN_IP_V3 RULE_ABNORMAL: one of the v3 classification/static/FWD rules is disabled"
}
:if ([:tostr [/ip firewall mangle get $dynId action]] != "mark-connection") do={ :error "CN_IP_V3 RULE_ABNORMAL dynamic action" }
:if ([:tostr [/ip firewall mangle get $dynId new-connection-mark]] != "cn_direct") do={ :error "CN_IP_V3 RULE_ABNORMAL dynamic mark" }
:if ([:tostr [/ip firewall mangle get $dynId connection-mark]] != "no-mark") do={ :error "CN_IP_V3 RULE_ABNORMAL dynamic matcher not no-mark" }
:if ([/ip firewall mangle get $dynId passthrough] != false) do={ :error "CN_IP_V3 RULE_ABNORMAL dynamic passthrough" }
:if ([:tostr [/ip firewall mangle get $smId action]] != "mark-connection") do={ :error "CN_IP_V3 RULE_ABNORMAL static mark action" }
:if ([:tostr [/ip firewall mangle get $smId new-connection-mark]] != "overseas_cnip") do={ :error "CN_IP_V3 RULE_ABNORMAL static mark value" }
:if ([/ip firewall mangle get $smId passthrough] != true) do={ :error "CN_IP_V3 RULE_ABNORMAL static mark passthrough" }
:if ([:tostr [/ip firewall mangle get $srId action]] != "mark-routing") do={ :error "CN_IP_V3 RULE_ABNORMAL static route action" }
:if ([:tostr [/ip firewall mangle get $srId connection-mark]] != "overseas_cnip") do={ :error "CN_IP_V3 RULE_ABNORMAL static route matcher" }
:if ([/ip firewall mangle get $srId passthrough] != false) do={ :error "CN_IP_V3 RULE_ABNORMAL static route passthrough" }
:if ([:tostr [/ip firewall filter get $fwdId action]] != "fasttrack-connection") do={ :error "CN_IP_V3 RULE_ABNORMAL FWD action" }
:if ([:tostr [/ip firewall filter get $fwdId connection-mark]] != "cn_direct") do={ :error "CN_IP_V3 RULE_ABNORMAL FWD connection-mark" }
:if ([:tostr [/ip firewall filter get $fwdId connection-state]] != "established,related") do={ :error "CN_IP_V3 RULE_ABNORMAL FWD connection-state" }
:if ([:tostr [/ip firewall filter get $fwdId dst-address-list]] != "") do={ :error "CN_IP_V3 RULE_ABNORMAL FWD must not reference dynamic list" }
:local activeName [:tostr [/ip firewall mangle get $dynId dst-address-list]]
:if (($activeName != $pListA) and ($activeName != $pListB)) do={ :error "CN_IP_V3 RULE_ABNORMAL dynamic dst list outside A/B" }
:local standbyName $pListA
:if ($activeName = $pListA) do={ :set standbyName $pListB }
:local activeRefs [:tonum [$listRefCount pListArg=$activeName]]
:local standbyRefs [:tonum [$listRefCount pListArg=$standbyName]]
:if ($activeRefs != 1) do={ :error ("CN_IP_V3 REFERENCE_GATE active list referenced by " . $activeRefs . " rules; expected 1 dynamic rule") }
:if ($standbyRefs != 0) do={ :error ("CN_IP_V3 REFERENCE_GATE standby list referenced by " . $standbyRefs . " rules; expected 0") }

# 3) Download companion + index with raw bytes/SHA-512 verification BEFORE parse.
:local compText [$fetchVerifiedJson pRelArg=$pIndexShaRel pLocalArg=$pShaTmp pWantBytesArg=0 pWantShaArg="" pMaxArg=512 pBaseArg=$pBaseUrl pCertArg=$pCertCheck]
:local compTrim [:tostr $compText]
:local sp [:find $compTrim " "]
:if ([:typeof $sp] != "num") do={ :error "CN_IP_V3 INDEX_CHECKSUM_FORMAT" }
:local wantSha [:tostr [:pick $compTrim 0 $sp]]
:local rest [:tostr [:pick $compTrim ($sp + 1) [:len $compTrim]]]
:local nl [:find $rest "\n"]
:local bytesPart $rest
:if ([:typeof $nl] = "num") do={ :set bytesPart [:tostr [:pick $rest 0 $nl]] }
:if ([:len $wantSha] != 128) do={ :error "CN_IP_V3 INDEX_CHECKSUM_FORMAT length" }
:local hexAllowed "0123456789abcdef"
:for ci from=0 to=127 do={
    :local ch [:pick $wantSha $ci ($ci + 1)]
    :if ([:typeof ([:find $hexAllowed $ch])] != "num") do={ :error "CN_IP_V3 INDEX_CHECKSUM_FORMAT hex" }
}
:if (([:len $bytesPart] < 1) or ([:len $bytesPart] > 8)) do={ :error "CN_IP_V3 INDEX_CHECKSUM_FORMAT bytes" }
:for ci from=0 to=([:len $bytesPart] - 1) do={
    :local ch [:pick $bytesPart $ci ($ci + 1)]
    :if ([:typeof ([:find "0123456789" $ch])] != "num") do={ :error "CN_IP_V3 INDEX_CHECKSUM_FORMAT bytes" }
}
:local wantIndexBytes [:tonum $bytesPart]
:if (($wantIndexBytes <= 0) or ($wantIndexBytes > $pMaxIndexBytes)) do={ :error "CN_IP_V3 INDEX_SIZE limit" }
:local idxText [$fetchVerifiedJson pRelArg=$pIndexRel pLocalArg=$pManifestTmp pWantBytesArg=$wantIndexBytes pWantShaArg=$wantSha pMaxArg=$pMaxIndexBytes pBaseArg=$pBaseUrl pCertArg=$pCertCheck]
:local idx [:deserialize from=json value=$idxText options=json.no-string-conversion]
[$validateIndex pIdxArg=$idx pMinArg=$pMinOriginalCidr pMaxArg=$pMaxOriginalCidr pAlgoArg=$pDigestAlgo]
:local latest ($idx->"latest")
:local latestRel [:tostr ($latest->"release_id")]
:local latestGen [:tostr ($latest->"generation_id")]
:local latestCount [:tonum ($latest->"record_count")]
:local latestCov [:tonum ($latest->"ipv4_address_coverage")]
:local latestSha [:tostr ($latest->"records_sha512")]
:local latestDigestKey [:tostr [$getDigestKey pDArg=($latest->"set_digest_sha512") pAlgoArg=$pDigestAlgo]]
:if ($latestDigestKey = "") do={ :error "CN_IP_V3 HASH_GATE latest set digest key" }

# 4) Derive actual state from actual lists (not from any state file).
:local activeInfo [$setInfo pListArg=$activeName pModArg=$pDigestMod]
:local standbyInfo [$setInfo pListArg=$standbyName pModArg=$pDigestMod]

:if (([:tonum ($activeInfo->"count")] = $latestCount) and ([:tostr ($activeInfo->"limbs")] = $latestDigestKey)) do={
    :log info ("CN_IP v3 unchanged: " . $activeName . " matches release " . $latestRel . "; zero address/rule writes")
    :return "unchanged"
}
:local activeRelease [$findRelease pInfoArg=$activeInfo pRelsArg=($idx->"releases") pAlgoArg=$pDigestAlgo]
:if ([:typeof $activeRelease] = "nil") do={ :error "CN_IP_V3 ACTIVE_SET_UNKNOWN: actual active list matches no release in index" }
:local activeRel [:tostr ($activeRelease->"release_id")]
:local activeCov [:tonum ($activeRelease->"ipv4_address_coverage")]

# 4b) Mandatory active->target IP coverage gate. The gate is derived from the
# direct active->latest delta in the index and is evaluated before any list or
# rule write, including when the standby list already equals latest.
:local activeDeltaMeta
:foreach d in=($idx->"deltas") do={
    :if (([:tostr ($d->"from_release")] = $activeRel) and ([:tostr ($d->"to_release")] = $latestRel)) do={ :set activeDeltaMeta $d }
}
:if ([:typeof $activeDeltaMeta] != "array") do={ :error ("CN_IP_V3 ACTIVE_TARGET_NO_DIRECT_DELTA: " . $activeRel . " -> " . $latestRel) }
:if ([:tostr ($activeDeltaMeta->"to_generation")] != $latestGen) do={ :error "CN_IP_V3 ACTIVE_TARGET_DELTA_VERSION to_generation" }
:if ([:tonum ($activeDeltaMeta->"to_count")] != $latestCount) do={ :error "CN_IP_V3 ACTIVE_TARGET_DELTA_VERSION to_count" }
:if ([:tostr ($activeDeltaMeta->"to_records_sha512")] != $latestSha) do={ :error "CN_IP_V3 ACTIVE_TARGET_DELTA_VERSION to_records_sha512" }
:if ([:tostr [$getDigestKey pDArg=($activeDeltaMeta->"to_set_digest_sha512") pAlgoArg=$pDigestAlgo]] != $latestDigestKey) do={ :error "CN_IP_V3 ACTIVE_TARGET_DELTA_VERSION to_set_digest" }
:if ([:tostr ($activeDeltaMeta->"from_generation")] != [:tostr ($activeRelease->"generation_id")]) do={ :error "CN_IP_V3 ACTIVE_TARGET_DELTA_VERSION from_generation" }
:if ([:tonum ($activeDeltaMeta->"from_count")] != [:tonum ($activeRelease->"record_count")]) do={ :error "CN_IP_V3 ACTIVE_TARGET_DELTA_VERSION from_count" }
:if ([:tostr ($activeDeltaMeta->"from_release")] != $activeRel) do={ :error "CN_IP_V3 ACTIVE_TARGET_DELTA_VERSION from_release" }
:local atAdd [:tonum ($activeDeltaMeta->"added_ipv4_addresses")]
:local atRem [:tonum ($activeDeltaMeta->"removed_ipv4_addresses")]
:if (($atAdd < 0) or ($atRem < 0)) do={ :error "CN_IP_V3 ACTIVE_TARGET_COVERAGE negative" }
:if (([:tonum ($activeDeltaMeta->"from_coverage")] != $activeCov) or ([:tonum ($activeDeltaMeta->"to_coverage")] != $latestCov)) do={ :error "CN_IP_V3 ACTIVE_TARGET_COVERAGE from/to" }
:if (($latestCov - $activeCov) != ($atAdd - $atRem)) do={ :error "CN_IP_V3 ACTIVE_TARGET_COVERAGE net algebra mismatch" }
:if (($atAdd * 100) > ($activeCov * $pMaxAddedIpv4Pct)) do={ :error "CN_IP_V3 LARGE_CHANGE active->target added IPv4 coverage exceeds limit" }
:if (($atRem * 100) > ($activeCov * $pMaxRemovedIpv4Pct)) do={ :error "CN_IP_V3 LARGE_CHANGE active->target removed IPv4 coverage exceeds limit" }
:local atDeltaPath [:tostr ($activeDeltaMeta->"path")]
:if (([:len $atDeltaPath] < 8) or ([:pick $atDeltaPath 0 7] != "deltas/") or ([:pick $atDeltaPath ([:len $atDeltaPath] - 5) [:len $atDeltaPath]] != ".json")) do={ :error "CN_IP_V3 ACTIVE_TARGET_DELTA_PATH shape" }
:local atWantBytes [:tonum ($activeDeltaMeta->"bytes")]
:if (($atWantBytes <= 0) or ($atWantBytes > $pMaxDeltaBytes)) do={ :error "CN_IP_V3 ACTIVE_TARGET_DELTA_SIZE metadata limit" }
:local atDeltaText [$fetchVerifiedJson pRelArg=("cn_ip_monthly/" . $atDeltaPath) pLocalArg=$pDeltaTmp pWantBytesArg=$atWantBytes pWantShaArg=[:tostr ($activeDeltaMeta->"sha512")] pMaxArg=$pMaxDeltaBytes pBaseArg=$pBaseUrl pCertArg=$pCertCheck]
:local atDelta [:deserialize from=json value=$atDeltaText options=json.no-string-conversion]
:if ([:tonum ($atDelta->"schema_version")] != 1) do={ :error "CN_IP_V3 ACTIVE_TARGET_DELTA_SCHEMA" }
:if (([:tostr ($atDelta->"from_release")] != $activeRel) or ([:tostr ($atDelta->"to_release")] != $latestRel)) do={ :error "CN_IP_V3 ACTIVE_TARGET_DELTA_VERSION releases" }
:if (([:tostr ($atDelta->"from_generation")] != [:tostr ($activeRelease->"generation_id")]) or ([:tostr ($atDelta->"to_generation")] != $latestGen)) do={ :error "CN_IP_V3 ACTIVE_TARGET_DELTA_VERSION payload generations" }
:if (([:tonum ($atDelta->"from_count")] != [:tonum ($activeRelease->"record_count")]) or ([:tonum ($atDelta->"to_count")] != $latestCount)) do={ :error "CN_IP_V3 ACTIVE_TARGET_DELTA_VERSION payload counts" }
:if (([:tostr ($atDelta->"from_records_sha512")] != [:tostr ($activeRelease->"records_sha512")]) or ([:tostr ($atDelta->"to_records_sha512")] != $latestSha)) do={ :error "CN_IP_V3 ACTIVE_TARGET_DELTA_VERSION payload record hashes" }
:if (([:tostr [$getDigestKey pDArg=($atDelta->"from_set_digest_sha512") pAlgoArg=$pDigestAlgo]] != [:tostr ($activeInfo->"limbs")]) or ([:tostr [$getDigestKey pDArg=($atDelta->"to_set_digest_sha512") pAlgoArg=$pDigestAlgo]] != $latestDigestKey)) do={ :error "CN_IP_V3 ACTIVE_TARGET_DELTA_VERSION payload set digests" }
:if (([:tonum ($atDelta->"from_coverage")] != $activeCov) or ([:tonum ($atDelta->"to_coverage")] != $latestCov)) do={ :error "CN_IP_V3 ACTIVE_TARGET_DELTA_COVERAGE payload from/to" }
:if (([:tonum ($atDelta->"added_ipv4_addresses")] != $atAdd) or ([:tonum ($atDelta->"removed_ipv4_addresses")] != $atRem)) do={ :error "CN_IP_V3 ACTIVE_TARGET_DELTA_COVERAGE payload mismatch" }
:if (([:tonum ($atDelta->"added_count")] != [:len ($atDelta->"added")]) or ([:tonum ($atDelta->"removed_count")] != [:len ($atDelta->"removed")])) do={ :error "CN_IP_V3 ACTIVE_TARGET_DELTA_COUNT array mismatch" }
:if (([:tonum ($atDelta->"added_count")] != [:tonum ($activeDeltaMeta->"added_count")]) or ([:tonum ($atDelta->"removed_count")] != [:tonum ($activeDeltaMeta->"removed_count")])) do={ :error "CN_IP_V3 ACTIVE_TARGET_DELTA_COUNT metadata mismatch" }

# 5) Change-size gates (record count, coverage, actual added/removed IPv4 coverage).
:local countDiff 0
:local countBase [:tonum ($activeRelease->"record_count")]
:if ($latestCount > $countBase) do={ :set countDiff ($latestCount - $countBase) } else={ :set countDiff ($countBase - $latestCount) }
:if (($countDiff * 100) > ($countBase * $pMaxRecordChangePct)) do={ :error "CN_IP_V3 LARGE_CHANGE target record count change exceeds limit" }
:local covDiff 0
:if ($latestCov > $activeCov) do={ :set covDiff ($latestCov - $activeCov) } else={ :set covDiff ($activeCov - $latestCov) }
:if (($covDiff * 100) > ($activeCov * $pMaxCoverageChangePct)) do={ :error "CN_IP_V3 LARGE_CHANGE target coverage change exceeds limit" }

:local standbyAlreadyTarget false
:if (([:tonum ($standbyInfo->"count")] = $latestCount) and ([:tostr ($standbyInfo->"limbs")] = $latestDigestKey)) do={ :set standbyAlreadyTarget true }
:local appliedOps 0
:local deltaMeta
:local deltaPath ""

:if ($standbyAlreadyTarget != true) do={
    :local standbyRelease [$findRelease pInfoArg=$standbyInfo pRelsArg=($idx->"releases") pAlgoArg=$pDigestAlgo]
    :if ([:typeof $standbyRelease] = "nil") do={ :error "CN_IP_V3 STANDBY_BASELINE_UNKNOWN: actual standby list matches no release in index" }
    :local standbyRel [:tostr ($standbyRelease->"release_id")]
    :foreach d in=($idx->"deltas") do={
        :if (([:tostr ($d->"from_release")] = $standbyRel) and ([:tostr ($d->"to_release")] = $latestRel)) do={ :set deltaMeta $d }
    }
    :if ([:typeof $deltaMeta] != "array") do={ :error ("CN_IP_V3 BASELINE_NO_DIRECT_DELTA: " . $standbyRel . " -> " . $latestRel) }
    :local dOps ([:tonum ($deltaMeta->"added_count")] + [:tonum ($deltaMeta->"removed_count")])
    :if (($dOps <= 0) or ($dOps > $pMaxDeltaOps)) do={ :error ("CN_IP_V3 LARGE_CHANGE direct delta record ops " . $dOps) }
    :if ([:tostr ($deltaMeta->"to_generation")] != $latestGen) do={ :error "CN_IP_V3 DELTA_VERSION to_generation" }
    :if ([:tonum ($deltaMeta->"to_count")] != $latestCount) do={ :error "CN_IP_V3 DELTA_VERSION to_count" }
    :if ([:tostr ($deltaMeta->"to_records_sha512")] != $latestSha) do={ :error "CN_IP_V3 DELTA_VERSION to_records_sha512" }
    :local dmToDigest [:tostr [$getDigestKey pDArg=($deltaMeta->"to_set_digest_sha512") pAlgoArg=$pDigestAlgo]]
    :if ($dmToDigest != $latestDigestKey) do={ :error "CN_IP_V3 DELTA_VERSION to_set_digest" }
    :if ([:tostr ($deltaMeta->"from_generation")] != [:tostr ($standbyRelease->"generation_id")]) do={ :error "CN_IP_V3 DELTA_VERSION from_generation" }
    :if ([:tonum ($deltaMeta->"from_count")] != [:tonum ($standbyInfo->"count")]) do={ :error "CN_IP_V3 DELTA_VERSION from_count" }
    :if ([:tostr ($deltaMeta->"from_release")] != $standbyRel) do={ :error "CN_IP_V3 DELTA_VERSION from_release" }
    :local addAddr [:tonum ($deltaMeta->"added_ipv4_addresses")]
    :local remAddr [:tonum ($deltaMeta->"removed_ipv4_addresses")]
    :if (($addAddr < 0) or ($remAddr < 0)) do={ :error "CN_IP_V3 DELTA_COVERAGE negative" }
    :if (($addAddr * 100) > ($activeCov * $pMaxAddedIpv4Pct)) do={ :error "CN_IP_V3 LARGE_CHANGE added IPv4 coverage exceeds limit" }
    :if (($remAddr * 100) > ($activeCov * $pMaxRemovedIpv4Pct)) do={ :error "CN_IP_V3 LARGE_CHANGE removed IPv4 coverage exceeds limit" }
    :if (($latestCov - [:tonum ($standbyRelease->"ipv4_address_coverage")]) != ($addAddr - $remAddr)) do={ :error "CN_IP_V3 DELTA_COVERAGE net algebra mismatch" }
    :if (([:tonum ($deltaMeta->"from_coverage")] != [:tonum ($standbyRelease->"ipv4_address_coverage")]) or ([:tonum ($deltaMeta->"to_coverage")] != $latestCov)) do={ :error "CN_IP_V3 DELTA_COVERAGE from/to" }
    :set deltaPath [:tostr ($deltaMeta->"path")]
    :if (([:len $deltaPath] < 8) or ([:pick $deltaPath 0 7] != "deltas/") or ([:pick $deltaPath ([:len $deltaPath] - 5) [:len $deltaPath]] != ".json")) do={ :error "CN_IP_V3 PATH_REJECT delta path shape" }
    :local wantDeltaBytes [:tonum ($deltaMeta->"bytes")]
    :if (($wantDeltaBytes <= 0) or ($wantDeltaBytes > $pMaxDeltaBytes)) do={ :error "CN_IP_V3 DELTA_SIZE metadata limit" }
    :local deltaText [$fetchVerifiedJson pRelArg=("cn_ip_monthly/" . $deltaPath) pLocalArg=$pDeltaTmp pWantBytesArg=$wantDeltaBytes pWantShaArg=[:tostr ($deltaMeta->"sha512")] pMaxArg=$pMaxDeltaBytes pBaseArg=$pBaseUrl pCertArg=$pCertCheck]
    :local delta [:deserialize from=json value=$deltaText options=json.no-string-conversion]
    :if ([:tonum ($delta->"schema_version")] != 1) do={ :error "CN_IP_V3 DELTA_SCHEMA" }
    :if (([:tostr ($delta->"from_release")] != $standbyRel) or ([:tostr ($delta->"to_release")] != $latestRel)) do={ :error "CN_IP_V3 DELTA_VERSION releases" }
    :if (([:tostr ($delta->"to_generation")] != $latestGen) or ([:tonum ($delta->"to_count")] != $latestCount) or ([:tostr ($delta->"to_records_sha512")] != $latestSha)) do={ :error "CN_IP_V3 DELTA_VERSION target payload" }
    :if ([:tostr ($delta->"from_generation")] != [:tostr ($standbyRelease->"generation_id")]) do={ :error "CN_IP_V3 DELTA_VERSION from payload" }
    :if ([:tostr ($delta->"from_records_sha512")] != [:tostr ($standbyRelease->"records_sha512")]) do={ :error "CN_IP_V3 DELTA_HASH from_records_sha512" }
    :if ([:tonum ($delta->"added_count")] != [:len ($delta->"added")]) do={ :error "CN_IP_V3 DELTA_COUNT added array" }
    :if ([:tonum ($delta->"removed_count")] != [:len ($delta->"removed")]) do={ :error "CN_IP_V3 DELTA_COUNT removed array" }
    :if (([:tonum ($delta->"added_count")] != [:tonum ($deltaMeta->"added_count")]) or ([:tonum ($delta->"removed_count")] != [:tonum ($deltaMeta->"removed_count")])) do={ :error "CN_IP_V3 DELTA_COUNT metadata mismatch" }
    :if (([:tonum ($delta->"added_ipv4_addresses")] != $addAddr) or ([:tonum ($delta->"removed_ipv4_addresses")] != $remAddr)) do={ :error "CN_IP_V3 DELTA_COVERAGE metadata mismatch" }
    :if ([:tonum ($delta->"from_coverage")] != [:tonum ($standbyRelease->"ipv4_address_coverage")]) do={ :error "CN_IP_V3 DELTA_COVERAGE from payload" }
    :if ([:tonum ($delta->"to_coverage")] != $latestCov) do={ :error "CN_IP_V3 DELTA_COVERAGE to payload" }
    :if ([:tostr [$getDigestKey pDArg=($delta->"to_set_digest_sha512") pAlgoArg=$pDigestAlgo]] != $latestDigestKey) do={ :error "CN_IP_V3 DELTA_HASH to_set_digest" }
    :if ([:tostr [$getDigestKey pDArg=($delta->"from_set_digest_sha512") pAlgoArg=$pDigestAlgo]] != [:tostr ($standbyInfo->"limbs")]) do={ :error "CN_IP_V3 DELTA_HASH from_set_digest" }
    :log info ("CN_IP v3 preparing standby " . $standbyName . " " . $standbyRel . " -> " . $latestRel . " ops=" . $dOps . " addr+=" . $addAddr . " addr-=" . $remAddr)

    # 6) Apply to UNREFERENCED standby only. Exact anchored regex removal in chunks;
    #    character-validated added records in bounded command-file chunks.
    :local remChunk ""
    :local remN 0
    :local addChunk ""
    :local addN 0
    :local allowed "0123456789./-"
    :foreach rec in=($delta->"removed") do={
        :local a [:tostr $rec]
        :if (([:len $a] < 7) or ([:len $a] > 35)) do={ :error "CN_IP_V3 RECORD_REJECT removed length" }
        :local esc ""
        :for ci from=0 to=([:len $a] - 1) do={
            :local ch [:pick $a $ci ($ci + 1)]
            :if ([:typeof ([:find $allowed $ch])] != "num") do={ :error "CN_IP_V3 RECORD_REJECT removed character" }
            :if ($ch = ".") do={ :set esc ($esc . "[.]") } else={ :set esc ($esc . $ch) }
        }
        :if ($remN > 0) do={ :set remChunk ($remChunk . "|") }
        :set remChunk ($remChunk . $esc)
        :set remN ($remN + 1)
        :if ($remN >= 50) do={
            :local cmdText ("/ip firewall address-list remove [find where list=\"" . $standbyName . "\" and address~\"^(" . $remChunk . ")\\\$\"]\n")
            :local tmpIds [/file find where name=$pApplyTmp]
            :if ([:len $tmpIds] > 0) do={ /file remove $tmpIds }
            /file add name=$pApplyTmp type=file
            :set tmpIds [/file find where name=$pApplyTmp]
            /file set [:pick $tmpIds 0] contents=$cmdText
            :local back [:tostr [/file get [:pick $tmpIds 0] contents]]
            :if ($back != $cmdText) do={ :error "CN_IP_V3 APPLY_ABORT temp file readback" }
            /import file=$pApplyTmp
            :set tmpIds [/file find where name=$pApplyTmp]
            :if ([:len $tmpIds] > 0) do={ /file remove $tmpIds }
            :set remChunk ""
            :set remN 0
        }
    }
    :if ($remN > 0) do={
        :local cmdText ("/ip firewall address-list remove [find where list=\"" . $standbyName . "\" and address~\"^(" . $remChunk . ")\\\$\"]\n")
        :local tmpIds [/file find where name=$pApplyTmp]
        :if ([:len $tmpIds] > 0) do={ /file remove $tmpIds }
        /file add name=$pApplyTmp type=file
        :set tmpIds [/file find where name=$pApplyTmp]
        /file set [:pick $tmpIds 0] contents=$cmdText
        :local back [:tostr [/file get [:pick $tmpIds 0] contents]]
        :if ($back != $cmdText) do={ :error "CN_IP_V3 APPLY_ABORT temp file readback" }
        /import file=$pApplyTmp
        :set tmpIds [/file find where name=$pApplyTmp]
        :if ([:len $tmpIds] > 0) do={ /file remove $tmpIds }
    }
    :foreach rec in=($delta->"added") do={
        :local a [:tostr $rec]
        :if (([:len $a] < 7) or ([:len $a] > 35)) do={ :error "CN_IP_V3 RECORD_REJECT added length" }
        :for ci from=0 to=([:len $a] - 1) do={
            :local ch [:pick $a $ci ($ci + 1)]
            :if ([:typeof ([:find $allowed $ch])] != "num") do={ :error "CN_IP_V3 RECORD_REJECT added character" }
        }
        :set addChunk ($addChunk . "/ip firewall address-list add list=" . $standbyName . " address=" . $a . " comment=\"CN_IP_V3\"\n")
        :set addN ($addN + 1)
        :if ($addN >= 100) do={
            :local tmpIds [/file find where name=$pApplyTmp]
            :if ([:len $tmpIds] > 0) do={ /file remove $tmpIds }
            /file add name=$pApplyTmp type=file
            :set tmpIds [/file find where name=$pApplyTmp]
            /file set [:pick $tmpIds 0] contents=$addChunk
            :local back [:tostr [/file get [:pick $tmpIds 0] contents]]
            :if ($back != $addChunk) do={ :error "CN_IP_V3 APPLY_ABORT temp file readback" }
            /import file=$pApplyTmp
            :set tmpIds [/file find where name=$pApplyTmp]
            :if ([:len $tmpIds] > 0) do={ /file remove $tmpIds }
            :set addChunk ""
            :set addN 0
        }
    }
    :if ($addN > 0) do={
        :local tmpIds [/file find where name=$pApplyTmp]
        :if ([:len $tmpIds] > 0) do={ /file remove $tmpIds }
        /file add name=$pApplyTmp type=file
        :set tmpIds [/file find where name=$pApplyTmp]
        /file set [:pick $tmpIds 0] contents=$addChunk
        :local back [:tostr [/file get [:pick $tmpIds 0] contents]]
        :if ($back != $addChunk) do={ :error "CN_IP_V3 APPLY_ABORT temp file readback" }
        /import file=$pApplyTmp
        :set tmpIds [/file find where name=$pApplyTmp]
        :if ([:len $tmpIds] > 0) do={ /file remove $tmpIds }
    }
    :set appliedOps $dOps
}

# 7) Full actual standby re-verification (all entries/flags/hash/digest/count).
:local finalInfo [$setInfo pListArg=$standbyName pModArg=$pDigestMod]
:if ([:tonum ($finalInfo->"count")] != $latestCount) do={ :error "CN_IP_V3 TARGET_VERIFY_FAILED count; active unchanged" }
:if ([:tostr ($finalInfo->"limbs")] != $latestDigestKey) do={ :error "CN_IP_V3 TARGET_VERIFY_FAILED set digest; active unchanged" }
:local stRefsAfter [:tonum [$listRefCount pListArg=$standbyName]]
:if ($stRefsAfter != 0) do={ :error "CN_IP_V3 REFERENCE_GATE standby became referenced before switch; active unchanged" }
:if ([:tonum [$listRefCount pListArg=$activeName]] != 1) do={ :error "CN_IP_V3 REFERENCE_GATE active ref count changed before switch" }

# 8) Re-check rules still in expected state, then single rule reference change.
:if (([/ip firewall mangle get $dynId disabled] != false) or ([/ip firewall mangle get $smId disabled] != false) or ([/ip firewall mangle get $srId disabled] != false) or ([/ip firewall filter get $fwdId disabled] != false)) do={ :error "CN_IP_V3 RULE_ABNORMAL rule disabled before switch" }
:if ([:tostr [/ip firewall mangle get $dynId dst-address-list]] != $activeName) do={ :error "CN_IP_V3 RULE_CHANGED dynamic ref changed during prepare" }
/ip firewall mangle set $dynId dst-address-list=$standbyName
:if ([:tostr [/ip firewall mangle get $dynId dst-address-list]] != $standbyName) do={ :error "CN_IP_V3 SWITCH_VERIFY dynamic ref failed" }
:if (([/ip firewall mangle get $dynId disabled] != false) or ([/ip firewall mangle get $smId disabled] != false) or ([/ip firewall mangle get $srId disabled] != false) or ([/ip firewall filter get $fwdId disabled] != false)) do={ :error "CN_IP_V3 RULE_ABNORMAL rule disabled after switch" }
:if ([:tonum [$listRefCount pListArg=$standbyName]] != 1) do={ :error "CN_IP_V3 REFERENCE_GATE new active ref count !=1 after switch" }
:if ([:tonum [$listRefCount pListArg=$activeName]] != 0) do={ :error "CN_IP_V3 REFERENCE_GATE old active still referenced after switch" }
:log info ("CN_IP v3 switched dynamic rule " . $dynId . " to " . $standbyName . " release " . $latestRel . " generation " . $latestGen . " ops=" . $appliedOps . " (FWD/static/CN_IP/NAT untouched)")
:return "switched"
