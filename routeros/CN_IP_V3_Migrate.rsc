# =============================================================================
# CN_IP V3 FIRST MIGRATION CANDIDATE (local lab validation only; NOT armed)
# Migrates routing classification from legacy MNG_PRE_090/FWD_030 to final
# connection-mark single-dynamic-rule layout. Does NOT modify:
#   * CN_IP inbound list, NAT rules, routes, R2S/群晖, logging, Scheduler.
# Preconditions:
#   * Operator has preloaded CN_IP_ROUTE_A and CN_IP_ROUTE_B with the frozen
#     production baseline set migration-b8f5717b773a (mixed representation).
#   * CN_IP remains untouched (4295 entries at baseline).
#   * This script is run only in an approved maintenance window.
# The armed flag must be manually changed in a reviewed copy before execution.
# =============================================================================

:local migrationArmed false
:if ($migrationArmed != true) do={ :error "CN_IP_V3_MIGRATION_NOT_ARMED: review and arm explicitly before use" }
:if ([:len [/system script job find where script=[:jobname]]] > 1) do={ :error "CN_IP_V3_BUSY" }
:local pBaselineDigest "154918127990463,140528783761845,172451042157601,271932994090901"
:local pBaselineCount 2983
:local pBaselineCnipCount 4295
:local pBaselineCnipDigest "170227893802701,60967877444271,160262690378171,215208421541128"
:local pDigestMod 281474976710656

:local setInfo do={
    :local pList [:tostr $pListArg]
    :local m [:tonum $pModArg]
    :local arr [/ip firewall address-list print as-value where list=$pList]
    :local l0 0
    :local l1 0
    :local l2 0
    :local l3 0
    :foreach e in=$arr do={
        :if (($e->"disabled" != false) or ($e->"dynamic" != false)) do={ :error "CN_IP_V3 ACTUAL_LIST_INVALID" }
        :if ([:len [:tostr ($e->"timeout")]] > 0) do={ :error "CN_IP_V3 ACTUAL_LIST_INVALID timeout" }
        :local h [:convert to=hex transform=sha512 [:tostr ($e->"address")]]
        :set l0 (($l0 + [:tonum ("0x" . [:pick $h 0 12])]) % $m)
        :set l1 (($l1 + [:tonum ("0x" . [:pick $h 12 24])]) % $m)
        :set l2 (($l2 + [:tonum ("0x" . [:pick $h 24 36])]) % $m)
        :set l3 (($l3 + [:tonum ("0x" . [:pick $h 36 48])]) % $m)
    }
    :return {"count"=[:len $arr]; "limbs"=($l0 . "," . $l1 . "," . $l2 . "," . $l3)}
}

# --- Preconditions (fail-fast, no modifications before all pass) ---
:if ([:len [/ip firewall address-list find where list="CN_IP"]] != $pBaselineCnipCount) do={ :error "CN_IP_V3 PRE_MIGRATION_BASELINE: CN_IP count differs from frozen 4295 baseline" }
:local infoC [$setInfo pListArg="CN_IP" pModArg=$pDigestMod]
:if (([:tonum ($infoC->"count")] != $pBaselineCnipCount) or ([:tostr ($infoC->"limbs")] != $pBaselineCnipDigest)) do={ :error "CN_IP_V3 PRE_MIGRATION_BASELINE: actual CN_IP full set differs from frozen b8f baseline" }
:local infoA [$setInfo pListArg="CN_IP_ROUTE_A" pModArg=$pDigestMod]
:local infoB [$setInfo pListArg="CN_IP_ROUTE_B" pModArg=$pDigestMod]
:if (([:tonum ($infoA->"count")] != $pBaselineCount) or ([:tostr ($infoA->"limbs")] != $pBaselineDigest)) do={ :error "CN_IP_V3 PRE_MIGRATION_BASELINE: CN_IP_ROUTE_A is not frozen b8f mixed baseline" }
:if (([:tonum ($infoB->"count")] != $pBaselineCount) or ([:tostr ($infoB->"limbs")] != $pBaselineDigest)) do={ :error "CN_IP_V3 PRE_MIGRATION_BASELINE: CN_IP_ROUTE_B is not frozen b8f mixed baseline" }
:local oldM [/ip firewall mangle find where comment~"^MNG_PRE_090"]
:local oldF [/ip firewall filter find where comment~"^FWD_030"]
:if (([:len $oldM] != 1) or ([:len $oldF] != 1)) do={ :error "CN_IP_V3 PRE_MIGRATION: old MNG_PRE_090/FWD_030 lookup not unique" }
:local oldMId [:pick $oldM 0]
:local oldFId [:pick $oldF 0]
:if (([/ip firewall mangle get $oldMId action] != "mark-routing") or ([:tostr [/ip firewall mangle get $oldMId new-routing-mark]] != "overseas") or ([:tostr [/ip firewall mangle get $oldMId dst-address-list]] != "!CN_IP") or ([/ip firewall mangle get $oldMId disabled] != false)) do={ :error "CN_IP_V3 PRE_MIGRATION: legacy MNG_PRE_090 properties not as expected" }
:if (([/ip firewall filter get $oldFId action] != "fasttrack-connection") or ([:tostr [/ip firewall filter get $oldFId dst-address-list]] != "CN_IP") or ([/ip firewall filter get $oldFId disabled] != false)) do={ :error "CN_IP_V3 PRE_MIGRATION: legacy FWD_030 properties not as expected" }
:if (([:len [/ip firewall mangle find where comment~"^CNIP_V3_TMP_"]] > 0) or ([:len [/ip firewall filter find where comment~"^CNIP_V3_TMP_"]] > 0)) do={ :error "CN_IP_V3 PRE_MIGRATION: temporary migration rules already exist" }

# 1) Add overlapping replacement rules (old rules still serve until replacements verified).
/ip firewall mangle add chain=prerouting action=mark-connection new-connection-mark=cn_direct passthrough=no src-address-list=Router_Local dst-address-list=CN_IP_ROUTE_A connection-mark=no-mark comment="CNIP_V3_TMP_090" disabled=no
/ip firewall mangle add chain=prerouting action=mark-connection new-connection-mark=overseas_cnip passthrough=yes src-address-list=Router_Local connection-mark=no-mark comment="CNIP_V3_TMP_091" disabled=no
/ip firewall mangle add chain=prerouting action=mark-routing new-routing-mark=overseas passthrough=no src-address-list=Router_Local connection-mark=overseas_cnip comment="CNIP_V3_TMP_092" disabled=no
/ip firewall filter add chain=forward action=fasttrack-connection connection-state=established,related connection-mark=cn_direct log=no log-prefix="" comment="CNIP_V3_TMP_FWD" place-before=$oldFId disabled=no
:local newM [/ip firewall mangle find where comment~"^CNIP_V3_TMP_09"]
:local newF [/ip firewall filter find where comment~"^CNIP_V3_TMP_FWD"]
:if (([:len $newM] != 3) or ([:len $newF] != 1)) do={ :error "CN_IP_V3 MIGRATION_ADD_FAILED: replacement rules not present as expected" }

# 2) Remove superseded old rules only after replacements are active.
:local m0 [:pick [/ip firewall mangle find where comment="CNIP_V3_TMP_090"] 0]
:local m1 [:pick [/ip firewall mangle find where comment="CNIP_V3_TMP_091"] 0]
:local m2 [:pick [/ip firewall mangle find where comment="CNIP_V3_TMP_092"] 0]
:local fw [:pick [/ip firewall filter find where comment="CNIP_V3_TMP_FWD"] 0]
/ip firewall mangle remove $oldMId
/ip firewall filter remove $oldFId

# 3) Commit final comment anchors expected by updater/rollback.
/ip firewall mangle set $m0 comment="MNG_PRE_090 - CN direct eligibility v3"
/ip firewall mangle set $m1 comment="MNG_PRE_091 - overseas eligibility mark v3"
/ip firewall mangle set $m2 comment="MNG_PRE_092 - overseas route v3"
/ip firewall filter set $fw comment="FWD_030 - FastTrack cn_direct v3"

# 4) Final verification (no rule disabled, single anchors, final properties).
:local d0 [/ip firewall mangle find where comment~"^MNG_PRE_090"]
:local d1 [/ip firewall mangle find where comment~"^MNG_PRE_091"]
:local d2 [/ip firewall mangle find where comment~"^MNG_PRE_092"]
:local df [/ip firewall filter find where comment~"^FWD_030"]
:if (([:len $d0] != 1) or ([:len $d1] != 1) or ([:len $d2] != 1) or ([:len $df] != 1)) do={ :error "CN_IP_V3 MIGRATION_VERIFY: final rule lookup failed" }
:if (([/ip firewall mangle get [:pick $d0 0] disabled] != false) or ([/ip firewall mangle get [:pick $d1 0] disabled] != false) or ([/ip firewall mangle get [:pick $d2 0] disabled] != false) or ([/ip firewall filter get [:pick $df 0] disabled] != false)) do={ :error "CN_IP_V3 MIGRATION_VERIFY: a final rule is disabled" }
:if (([:tostr [/ip firewall mangle get [:pick $d0 0] new-connection-mark]] != "cn_direct") or ([:tostr [/ip firewall filter get [:pick $df 0] connection-mark]] != "cn_direct") or ([:tostr [/ip firewall filter get [:pick $df 0] dst-address-list]] != "")) do={ :error "CN_IP_V3 MIGRATION_VERIFY: final rule properties unexpected" }
:if ([:len [/ip firewall nat find where src-address-list="CN_IP" or dst-address-list="CN_IP"]] < 1) do={ :log warning "CN_IP_V3 MIGRATION_NOTE: verify CN_IP NAT references manually" }
:log info ("CN_IP v3 first migration committed: MNG_PRE_090=" . [:pick $d0 0] . " FWD_030=" . [:pick $df 0] . "; CN_IP/NAT untouched, no rules disabled")
:return "migrated"
