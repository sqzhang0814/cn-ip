# =============================================================================
# CN_IP V3 FIRST-MIGRATION INTERRUPTION RECOVERY (local candidate; NOT armed)
# Handles a hang/process/reboot interruption that leaves CNIP_V3_TMP_* rules.
# It restores the known pre-migration legacy MNG_PRE_090/FWD_030 state:
#   1) ensure legacy rules exist & are enabled (add first if interrupted after
#      old rules were removed), 2) verify legacy rules, 3) remove TMP and any
#      partially-final v3 classification rules, 4) verify legacy-only state.
# Does NOT touch CN_IP/NAT/routes/interfaces/Scheduler and never disables rules.
# If no TMP exists and final v3 rules are already complete, it is a safe no-op.
# =============================================================================
:local recoveryArmed false
:if ($recoveryArmed != true) do={ :error "CN_IP_V3_RECOVERY_NOT_ARMED: review and arm explicitly before use" }
:if ([:len [/system script job find where script=[:jobname]]] > 1) do={ :error "CN_IP_V3_BUSY" }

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

:local infoC [$setInfo pListArg="CN_IP" pModArg=$pDigestMod]
:if (([:tonum ($infoC->"count")] != $pBaselineCnipCount) or ([:tostr ($infoC->"limbs")] != $pBaselineCnipDigest)) do={ :error "CN_IP_V3 RECOVERY_PRECHECK: CN_IP full set differs from frozen b8f baseline" }

:local tmpM [/ip firewall mangle find where comment~"^CNIP_V3_TMP_"]
:local tmpF [/ip firewall filter find where comment~"^CNIP_V3_TMP_"]
:local finalM0 [/ip firewall mangle find where comment="MNG_PRE_090 - CN direct eligibility v3"]
:local finalM1 [/ip firewall mangle find where comment="MNG_PRE_091 - overseas eligibility mark v3"]
:local finalM2 [/ip firewall mangle find where comment="MNG_PRE_092 - overseas route v3"]
:local finalF [/ip firewall filter find where comment="FWD_030 - FastTrack cn_direct v3"]
:local legM [/ip firewall mangle find where comment="MNG_PRE_090 - Mark non-CN traffic for overseas routing"]
:local legF [/ip firewall filter find where comment="FWD_030 - FastTrack CN traffic"]

# Completed migration with no TMP: leave untouched.
:if ((([:len $tmpM] + [:len $tmpF]) = 0) and ([:len $finalM0] = 1) and ([:len $finalM1] = 1) and ([:len $finalM2] = 1) and ([:len $finalF] = 1) and ([:len $legM] = 0) and ([:len $legF] = 0)) do={
    :log info "CN_IP v3 migration recovery: final migration already complete; no changes"
    :return "migration_complete_noop"
}
# Clean pre-migration legacy state with no TMP/final: leave untouched.
:if ((([:len $tmpM] + [:len $tmpF]) = 0) and ([:len $finalM0] = 0) and ([:len $finalM1] = 0) and ([:len $finalM2] = 0) and ([:len $finalF] = 0) and ([:len $legM] = 1) and ([:len $legF] = 1)) do={
    :log info "CN_IP v3 migration recovery: clean legacy state already present; no changes"
    :return "legacy_state_noop"
}

:if ([:len $legM] > 1) do={ :error "CN_IP_V3 RECOVERY_ABORT: multiple legacy MNG_PRE_090 rules" }
:if ([:len $legF] > 1) do={ :error "CN_IP_V3 RECOVERY_ABORT: multiple legacy FWD_030 rules" }

# 1) Ensure legacy MNG rule exists and is enabled.
:if ([:len $legM] = 0) do={
    /ip firewall mangle add chain=prerouting action=mark-routing new-routing-mark=overseas passthrough=no src-address-list=Router_Local dst-address-list=!CN_IP connection-mark=!telecom-in log=no log-prefix="" comment="MNG_PRE_090 - Mark non-CN traffic for overseas routing" disabled=no
    :set legM [/ip firewall mangle find where comment="MNG_PRE_090 - Mark non-CN traffic for overseas routing"]
}
:if ([:len $legM] != 1) do={ :error "CN_IP_V3 RECOVERY_ABORT: legacy MNG rule creation failed" }
:local legMId [:pick $legM 0]
:if (([/ip firewall mangle get $legMId disabled] != false) or ([:tostr [/ip firewall mangle get $legMId action]] != "mark-routing") or ([:tostr [/ip firewall mangle get $legMId dst-address-list]] != "!CN_IP")) do={ :error "CN_IP_V3 RECOVERY_ABORT: legacy MNG rule not valid" }

# 2) Ensure legacy FWD rule exists; place before any current FWD anchor so it is effective.
:if ([:len $legF] = 0) do={
    :local anchor
    :local a1 [/ip firewall filter find where comment~"^FWD_030"]
    :if ([:len $a1] > 0) do={ :set anchor [:pick $a1 0] }
    :if ([:typeof $anchor] = "nothing") do={
        :local a2 [/ip firewall filter find where comment="CNIP_V3_TMP_FWD"]
        :if ([:len $a2] > 0) do={ :set anchor [:pick $a2 0] }
    }
    :if ([:typeof $anchor] = "nothing") do={
        :local a3 [/ip firewall filter find where comment~"^FWD_040"]
        :if ([:len $a3] > 0) do={ :set anchor [:pick $a3 0] }
    }
    :if ([:typeof $anchor] = "nothing") do={ :error "CN_IP_V3 RECOVERY_ABORT: no safe FWD insertion anchor found" }
    /ip firewall filter add chain=forward action=fasttrack-connection connection-state=established,related dst-address-list=CN_IP connection-mark=!telecom-in log=no log-prefix="" comment="FWD_030 - FastTrack CN traffic" place-before=$anchor disabled=no
    :set legF [/ip firewall filter find where comment="FWD_030 - FastTrack CN traffic"]
}
:if ([:len $legF] != 1) do={ :error "CN_IP_V3 RECOVERY_ABORT: legacy FWD rule creation failed" }
:local legFId [:pick $legF 0]
:if (([/ip firewall filter get $legFId disabled] != false) or ([:tostr [/ip firewall filter get $legFId action]] != "fasttrack-connection") or ([:tostr [/ip firewall filter get $legFId dst-address-list]] != "CN_IP")) do={ :error "CN_IP_V3 RECOVERY_ABORT: legacy FWD rule not valid" }

# 3) Legacy rules are verified active; remove interrupted TMP and any final v3 classification rules.
:local delM [/ip firewall mangle find where comment~"^CNIP_V3_TMP_" or comment="MNG_PRE_090 - CN direct eligibility v3" or comment="MNG_PRE_091 - overseas eligibility mark v3" or comment="MNG_PRE_092 - overseas route v3"]
:local delF [/ip firewall filter find where comment~"^CNIP_V3_TMP_" or comment="FWD_030 - FastTrack cn_direct v3"]
:if ([:len $delM] > 0) do={ /ip firewall mangle remove $delM }
:if ([:len $delF] > 0) do={ /ip firewall filter remove $delF }

# 4) Final verification: legacy only, unique, enabled.
:local chkM [/ip firewall mangle find where comment="MNG_PRE_090 - Mark non-CN traffic for overseas routing"]
:local chkF [/ip firewall filter find where comment="FWD_030 - FastTrack CN traffic"]
:local leftTmpM [/ip firewall mangle find where comment~"^CNIP_V3_TMP_"]
:local leftTmpF [/ip firewall filter find where comment~"^CNIP_V3_TMP_"]
:local leftNewM [/ip firewall mangle find where comment="MNG_PRE_090 - CN direct eligibility v3" or comment="MNG_PRE_091 - overseas eligibility mark v3" or comment="MNG_PRE_092 - overseas route v3"]
:local leftNewF [/ip firewall filter find where comment="FWD_030 - FastTrack cn_direct v3"]
:if (([:len $chkM] != 1) or ([:len $chkF] != 1) or ([:len $leftTmpM] != 0) or ([:len $leftTmpF] != 0) or ([:len $leftNewM] != 0) or ([:len $leftNewF] != 0)) do={ :error "CN_IP_V3 RECOVERY_VERIFY failed" }
:if (([/ip firewall mangle get [:pick $chkM 0] disabled] != false) or ([/ip firewall filter get [:pick $chkF 0] disabled] != false)) do={ :error "CN_IP_V3 RECOVERY_VERIFY legacy rule disabled" }
:log info "CN_IP v3 migration interruption recovered to legacy MNG_PRE_090/FWD_030; TMP/final v3 classification removed; CN_IP/NAT untouched"
:return "recovered_to_legacy"
