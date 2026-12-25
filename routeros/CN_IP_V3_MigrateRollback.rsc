# =============================================================================
# CN_IP V3 FIRST-MIGRATION ROLLBACK CANDIDATE (local lab validation only; NOT armed)
# Restores legacy MNG_PRE_090/FWD_030 routing classification rules, deletes final
# v3 classification rules; does NOT modify CN_IP/NAT/routes/R2S/群晖/logging/Scheduler.
# =============================================================================
:local migrationArmed false
:if ($migrationArmed != true) do={ :error "CN_IP_V3_MIGRATION_ROLLBACK_NOT_ARMED" }
:if ([:len [/system script job find where script=[:jobname]]] > 1) do={ :error "CN_IP_V3_BUSY" }
:local d0 [/ip firewall mangle find where comment~"^MNG_PRE_090 - CN direct eligibility v3"]
:local d1 [/ip firewall mangle find where comment~"^MNG_PRE_091 - overseas eligibility mark v3"]
:local d2 [/ip firewall mangle find where comment~"^MNG_PRE_092 - overseas route v3"]
:local df [/ip firewall filter find where comment~"^FWD_030 - FastTrack cn_direct v3"]
:if (([:len $d0] != 1) or ([:len $d1] != 1) or ([:len $d2] != 1) or ([:len $df] != 1)) do={ :error "CN_IP_V3 ROLLBACK_PRE: final v3 rules not unique" }
:local newM0 [:pick $d0 0]
:local newM1 [:pick $d1 0]
:local newM2 [:pick $d2 0]
:local newFw [:pick $df 0]
:if (([/ip firewall mangle get $newM0 disabled] != false) or ([/ip firewall mangle get $newM1 disabled] != false) or ([/ip firewall mangle get $newM2 disabled] != false) or ([/ip firewall filter get $newFw disabled] != false)) do={ :error "CN_IP_V3 ROLLBACK_PRE: final rule disabled" }

# Add legacy rules while final rules remain active; old FWD inserted before new FWD.
/ip firewall mangle add chain=prerouting action=mark-routing new-routing-mark=overseas passthrough=no src-address-list=Router_Local dst-address-list=!CN_IP connection-mark=!telecom-in log=no log-prefix="" comment="MNG_PRE_090 - Mark non-CN traffic for overseas routing" disabled=no
/ip firewall filter add chain=forward action=fasttrack-connection connection-state=established,related dst-address-list=CN_IP connection-mark=!telecom-in log=no log-prefix="" comment="FWD_030 - FastTrack CN traffic" place-before=$newFw disabled=no
:local oldM [:pick [/ip firewall mangle find where comment="MNG_PRE_090 - Mark non-CN traffic for overseas routing"] 0]
:local oldF [:pick [/ip firewall filter find where comment="FWD_030 - FastTrack CN traffic"] 0]
:if (([/ip firewall mangle get $oldM disabled] != false) or ([/ip firewall filter get $oldF disabled] != false)) do={ :error "CN_IP_V3 ROLLBACK_ADD_FAILED" }
# Remove final v3 rules only after legacy replacements are active.
/ip firewall mangle remove $newM0
/ip firewall mangle remove $newM1
/ip firewall mangle remove $newM2
/ip firewall filter remove $newFw
:local chkM [/ip firewall mangle find where comment~"^MNG_PRE_090"]
:local chkF [/ip firewall filter find where comment~"^FWD_030"]
:if (([:len $chkM] != 1) or ([:len $chkF] != 1)) do={ :error "CN_IP_V3 ROLLBACK_VERIFY lookup" }
:if (([:tostr [/ip firewall mangle get [:pick $chkM 0] dst-address-list]] != "!CN_IP") or ([:tostr [/ip firewall filter get [:pick $chkF 0] dst-address-list]] != "CN_IP")) do={ :error "CN_IP_V3 ROLLBACK_VERIFY properties" }
:log info ("CN_IP v3 migration rolled back to legacy MNG_PRE_090/FWD_030; CN_IP/NAT untouched, no rules disabled")
:return "migration_rolled_back"
