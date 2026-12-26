## Tuning: 22 of 22 detected

| Recording | Technique | Result | Records | Alerts | Rules that fired |
|---|---|---|---|---|---|
| psh_lsass_memory_dump_comsvcs | T1003.001 | detected | 184 | 5 | WIN-109, WIN-201, WIN-202, WIN-203 |
| cmd_sam_copy_esentutl | T1003.002 | detected | 915 | 2 | WIN-109, WIN-204 |
| empire_shell_reg_dump_sam | T1003.002 | detected | 738 | 1 | WIN-204 |
| covenant_dcsync_dcerpc_drsuapi_DsGetNCChanges | T1003.006 | detected | 869 | 1 | WIN-206 |
| rdp_interactive_taskmanager_lsass_dump | T1003.001 | detected | 5489 | 3 | WIN-201, WIN-202 |
| cmd_dumping_ntds_dit_file_ntdsutil | T1003.003 | detected | 11184 | 1 | WIN-205 |
| cmd_bitsadmin_download_psh_script | T1197 | detected | 424 | 2 | WIN-106, WIN-109 |
| cmd_mshta_vbscript_execute_psh | T1218.005 | detected | 1127 | 2 | WIN-103, WIN-109 |
| empire_launcher_sct_regsvr32 | T1218.010 | detected | 2390 | 2 | WIN-101, WIN-104 |
| cmd_netsh_fw_mod_open_ports | T1562.004 | detected | 2366 | 2 | WIN-107, WIN-109 |
| psh_cmstp_execution_bypassuac | T1218.003 | detected | 1166 | 2 | WIN-105, WIN-109 |
| empire_wmic_add_user_backdoor | T1047 | detected | 12278 | 5 | WIN-307, WIN-308, WIN-309 |
| empire_shell_net_local_users | T1087.001 | detected | 1907 | 2 | WIN-310 |
| empire_shell_net_localgroup_administrators | T1069.001 | detected | 884 | 2 | WIN-310 |
| empire_launcher_vbs | T1059.005 | detected | 2067 | 2 | WIN-101, WIN-102 |
| schtask_create | T1053.005 | detected | 1041 | 1 | WIN-301 |
| empire_psexec_dcerpc_tcp_svcctl | T1569.002 | detected | 4348 | 4 | WIN-101, WIN-304, WIN-305 |
| empire_schtasks_creation_standard_user | T1053.005 | detected | 1297 | 1 | WIN-301 |
| empire_persistence_registry_modification_run_keys_elevated_user | T1547.001 | detected | 657 | 1 | WIN-302 |
| cmd_userinitmprlogonscript_batch | T1037.001 | detected | 122 | 2 | WIN-109, WIN-303 |
| empire_uac_shellapi_fodhelper | T1548.002 | detected | 4139 | 4 | WIN-101, WIN-108, WIN-306 |
| cmd_service_mod_fax | T1543.003 | detected | 437 | 3 | WIN-109, WIN-304, WIN-305 |

## Held-back: 8 of 20 detected

| Recording | Technique | Result | Records | Alerts | Rules that fired |
|---|---|---|---|---|---|
| cmd_dumping_ntds_dit_file_volume_shadow_copy | T1003.003 | other alert | 16843 | 1 | WIN-204 |
| empire_mimikatz_logonpasswords | T1003.001 | detected | 6026 | 1 | WIN-201 |
| empire_dcsync_dcerpc_drsuapi_DsGetNCChanges | T1003.006 | detected | 8465 | 1 | WIN-206 |
| cmd_psexec_lsa_secrets_dump | T1003.004 | other alert | 286 | 3 | WIN-109, WIN-204 |
| cmd_lsass_memory_dumpert_syscalls | T1003.001 | detected | 118 | 2 | WIN-109, WIN-201 |
| empire_powerdump_sam_access | T1003.002 | other alert | 1182 | 1 | WIN-201 |
| cmd_mshta_javascript_getobject_sct | T1218.005 | detected | 1151 | 2 | WIN-103, WIN-109 |
| psh_mshta_html_application_execution | T1218.005 | missed | 1553 | 1 | WIN-109 |
| covenant_installutil | T1218.004 | missed | 1730 | 0 | none |
| wmic_remote_xsl_jscript | T1220 | other alert | 1364 | 2 | WIN-109, WIN-201 |
| psh_mavinject_dll_notepad | T1218.013 | missed | 509 | 1 | WIN-109 |
| empire_shell_samr_EnumDomainUsers | T1087.002 | missed | 633 | 2 | WIN-310 |
| cmd_seatbelt_group_user | T1069.001 | missed | 451 | 1 | WIN-109 |
| schtask_modification | T1053.005 | missed | 2657 | 0 | none |
| empire_smbexec_dcerpc_smb_svcctl | T1569.002 | detected | 7504 | 6 | WIN-101, WIN-201, WIN-304, WIN-305 |
| empire_wmi_dcerpc_wmi_IWbemServices_ExecMethod | T1047 | detected | 6383 | 2 | WIN-101, WIN-309 |
| empire_psremoting_stager | T1021.006 | other alert | 2744 | 1 | WIN-101 |
| covenant_sharpsc_create_dcerpc_smb_svcctl | T1543.003 | missed | 3390 | 0 | none |
| empire_schtasks_creation_execution_elevated_user | T1053.005 | detected | 59399 | 1 | WIN-301 |
| empire_persistence_registry_modification_run_keys_standard_user | T1547.001 | detected | 40569 | 111 | WIN-101, WIN-102, WIN-302 |

## Ssh: 1 of 1 detected

| Recording | Technique | Result | Records | Alerts | Rules that fired |
|---|---|---|---|---|---|
| openssh_2k | T1110.001 | detected | 2000 | 11 | SSH-001, SSH-002, SSH-004 |
