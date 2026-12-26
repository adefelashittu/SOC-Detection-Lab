# What the rules miss

Version 1.0 named the right technique in 8 of the 20 recordings it had never seen. This is the to-do list that came out of the other 12. Each item is one small change: write the rule, add an attack and a normal look-alike to the tests, run `evaluate`, and record the new result.

Once a rule is written after looking at a held-back recording, that recording has become a tuning example. Move it to `tuning` in `datasets.json`, and add a fresh recording to `held-back` so the score stays honest.

## Fix first: a noisy rule

- **WIN-102 raised 109 false alerts in one recording.** All of them came from `gatherNetworkInfo.vbs`, a diagnostic script that ships with Windows and is started by `netsh.exe`. It runs over a hundred `cmd.exe` commands. The rule needs to recognise that script without ignoring every script that uses the same name from another folder.

## Missed completely

| Recording | What was in the log |
|---|---|
| psh_mshta_html_application_execution | `mshta.exe` opened an `.hta` file from the Startup folder. WIN-103 only looks for web addresses and inline scripts |
| covenant_installutil | `InstallUtil.exe /logfile= /LogToConsole=false /u` on a DLL in `C:\ProgramData` |
| psh_mavinject_dll_notepad | `mavinject.exe <process ID> /INJECTRUNNING <dll>` |
| covenant_sharpsc_create_dcerpc_smb_svcctl | A new service pointing to `C:\Windows\System32\GruntHTTP2.exe`. WIN-304 only looks for shells |
| empire_shell_samr_EnumDomainUsers | `net user /domain`. WIN-310 fired, but labels it as local accounts |
| cmd_seatbelt_group_user | `Seatbelt.exe -group=user` run from the Desktop |
| schtask_modification | An existing scheduled task changed. Only registry changes under `TaskCache` show it |

## Something fired, but not for the right technique

| Recording | What was missing |
|---|---|
| cmd_dumping_ntds_dit_file_volume_shadow_copy | The copy of the Active Directory database from a shadow copy (WIN-204 did catch the registry copy) |
| cmd_psexec_lsa_secrets_dump | WIN-204 fired, but should separate LSA secrets (T1003.004) from the SAM database |
| empire_powerdump_sam_access | Registry reads of the SAM hive by PowerShell |
| wmic_remote_xsl_jscript | `wmic ... /FORMAT:"https://..."` |
| empire_psremoting_stager | A shell started by `wsmprovhost.exe`, the receiving end of PowerShell remoting |

## Bigger pieces

- A set of normal, attack-free Windows logs, to measure how often the rules raise false alarms
- The same rules written for a real SIEM (Wazuh) and tested in a home lab
