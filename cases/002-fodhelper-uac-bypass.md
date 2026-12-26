# Case 002: administrator rights through fodhelper

| | |
|---|---|
| **Verdict** | Real attack, successful |
| **Severity** | Critical |
| **Evidence** | `empire_uac_shellapi_fodhelper.zip`: 4,139 Windows events from a lab recording of a real attack tool, from [Security-Datasets](https://github.com/OTRF/Security-Datasets) |
| **Host and user** | WORKSTATION5, `THESHIRE\pgustavo` |
| **ATT&CK** | T1548.002 Bypass UAC, T1059.001 PowerShell, T1027 Obfuscated Files or Information, T1562.001 Disable or Modify Tools, T1112 Modify Registry |

## Summary

PowerShell running as a normal user planted a command in the registry, then started `fodhelper.exe`. Windows normally lets that program run as administrator without asking, and it ran the planted command. About five seconds after the command was planted, an administrator PowerShell was connected to `10.10.10.5` on port 80. The planted registry entries were then deleted.

## Timeline (4 September 2020)

| Time | Rights | What happened | Rule |
|---|---|---|---|
| 07:30:13.766 | Medium | PowerShell (process 1376) runs `whoami /groups` to check its own rights | |
| 07:30:13.819 | Medium | Encoded script saved in `HKCU\Software\Microsoft\Windows\Update` | |
| 07:30:13.833 | Medium | `ms-settings\Shell\Open\command` set to a PowerShell command that runs that script | WIN-306 |
| 07:30:15.041 | **High** | `fodhelper.exe` (7020) runs as administrator | |
| 07:30:16.209 | **High** | fodhelper starts PowerShell (7820) | WIN-108 |
| 07:30:17.521 | **High** | That starts a second PowerShell (3936) with the encoded script | WIN-101 |
| 07:30:18.905 | **High** | Process 3936 connects to `10.10.10.5:80` | |
| 07:30:18.926 | Medium | Process 1376 starts deleting the `ms-settings` registry keys | |
| 07:30:19.928 | Medium | Process 1376 deletes the encoded script from `HKCU\Software\Microsoft\Windows\Update` | |
| 07:30:55.754 | **High** | Process 3936 runs `whoami` | |

## How the evidence fits together

- **The rights changed.** The integrity level goes from Medium to High for the same user. Windows' own approval program, `consent.exe`, ran for just over a second in between (07:30:13.866 to 07:30:15.029). That is too quick for a person to read and approve a prompt, and fits a silent approval. The log can't show what was on the screen.
- **The process chain is complete.** 1376 started 7020, which started 7820, which started 3936, and 3936 made the network connection.
- **The script hides itself.** Decoding the base64 shows it turns off PowerShell script logging and antivirus script scanning (AMSI) for that process, then asks `/news.php` for more code. A quiet PowerShell log after this point proves nothing.
- **Someone was at the other end.** `whoami` ran 37 seconds after the connection, from the same process.

## Recommended actions

1. Isolate WORKSTATION5 now. The attacker has administrator rights on it.
2. Block `10.10.10.5`, and search other hosts for connections to it.
3. Treat every account signed in to the machine as exposed, starting with `pgustavo`.
4. Capture memory before rebooting. The script lives there, and the registry copies are already gone.
5. Set User Account Control to "Always notify", and don't use administrator accounts for daily work. This bypass needs the user to be a local administrator.

## What I'd still want to know

How process 1376 started. It was already running attacker commands when these alerts began, so the first break-in came earlier and is the next thing to investigate.
