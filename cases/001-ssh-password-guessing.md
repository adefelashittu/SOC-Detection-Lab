# Case 001: password guessing against an SSH server

| | |
|---|---|
| **Verdict** | Real attack, no sign that it worked in this log |
| **Severity** | Medium |
| **Evidence** | `openssh_2k.log`: 2,000 lines from a research lab's server (`LabSZ`), published by [Loghub](https://github.com/logpai/loghub). 10 December, 06:55 to 11:04 |
| **ATT&CK** | T1110 Brute Force, T1110.001 Password Guessing |

## Summary

Six addresses each made more than 10 failed logins within 10 minutes, against `root` and lists of common account names. One login succeeded during the same period. It came from an address with no failed attempts, using an account the attackers never tried, so it looks like normal use. The account owner should still confirm it.

## What the tool raised

    python3 main.py scan data/openssh_2k.log

| Source | Failed passwords | Most in 10 min | Usernames tried |
|---|---|---|---|
| 183.62.140.253 | 286 | 279 | 10 |
| 187.141.143.180 | 80 | 80 | 28 |
| 103.99.0.122 | 46 | 30 | 19 |
| 112.95.230.3 | 26 | 26 | 3 |
| 5.188.10.180 | 18 | 18 | 7 |
| 185.190.58.151 | 17 | 17 | 3 |

## The question that matters: did anyone get in?

There is one successful login in the whole file:

    Dec 10 09:32:20 LabSZ sshd[24680]: Accepted password for fztu from 119.137.62.142 port 49116 ssh2
    Dec 10 09:45:06 LabSZ sshd[24680]: pam_unix(sshd:session): session closed for user fztu

Reasons to think it is a normal login:

- `119.137.62.142` has no failed attempts anywhere in the log.
- No attacking address tried the username `fztu`.
- The session lasted 12 minutes 46 seconds and was closed by the user.

Reasons not to close it on that alone:

- The log covers about four hours. An earlier guess could be outside it.
- It was a password login on a server being attacked. A password stolen elsewhere would look exactly like this.

**Decision:** low-severity follow-up. Ask the owner of `fztu`, by phone or in person, whether they logged in at 09:32 from that address.

## Recommended actions

1. Turn off password logins and allow SSH keys only. This stops the whole attack.
2. Set `PermitRootLogin no`. Most of the guesses were for `root`.
3. Limit SSH to known addresses or a VPN. Blocking the attacking addresses helps today, but they change.
4. Keep SSH logs for longer than four hours, and send them to another machine.

## What this log can't show

Commands run during the `fztu` session, logins before 06:55, and anything on other servers.
