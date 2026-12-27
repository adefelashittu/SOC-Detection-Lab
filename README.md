# SOC Detection Lab

[![Tests](https://github.com/adefelashittu/SOC-Detection-Lab/actions/workflows/tests.yml/badge.svg)](https://github.com/adefelashittu/SOC-Detection-Lab/actions/workflows/tests.yml)

Detection rules for Windows and SSH attacks, tested on public recordings of real attack techniques, with written investigations.

- **29 checks:** 25 Windows rules and 4 SSH checks, each mapped to MITRE ATT&CK
- **43 recordings:** 42 Windows attack recordings and one real SSH server log
- **Triage reports:** what happened, why it matters, what could make it harmless and what to check next
- **Investigations:** [password guessing against an SSH server](cases/001-ssh-password-guessing.md) and [administrator rights through fodhelper](cases/002-fodhelper-uac-bypass.md)

It needs only Python's standard library.

## Results

The rules were written using 22 of the Windows recordings, then committed. Only after that were they run on 20 others.

| Set | Named the right technique | Raised another alert | Missed |
|---|---|---|---|
| Tuning (rules were written from these) | 22 of 22 | 0 | 0 |
| **Held back (never seen)** | **8 of 20** | **5** | **7** |

The second row is the one to judge. A rule that catches the attack it was written for proves very little. The [full results](docs/results.md) list every recording, and [what the rules miss](docs/backlog.md) explains each gap and what I plan to do about it.

**Whose labels?** The technique for each recording is my reading of what the attack does. The dataset's authors use the same label for 36 of the 42. By their labels, the held-back score is 7 of 20, because they file `empire_smbexec` under T1021.002 (Windows admin shares) and the rules named T1569.002 (service execution).

**Not measured:** how often the rules raise false alarms on an ordinary network. These recordings are short and mostly contain attacks. One rule is already known to be noisy.

## Quick start

```bash
git clone https://github.com/adefelashittu/SOC-Detection-Lab.git
cd SOC-Detection-Lab
python3 main.py fetch
python3 main.py scan data/openssh_2k.log
python3 main.py scan data/empire_uac_shellapi_fodhelper.zip -o report.md
python3 main.py evaluate
```

`fetch` downloads about 20 MB into `data/` and keeps a file only if its SHA-256 matches the one in `datasets.json`. The recordings contain logs, not malware. Antivirus may still flag them, because the logs quote attack commands.

## Example

```text
$ python3 main.py scan data/empire_uac_shellapi_fodhelper.zip --level critical
[*] empire_uac_shellapi_fodhelper.zip: 4139 records, 4 alerts
[CRITICAL] WIN-306 UAC bypass registry key planted  WORKSTATION5  Image: C:\windows\System32\WindowsPowerShell\v1.0\powershell.exe | TargetObject: HKU\S-1-5-21-3125456671-94903 [cut]
[CRITICAL] WIN-306 UAC bypass registry key planted  WORKSTATION5  Image: C:\windows\System32\WindowsPowerShell\v1.0\powershell.exe | TargetObject: HKU\S-1-5-21-3125456671-94903 [cut]
[CRITICAL] WIN-108 fodhelper started another program  WORKSTATION5  "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoP -NonI -W Hidden -c $x=$((gp HKCU:Software\Mic [cut]
```

## Commands

| Command | What it does |
|---|---|
| `scan FILE...` | Look for attacks in Windows events (`.json` lines or a `.zip` of them) or an sshd log with classic timestamps (`Dec 10 06:55:46`) |
| `scan ... --level high` | Hide anything less serious |
| `scan ... -o report.md` | Save a triage report (`.md` or `.json`) |
| `fetch` | Download the recordings |
| `evaluate --set held-back` | Score the rules on one set, or all of them |

## A rule

Rules are JSON and work like [Sigma](https://github.com/SigmaHQ/sigma) rules: every field must match, and a list means any of these.

```json
{
  "id": "WIN-108",
  "title": "fodhelper started another program",
  "level": "critical",
  "attack": ["T1548.002"],
  "event": "process_create",
  "match": {"ParentImage|endswith": "\\fodhelper.exe"},
  "exclude": {"Image|endswith": ["\\fodhelper.exe", "\\werfault.exe", "\\conhost.exe"]}
}
```

Each one also says why it matters, what could make it harmless and what to check next.

## How it works

| Stage | File | What it does |
|---|---|---|
| Read | `soc_lab/events.py` | Puts Sysmon, Security log and sshd records into one format |
| Match | `soc_lab/rules.py` | Checks rules for mistakes, then tests events against them |
| Detect | `soc_lab/detect.py` | Groups repeats into one alert, follows parent processes, counts SSH failures over time |
| Report | `soc_lab/report.py` | Writes the triage report |
| Score | `soc_lab/evaluate.py` | Downloads the recordings and measures the rules |

Log text is treated as hostile. Control characters are removed before printing, and a username written to look like an IP address can't fool the SSH parser.

## Tests

```bash
python3 -m unittest discover tests
```

Every rule is tested on an attack it must catch and a normal look-alike it must ignore. The tests run offline on Python 3.8 or newer.

## Data and thanks

- Windows recordings: [Security-Datasets](https://github.com/OTRF/Security-Datasets) by the Open Threat Research Forge, MIT license
- SSH log: [Loghub](https://github.com/logpai/loghub). Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu. *Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics.* ISSRE, 2023

The recordings are downloaded from their owners and are not copied into this repository.

## License

MIT. See [LICENSE](LICENSE).

## Author

**Adefela Shittu**: [GitHub](https://github.com/adefelashittu) · [LinkedIn](https://www.linkedin.com/in/adefela-shittu) · [Portfolio](https://adefela-portfolio.netlify.app)
