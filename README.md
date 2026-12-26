# Thornwatch

A small, privacy-first download guard for macOS, built on ClamAV.

Thornwatch watches the folders you choose (Downloads by default). When a file finishes arriving, it scans the file with ClamAV. If the file matches a known threat, Thornwatch moves it into a locked quarantine vault, sends a macOS notification in plain words, and logs the event. Nothing about your files ever leaves the machine.

It works alongside macOS's built-in protection (Gatekeeper, XProtect) and does not replace it. See [What it does not do](#what-it-does-not-do).

```
$ thornwatch watch
watching /Users/you/Downloads
free-pdf-editor.exe matches the known threat 'Eicar-Test-Signature'. Moved to quarantine as 8506f660f0.
holiday-notes.txt: no known threat found.
```

![Thornwatch catching a simulated download](docs/demo/demo.gif)

*A real recording of the tool. Only the typing and the simulated download are staged (`docs/demo/record_demo.py` re-records it). Long waits are compressed; the first scan takes longer because the ClamAV engine starts cold.*

## Why I built it

Avast was one of the three apps I install on every new device. It felt like a necessity more than a choice, because I want some level of general security. But the pop-ups, the reminders to pay for Pro, and the constant quarantining of files I knew were safe (I had chosen to download them) kept getting in the way, and my processes got stuck because Avast had taken my files away. It annoyed me to the point where I started questioning to what extent the security was worth the inconvenience.

So I asked myself what an antivirus is actually for. It detects files, malware and potential threats, and my Mac already has protection of that kind built in. Could I build additional tools on top of it, as security layers that give me some reassurance without telling me that everything I download is a potential threat?

Curiosity got the better of me, so I built a small tool of my own to learn how security tools work. I also want more sovereignty over my technology, and I prefer artisan apps, as in my principles for Eterna, so understanding how to protect my own tech was part of the point.

I started with the Downloads folder, because nearly every file enters my laptop that way. I learned what file events are, how tools detect patterns in files coming in, and what thresholds make something a potential threat, and I'm still tinkering with more. I decided the first tool should alert me to files coming into Downloads, because nothing protects me better than being told plainly that something is wrong or a file is potentially harmful, even through simple measures.

This is for anyone tired of antivirus apps that keep nudging you to pay. If you'd rather trust the security built into your device and add small, modular layers on top that you can customise to your own work and setup, this might be the tool for you.

I want to keep maintaining it and adding features. The aim is a portfolio of small, atomic security tools that work together as layers on my laptop, without annoying me into paying for something.

*Built with AI help: Norm set the direction and made the decisions, and the code was written by his AI agent, Hermes.*

## What it does

- **Watches folders** with macOS FSEvents (via `watchdog`), recursively.
- **Waits for downloads to finish.** Browser temp files (`.crdownload`, `.download`, hidden files) are ignored, and a file is only scanned once its size has stopped changing. A folder that is moved in whole (an unzipped app) has its contents scanned.
- **Scans with ClamAV** through a private Unix socket. The ClamAV engine starts when a file arrives and stops after ten idle minutes, so its memory is not held all day.
- **Quarantines** infected files in a vault (`0700` folder, files `0400`, no extension, no execute bit) with a JSON record of the original path, SHA-256, signature and download URL. Restoring never overwrites an existing file.
- **Checks installers with Apple.** A `.pkg` or `.dmg` that ClamAV passes is also put to macOS's own signature and notarisation check (`spctl`). An unsigned one is not quarantined, since plenty of honest open-source tools are unsigned, but you get a plain heads-up. Installers too big for ClamAV (over 200 MB) still get this check, and the message says they were not virus-scanned.
- **Explains itself.** Verdicts are one plain sentence, not an error code. Files it cannot scan (too large, unreadable) are reported, never silently passed.
- **Tries again.** If the watcher cannot scan a download (ClamAV slow to start, say), it sends one notification for the outage and retries the file up to three times, ten minutes apart. Pending retries are forgotten if Thornwatch restarts.
- **`thornwatch doctor`** checks the Mac's wider posture: Gatekeeper, SIP, XProtect version, firewall, FileVault, ClamAV and signature age.

## Install

```bash
brew install clamav
cp "$(brew --prefix)/etc/clamav/freshclam.conf.sample" "$(brew --prefix)/etc/clamav/freshclam.conf"
sed -i '' 's/^Example/#Example/' "$(brew --prefix)/etc/clamav/freshclam.conf"
freshclam                                    # download signatures (about 120 MB)

git clone <this repo> && cd thornwatch
python3 -m venv .venv && .venv/bin/pip install -e .
.venv/bin/thornwatch doctor
```

## Use

```bash
thornwatch scan ~/Downloads              # one-off scan, report only
thornwatch scan --quarantine file.dmg    # one-off scan, move infected files away
thornwatch watch                         # run the guard in the foreground
thornwatch install-agent                 # start at login (per-user launchd agent, no admin needed)
thornwatch log                           # recent results
thornwatch quarantine list
thornwatch quarantine restore <id>
thornwatch quarantine delete <id>
thornwatch update                        # refresh signatures (freshclam)
thornwatch doctor
```

Optional settings go in `~/Library/Application Support/Thornwatch/config.toml`:

```toml
watch_paths = ["~/Downloads", "~/Desktop"]
settle_seconds = 2     # a file must stop changing this long before it is scanned
idle_timeout = 600     # stop the ClamAV engine after this many idle seconds
max_file_mb = 200
notify = true
check_signatures = true   # ask macOS whether it trusts downloaded .pkg/.dmg files
```

macOS will ask once for permission to access Downloads the first time the agent runs.

## How it works

```
 FSEvents ──► watcher ──► Debouncer ──► Guard.inspect ──► Engine (clamd, on demand)
 (watchdog)   skips        waits for     hash, scan,        private Unix socket,
              partials     stable size   decide             INSTREAM protocol
                                            │
                              ┌─────────────┼───────────────┐
                              ▼             ▼               ▼
                         quarantine     SQLite log     osascript notification
```

| Module | Job |
| --- | --- |
| `watcher.py` | FSEvents handler and the `Debouncer` that decides when a file is finished |
| `clamd.py` | A minimal clamd client (INSTREAM over a Unix socket) and the on-demand engine lifecycle |
| `guard.py` | Hash, scan, quarantine, log, notify; the plain-English `explain` |
| `assess.py` | Apple's Gatekeeper verdict on installers, via `spctl` |
| `store.py` | SQLite event log and the quarantine vault |
| `doctor.py` | Posture checks |
| `agent.py` | launchd login agent |

Design choices worth knowing:

- **INSTREAM, not path scanning.** Thornwatch reads the file and streams it to clamd, so the daemon never needs access to your folders.
- **Fail loudly.** A reply Thornwatch cannot parse is an error, never a pass (tested).
- **No network code.** The only traffic is ClamAV's own `freshclam` signature updates.
- **One folder of state.** Everything lives in `~/Library/Application Support/Thornwatch`; delete it to reset.

## What it does not do

Being straight about limits matters more in a security tool than anywhere else.

- **It is not real-time blocking.** It scans after a file lands, typically within a few seconds. A file opened in that window is not stopped. Real pre-execution blocking needs Apple's Endpoint Security framework, which requires a signed, entitled system extension.
- **ClamAV is signature-based.** It is good on common malware and weaker on novel or macOS-specific threats. Keep XProtect and Gatekeeper on; Thornwatch adds to them and does not replace them.
- **It does not inspect behaviour,** network traffic or running processes.
- **It does not clean files.** It quarantines whole files; it does not disinfect.

## Tests

```bash
.venv/bin/pip install -e '.[dev]'
.venv/bin/pytest
```

The suite has unit tests (reply parsing, debouncing, partial-file rules, quarantine round-trips, signature-verdict parsing) and integration tests that run a real ClamAV against the standard EICAR test string. The integration tests skip themselves if ClamAV is not installed. The EICAR string is assembled at runtime so this repository does not trip other scanners.

## Roadmap

- Optional VirusTotal hash lookup (hash only, never the file; off by default)
- Gatekeeper assessment of downloaded `.app` bundles (installers are done)
- YARA rules for local custom detections
- A menu bar status item

## Licence

MIT. See [LICENSE](LICENSE).
