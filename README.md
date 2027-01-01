# Home SIEM

**Created by [Jerryisnotsus](https://github.com/Jerryisnotsus).**

Home SIEM is a local, read-only dashboard for a home network. The BGW320
collector reads gateway device, NAT connection, and firewall pages.

## Windows quick start

Use an up-to-date Python 3.11 installation on Windows. SQLite comes with
Python. Open PowerShell in the downloaded or cloned project folder containing
`home_siem.py` and run:

```powershell
python --version
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --use-feature=truststore --upgrade "pip>=24.2"
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe home_siem.py dashboard --open
```

Open [the local dashboard](http://127.0.0.1:8765) if the browser did not open.
On a fresh install, Home SIEM starts empty and creates its SQLite data on this PC.

1. Create a local admin account. Remember the exact capitalization of your username
   and choose a password of at least 12 characters. Home SIEM stores an Argon2id hash.
2. Connect to your home network, enter your BGW320 address and Device Access Code,
   and choose **Connect Gateway**. The wizard checks the read-only gateway feeds.
3. Choose regular SQLite storage or set up USB encryption. Read the storage
   differences below before choosing.
4. Sign in, enter the Device Access Code when prompted, and choose **Start Polling**.
   Open **Source Health** to confirm that the device, connection, and firewall feeds
   succeeded. Collecting the first snapshot can take a moment.

Keep the PowerShell window open while using the app. Ctrl+C stops it. Closing
the browser tab leaves it running. Use **Settings → Sign Out** to end your
dashboard session. For the optional Windows app window, install the Microsoft
Edge WebView2 Runtime if missing, then run:

```powershell
.\.venv\Scripts\python.exe -m pip install "pywebview>=6.2"
.\.venv\Scripts\python.exe home_siem.py dashboard --desktop
```

The dashboard binds to `127.0.0.1`. Setup and sign-in happen on this PC. The
local HTTP session expires after eight hours or when the process stops. Do not
forward the dashboard port or expose it through a proxy. The account password
hash and setup progress are stored in `siem-local.json`. Back up that file
privately if you want to preserve the local account and source settings.

### Data sources and gateway setup

| Source | What Home SIEM reads |
| --- | --- |
| AT&T BGW320 | Local gateway device inventory, protected NAT connection table, and firewall log/status. Enter the LAN IPv4 address and the gateway’s Device Access Code. |

The app uses the existing BGW320 web-page collector. Other gateway models and
log-export methods are unsupported. The exact BGW320 firmware build used for
live testing was not recorded. If device, NAT or firewall reads
fail, check the address and code. **Connect Gateway** verifies the
same read-only feeds used for polling and discards those initial reads.
The local gateway may use HTTP, which does not encrypt traffic on your LAN.
Use it on a trusted home network. Home SIEM keeps the gateway code in process
memory and does not save it in the setup file. After signing in, enter the
code on the Device Access Code screen to access real gateway history.
**Settings** at the bottom of the sidebar shows the gateway, polling and
encryption status, and last successful collection time.

The default Device Access Code is printed on the back of the BGW320. Use the
current code if it was changed. On your home network, open **Where is the
Device Access Code?** for a link to your gateway. The usual address is
`http://192.168.1.254`. Look for **Device → Access Code** if your firmware
shows it. See the [AT&T BGW320 management guide](https://www.att.com/device-support/article/152239/at%26t/bgw320/).

If setup is interrupted, reopen the dashboard and sign in to resume. Use
**Settings** to change the gateway address or enable encryption later. Existing
history is reused when you select BGW320 and verify the Device Access Code. Use the original
project folder or provide its original vault and key with
`--sealed <VAULT_DB> --usb-key <KEY_FILE>`. No settings are sent to GitHub.

Use **Settings → Gateway → Change Poll Interval** to change dashboard-managed
polling. It starts at 60 seconds by default. The app remembers updates
locally, and feed errors still use backoff. Use **Detection Rules** for
baseline days, spike thresholds, cooldown, and incident thresholds. Port is
set with `dashboard --port`. Gateway snapshot retention is 30 days and runs
when the poller runs. Timestamps are displayed in local time.

### Database storage and clearing

**Settings → Gateway → Audit History** controls how many recent user
actions you can browse. The recommended setting is 1,000. Changing it keeps
older entries saved. Dashboard sign-in results use the same storage as other
audit records, including the encrypted vault when enabled. Audit entries report
the sign-in result without storing the submitted username or password. The
display limit and the 30-day gateway snapshot policy have separate effects.

**Settings → Storage & USB** shows the active database size and how much SQLite can
reuse. **Clear History** asks what to keep, then requires `CLEAR HISTORY` and
your SIEM password. Trusted devices, their latest known observations, device
comments, and configuration are kept. You can also keep the watchlist and
all device history. Clearing pauses polling and affects only the active
database. Separate backups, exported CSVs, and capture files stay in place.

### Reset a forgotten dashboard password

Close Home SIEM completely. On the PC that hosts it, open PowerShell in the
Home SIEM folder and run:

```powershell
.\.venv\Scripts\python.exe home_siem.py reset-password
```

Use `python` if you installed the dependencies outside the virtual environment.
Enter the exact username you created during setup, including capitalization.
Then enter your new password twice. The command hides the password as you type.
You need write access to the local SIEM folder. The
command replaces the local password hash and leaves your logs, gateway access
code, and vault key as they were. Local file access is how this recovery works.
Keep installations and backups in a Windows user folder you control, especially
on shared PCs.

### Privacy and development

Use Home SIEM only on networks you own or have authorization to monitor.
IP addresses, MAC addresses, device names, and firewall events may identify
people or devices. Treat databases, setup files, USB key files, backups, and
exports as private. Keep them out of repositories and shared folders.
Home SIEM does not upload your activity to GitHub. An optional reverse-DNS
lookup for a public IP uses your system's configured DNS resolver. Organization
lookups use an optional local dataset. Home SIEM was built with AI assistance
and tested on Windows.

Home SIEM uses the [Home SIEM Public Credit License](LICENSE). Public releases
and deployments must give prominent creator credit. The pinned
[AT&T gateway client](https://github.com/JoshDev/att-gateway-api) is installed
separately. Its package metadata declares MIT.

### Disclaimer

Home SIEM is provided as-is, without warranties. Use it only on networks you
own or have permission to monitor. You are responsible for your deployment
and for keeping backups of any data you need. To the extent permitted by
applicable law, the maintainers disclaim liability for losses arising from
use of the software, including network disruption and data loss.

### USB encryption and migration

Insert **one drive Windows identifies as removable**. Click **Browse** to choose
the drive or an existing folder on it. You can also enter a path such as
`E:\SIEM`. Setup writes the private key only to that USB. Signing in still requires
your SIEM password. Connecting the USB unlocks stored history automatically.
With the drive disconnected, history stays locked. If its drive letter
changes, use **Settings → Storage & USB → Use a Different USB Path → Browse** and select
the key to apply it. Anyone who obtains
both the USB key and the vault database can read the history. Losing the key
may make the history unrecoverable. Vaults configured with a passphrase in
earlier versions keep that protection.

With USB encryption, saved gateway and firewall logs, alerts, and dashboard
edits are encrypted inside the vault. SQLite's readable view and temporary
query state use memory. Polling can continue to encrypt new records while the
history is locked. The gateway code is kept in memory in either storage mode.
Skipping encryption on a fresh install stores history as regular local SQLite.
Existing legacy vaults retain their existing key protection if you skip.

When migrating, stop other collectors, keep the original files, and finish
setup before restarting collection. The wizard creates a new vault and copies
the readable history without changing the original. Interrupted migration can
be resumed with the same USB folder. For a consistent
encrypted backup, close the dashboard and stop any separate collector before
copying the encrypted vault database. Older plaintext databases,
legacy keys, prior snapshots, captures, and downloaded CSV exports retain
their previous protection. The wizard leaves those files in place. After
verifying the new copy, handle the old files separately. The app does not
control operating-system paging, crash dumps, or third-party backups.

### Tests and publication

```powershell
.\.venv\Scripts\python.exe -B -m unittest discover -v
```

For a clean first-run test on another PC, start with the GitHub source in a new
folder. Use the quick start above and your own gateway settings. Check that
sign-in is required, verify the **Source Health** cards after the first poll,
and try **Sign Out**. If testing USB encryption, use your own USB key and
verify that History Locked appears when the drive is disconnected.

Publish the source from Git. Keep the contents of a running installation in
your private folder. The ignore rules cover generated databases and sidecars,
setup state, logs, captures, local backups, keys, and the local launcher. Run
`git status --short` and `git diff --cached --name-only` before pushing.
Git ignore rules apply to untracked files. Review previous commits and any
uploaded release files before making a repository public.

## Standalone collector commands

Run these commands in the same configured Python environment. The integrated
poller is usually sufficient.

```powershell
python -m unittest -v test_siem_history
python siem_history.py --once
python siem_history.py --status
python siem_history.py --interval 60 --timeout 40
```

Enter the BGW320 Device Access Code at the hidden prompt. Press Enter to skip
protected reads. In that case the device inventory can succeed and the connection
feed will record a gap. Press Ctrl+C to stop. In a second terminal, another
`python siem_history.py --once` should exit before asking for a code. Stop any
legacy instance that was started before this update. The desktop copy of
`poll_att.py` remains on disk with its standalone loop disabled.

Try one run with a blank code and check status again. The connection feed should
show `gap`, a missing row count, and its previous last-success time if one exists.
The tests simulate a login page, an invalid or incomplete page, a timeout, session
expiry, recovery, lock contention and retention using temporary or in-memory data.

## What the poller does

- Reads the existing BGW320 device page and authenticated NAT page. It sends the
  gateway’s login request when needed. Collection requests only read data.
- Keeps the access code and session cookie in memory. A failed protected read
  drops that session and records a gap. Its next eligible read starts a new
  session using the in-memory code. After an app restart, enter the code again.
- Schedules a poll every 60 seconds by default. Each feed has its own timeout and
  backoff. A failure doubles that feed’s retry interval, up to 15 minutes with
  the default configuration. The other feed remains eligible on schedule.
- Saves a poll time, per-feed result, and accepted device or connection rows to
  SQLite in one transaction. Empty or unrecognized pages and recognizable partial
  rows are gaps. A NAT row-count mismatch is also a gap. Reads happen in sequence
  and each feed has its own observation time.
- Removes history polls older than 30 days and cascades to their Step 1 rows.
  Legacy records and captures are preserved. Retention runs when the poller runs.
- Serves gateway history on localhost. Legacy views remain accessible for
  saved data. Packet capture, DNS collection and blocking are unavailable in
  the gateway-only workflow.

## Firewall

The **Firewall** tab uses the existing read-only history poller. The firewall log
and basic status are public gateway reads. Advanced Firewall uses the
protected gateway session. Start the poller with the gateway code to refresh
that feed. Use `--firewall-timeout` to adjust the 12-second timeout
per firewall feed. Each feed keeps its own backoff and gap records.

- Events keep the gateway row number, original timestamp, collection time,
  endpoints, protocol, and reason. Ports are stored only if the log supplies
  explicit port columns. The tested BGW320 did not supply those columns.
- The BGW320 timestamps matched the PC's local clock in a live comparison, but
  carried no UTC offset. The poller interprets offset-free timestamps in the
  Windows local time zone and shows local times without an offset. Keep the PC
  and gateway clocks on the same time zone. The log alone cannot resolve
  ambiguous timestamps during a repeated daylight-saving hour.
- Deduplication uses the router timestamp and event fields. Identical rows
  within one snapshot get separate occurrence numbers. The gateway row
  number can shift or restart, so it is never used as an event identifier.
  Identical events reported separately with the same timestamp and fields
  cannot be distinguished unless they appear together in a snapshot.
- New firewall events and configuration pulls are retained for 30 days.
  The legacy log and configuration samples remain in SQLite. **Saved Firewall
  Log** opens the older log, and the Firewall page labels old settings as saved
  samples when live pulls are unavailable.
- The log shows the router's stated reason. The SIEM does not infer which
  rule blocked an entry, create firewall alerts, or set router options.

## Limits

The dashboard shows network organizations for public IPv4 and IPv6 addresses
using a local [IPtoASN dataset](https://iptoasn.com/). Labels identify the
network's registered ASN and organization. The lookup stays on this PC.
To refresh the dataset manually, run these commands from the SIEM folder
and then reload the dashboard.

```powershell
curl.exe --fail --location --output ip2asn-combined.tsv.gz https://iptoasn.com/data/ip2asn-combined.tsv.gz
python siem_ip_organizations.py ip2asn-combined.tsv.gz
```

The gateway provides device inventory and a snapshot of visible connection state.
Short connections between polls can be missed. Device status comes from the gateway.
Some kinds of incomplete firmware responses may be indistinguishable from a valid
snapshot if all returned records are well-formed and no total is supplied. The
integration has no verified router ARP table or DNS query history.

## Step 2 detections

```powershell
python -m unittest -v test_siem_history test_siem_detections
python siem_history.py --once
python siem_history.py --watch-add 203.0.113.10
python siem_history.py --watch-add 00:11:22:33:44:55
python siem_history.py --watch-list
python siem_history.py --watch-ambiguities
python siem_history.py --watch-history
python siem_history.py --interval 60 --baseline-days 3 --spike-factor 3 --spike-min 20
```

Replace the examples with addresses you want to watch. Run a complete poll before
adding a local address so the SIEM can link it to its current online MAC. In a
second window, run `python siem_history.py
--alerts` to list alert IDs, time, rule, device, evidence and verdict. Run
`python siem_history.py --verdict 1 real` or `--verdict 1 false-alarm` using an
existing alert ID. Use `--watch-remove IP` or `--watch-remove MAC` to remove a watch. Review changes the
verdict without rearming the detection.

- **New device:** The first complete poll establishes the baseline when the
  database has no complete history. Later complete polls alert for MACs absent
  from earlier complete Device History, regardless of their reported status.
  The manual approval list is retained for future use.
- **Watchlist hit:** match either endpoint of a reported connection. External
  addresses stay fixed. When adding a local IP, prefer its online owner in the
  latest complete poll. If none is online, use the last complete observation
  that reported the IP. Missing or ambiguous mappings are rejected.
  Re-add older local IP watches to link their MACs. Those
  legacy watches are paused rather than matched against potentially reassigned IPs.
- **MAC watch:** accepts colon-separated, hyphen-separated, dotted, or plain
  hexadecimal and stores lowercase hex digits. Each complete poll maps the MAC
  using only that poll's online inventory. The alert evidence includes the MAC
  and matching IPs at the first hit. The episode follows the MAC when its IP changes and
  traffic continues to match. A uniquely mapped poll with no matching connection
  closes the episode. Offline, missing, or ambiguous mappings leave it open.
  If multiple online devices claim the same IP, the poll records the conflicting
  MACs for `--watch-ambiguities`. Adding a MAC shows its current addresses
  immediately when the latest poll is complete and assigns them uniquely to
  that online MAC. The watchlist replaces those addresses as they change.
  The IP entered to add a linked watch is discarded as a watch identifier.
  Use `--watch-history` to see address-set changes and remove linked watches by MAC.
- **IPv6:** the BGW320 device page reports repeated IPv6 address rows. The
  poller stores them alongside IPv4 and matches all uniquely attributable
  addresses. Adding an IPv6 watch requires evidence in both feeds of the latest
  complete poll. Run a fresh complete poll after upgrading to collect those rows.
  Private/local ranges and the /64 prefixes observed in the inventory are
  treated as local. The history retention window also applies to watch changes.
- **Connection spike:** count connections sourced from an online device's unique
  reported IP. Take each prior day's median count, then the median of those daily
  values over the previous 28 UTC days. Require at least three days by default.
  A count must meet `--spike-min` and exceed the baseline multiplied by
  `--spike-factor`. Today's data stays out of its own baseline. A complete,
  attributable observation back below the threshold rearms the rule. Counts start
  with Step 2. A single reported device address can miss its other IPv4 or IPv6 traffic.

If either feed has a gap, the whole detection cycle is skipped. A gap contributes
no baseline sample and leaves all alert episodes alone. Device and connection
history still records which feed succeeded. No detection changes router settings.
History retention also clears dependent baseline counts. Alert records and user
verdicts are preserved.

## Step 3 dashboard

Run the poller in one PowerShell window. A poller that is already running can
stay open while you start the dashboard.

```powershell
python siem_history.py --interval 60
```

Run the dashboard in a separate PowerShell window. If an older dashboard is
running on port 8765, stop that dashboard with Ctrl+C first.

```powershell
python home_siem.py dashboard
```

Open [Home SIEM](http://127.0.0.1:8765/). The sidebar shows how long ago each
feed last succeeded, any gap from the latest pull, and the last poll in which
both feeds succeeded. Dashboard timestamps use this PC’s local time and show
milliseconds. Search ranges also use local time.

- **Alerts** shows detection evidence and whether the episode is active or
  closed. Select **View evidence** to open a dialog with the observation time,
  what triggered the alert, and relevant details such as sample IPs, ports, and
  protocols. Mark a verdict **Real** or **False Alarm**. Use **Watchlist** to add
  or remove an IP or MAC. Search watches by MAC or by a current or historical IP.
  Use **Preview** for address history. **View History**
  opens Alerts with the watch's MAC filter filled in. Watchlist edits are saved in
  SQLite and use the same validation as the command line.
- **Device history** shows the MAC, name, addresses, and online status the
  gateway reported. Rows prefer IPv4, and **Preview** shows all addresses from
  the observation and retained IP history. Each address shows its first and
  last observation times. Filter the latest row per MAC by MAC, IPv4, IPv6,
  or status. IP search also finds devices that previously used the address. Online
  observations appear first, with the newest observations first within each status.
- **Connection search** matches ports on either end, protocol, and observation
  time. An IP matches the exact address and devices that used it in retained
  history. Preview shows retained IP history for identifiable devices. A MAC matches only a uniquely
  attributable online address from that same poll. Leave both time fields
  blank for the last 24 hours. The end time is exclusive. Results represent
  observations, so a connection can appear in more than one poll. Results are
  ordered by state. Established comes first, followed by connecting, closing,
  closed, other states, and rows without a state. Each group is newest first.

Select a numbered page to move through the results. The controls show nearby
pages and the last page. Select **…** to enter a page number within
the available range. Your filters stay applied.
The dashboard refreshes every 30 seconds and keeps the
page and table scroll positions. Use **Pause** or **Refresh** as needed.
It reads committed SQLite snapshots while polling runs. The updated poller
enables SQLite write-ahead logging at startup for concurrent reads and writes.
The dashboard uses the same database and requires no gateway login of its own.

Run the three test suites together. They use fake gateway responses and
temporary databases.

```powershell
python -m unittest -v test_siem_history test_siem_detections test_siem_dashboard
```
## Existing vaults and standalone polling

The original `siem_sealed.py` initializer remains available for maintenance
of legacy vaults. Use the wizard for new USB setups. The
`dashboard --sealed <VAULT_DB> --usb-key <KEY_FILE>` flags still select the
original vault and USB key for an existing install. Dashboard sign-in is
required whichever storage mode you use.

Use `dashboard --view-only` to run a separate `siem_history.py` collector.
If you have completed managed USB encryption, a standalone collector without
`--sealed` uses the configured protected vault. The collector can append
encrypted snapshots using the public key. Incomplete reads remain gaps and
the dashboard applies detections when encrypted history is unlocked. Older
encrypted journal entries are consolidated periodically while unlocked.

## Investigations and activity

Open a device from **Device History → Preview → View Device Timeline** for
retained observations, addresses, related detections and same-poll connection
matches. **Source Health** shows each source's coverage, latest success and gaps.
**Incidents** can group alerts for the same reported device using the
configured threshold and time window. You can also create an incident manually
from selected alerts across devices. Incident reviews keep their own notes,
severity and verdict.

**Alerts → Detection Rules** controls spike thresholds and alert cooldowns.
**Device History → Trusted Devices** manages MACs exempt from the New Device rule.
**Firewall** shows
configuration differences between successful reads. **Audit History** records
dashboard sign-ins, user actions, and exports. Use the page controls to browse
older entries within your configured display limit. CSV exports are readable
files outside the vault.

## TP-Link RE550

In the desktop app, open **Device History → TP-Link Clients**, enter the
extender's local IPv4 address, and select **Connect RE550**. The address is
saved in your ignored local settings file. Sign in on the extender's own page and open **Network Map → Clients**. Keep
that window open on the client list. The collector records changes it sees in
that list in the encrypted SIEM vault and shows source availability under
**Source Health**. It uses the displayed client table and depends on that
view staying signed in and up to date. The SIEM keeps these observations
separate from the BGW320 inventory and does not change extender settings.
