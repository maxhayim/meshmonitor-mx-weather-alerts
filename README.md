<p align="center">
  <img src="docs/assets/logo.png" alt="WX (Weather Alerts) Logo" width="200"/>
</p>

<p align="center">
  <a href="https://www.python.org/">
    <img src="https://img.shields.io/badge/Python-3.8%2B-blue" alt="Python Version">
  </a>
  <a href="https://opensource.org/licenses/MIT">
    <img src="https://img.shields.io/badge/License-MIT-green" alt="License">
  </a>
</p>

# ⛈️ WX (Weather Alerts)

WX (Weather Alerts) is a [**MeshMonitor**](https://github.com/Yeraze/MeshMonitor) Script Auto Responder that provides NOAA/NWS weather alert bulletins for a configured latitude/longitude over [**Meshtastic**](https://meshtastic.org/), [**MeshCore**](https://meshcore.co.uk/), or any other mesh network MeshMonitor supports.

This repository contains:

- `mm_wx.py` — the MeshMonitor script (runtime)
- `docs/` — GitHub Pages documentation (display only)

---

## What this does

WX supports TWO modes:

1) **Automatic alerts (recommended)**
   - Uses MeshMonitor **Timer Triggers (Timed Events)** to run the script on a schedule
   - Script dedupes alerts and only posts when something is NEW, UPDATED, or CLEARED

2) **On-demand commands**
   - `!wx` summary
   - `!wx detail N`
   - `!wx help`

Design goals:

- KISS: location is configured as latitude/longitude
- Lightweight messages that work well over LoRa
- No NOAA audio rebroadcast — this is text-based alerting using official NWS data

---

## Repository layout

    .
    ├── mm_wx.py              # Runtime script used by MeshMonitor
    ├── docs/                 # GitHub Pages documentation
    │   ├── index.html
    │   ├── index.js
    │   └── assets/           # Screenshots/images for docs + README
    └── README.md

---

## IMPORTANT: Which file do I use?

### Use this file in MeshMonitor

    mm_wx.py

This is the only file MeshMonitor should execute.

### Do NOT run this file

    docs/index.js

`index.js` only displays the script on a web page.

---

## Installing mm_wx.py

MeshMonitor script requirements (high level):

- Script must be in `/data/scripts/`
- Script must output valid JSON to stdout with `response` or `responses`
- Must complete within the MeshMonitor timeout window
- Must be executable

Copy the script into the MeshMonitor container:

    /data/scripts/mm_wx.py

Make it executable:

    chmod +x /data/scripts/mm_wx.py

---

## Recommended install (pin to a release tag)

For stable deployments, install from a release tag (replace `vX.Y.Z` with the latest release tag):

    docker exec -it meshmonitor sh -lc "
    wget -O /data/scripts/mm_wx.py https://raw.githubusercontent.com/maxhayim/meshmonitor-mx-weather-alerts/vX.Y.Z/mm_wx.py &&
    chmod +x /data/scripts/mm_wx.py &&
    python3 -m py_compile /data/scripts/mm_wx.py &&
    echo OK
    "

Using a pinned tag (instead of `main`) ensures your container always runs the exact released version.

---

## Configuration (inside mm_wx.py)

Edit these constants near the top of `mm_wx.py`:

Required:
- `WX_LAT`
- `WX_LON`
- `WX_LOCATION_LABEL` — human-readable city, place, or zip code shown in every alert header (summary,
  detail, NEW/UPDATED/CLEARED bulletins, help). Without this, alerts on a shared mesh channel or across
  multiple WX deployments give no clue which location they're for.

Optional:
- `WX_SEVERITIES_ALLOW`
- `WX_EVENTS_BLOCK`
- `WX_TIMER_SILENT_NOCHANGE`
- `WX_STATE_PATH`
- `WX_TIMER_SCHEDULE_NOTE` (documentation only)
- `WX_USER_AGENT` (recommended to include contact info)

Recommended (network resilience / mesh noise control):
- `HTTP_RETRIES` (default: 3)
- `HTTP_RETRY_SLEEP_SECONDS` (default: 2)
- `TIMER_SILENT_ON_FETCH_ERROR` (recommended ON to avoid mesh spam during transient DNS/network issues)

---

## Several areas, channels and networks (v1.1.0)

A timer can tell the script which area to watch, in its **Script arguments** field.
With no arguments the script uses `WX_LAT` / `WX_LON` / `WX_LOCATION_LABEL` as before.

| Arguments | Area |
|-----------|------|
| *(none)* | `WX_LAT`, `WX_LON`, labelled `WX_LOCATION_LABEL` |
| `--point=25.86,-80.40 --label=33178` | One spot. Use `_` for a space in the label (`--label=Doral_FL`). |
| `--region=south-fl` | Miami-Dade, Broward, Monroe and Palm Beach counties, plus marine alerts from NWS Miami and NWS Key West. Labelled `South FL`. |

Add your own region to `WX_REGIONS` in `mm_wx.py`: the state, the county FIPS codes NWS tags alerts with (`geocode.SAME`), and the NWS offices whose marine alerts to include.

- **One timer can post to several channels** (MeshMonitor 4.18 and later). Use one timer per area, not one per channel.
- **Meshtastic and MeshCore** can both run the script. Each area, and each network, keeps its own dedupe file next to `WX_STATE_PATH` (for example `/data/wx_state_efad51ba57d8.json`), so one timer never swallows another's alerts.
- **First run is quiet.** A new dedupe file records the alerts already active and sends nothing, so adding a timer never posts every current alert at once. Only later changes are announced.
- **MeshCore** messages are split at 120 characters, because a channel message is 160 bytes including the sender name. Turn on the timer's **split long messages** option.
- Each channel you add is more airtime for every alert. Check with your local mesh group which channels they want weather alerts on.

---

## Automatic Alerts (Timer Triggers / Timed Events) — RECOMMENDED

MeshMonitor can run scripts automatically using **Timer Triggers (Timed Events)**. When the timer fires, MeshMonitor executes the script and sends the script output to the configured channel.

### Step-by-step setup

1. Open MeshMonitor
2. Go to **Info → Automation**
3. Scroll to **Timer Triggers (Timed Events)**
4. Add a timer:
   - **Name:** `WX (Weather Alerts)`
   - **Schedule:** `*/5 * * * *` (every 5 minutes)
   - **Script:** `mm_wx.py`
   - **Channel:** your mesh's weather or alerts channel (for example `weather` on Meshtastic or `#weather` on MeshCore), never the default public channel. See [Mesh etiquette](#mesh-etiquette).
   - **Enabled:** On
5. Click **Add Timer**
6. Click **Save**

---

## Mesh etiquette

This script follows MeshMonitor's [Bot, Script and Add-on Etiquette](https://meshmonitor.org/features/bot-etiquette).

**Before you turn it on:**

1. **Check with your local mesh group.** Ask whether they want weather alerts on the mesh, and which channel they use for them. Someone may already run the same alerts: join their channel instead of adding a second copy.
2. **Set up a channel for these alerts** if your mesh doesn't have one, for example `weather` on Meshtastic (no `#`, 11 characters at most) or `#weather` on MeshCore. People who want the alerts add the channel, and everyone else never hears them.

- **What it sends:** one message when the NWS issues, updates or clears an alert for your area, and replies to `!wx` commands.
- **Length:** each message fits in one packet (200 characters or less). On MeshCore, turn on the timer's **split long messages** option; parts are 120 characters.
- **Where:** your mesh's weather channel, or answer `!wx` by DM. Never the default public channel (Meshtastic LongFast primary, MeshCore Public) unless your mesh says it's fine.
- **Timer interval:** every 5 minutes. It checks that often but sends only when an alert changes; most runs send nothing.
- **Cooldown:** set a cooldown on the `!wx` Auto Responder trigger, preferably per node. Timer Triggers have no cooldown; the dedupe file sends each alert once.
- **When it has nothing to say** (no new alert, or NWS can't be reached), a timer run sends nothing (`TIMER_SILENT_ON_FETCH_ERROR = True`). A `!wx` command that fails gets one short error reply, only to the person who asked.

---

## How deduplication works (no mesh spam)

- On each timer run, WX (Weather Alerts) fetches active alerts for the configured latitude/longitude
- Each alert is fingerprinted (ID + timestamps)
- State is stored persistently in:

    /data/wx_state.json

- Messages are only sent when alerts are:
  - **NEW** (not previously active)
  - **UPDATED** (timing or content changed)
  - **CLEARED** (previously active but no longer present)

If you want a heartbeat message even when nothing changes, set:

    WX_TIMER_SILENT_NOCHANGE = False

(Default behavior is silent when there are no changes.)

---

## MeshMonitor Auto Responder configuration (optional)

If you want on-demand commands in addition to automatic alerts, create Auto Responder rules.

Recommended settings for all triggers:
- Response Type: `Script`
- Script Path: `/data/scripts/mm_wx.py`
- Channel: `Direct Messages` (recommended to start)
- Enable Multiline: ON
- Verify Response: OFF

### Rule 1 — WX summary

Trigger regex:

    ^!wx$

Response Type: Script  
Script path:

    /data/scripts/mm_wx.py

### Rule 2 — WX detail

Trigger regex:

    ^!wx\s+detail\s+([0-9]+)$

Response Type: Script  
Script path:

    /data/scripts/mm_wx.py

### Rule 3 — WX help

Trigger regex:

    ^!wx\s+help$

Response Type: Script  
Script path:

    /data/scripts/mm_wx.py

---

## Example Triggers

    !wx
    !wx detail 1
    !wx help

---

### Screenshots

![Auto Responder Scripts](docs/assets/MeshMonitor-Auto-Responder-Scripts.png)
![Timed Events Scripts](docs/assets/MeshMonitor-Timer-Scripts.png)

---

## Packaging / Dependencies (PEP 668 safe)

WX (Weather Alerts) uses **Python standard library only**.

There are **no pip or third-party dependencies**, which avoids issues with PEP 668 / externally-managed Python environments inside containers.

If your MeshMonitor container has Python 3, the script will run without installing anything.

---

## DNS / Connectivity Troubleshooting (Docker)

If WX (Weather Alerts) reports DNS failures, connection errors, or cannot reach `api.weather.gov`, the issue is almost always Docker or host DNS configuration (or transient resolver/network events).

### Verify DNS inside the container

    docker exec -it meshmonitor sh -lc "getent hosts api.weather.gov || true; echo '---'; cat /etc/resolv.conf"

### Verify outbound HTTPS from the container

    docker exec -it meshmonitor sh -lc "wget -S -O- --timeout=10 https://api.weather.gov/alerts/active?point=25.7617,-80.1918 2>&1 | head -n 20"

If DNS resolves and HTTPS works, but you still see occasional `URL error: [Errno -3] Try again`, this is typically a transient DNS condition. The script includes retry/backoff, and you can keep timer runs quiet via `TIMER_SILENT_ON_FETCH_ERROR`.

### Recommended docker-compose DNS override

Add the following to your MeshMonitor service in `docker-compose.yml`:

    services:
      meshmonitor:
        dns:
          - 1.1.1.1
          - 8.8.8.8

Redeploy:

    docker compose up -d

### Host-level Docker daemon DNS (if needed)

Create or edit `/etc/docker/daemon.json`:

    {
      "dns": ["1.1.1.1", "8.8.8.8"]
    }

Restart Docker:

    sudo systemctl restart docker

---

## NWS API notes

- WX (Weather Alerts) queries active alerts by point:
  - `https://api.weather.gov/alerts/active?point=LAT,LON`
- The National Weather Service may rate-limit or block generic clients.
- Keep `WX_USER_AGENT` set to a real identifier with contact information.

---

## Maintenance / Reinstall (Advanced)

These steps are only needed if you are upgrading versions, changing core configuration
(e.g. latitude/longitude), or troubleshooting unexpected behavior.

This is **not required** for normal operation.

---

### Disable WX (Weather Alerts) in MeshMonitor

1. Open **MeshMonitor**
2. Go to **Info → Automation**
3. Under **Timer Triggers (Timed Events)**:
   - Disable the `WX (Weather Alerts)` timer
4. (Optional) Remove Auto Responder rules for:
   - `^!wx$`
   - `^!wx\s+detail\s+([0-9]+)$`
   - `^!wx\s+help$`
5. Click **Save**

---

### Remove script and state (inside container)

Enter the MeshMonitor container:

    docker exec -it meshmonitor sh

Remove the WX runtime script:

    rm -f /data/scripts/mm_wx.py

Remove the persistent deduplication state:

    rm -f /data/wx_state.json /data/wx_state_*.json

Exit the container:

    exit

---

### Reinstall WX (Weather Alerts)

Recommended: reinstall from a release tag (replace `vX.Y.Z` with the latest release tag):

    docker exec -it meshmonitor sh -lc "
    wget -O /data/scripts/mm_wx.py https://raw.githubusercontent.com/maxhayim/meshmonitor-mx-weather-alerts/vX.Y.Z/mm_wx.py &&
    chmod +x /data/scripts/mm_wx.py &&
    python3 -m py_compile /data/scripts/mm_wx.py &&
    echo OK
    "

Then re-enable the **WX (Weather Alerts)** Timer Trigger in MeshMonitor and click **Save**.

On the next timer run, WX will rebuild its state and resume normal operation.

---

## Inspiration & references

- NOAA / NWS Weather Radio alerting concepts (SAME / UGC-style targeting)
- Inspired by [SkywarnPlus](https://github.com/Mason10198/SkywarnPlus)

WX (Weather Alerts) is **not affiliated with NOAA** and does **not** rebroadcast NOAA audio.  
It provides text-based alerting for Meshtastic, MeshCore, and any other mesh network MeshMonitor supports, using official NWS alert data.

---

## License

This project is licensed under the MIT License.

See the [LICENSE](LICENSE) file for details.  
Full license text: https://opensource.org/licenses/MIT

---

## Contributing

Pull requests are welcome. Open an issue first to discuss ideas or report bugs.</p>

---

## Acknowledgments

* MeshMonitor built by [Yeraze](https://github.com/Yeraze) 
* Shout out and inspired by [SkywarnPlus](https://github.com/Mason10198/SkywarnPlus)

Discover other community-contributed scripts for MeshMonitor: https://meshmonitor.org/user-scripts.html

