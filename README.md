# CVE Monthly Report

A Python script that downloads each month's **new** CVEs (Common Vulnerabilities and Exposures) from the NIST National Vulnerability Database (NVD), shows **what each one affects** (software, operating system or hardware device, plus the vendor and product), flags the ones **attackers are actively exploiting**, filters out the CVEs **you've already closed or seen**, and saves everything to an **organized Excel workbook with separate tabs**.

It's built for learning about CVEs and keeping track of them month to month, and it runs in **VS Code on Windows**, including Surface Pro.

---

## Only new CVEs each month (the tracker)

Each run updates **`cve_reports/CVE_Tracker.xlsx`**, your running list of every CVE the script has already reported.

**Each month:**
1. Run the script. The report only shows **new** CVEs you haven't seen before.
2. Open `CVE_Tracker.xlsx` and use the **Status** dropdown on each CVE:
   | Status | What happens |
   |---|---|
   | **Open** (default) | Not shown again, **unless it gets worse** |
   | **In Progress** | Same as Open, for ones you're actively researching |
   | **Closed** | **Never shown again** |
   | **Ignored** | **Never shown again** (e.g. a product you don't care about) |
3. Add anything you learned in the **My Notes** column. Your Status and Notes are kept every run.
4. **Save and close** the tracker before the next run.

**What gets filtered out automatically:**
- CVEs you marked **Closed** or **Ignored**
- CVEs already reported in a previous run, even if you didn't close them
- Older CVEs that NVD just edited (typo fixes, new links), because those aren't new to you
- Rejected or withdrawn CVEs

**What still gets through, because it matters:**
- **Changed Since Last Run** tab: a CVE you still have **Open / In Progress** that got worse. That means it's now **actively exploited**, its **severity went up**, or NVD finally **identified the affected products**.
- **Newly exploited older CVEs**: if CISA adds an older CVE to its exploited list during the month, it's included as new, because you need to know about it.

The first run reports everything, because the tracker is empty. Every run after that shows only new CVEs.

To see everything without using or changing the tracker, add `--show-all`. To start over, delete `CVE_Tracker.xlsx`.

> **Tip:** you can also type `Fixed`, `Patched`, `Done` or `N/A` in Status. They count as closed too.

---

## What's in the Excel report

Each run saves one file, such as `cve_reports/CVE_Report_2026-11.xlsx`, and opens it automatically. Data tabs only contain **new** CVEs.

| Tab | What's on it |
|---|---|
| **Summary** | Key numbers (new, exploited, critical, how many were skipped as closed or already seen), plus charts |
| **Changed Since Last Run** | Your still-open CVEs that got worse (now exploited, higher severity, products identified) |
| **Actively Exploited** | CVEs on CISA's Known Exploited list. **Patch these first.** |
| **Critical & High** | All CVSS 7.0+ CVEs, highest score first |
| **All CVEs** | Every CVE in the period |
| **Applications** | Software: apps, web apps, plugins, libraries |
| **Operating Systems** | Operating systems and device firmware |
| **Hardware Devices** | Physical devices: routers, cameras, PLCs, printers, etc. |
| **Not Analyzed Yet** | CVEs that NVD hasn't added product data to yet |
| **Affected Products** | One row per CVE and product, with vendor, product and affected versions |
| **Device Categories** | Router, firewall, camera, browser, WordPress plugin, etc., with severity counts |
| **Top Vendors** | Which vendors had the most CVEs, critical CVEs and exploited CVEs |
| **Weakness Types (CWE)** | The type of bug (XSS, SQL injection...) in plain English, with links to learn more |
| **Guide** | Explains every term in the report |

All tabs have:
- **Filter and sort arrows** on the header row (each tab is an Excel table)
- **Color-coded severity**: Critical, High, Medium, Low
- **Clickable CVE IDs** that open the NVD page
- **Frozen headers**, so the header row stays visible while you scroll

---

## Setup on a Surface Pro / Windows with VS Code (one time)

### 1. Install Python
- Download it from **https://www.python.org/downloads/** and run the installer.
  - **Tick "Add python.exe to PATH"** on the first screen.
  - The website picks the right version for your Surface automatically. Newer Surface Pros with Snapdragon (ARM) chips get the ARM64 version, and that works fine for this project.
- Or install **Python 3.12/3.13 from the Microsoft Store**.

Check it worked. Open a new terminal and run:
```powershell
python --version
```

### 2. Install VS Code and the Python extension
- Download VS Code from **https://code.visualstudio.com/**
- In VS Code, open **Extensions** (`Ctrl+Shift+X`), search for **Python** and install the one from **Microsoft**. It also installs the Python Debugger, which the F5 run buttons use.

### 3. Open the project folder
- Unzip `CVE-Monthly-Report.zip` somewhere, for example `Documents\CVE-Monthly-Report`.
- In VS Code, go to **File → Open Folder...** and choose the `CVE-Monthly-Report` folder.
  - Open the **folder**, not just the `.py` file, so the F5 run options work.

### 4. Create a virtual environment and install packages
Open the terminal in VS Code (**Terminal → New Terminal**, or `` Ctrl+` ``) and run:

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

> **If PowerShell says "running scripts is disabled on this system"**, run this once and then try `activate` again:
> ```powershell
> Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
> ```

Then press `Ctrl+Shift+P`, choose **Python: Select Interpreter**, and pick the one that shows `.venv`.

*(Simpler option: skip the venv and just run `pip install requests openpyxl`.)*

---

## Running it in VS Code

### Option A: press F5 (easiest)
1. Click the **Run and Debug** icon on the left sidebar (or press `Ctrl+Shift+D`).
2. Choose a preset from the dropdown at the top:
   - **Last month (recommended)**
   - **Last 30 days**
   - **Pick a month...** (asks you for a month, e.g. `2026-11`)
   - **Only actively exploited (KEV), last month**
3. Press **F5** or the green ▶ button.

Progress shows in the terminal, and the Excel file opens when it's done.

### Option B: the terminal
```powershell
python cve_monthly.py --last-month --include-updated
```

### Option C: the ▶ "Run Python File" button
This runs it with the default settings (last 30 days).

---

## All options

| Command | What it does |
|---|---|
| `python cve_monthly.py` | Last 30 days (default) |
| `--days 7` | Last N days |
| `--month 2026-11` | A specific calendar month |
| `--last-month` | The previous calendar month (best for monthly use) |
| `--include-updated` | Also check older CVEs updated in the period, so you're alerted when one you're tracking gets worse (recommended) |
| `--min-severity HIGH` | Keep only CVEs at this severity or higher (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) |
| `--kev-only` | Keep only actively exploited CVEs |
| `--csv` | Also save CSV files and `summary.txt` |
| `--no-open` | Don't open Excel automatically when done |
| `--out myfolder` | Change the output folder (default `cve_reports`) |
| `--show-all` | Ignore the tracker for this run: show everything, and don't update the tracker |

Example:
```powershell
python cve_monthly.py --month 2026-10 --min-severity CRITICAL
```

---

## Free NVD API key (recommended)

Without a key, NVD only allows about 5 requests every 30 seconds, so a full month (often 4,000+ CVEs) takes a few minutes. With a key it's about **10 times faster**.

1. Request a key at **https://nvd.nist.gov/developers/request-an-api-key**. It arrives by email.
2. Save it on Windows. In a terminal, run:
   ```powershell
   setx NVD_API_KEY "your-key-here"
   ```
3. **Close and reopen VS Code completely** so it sees the new variable.

The script detects the key automatically. The first line of output says `with NVD API key`.

---

## Running it automatically every month (Windows Task Scheduler)

1. Press Start, type **Task Scheduler** and open it.
2. Click **Create Basic Task...** and name it `CVE Monthly Report`.
3. Trigger: **Monthly**. Select all months and day **1**.
4. Action: **Start a program**
   - **Program/script:** the full path to Python in your venv, e.g.
     `C:\Users\YOU\Documents\CVE-Monthly-Report\.venv\Scripts\python.exe`
     (or just `python` if you didn't use a venv)
   - **Add arguments:** `cve_monthly.py --last-month --include-updated`
   - **Start in:** `C:\Users\YOU\Documents\CVE-Monthly-Report`
5. Click Finish. To test it, right-click the task and choose **Run**.

New reports will appear in the `cve_reports` folder each month.

---

## Things to know

- **"Not analyzed yet"**: NVD often takes a while to add product data to new CVEs. Running with `--include-updated` the following month picks them up.
- **"UNSCORED"**: the CVE doesn't have a CVSS score yet.
- **Rejected CVEs** (withdrawn or duplicates) are skipped automatically.
- **The device category is a guess** based on keywords. Confirm with the vendor advisory.
- **Router and camera firmware** shows under *Operating Systems*, because CPE counts firmware as the device's OS. The *Device / Category* column tells you it's a router, camera and so on.
- **If the report is already open** when you re-run, Windows locks it. The script saves a copy with a timestamp added to the name instead.
- **Close `CVE_Tracker.xlsx` before running.** If it's open, the script stops right away and asks you to close it, so your Status changes aren't lost.
- **Back up `CVE_Tracker.xlsx`** now and then (OneDrive works well). It's your history.

---

## Ways to learn with this

- Each month, close CVEs in the tracker as you finish reading about them, and add what you learned in **My Notes**. Over time it becomes your own CVE study log.
- Each month, read the **Actively Exploited** tab and pick 3–5 CVEs to research (NVD page, vendor advisory, any write-ups).
- Use the **Weakness Types (CWE)** tab to learn the most common bug types. The links go to MITRE's explanations.
- Compare the **Top Vendors** and **Device Categories** tabs month to month to spot trends.
- Practice decoding CVSS vectors with **https://www.first.org/cvss/calculator/3.1**.

---

## Project files

```
CVE-Monthly-Report/
├── cve_monthly.py        # the script
├── requirements.txt      # packages: requests, openpyxl
├── README.md             # this file
├── .gitignore            # keeps reports and .venv out of Git
├── .vscode/
│   ├── launch.json       # F5 run presets
│   └── settings.json     # points VS Code at the .venv
└── cve_reports/          # created on first run
    ├── CVE_Tracker.xlsx          # your running list: set Status to Closed/Ignored here
    ├── CVE_Report_2026-11.xlsx   # one report per month (new CVEs only)
    └── CVE_Report_2026-12.xlsx
```

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `Missing packages...` | Run `pip install -r requirements.txt` in the VS Code terminal (with the venv activated) |
| `python` is not recognized | Reinstall Python with **"Add to PATH"** ticked, or use `py` instead of `python` |
| "Running scripts is disabled" when activating the venv | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |
| F5 asks "Select a debugger" or does nothing | Install the **Python** extension by Microsoft, and open the **folder** rather than only the file |
| VS Code uses the wrong Python | `Ctrl+Shift+P` → **Python: Select Interpreter** → pick `.venv` |
| `NVD returned 403/429` | Rate limit. The script waits and retries automatically. Get an API key to avoid it. |
| `Gave up after several retries` | Check your internet connection, or NVD may be down. Try again later. |
| `Could not download CISA KEV list` | The report still builds, just without the exploited flags |
| Excel didn't open automatically | Open it from the `cve_reports` folder |
| `CVE_Tracker.xlsx is open in Excel` | Save and close the tracker, then run again |
| A CVE I closed came back | Make sure the Status cell says `Closed` or `Ignored` and that you **saved** the tracker |
| I want to see everything again | Run with `--show-all`, or delete `CVE_Tracker.xlsx` to start fresh |

---

## Data sources

- **NVD CVE API 2.0**: https://nvd.nist.gov/developers/vulnerabilities
- **CISA Known Exploited Vulnerabilities catalog**: https://www.cisa.gov/known-exploited-vulnerabilities-catalog

*This product uses the NVD API but is not endorsed or certified by the NVD.*
