# Mio Antivirus

A free antivirus for Windows that speaks your language. Created by CyberLexxio.

**Languages:** English, Italiano, Español, Français, Deutsch, Português (Brasil), Polski, Русский, 中文(简体), 日本語

## What it does

- Quick and full scans, plus "Scan with Mio Antivirus" in the right-click menu of files, folders and disks.
- Two engines: one compares files with the signatures of known viruses, the other uses rules that recognise virus families.
- Confirmed threats go to quarantine. Doubtful cases are only listed under "Suspicious files", so you decide.
- Checks new files in Downloads and on the Desktop, newly started programs, startup entries and browser extensions, and runs a weekly quick scan.
- No sign-up and no keys.

## Installation

Download [MioAntivirus_Setup.exe](https://github.com/CyberLexxio/mio-antivirus/raw/main/MioAntivirus_Setup.exe), run it and choose your language. An internet connection is required.

You can change the language at any time in the **Tools** tab, top right. The program restarts by itself in the new language.

## Updates

The program updates itself: when you open it (and every two hours while it is running) it looks for a new version, accepts only versions signed with the author's key, installs it and restarts. If a scan or an update is running, it finishes that first.

When you open the **Updates** tab or press **Update**, the program comes first: it downloads its own new version and restarts, then updates signatures, lists and rules.

## Reports and privacy

If something goes wrong, open the **Info** tab and press **Send report**. Your message and the program log reach the author. You see the text before sending, and no file is sent. The technical log is written in Italian.

Two things are also sent automatically:

- **Once a day**, a few minutes after startup: the program log, without the names of documents and folders (the kind of folder, the file type and the names of programs and libraries remain).
- **When a file is flagged**, quarantined or marked as safe: its fingerprint and a few details (size, name only for programs and libraries, kind of folder, engine and reason, outcome, digital signature, product and company names). Never the file, its path or your user name.

A notice on the Home screen explains this, and nothing is sent until it has appeared. You can turn both off there, or in **Tools** under **Automatic reports**.

To recognise legitimate files, the fingerprint (not the file) of suspicious or analysed files may be checked online.

## False alarms

`falsi_allarmi.json` lists the fingerprints of files that the author has checked and found clean. It is signed with the same key as the updates, and the program downloads it by itself.

Mio Antivirus does not replace Windows protection, which should stay turned on.
