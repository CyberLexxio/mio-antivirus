# Mio Antivirus

A free antivirus for Windows that speaks your language. Created by CyberLexxio.

**Languages:** English, Italiano, Español, Français, Deutsch, Português (Brasil), Polski, Русский, 中文(简体), 日本語

## What it does

- Quick and full scans, plus "Scan with Mio Antivirus" in the right-click menu of files, folders and disks.
- Two engines: one compares files with the signatures of known viruses, the other uses rules that recognise virus families.
- Confirmed threats go to quarantine. Doubtful cases are listed under "Suspicious files" and then checked online by the program itself.
- Checks new files in Downloads and on the Desktop, newly started programs, startup entries and browser extensions, and runs a weekly quick scan.
- Looks up every new program in an online registry of malware, so it can catch threats that its own engines do not know yet.
- No sign-up and no keys.

## Online check of new programs and suspicious files

New programs and suspicious files are looked up in a public registry of malware that gathers the results of more than thirty antivirus engines. Only the file's fingerprint is sent, never the file, and no key or account is needed.

**New programs** (programs and scripts that arrive in Downloads or on the Desktop, programs that start for the first time, unsigned new startup entries) are looked up even when the local engines find nothing:

- Flagged by at least 30% of the engines (50% for digitally signed files): quarantined automatically.
- Below these thresholds: unsigned programs go to "Suspicious files", signed ones are left alone.
- Unknown to the registry: asked again every day for a week.
- Files signed by Microsoft, known legitimate files and files you marked as safe are never touched.

Scans you start yourself use the engines and lists on the computer; whatever they list under "Suspicious files" is then checked online.

**Suspicious files** are handled like this:

- Flagged by at least 30% of the engines (50% for digitally signed files and unwanted programs): quarantined automatically. Windows files are never moved.
- Marked as safe only with positive evidence: the file is in a catalogue of known legitimate files, or no engine flags it, it has been on the computer for at least 7 days and it is digitally signed (or belongs to an installed program and was only flagged by a second engine or an unofficial signature). These files are checked again every day.
- Unknown to everyone: it stays in the list. Unknown does not mean safe.

The **Check online** button opens the full analysis of a file in your browser. The automatic check can be switched off in **Tools**. The registry is free for non-commercial use.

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

To recognise viruses and legitimate files, the fingerprint (not the file) of new programs and of suspicious or analysed files is checked online.

## False alarms

`falsi_allarmi.json` lists the fingerprints of files that the author has checked and found clean. It is signed with the same key as the updates, and the program downloads it by itself.

Mio Antivirus does not replace Windows protection, which should stay turned on.
