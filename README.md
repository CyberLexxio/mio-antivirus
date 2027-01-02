# Mio Antivirus

A free antivirus for Windows that speaks your language. Created by CyberLexxio.

**Languages:** English, Italiano, Español, Français, Deutsch, Português (Brasil), Polski, Русский, 中文(简体), 日本語

## What it does

- Quick scan, full scan of the whole C: disk, scan of any path you choose, plus "Scan with Mio Antivirus" in the right-click menu of files, folders and disks.
- Three engines: the first compares files with the signatures of known viruses, the second uses rules that recognise virus families, the third is an artificial intelligence that judges Windows programs never seen before.
- Confirmed threats go to quarantine. Doubtful cases are listed under "Suspicious files": you decide, and **Check online** opens the analysis of a file in your browser (only its fingerprint is sent).
- Checks new files in Downloads and on the Desktop, newly started programs, startup entries and browser extensions, and runs a weekly quick scan.
- Document guard: notices a program that starts encrypting your documents, pauses it and asks you what to do.
- Self-defence: programs without administrator rights cannot close it, and it reopens if it is closed unexpectedly.
- The icon near the clock shows how things are: green, yellow or red.
- Nothing to switch on: the automatic checks are always active.
- No sign-up and no keys.

## Icon near the clock

- **Green**: everything is fine.
- **Yellow**: there are suspicious files to check, or the update is late.
- **Red**: something is wrong, for example the engine does not work, a threat has not been isolated yet, the document guard has paused a program, or the signatures have not been updated for more than a week.

Clicking the icon opens the Home tab, which says what to do. If the icon is not there, the antivirus is not running.

## Third engine

A machine learning model reads how a program is built (headers, sections, the Windows functions it uses, its texts) and estimates how much it looks like a harmful one. It runs entirely on your computer: no file is sent anywhere.

- It only looks at programs without a valid digital signature, outside the Windows folders and the installed programs. Libraries are checked only when they have just arrived or are in Downloads, Desktop or temporary files.
- It only flags. What it finds is listed under "Suspicious files" and is never quarantined by itself, because a statistical judgement can be wrong.
- The components and the model (about 20 MB) are downloaded once.

The model and the code that takes the measurements come from an open-source research project (Apache License 2.0): full credits in [LICENZE.txt](LICENZE.txt).

## Document guard

The program places a few hidden decoy files in Documents and Pictures, inside a hidden folder called `!Mio Antivirus - do not delete` (named in your language), and watches for documents being renamed in bulk in Documents, Pictures and Desktop, as file-encrypting malware does. No decoy files are placed on your Desktop: the only thing there is the shortcut that opens the program. When that happens it pauses the programs without a digital signature that are writing, and asks you whether to close and quarantine them or to resume them.

To avoid false alarms it does not pause programs that belong to Windows, come from the Microsoft Store or are installed in Program Files, and a single decoy file that is deleted or saved again is not enough to raise the alarm.

It acts after the first files have been touched, not before. To block unknown programs from writing to your folders altogether, turn on **Tools > Folder protection** (the controlled folder access built into Windows).

## Self-defence

Other programs running without administrator rights cannot close or suspend the antivirus. If it ends anyway (from Task Manager, which has administrator rights on a typical home account, or because of an error), a second process reopens it after a few seconds. To close it, use **Exit** on the icon near the clock. Malware running with administrator rights, or written specifically against it, may still be able to stop it.

Like the other automatic checks, both are always on.

## Installation

Download [MioAntivirus_Setup.exe](https://github.com/CyberLexxio/mio-antivirus/raw/main/MioAntivirus_Setup.exe), run it and choose your language. An internet connection is required.

You can change the language at any time in the **Tools** tab, top right. The program restarts by itself in the new language.

## Updates

The program updates itself: when you open it (and every two hours while it is running) it looks for a new version, accepts only versions signed with the author's key, installs it and restarts. If a scan or an update is running, it finishes that first.

When you open the **Updates** tab or press **Update**, the program comes first: it downloads its own new version and restarts, then updates the definitions.

For you the definitions are a single update with a single progress bar: everything needed is downloaded, several files at a time, with no lists or counts on screen.

## Reports and privacy

If something goes wrong, open the **Info** tab and press **Send report**. Your message, the program log and the computer data reach the author. You see the text before sending, and no file is sent. The technical log is written in Italian.

On first start a notice on the Home screen explains what is also sent automatically. Nothing goes out by itself until you press **Accept**; if you don't, the antivirus works the same and the notice stays there. After you accept, these two stay on:

- **Once a day**, a few minutes after startup: the program log, without the names of documents and folders (the kind of folder, the file type and the names of programs and libraries remain), and the computer data.
- **When a file is flagged**, quarantined or marked as safe: its fingerprint and a few details (size, name only for programs and libraries, kind of folder, engine and reason, outcome, digital signature, product and company names), with the processor, memory and graphics card. Never the file, its path or your user name.

**Computer data** means the operating system, processor, memory, graphics card and the list of installed programs with their version. No names, serial numbers or addresses.

To stop sending after you have accepted, uninstall the program like any other.

To recognise legitimate files, the fingerprint (not the file) of suspicious or analysed files can be checked online, against the catalogue of known files of [CIRCL hashlookup](https://www.circl.lu/services/hashlookup/).

## Verified lists

The program downloads by itself two lists of file fingerprints, signed with the same key as the updates:

- `falsi_allarmi.json`: files the author has checked and found clean. They are no longer flagged.
- `minacce_verificate.json`: files the author has checked and found harmful. Every computer with the antivirus then quarantines them, unless they are signed by Microsoft or you marked them as safe; files inside the Windows folder are only flagged.

Nothing enters these lists automatically: anyone can send a report, so the author checks each file before adding it.

Mio Antivirus does not replace Windows protection, which should stay turned on.

## Copyright

© CyberLexxio. All rights reserved. Third-party components, and the parts of the code derived from them, keep their own licences (see [LICENZE.txt](LICENZE.txt)).
