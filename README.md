# <img src="docs/about/mark.svg" width="36" height="36" alt="" align="center"> CTF Notes

<!-- film -->
![Ten seconds of CTF Notes: a command is searched for, copied and run on a small machine, and at the end the machine shows its flag](docs/about/flow.gif)

Commands for competitions and what each one does.

**[Open it](https://siteq8.github.io/ctf-notes/)** | [How it works](https://siteq8.github.io/ctf-notes/about/) | [بالعربية](#بالعربية)
<!-- /film -->

They are for capture the flag competitions and for tests you are authorised to run, sorted by subject and by team.

## How to use it

Search for a tool or a word, untick a team to hide its commands, and copy the one you need. Words in capitals, such as `IP` and `PORT`, are for you to fill in. The page also works from a clone, without a server: open `docs/index.html`.

A longer list is in [COMMANDS.md](COMMANDS.md): more than 400 commands in short groups, each with a note.

## What the page holds

180 commands, counted by subject and team:

| Subject | Blue | Red | Purple |
|---|---|---|---|
| OSINT | 18 | 7 | |
| Windows | 20 | 20 | 5 |
| Linux | 20 | 20 | 10 |
| Network | 12 | 1 | 2 |
| Web | 3 | 11 | 1 |
| Exploitation | 3 | 12 | |
| Defence | 15 | | |

Blue commands show the state of a system and what it recorded. Red commands are what a tester runs. Purple ones are the checks both sides read together, such as failed logins and new processes.

## Where to practise

[OverTheWire](https://overthewire.org/) teaches the Linux command line through small games. [TryHackMe](https://tryhackme.com/) and [Hack The Box](https://www.hackthebox.com/) give you machines to test, and [PentesterLab](https://pentesterlab.com/) concentrates on web applications.

## Before you use it

The notes are for learning, for competitions, and for systems you own or have written permission to test. Testing a system without permission is a crime in Kuwait and across the Gulf, whatever the intention.

## Adding a command

The list is in `docs/commands.js`, one command to a line: the team, what the command does, the command itself. [CONTRIBUTING.md](CONTRIBUTING.md) has an example.

<!-- about -->
## In my textbook

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="280" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

Chapter 9 of my textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/), shows each well-known web flaw in one line. Chapter 20 sets a command of the attack beside the one that finds it in the log. Chapter 21 has the commands for a first competition.

CTF Notes is the work of [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait. [My other tools](https://github.3li.info/)

<br clear="both">

<div dir="rtl">

## بالعربية

<!-- film-ar -->
أوامر المسابقات وما يفعله كل أمر.

**[افتحها](https://siteq8.github.io/ctf-notes/)** | [شرحها](https://siteq8.github.io/ctf-notes/about/ar/)
<!-- /film-ar -->

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="280" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

في الفصل التاسع من كتابي [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/) مثال من سطر واحد على كل ثغرة مشهورة في تطبيقات الويب، وفي الفصل الخامس عشر أمر الهجوم وبجانبه الأمر الذي يكشفه في السجل، وفي الفصل التاسع عشر الأوامر التي تبدأ بها في أول مسابقة.

&rlm;CTF Notes من عمل [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات في الكويت، و[هذه بقية أدواتي](https://github.3li.info/ar/).

<br clear="both">

</div>
<!-- /about -->

## Licence

MIT, see [LICENSE](LICENSE). The fonts are Stardos Stencil, Archivo, Noto Sans Arabic and Martian Mono, with an Arabic stencil cut from Noto Kufi Arabic, all under the [SIL Open Font License](docs/about/fonts/OFL.txt).
