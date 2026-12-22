<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/about/logo-dark.svg">
    <img src="docs/about/logo.svg" height="84" alt="CTF Notes">
  </picture>
</p>
<!-- /logo -->

# CTF Notes

Security commands for capture the flag competitions and authorised tests, sorted by subject and by team, with one line on what each command does.

[![The page: a search box, a flag for each team and the list of commands](docs/about/shot-en.webp)](https://siteq8.github.io/ctf-notes/)

## How to use it

Open [siteq8.github.io/ctf-notes](https://siteq8.github.io/ctf-notes/), or clone the repository and open `docs/index.html`. Press a flag to put a team away or bring it back, search for a tool or a word, and copy the command. Words in capitals, such as `IP` and `PORT`, are for you to fill in.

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
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

CTF Notes is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). What is added to the notes after a competition shows what a beginner needs, and what the book says about skills and experience is revised with it. It adds:

- One line that shows what each well known web flaw looks like (chapter 9, Application Security and Open Banking)
- Attack commands beside the ones that find them in the logs, for a purple team session (chapter 20, Offensive Security and Assurance)
- The commands a beginner starts with in a home lab or a first competition (chapter 21, People, Culture and Workforce)

The [About page](https://siteq8.github.io/ctf-notes/about/) shows where each of these lands in the book.

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

&rlm;CTF Notes قائمة أوامر في أمن المعلومات لمن يشارك في مسابقات التقاط العلم أو يتدرب عليها، ومع كل أمر سطر يقول ما يفعله.

أعدها [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

ما يضاف إلى القائمة بعد كل مسابقة يبين ما يحتاج إليه المبتدئ، وعليه يراجع ما يقوله الكتاب عن المهارات وبناء الخبرة.

- مثال من سطر واحد على كل ثغرة مشهورة في تطبيقات الويب (الفصل 9، أمن التطبيقات والتطوير الآمن)
- أوامر الهجوم وما يقابلها من أوامر الكشف في السجلات (الفصل 15، الاستجابة للحوادث والتحقيق الرقمي)
- الأوامر التي يبدأ بها من يبني مختبرا في بيته أو يدخل أول مسابقة (الفصل 19، المسيرة المهنية في أمن المعلومات)

في [صفحة عن الأداة](https://siteq8.github.io/ctf-notes/about/ar/) موضع كل إضافة من فصول الكتاب.

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE). The fonts of the page are Alexandria and IBM Plex Mono, both under the SIL Open Font License.
