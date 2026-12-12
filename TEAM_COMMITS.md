# خطة الـ GitHub والـ Commits — كل واحد يعمل commit بشغله

الدكتور عايز ريبو على GitHub فيه commit history حقيقي، مش commit واحدة فيها
البروجكت كله. فكل شخص عمل commit بالملفات بتاعته، من حسابه، بالترتيب
اللي تحت (من 1 لـ 10) عشان كل خطوة تبني على اللي قبلها.

## البرانشات والحسابات

| الترتيب | الشخص | الحساب | الإيميل | البرانش |
|---|---|---|---|---|
| 0 | الليدر (مريم) | `Maryamawadallah` | `140091330+Maryamawadallah@users.noreply.github.com` | `main` |
| 1 | Person 1 (Fatma) | `fatmaemad052-ctrl` | `fatmaemad052@gmail.com` | `Directory_Traversal` |
| 2 | Person 2 (Mariam Khaled) | `mariamkhaledev-arch` | `mariam.khaledev@gmail.com` | `File_System_Handling` |
| 3 | Person 3 (Malak) | `malakmowafi835-max` | `malakmowafi835@gmail.com` | `Metadata_Reader` |
| 4 | Person 4 (Somaia) | `esomaia044-star` | `esomaia044@gmail.com` | `Permission_Parser` |
| 5 | Person 5 (Mira) | `miraatef294` | `miraatef294@gmail.com` | `Basic_Detection` |
| 6 | Person 6 (Mai) | `Maimohamed2` | `mym559119@gmail.com` | `Advanced_Detection` |
| 7 | Person 7 (مريم) | `Maryamawadallah` | `140091330+Maryamawadallah@users.noreply.github.com` | `Risk_Assessment` |
| 8 | Person 8 | `s07409184-ops` | `s07409184@gmail.com` | `Report_Generator` |
| 9–10 | Persons 9–10 | `noranino2307092` | `noranino2307092@gmail.com` | `GUI_Dashboard` |
| — | الليدر (مريم) | `Maryamawadallah` | `140091330+Maryamawadallah@users.noreply.github.com` | `main` (integration) |

## الجدول: مين يعمل commit إيه

| الترتيب | الملفات | رسالة الـ commit | التيست |
|---|---|---|---|
| 0 | `README.md` `LICENSE` `.gitignore` `.gitattributes` | `docs: project README, license and repository layout` | — |
| 1 | `01-02_scanner/src/scanner.c` `01-02_scanner/tests/run_scanner_test.sh` `01-02_scanner/README.md` | `feat(scanner): directory traversal and recursive scanning (Person 1)` | `make test` |
| 2 | `01-02_scanner/src/file_system.c` `file_system.h` `classify_paths.c` `tests/test_file_system.c` | `feat(scanner): file system handling, symlinks and access errors (Person 2)` | `make test` |
| 3 | `03-04_metadata_permissions/src/metadata.c` `metadata.h` `tests/test_metadata.c` `README.md` | `feat(metadata): file metadata from stat (Person 3)` | `make test` |
| 4 | `03-04_metadata_permissions/src/permission_analyzer.c` `permission_analyzer.h` `tests/test_permission_analyzer.c` `tests/test_special_permissions.c` | `feat(permissions): permission analysis incl. SUID/SGID/sticky (Person 4)` | `make test` |
| 5 | `05-06_detection/src/detection.h` `src/detect_basic.c` `tests/test_basic.c` `README.md` | `feat(detection): basic rules B001-B005 (Person 5)` | `make test-basic` |
| 6 | `05-06_detection/src/detect_advanced.c` `src/detection.c` `tests/test_detection.c` | `feat(detection): advanced rules A001-A008 and detection engine (Person 6)` | `make test-detection` |
| 7 | `07-08_risk_report/src/risk.c` `risk.h` `audit.c` `audit.h` `audit_cli.c` `tests/test_risk.c` `tests/test_audit.sh` `RISK_ASSESSMENT.md` `README.md` | `feat(risk): risk scoring 0-100 and integrated audit CLI (Person 7)` | `make test-risk` |
| 8 | `07-08_risk_report/src/report.c` `report.h` `tests/test_report.c` | `feat(report): CSV and text report generator (Person 8)` | `make test-report` |
| 9 | `09-10_gui/app.py` `09-10_gui/README.md` `run.sh` | `feat(gui): main dashboard, directory picker and scan progress (Person 9)` | `make test-gui` |
| 10 | `09-10_gui/backend.py` `tests/test_backend.py` | `feat(gui): results data, findings, risk levels and export (Person 10)` | `make test-gui` |
| — | `Makefile` `docs/ARCHITECTURE.md` `README_RUN.md` `TESTS.md` `README.md` `docs/` | `build: integrate all modules, one-command tests and documentation` | `make test-all` |

## بعد ما الكل يخلص

الليدر يعمل clone نضيف في مكان جديد ويشغّل:

```sh
make test-all     # لازم يخلص بـ ALL PROJECT TESTS PASSED (Persons 1-10)
./run.sh          # الـ GUI تفتح وتعمل scan
```

لو الاتنين اشتغلوا، الريبو جاهز للتسليم. وكل واحد في التيم يبقى فاهم التيست
بتاعه (مشروح في `TESTS.md`) عشان لو اتسأل عنه.

## رسالة جاهزة تتبعت للتيم

> يا جماعة، الدكتور عايز البروجكت على GitHub بـ commit history، وكل واحد
> يعمل commit بشغله هو من حسابه. أنا جهزت البروجكت كامل ومتربط ومتست
> (كله بيعدّي)، وعملت خطة commits بالترتيب من Person 1 لـ Person 10 في
> ملف TEAM_COMMITS.md — كل واحد فيه ملفاته بالظبط ورسالة الـ commit والتيست
> بتاعه. هنمشي بالترتيب، كل واحد يعمل pull، ينسخ ملفاته بس من الزيب،
> يكومت ويدفع، واللي بعده يكمّل. ممنوع git add . وممنوع نكومت build أو exe.
> وكل واحد يبقى فاهم التيست بتاعه عشان ممكن نتسأل فيه.
