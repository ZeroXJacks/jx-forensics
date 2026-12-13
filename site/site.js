/* JX Forensics — product site
   One string table for both languages. Every visible string lives here; the HTML
   only carries structure and data-t keys, so switching language never touches
   layout, and a wording change is a one-line edit.

   Two link switches sit at the top, both deliberately explicit:
     REPO_URL  — the public repository. Feeds the free-download button and the
                 "source" row in the licence block.
     REPO_LIVE — the switch for where the free-download button points. True
                 means the public repository; false means the Windows build
                 below, with the note saying which one you got.
     WIN_*     — the Windows packages on Google Drive: the trimmed single-file
                 build, the three parts of the split build, and the CLI.
     FREE_ZIP_URL — the site's own archive, kept only as a last fallback. */

var REPO_URL = "https://github.com/ZeroXJacks/jx-forensics";
var REPO_LIVE = false;
var WIN_TRIMMED_URL = "https://github.com/ZeroXJacks/jx-forensics/releases/download/v0.9.3/jx-forensics-windows-trimmed.zip";
var WIN_SPLIT_URLS = [
  "https://github.com/ZeroXJacks/jx-forensics/releases/download/v0.9.3/jx-forensics-windows.zip"
];
var WIN_CLI_URL = "https://github.com/ZeroXJacks/jx-forensics/releases/download/v0.9.3/jx-forensics-cli-windows.zip";
var LINUX_URL = "https://github.com/ZeroXJacks/jx-forensics/releases/download/v0.9.3/jx-forensics-linux-x64.tar.gz";
var LINUX_CLI_URL = "https://github.com/ZeroXJacks/jx-forensics/releases/download/v0.9.3/jx-forensics-cli-linux-x64.tar.gz";
var FREE_ZIP_URL = ""; /* the site is hosted, so the archive fallback is gone */

var STR = {
  ar: {
    "meta.title": "JX Forensics — استرداد الملفات المحذوفة من صور الأقراص",
    "meta.desc": "أداة سطح مكتب تستعيد الملفات المحذوفة من صورة قرص، وتقول قبل الاستخراج إن كانت بيانات الملف قد كُتب عليها.",
    "a11y.skip": "تجاوز إلى المحتوى",
    "lang.group": "لغة الموقع",
    "nav.verdict": "الحكم", "nav.limits": "ما لا يفعله", "nav.screens": "الشاشات",
    "nav.download": "التحميل", "nav.dev": "المطوّر",
    "nav.editions": "الإصدارات", "nav.cta": "تحميل",

    "hero.kicker": "استرداد من صور الأقراص",
    "hero.h1": "يستعيد الملفات المحذوفة من صورة قرص، ويقول قبل الاستخراج إن كانت بيانات الملف قد كُتب عليها.",
    "hero.p": "تُفتح الصورة للقراءة فقط، ويحمل كل سجل موضعه في الصورة، ويُعلن ما فُقد قبل أن يُطلب منك الاختيار.",
    "hero.formats": "يقرأ صور NTFS و FAT32 و exFAT.",
    "hero.cta.free": "تحميل الإصدار المجاني",
    "hero.cta.free.win": "تحميل الإصدار المجاني (Windows)",
    "hero.cta.paid": "الإصدار المدفوع",
    "hero.note": "بلا حساب وبلا مفتاح. العربية والإنجليزية في كل شاشة، وثلاثة ثيمات: فاتح، داكن، تباين عالٍ.",
    "hero.cap": "شاشة النتائج من التطبيق. البيانات داخل الصور توضيحية (حالة\u00A02026\u20110412).",
    "nav.things": "لماذا",
    "x.fmt.t": "ثلاثة أنظمة ملفات",
    "x.fmt.d": "يقرأ صور NTFS و FAT32 و exFAT. FAT16 غير مدعوم.",
    "x.spd.t": "أربعون ألف سجل في نحو نصف ثانية",
    "x.spd.d": "الفحص يقرأ جدول الملفات مرة واحدة، ويحسب لكل سجل حكمه من خريطة القطاعات، فيصل الحكم إلى الشاشة قبل أن تبدأ التمرير.",
    "x.dec.t": "يقول ما لم يستعده",
    "x.dec.d": "كل سجل يحمل حكمه قبل أن يُطلب منك الاختيار، والنقص يُعلن في ملف الاستخراج بدلًا من أن يُعرض ملف ناقص كأنه سليم.",

    "f.ver.k": "الإصدار", "f.plat.k": "المنصات", "f.eng.k": "المحرك", "f.ui.k": "الواجهة",
    "f.ui.v": "تجارية",

    "v.label": "الحكم قبل الاختيار",
    "v.h2": "الملف المحذوف ليس سجلًا واحدًا",
    "v.p1": "بيانات الملف موزّعة على قطاعات في الصورة. إن أخذ ملف آخر بعضها فالملف ناقص، وإن أخذها كلها فهو مكتوب عليه. الحكم يُحسب من خريطة القطاعات نفسها، ويُعرض قبل الاختيار: شريط فوق القائمة، ولوحة السجل تعرض القطاعات المأخوذة ووقت الكتابة.",
    "v.band.aria": "توزيع 12,480 سجلًا: 11,204 بياناتها حرة، 1,062 قطاعاتها مجزّأة، 214 مكتوب عليها",
    "v.free.t": "بياناتها حرة", "v.free.d": "لم يلمسها ملف آخر",
    "v.part.t": "قطاعاتها مجزّأة", "v.part.d": "بعض القطاعات أُخذت",
    "v.claim.t": "مكتوب عليها", "v.claim.d": "لا شيء يُسترد",
    "v.p2": "الحالات الثلاث لا تتغير مع الثيم ولا مع اللغة: بياناتها حرة، قطاعاتها مجزّأة، مكتوب عليها.",
    "v.cap.t": "لوحة السجل",
    "v.cap": "من لوحة السجل: موضع السجل في الصورة، والقطاعات التي أُخذت، وحكم الاستخراج.",
    "v.cap.alt": "لوحة سجل من التطبيق تعرض موضع الملف في الصورة، والقطاعات المأخوذة، وحكم الاستخراج.",

    "l.label": "ما لا يفعله",
    "l.h2": "ما لا يدّعيه",
    "l.p": "الأداة تقول ما لا تعرفه، بدلًا من أن تعرض ملفًا ناقصًا كأنه سليم.",
    "l.1.t": "لا يستعيد ما كُتبت عليه بياناته",
    "l.1.d": "القطاعات التي أخذها ملف آخر لا تعود. تظهر مأخوذة في لوحة السجل، ويُعلن النقص في ملف الاستخراج.",
    "l.2.t": "لا يعمل على قرص حي",
    "l.2.d": "الإصدار الأول يفتح صور أقراص فقط. القرص الذي يعمل عليه النظام لا يُلمس، والمصدر لا يكون وجهة في أي خطوة.",
    "l.3.t": "لا يَعِد بشيء على قرص SSD مع TRIM مفعّل",
    "l.3.d": "مع TRIM قد تُمسح القطاعات في القرص قبل أن تُقرأ، فلا يبقى ما يُسترد. لا ادّعاء بغير ذلك.",
    "l.4.t": "على FAT32 المدى افتراض، وعلى exFAT السجل يقول إن كان متتاليًا",
    "l.4.d": "FAT يمسح سلسلة العناقيد عند الحذف، فيُقرأ الملف متتاليًا من أول عنقود. ملف كان متقطعًا قبل الحذف قد يرجع ناقصًا، وكل سجل يقول ذلك في ملاحظاته. في exFAT يحتفظ السجل بما إذا كان الملف متتاليًا: إن كان كذلك فالمدى من السجل، وإن كان متقطعًا فالمدى افتراض مذكور في السجل. FAT16 غير مدعوم.",

    "s.label": "الشاشات",
    "s.h2": "ثلاث شاشات، من المصدر إلى الاستخراج",
    "s.1.t": "المصدر", "s.1.tag": "SOURCE",
    "s.1.d": "الصورة تُفتح للقراءة فقط وتبقى كما هي، وتُعرض بياناتها الوصفية قبل أي خطوة.",
    "s.1.alt": "شاشة المصدر: فتح صورة قرص للقراءة فقط مع بياناتها الوصفية.",
    "s.2.t": "النتائج", "s.2.tag": "RESULTS",
    "s.2.d": "لكل سجل حكمه وموضعه في الصورة، والحكم يُقال قبل أن يُطلب منك الاختيار.",
    "s.2.alt": "شاشة النتائج: قائمة السجلات مع شريط الحكم ولوحة السجل.",
    "s.3.t": "الاستخراج", "s.3.tag": "EXTRACTION",
    "s.3.d": "ما خرج وما نقص، مسجّلًا في ملف manifest.",
    "s.3.alt": "شاشة الاستخراج: سجل بالملفات المستخرجة والناقصة.",
    "s.note": "الصور من الواجهة نفسها بالعربية، ولكل شاشة نسخة إنجليزية. البيانات داخلها مثال توضيحي (قضية 2026-0412) وليست قضية حقيقية.",

    "d.label": "التحميل",
    "d.h2": "الإصدار المجاني",
    "d.p": "المحرك نفسه في الإصدارين، مفتوح بترخيص Apache-2.0، بلا حساب وبلا مفتاح.",
    "d.btn": "تحميل الإصدار المجاني",
    "d.btn.win": "تحميل الإصدار المجاني (Windows)",
    "d.note.repo": "من مستودع GitHub، بلا حساب. المصدر يحتاج أدوات بناء لتشغيله.",
    "d.note.build": "الزرار ينزّل ملف ZIP على طول: بناء ويندوز المدمج، حوالي 16 ميجا، فيه التطبيق وسطر الأوامر مع بعض. غير موقّع، فـ Windows هيعرض تحذير SmartScreen عند أول تشغيل.",
    "d.btn.linux": "تحميل الإصدار المجاني (Linux)",
    "d.note.plat": "كل زرار بينزّل ملف على طول من غير صفحة في النص: ويندوز ZIP حوالي 16 ميجا، ولينكس tar.gz حوالي 40 ميجا (فيه التطبيق وسطر الأوامر). البناءات غير موقّعة.",
    "d.alt.linux.k": "لينكس x86-64، tar.gz",
    "d.alt.linuxcli.k": "سطر الأوامر للينكس",
    "d.note.disabled": "لا يوجد ملف للتنزيل بعد. الزر معطّل حتى يُنشر أول بناء.",
    "d.win": "تحميل ويندوز",
    "d.linux": "تحميل لينكس",
    "d.trim": "أو النسخة المدمجة، ملف واحد، جرّبها أولاً:",
    "d.cli": "سطر الأوامر، للمهام المكتوبة:",
    "d.cli.win": "ويندوز",
    "d.cli.linux": "لينكس",
    "d.need.pre": "نسختا ويندوز مستقلتان: لا تحتاجان إلى تثبيت ",
    "d.need.post": "، وغير موقّعتين، فيعرض Windows تحذير SmartScreen عند أول تشغيل.",
    "d.win.h": "أو بناء جاهز لويندوز",
    "d.alt.lead": "أو نزّل بناءً جاهزًا لويندوز بدل استنساخ المستودع:",
    "d.alt.win.k": "النسخة المدمجة، ملف واحد",
    "d.alt.split.k": "الحزمة الكاملة، ملف واحد حوالي 40 ميجا",
    "d.alt.cli.k": "سطر الأوامر",
    "d.alt.foot": "الاتنين فيهم نفس الملفات الخمسة؛ المدمج أصغر لأنه مضغوط أكثر.",
    "d.alt.unsigned": "البناءات غير موقّعة، وسيعرض Windows تحذير SmartScreen عند أول تشغيل.",

    "e.label": "الإصدارات",
    "e.h2": "إصداران، محرك واحد",
    "e.cmp.feat": "الميزة",
    "e.cmp.cap": "ما يشمله كل إصدار: ✓ متاح، — غير متاح، «قيد البناء» لم يُنجز بعد.",
    "e.free.t": "المجاني", "e.free.price": "بلا مقابل",
    "e.free.li1": "فحص MFT",
    "e.free.li2": "استرداد ملف واحد",
    "e.free.li3": "سطر الأوامر (CLI)",
    "e.free.li4": "العربية والإنجليزية في كل شاشة",
    "e.free.li5": "ثلاثة ثيمات: فاتح، داكن، تباين عالٍ",
    "e.btn.free": "تحميل",
    "e.paid.t": "المدفوع", "e.paid.ph": "السعر لم يُحدَّد",
    "e.paid.li1": "إعادة بناء المسارات من سجل التغييرات (journal)",
    "e.paid.li2": "استرداد من Volume Shadow Copy",
    "e.paid.li3": "النحت بالتوقيع",
    "e.paid.li4": "الاسترداد بالدفعات",
    "e.paid.li5": "تقرير سجل التدقيق",
    "e.tag.build": "قيد البناء",
    "e.paid.note": "أربع من هذه الخمس قيد البناء الآن؛ تقرير سجل التدقيق جاهز.",
    "e.btn.paid": "شراء",
    "e.note.paid": "الزر معطّل: لا سعر معلن ولا صفحة شراء بعد.",

    "li.label": "الرخصة والمنصات",
    "li.h2": "ما يعمل عليه، وبأي رخصة",
    "li.r1.k": "الإصدار", "li.r2.k": "تاريخ البناء",
    "li.r3.k": "الرخصة", "li.r3.v": "المحرك Apache-2.0 · الواجهة الكاملة تجارية",
    "li.r4.k": "المنصات", "li.r5.k": "اللغة", "li.r5.v": "العربية · English",
    "li.terms": "الشروط والأحكام",
    "li.r6.k": "المصدر",
    "li.src.off": "المستودع لم يُفتح للعامة بعد.",

    "dev.label": "المطوّر",
    "dev.name": "إبراهيم زين", "dev.role": "المطوّر",
    "dev.fb": "فيسبوك", "dev.gh": "GitHub",
    "dev.note": "مقابس، لا روابط.",
    "foot.copy": "© 2026 إبراهيم زين",
    "foot.lic": "المحرك Apache-2.0 · الواجهة الكاملة تجارية"
  },

  en: {
    "meta.title": "JX Forensics — recovering deleted files from disk images",
    "meta.desc": "A desktop tool that recovers deleted files from a disk image, and says before extraction whether the file's data has already been overwritten.",
    "a11y.skip": "Skip to content",
    "lang.group": "Site language",
    "nav.verdict": "Verdict", "nav.limits": "Limits", "nav.screens": "Screens",
    "nav.download": "Download", "nav.dev": "Developer",
    "nav.editions": "Editions", "nav.cta": "Download",

    "hero.kicker": "Recovery from disk images",
    "hero.h1": "It recovers deleted files from a disk image, and says before extraction whether that file's data has already been overwritten.",
    "hero.p": "The image opens read-only. Every record carries its own position in the image, and what was lost is declared before you are asked to choose.",
    "hero.formats": "It reads NTFS, FAT32 and exFAT disk images.",
    "hero.cta.free": "Download the free edition",
    "hero.cta.free.win": "Download the free edition for Windows",
    "hero.cta.paid": "Paid edition",
    "hero.note": "No account, no key. Arabic and English on every screen, with three themes: light, dark, high contrast.",
    "hero.cap": "The results screen from the application. The data in the images is illustrative (case 2026-0412).",
    "nav.things": "Why",
    "x.fmt.t": "Three file systems",
    "x.fmt.d": "Reads NTFS, FAT32 and exFAT disk images. FAT16 is not supported.",
    "x.spd.t": "40,000 records in about half a second",
    "x.spd.d": "The scan reads the file table once and works out each record's verdict from the cluster map, so the verdict is on screen before you start scrolling.",
    "x.dec.t": "It says what it could not recover",
    "x.dec.d": "Every record carries its verdict before you are asked to choose, and the shortfall is declared in the extraction manifest instead of a partial file passed off as whole.",

    "f.ver.k": "Version", "f.plat.k": "Platforms", "f.eng.k": "Engine", "f.ui.k": "Interface",
    "f.ui.v": "Commercial",

    "v.label": "The verdict comes first",
    "v.h2": "A deleted file is not one record",
    "v.p1": "A file's data is spread across sectors in the image. If another file has taken some of them the file is incomplete; if it has taken all of them the file is overwritten. The verdict is computed from the sector map itself and shown before you choose: a band above the list, and a record panel with the sectors that were taken and when they were written.",
    "v.band.aria": "Distribution of 12,480 records: 11,204 with data still free, 1,062 with sectors partly taken, 214 written over",
    "v.free.t": "Data still free", "v.free.d": "No other file touched it",
    "v.part.t": "Sectors partly taken", "v.part.d": "Some sectors were taken",
    "v.claim.t": "Written over", "v.claim.d": "Nothing to recover",
    "v.p2": "The three states do not change with the theme or the language: data still free, sectors partly taken, written over.",
    "v.cap.t": "Record panel",
    "v.cap": "From the record panel: the record's position in the image, the sectors that were taken, and the extraction verdict.",
    "v.cap.alt": "A record panel from the application showing the file's position in the image, the sectors taken, and the extraction verdict.",

    "l.label": "What it does not do",
    "l.h2": "What it does not claim",
    "l.p": "It says what it does not know, instead of presenting an incomplete file as whole.",
    "l.1.t": "It does not recover data that has been overwritten",
    "l.1.d": "Sectors taken by another file do not come back. They are marked as taken in the record panel, and the shortfall is declared in the extraction manifest.",
    "l.2.t": "It does not work on a live disk",
    "l.2.d": "The first release opens disk images only. The disk the system runs from is never touched, and the source is never a destination at any step.",
    "l.3.t": "It promises nothing on an SSD with TRIM enabled",
    "l.3.d": "With TRIM on, the drive may erase those sectors before they are ever read, and nothing is left to recover. No claim beyond that.",
    "l.4.t": "On FAT32 the extent is an assumption; on exFAT the record says whether it is contiguous",
    "l.4.d": "FAT clears the cluster chain on delete, so a deleted file is read as contiguous from its first cluster. A file that was fragmented before deletion can come back short, and every record says so in its notes. On exFAT the stream extension records whether the file was one contiguous extent: when it was, the extent comes from the record; when it was fragmented, the extent is an assumption, and that record says so. FAT16 is not supported.",

    "s.label": "Screens",
    "s.h2": "Three screens, from source to extraction",
    "s.1.t": "Source", "s.1.tag": "SOURCE",
    "s.1.d": "The image opens read-only and stays as it is, with its metadata shown before any other step.",
    "s.1.alt": "Source screen: a disk image opened read-only with its metadata.",
    "s.2.t": "Results", "s.2.tag": "RESULTS",
    "s.2.d": "Every record carries its verdict and its position in the image, and the verdict is stated before you are asked to choose.",
    "s.2.alt": "Results screen: the record list with the verdict band and the record panel.",
    "s.3.t": "Extraction", "s.3.tag": "EXTRACTION",
    "s.3.d": "What came out and what is missing, written into a manifest.",
    "s.3.alt": "Extraction screen: a log of extracted and incomplete files.",
    "s.note": "The screens are the interface itself, shown in Arabic; every screen also ships in English. The data in them is illustrative (case 2026-0412), not a real case.",

    "d.label": "Download",
    "d.h2": "The free edition",
    "d.p": "The same engine in both editions, open under Apache-2.0, with no account and no key.",
    "d.btn": "Download the free edition",
    "d.btn.win": "Download the free edition for Windows",
    "d.note.repo": "From the GitHub repository, no account needed. The source needs a build toolchain to run.",
    "d.note.build": "The button downloads a ZIP directly: the trimmed Windows build, about 16 MB, with the app and the command-line tool in it. It is unsigned, so Windows shows a SmartScreen warning on first run.",
    "d.btn.linux": "Download the free edition (Linux)",
    "d.note.plat": "Each button hands you a file directly, no page in between: a Windows ZIP of about 16 MB, or a Linux tar.gz of about 40 MB with the app and the command-line tool. The builds are unsigned.",
    "d.alt.linux.k": "Linux x86-64, tar.gz",
    "d.alt.linuxcli.k": "Linux command line",
    "d.note.disabled": "There is no file to download yet. The button stays disabled until a first build is published.",
    "d.win": "Download for Windows",
    "d.linux": "Download for Linux",
    "d.trim": "Or the single-file build, try this one first:",
    "d.cli": "Command line, for scripted work:",
    "d.cli.win": "Windows",
    "d.cli.linux": "Linux",
    "d.need.pre": "Both Windows builds are self-contained: no ",
    "d.need.post": " install needed. They are unsigned, so Windows shows a SmartScreen warning on first run.",
    "d.win.h": "Or a ready Windows build",
    "d.alt.lead": "Or download a ready Windows build instead of a checkout:",
    "d.alt.win.k": "Single-file build",
    "d.alt.split.k": "Full package, one file, about 40 MB",
    "d.alt.cli.k": "Command line",
    "d.alt.foot": "Both hold the same five files; the trimmed one is smaller.",
    "d.alt.unsigned": "The builds are unsigned, so Windows shows a SmartScreen warning on first run.",

    "e.label": "Editions",
    "e.h2": "Two editions, one engine",
    "e.cmp.feat": "Feature",
    "e.cmp.cap": "What each edition includes: ✓ included, — not included, \"in build\" means not finished yet.",
    "e.free.t": "Free", "e.free.price": "No charge",
    "e.free.li1": "MFT scan",
    "e.free.li2": "Single-file recovery",
    "e.free.li3": "The command line (CLI)",
    "e.free.li4": "Arabic and English on every screen",
    "e.free.li5": "Three themes: light, dark, high contrast",
    "e.btn.free": "Download",
    "e.paid.t": "Paid", "e.paid.ph": "Price not set",
    "e.paid.li1": "Path reconstruction from the change journal",
    "e.paid.li2": "Volume Shadow Copy recovery",
    "e.paid.li3": "Signature carving",
    "e.paid.li4": "Batch recovery",
    "e.paid.li5": "Audit-log report",
    "e.tag.build": "In build",
    "e.paid.note": "Four of these five are still being built; the audit-log report is ready.",
    "e.btn.paid": "Buy",
    "e.note.paid": "The button is disabled: no announced price and no purchase page yet.",

    "li.label": "Licence and platforms",
    "li.h2": "What it runs on, and under which licence",
    "li.r1.k": "Version", "li.r2.k": "Build date",
    "li.r3.k": "Licence", "li.r3.v": "Engine Apache-2.0 · full interface commercial",
    "li.r4.k": "Platforms", "li.r5.k": "Language", "li.r5.v": "English · العربية",
    "li.terms": "Terms and Conditions",
    "li.r6.k": "Source",
    "li.src.off": "The repository is not public yet.",

    "dev.label": "Developer",
    "dev.name": "Ibrahim Zein", "dev.role": "Developer",
    "dev.fb": "Facebook", "dev.gh": "GitHub",
    "dev.note": "Handles, not links.",
    "foot.copy": "© 2026 Ibrahim Zein",
    "foot.lic": "Engine Apache-2.0 · full interface commercial"
  }
};

var STORE_KEY = "jx.lang";
var lang = "ar";

function t(key) {
  return (STR[lang] && STR[lang][key]) || STR.ar[key] || key;
}

/* the free-download label and note depend on what actually exists to download */
function freeHref() {
  if (REPO_LIVE) return REPO_URL;
  return WIN_TRIMMED_URL || FREE_ZIP_URL || "";
}

function paint() {
  document.documentElement.lang = lang;
  document.documentElement.dir = (lang === "en") ? "ltr" : "rtl";

  /* swap the two keys whose wording depends on the download state */
  [["hero.cta.free", "hero.cta.free.win"], ["d.btn", "d.btn.win"]].forEach(function (pair) {
    document.querySelectorAll('[data-t="' + pair[0] + '"],[data-t="' + pair[1] + '"]').forEach(function (el) {
      el.dataset.t = REPO_LIVE ? pair[0] : pair[1];
    });
  });
  var noteKey = REPO_LIVE ? "d.note.repo" : (freeHref() ? "d.note.plat" : "d.note.disabled");
  document.querySelectorAll("[data-note-free]").forEach(function (el) { el.dataset.t = noteKey; });

  document.querySelectorAll("[data-t]").forEach(function (el) {
    el.textContent = t(el.dataset.t);
  });
  document.querySelectorAll("[data-t-aria]").forEach(function (el) {
    el.setAttribute("aria-label", t(el.dataset.tAria));
  });
  document.querySelectorAll("[data-t-alt]").forEach(function (el) {
    el.setAttribute("alt", t(el.dataset.tAlt));
  });
  document.querySelectorAll("[data-t-content]").forEach(function (el) {
    el.setAttribute("content", t(el.dataset.tContent));
  });

  document.querySelectorAll(".lang button").forEach(function (b) {
    b.setAttribute("aria-pressed", b.dataset.lang === lang ? "true" : "false");
  });

  paintLinks();
}

function paintLinks() {
  var href = freeHref();
  document.querySelectorAll(".js-free").forEach(function (a) {
    if (href) {
      a.setAttribute("href", href);
      a.setAttribute("target", "_blank");
      a.setAttribute("rel", "noopener noreferrer");
      a.removeAttribute("aria-disabled");
      a.removeAttribute("tabindex");
    } else {
      a.removeAttribute("href");
      a.removeAttribute("target");
      a.removeAttribute("rel");
      a.setAttribute("aria-disabled", "true");
      a.setAttribute("tabindex", "-1");
    }
  });

  document.querySelectorAll(".js-free-linux").forEach(function (a) {
    if (LINUX_URL) {
      a.setAttribute("href", LINUX_URL);
      a.setAttribute("target", "_blank");
      a.setAttribute("rel", "noopener noreferrer");
      a.removeAttribute("aria-disabled");
    } else {
      a.removeAttribute("href");
      a.setAttribute("aria-disabled", "true");
    }
  });

  var linux = document.getElementById("linux-link");
  if (linux) {
    if (LINUX_URL) {
      linux.setAttribute("href", LINUX_URL);
      linux.setAttribute("target", "_blank");
      linux.setAttribute("rel", "noopener noreferrer");
    } else {
      linux.removeAttribute("href");
    }
  }

  var linuxCli = document.getElementById("linux-cli-link");
  if (linuxCli) {
    if (LINUX_CLI_URL) {
      linuxCli.setAttribute("href", LINUX_CLI_URL);
      linuxCli.setAttribute("target", "_blank");
      linuxCli.setAttribute("rel", "noopener noreferrer");
    } else {
      linuxCli.removeAttribute("href");
    }
  }

  var trim = document.getElementById("trim-link");
  if (trim) {
    if (WIN_TRIMMED_URL) {
      trim.setAttribute("href", WIN_TRIMMED_URL);
      trim.setAttribute("target", "_blank");
      trim.setAttribute("rel", "noopener noreferrer");
    } else {
      trim.removeAttribute("href");
    }
  }

  var cli = document.getElementById("cli-link");
  if (cli) {
    if (WIN_CLI_URL) {
      cli.setAttribute("href", WIN_CLI_URL);
      cli.setAttribute("target", "_blank");
      cli.setAttribute("rel", "noopener noreferrer");
    } else {
      cli.removeAttribute("href");
    }
  }

  ["split-0", "split-1", "split-2"].forEach(function (id, i) {
    var a = document.getElementById(id);
    if (!a) return;
    if (WIN_SPLIT_URLS[i]) {
      a.setAttribute("href", WIN_SPLIT_URLS[i]);
      a.setAttribute("target", "_blank");
      a.setAttribute("rel", "noopener noreferrer");
    } else {
      a.removeAttribute("href");
    }
  });

  var src = document.getElementById("src-val");
  if (!src) return;
  src.textContent = "";
  var link = document.createElement("span");
  link.className = "mono";
  link.textContent = REPO_URL;
  if (REPO_LIVE) {
    var a = document.createElement("a");
    a.href = REPO_URL;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    a.className = "mono";
    a.textContent = REPO_URL;
    src.appendChild(a);
  } else {
    src.appendChild(link);
    var off = document.createElement("span");
    off.className = "small";
    off.style.marginInlineStart = "10px";
    off.textContent = t("li.src.off");
    src.appendChild(off);
  }
}

function setLang(next, remember) {
  lang = (next === "en") ? "en" : "ar";
  paint();
  if (remember) {
    try { localStorage.setItem(STORE_KEY, lang); } catch (e) { /* file:// or private mode */ }
    try {
      var u = new URL(location.href);
      u.searchParams.set("lang", lang);
      history.replaceState(null, "", u.toString());
    } catch (e) { /* history is not always writable from disk */ }
  }
}

(function () {
  var q = new URLSearchParams(location.search).get("lang");
  var stored = null;
  try { stored = localStorage.getItem(STORE_KEY); } catch (e) {}
  setLang(q || stored || "ar", false);

  document.querySelectorAll(".lang button").forEach(function (b) {
    b.addEventListener("click", function () { setLang(b.dataset.lang, true); });
  });

  document.querySelectorAll(".js-free").forEach(function (a) {
    a.addEventListener("click", function (e) {
      if (!freeHref()) e.preventDefault();
    });
  });
})();
