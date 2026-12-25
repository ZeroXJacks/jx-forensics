/* JX Forensics — product site
   One string table for both languages. Every visible string lives here; the HTML
   only carries structure and data-t keys, so switching language never touches
   layout, and a wording change is a one-line edit.

   The download targets sit at the top, all explicit:
     REPO_URL  — the public repository, shown as the source row.
     REPO_LIVE — true points the free-download button at the repository.
     WIN_SPLIT_URLS / WIN_CLI_URL / LINUX_URL / LINUX_CLI_URL — the latest release
                 release assets; the page's buttons carry these directly.
     FREE_ZIP_URL — the site's own archive, kept only as a last fallback. */

var REPO_URL = "https://github.com/ZeroXJacks/jx-forensics";
var REPO_LIVE = false;
var WIN_SPLIT_URLS = [
  "https://github.com/ZeroXJacks/jx-forensics/releases/latest/download/jx-forensics-windows.zip"
];
var WIN_CLI_URL = "https://github.com/ZeroXJacks/jx-forensics/releases/latest/download/jx-forensics-cli-windows.zip";
var LINUX_URL = "https://github.com/ZeroXJacks/jx-forensics/releases/latest/download/jx-forensics-linux-x64.tar.gz";
var LINUX_CLI_URL = "https://github.com/ZeroXJacks/jx-forensics/releases/latest/download/jx-forensics-cli-linux-x64.tar.gz";
var FREE_ZIP_URL = ""; /* the site is hosted, so the archive fallback is gone */

/* The paid edition's purchase link. THIS IS THE SWITCH.
   Paste the live Gumroad product URL here and the paid section shows the price
   and a buy button; leave it empty and the page keeps saying the edition is not
   on sale. Nothing else has to change. */
var BUY_URL = "";
var BUY_PRICE = "$12";   /* personal */
var BUY_COMMERCIAL = "$49";
var BUY_LAUNCH = "$7";   /* first 20 buyers */
var BUY_CODE = "FIRST20";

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
    "hero.formats": "يقرأ صور NTFS وFAT12 وFAT16 وFAT32 وexFAT.",
    "hero.cta.free": "تحميل الإصدار المجاني",
    "hero.cta.free.win": "تحميل الإصدار المجاني (Windows)",
    "hero.cta.paid": "الإصدار المدفوع",
    "hero.note": "النسخة المجانية تعمل بلا حساب وبلا مفتاح؛ المدفوعة وحدها تُفتح بملف ترخيص. العربية والإنجليزية في كل شاشة، وثلاثة ثيمات: فاتح، داكن، تباين عالٍ.",
    "hero.cap": "شاشة النتائج من التطبيق. البيانات داخل الصور توضيحية (حالة\u00A02026\u20110412).",
    "nav.things": "لماذا",
    "x.fmt.t": "أنظمة الملفات المدعومة",
    "x.fmt.d": "يقرأ صور NTFS وFAT12 وFAT16 وFAT32 وexFAT.",
    "x.spd.t": "فحص سجلات الملفات",
    "x.spd.d": "الفحص يقرأ جدول الملفات مرة واحدة، ويحسب لكل سجل حكمه من خريطة العناقيد، فيصل الحكم إلى الشاشة قبل أن تبدأ التمرير.",
    "x.dec.t": "يقول ما لم يستعده",
    "x.dec.d": "كل سجل يحمل حكمه قبل أن يُطلب منك الاختيار، والنقص يُعلن في ملف الاستخراج بدلًا من أن يُعرض ملف ناقص كأنه سليم.",

    "f.ver.k": "الإصدار", "f.plat.k": "المنصات", "f.eng.k": "المحرك", "f.ui.k": "الواجهة",
    "f.ui.v": "Apache-2.0",

    "v.label": "الحكم قبل الاختيار",
    "v.h2": "الملف المحذوف ليس سجلًا واحدًا",
    "v.p1": "بيانات الملف موزّعة على قطاعات في الصورة. إن أخذ ملف آخر بعضها فالملف ناقص، وإن أخذها كلها فهو مكتوب عليه. الحكم يُحسب من خريطة العناقيد نفسها، ويُعرض قبل الاختيار: شريط فوق القائمة، ولوحة السجل تعرض القطاعات المأخوذة ووقت الكتابة.",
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
    "l.2.d": "يفتح صور أقراص فقط. القرص الذي يعمل عليه النظام لا يُلمس، والمصدر لا يكون وجهة في أي خطوة.",
    "l.3.t": "لا يَعِد بشيء على قرص SSD مع TRIM مفعّل",
    "l.3.d": "مع TRIM قد تُمسح القطاعات في القرص قبل أن تُقرأ، فلا يبقى ما يُسترد. لا ادّعاء بغير ذلك.",
    "l.4.t": "على FAT قد تضيع سلسلة العناقيد، وعلى exFAT قد تبقى",
    "l.4.d": "على FAT12 وFAT16 وFAT32 تُقرأ العناقيد بالتتابع عند فقد السلسلة. على exFAT يتبع الفحص سلسلة المجلد المجزأ إذا بقيت؛ وإذا ضاعت يعرض ما أمكن قراءته دون تخمين.",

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

    /* سير العمل، خمس خطوات: تُقرأ قبل التحميل، وليست شاشات */
    "f.1": "اختيار الدليل",
    "f.2": "الفحص",
    "f.3": "المراجعة",
    "f.4": "الاستخراج",
    "f.5": "التحقّق",

    /* التحقّق من التنزيل */
    "v.h3": "التحقّق من التنزيل",
    "v.p": "بعد التنزيل، احسب بصمة SHA-256 للملف وقارنها بالبصمة التي نشرها المشرف. إن اختلفتا فالملف لم يصل كما أُرسل، ولا تفتحه.",
    "v.win.os": "ويندوز",
    "v.linux.os": "لينكس",
    "v.note": "صفحة الإصدار لا تنشر بصمة بعد؛ ما يلي هو الطريقة التي تتحقّق بها حين تكون البصمة بين يديك.",

    /* التوثيق */
    "doc.h3": "التوثيق",
    "doc.arch": "كيف يعمل المحرّك",
    "doc.jsonl": "عقد مخرجات JSONL",
    "doc.build": "البناء من المصدر",
    "doc.notes": "ملاحظات الإصدار",

    "d.label": "التحميل",
    "d.h2": "الإصدار المجاني",
    "d.p": "المحرك نفسه في الإصدارين، مفتوح بترخيص Apache-2.0. النسخة المجانية تعمل بلا حساب وبلا مفتاح؛ المدفوعة وحدها تُفتح بملف ترخيص.",
    "d.btn": "تحميل الإصدار المجاني",
    "d.btn.win": "تحميل الإصدار المجاني (Windows)",
    "d.note.repo": "من مستودع GitHub، بلا حساب. المصدر يحتاج أدوات بناء لتشغيله.",
    "d.btn.linux": "تحميل الإصدار المجاني (Linux)",
    "d.alt.linux.k": "لينكس x86-64، tar.gz",
    "d.alt.linuxcli.k": "سطر الأوامر للينكس",
    "d.win": "تحميل ويندوز",
    "d.linux": "تحميل لينكس",
    "d.cli": "سطر الأوامر، للمهام المكتوبة:",
    "d.cli.win": "ويندوز",
    "d.cli.linux": "لينكس",
    "d.need.pre": "نسختا ويندوز مستقلتان: لا تحتاجان إلى تثبيت ",
    "d.need.post": "، وغير موقّعتين، فيعرض Windows تحذير SmartScreen عند أول تشغيل.",
    "d.win.h": "أو بناء جاهز لويندوز",
    "d.alt.lead": "أو نزّل بناءً جاهزًا لويندوز بدل استنساخ المستودع:",
    "d.alt.split.k": "الحزمة الكاملة، ملف واحد حوالي 40 ميجا",
    "d.alt.cli.k": "سطر الأوامر",
    "d.alt.unsigned": "البناءات غير موقّعة، وسيعرض Windows تحذير SmartScreen عند أول تشغيل.",

    "e.label": "الإصدارات",
    "e.h2": "إصداران، محرك واحد",
    "e.lead": "الفحص والحكم والاستخراج في الإصدار المجاني. يضيف الإصدار المدفوع ثلاث قدرات على NTFS: إعادة بناء المسار من سجل التغييرات، والنحت في المساحة الحرة، وقراءة أحدث نسخة ظل (VSS). هذه الميزات ليست في التنزيلات المجانية.",

    "e.tbl.cap": "ما يشمله كل إصدار",
    "e.tbl.feat": "الميزة",
    "e.tbl.free": "المجاني",
    "e.tbl.paid": "المدفوع",
    "e.r1": "فحص جدول الملفات وخريطة العناقيد، وحكم على كل سجل لملف محذوف قبل الاستخراج، واحد من سبع حالات ثابتة",
    "e.r3": "استرداد ملف واحد، واستخراج كل ما يمكن استرداده في تشغيل واحد",
    "e.r4": "سطر JSONL لكل سجل: الحكم، وsha256 لما خرج، وملاحظات عمّا نقص",
    "e.r5": "سطر الأوامر، والواجهة بثماني لغات، وثلاثة ثيمات",
    "e.r6": "(NTFS وحده) إعادة بناء المسار وسجل الأسماء من سجل التغييرات ⁦$UsnJrnl⁩",
    "e.r7": "(NTFS وحده) النحت في المساحة الحرة، ومنه وصل الملف الذي انقسم بين مقطعين حرّين",
    "e.r8": "(NTFS وحده) قراءة أحدث نسخة ظل (VSS) من الصورة بدل الحالة الحالية للقسم",
    "e.tbl.note": "علامة ✓ تعني أن الميزة متاحة في الإصدار. القدرات المدفوعة في الجدول تعمل على NTFS فقط.",
    "e.tbl.vol": "يقرأ الإصدار المجاني NTFS وFAT12 وFAT16 وFAT32 وexFAT، بما فيها الأقسام داخل صور MBR وGPT. إذا أمكن قراءة أكثر من قسم، اختره في سطر الأوامر باستخدام --partition.",
    "e.tbl.e01": "لفتح E01 أو Ex01، اختر المقطع الأول واترك بقية المقاطع في نفس المجلد. استخدم سطر الأوامر لإدخال كلمة مرور AD. لا يدعم AFF4.",
    "e.tbl.ntfs": "يفك الاستخراج ضغط NTFS LZNT1. استخدم سطر الأوامر لتقديم مفتاح EFS مطابق أو لإعادة تشغيل $LogFile في الذاكرة. السجل لا يستعيد إلا التغييرات التي ما زالت فيه.",
    "e.tbl.conf": "الحكم يُحسب من خريطة العناقيد، ودرجة الثقة في كل سجل إرشادية تُحسب من عوامل مرئية في الصورة، وليست احتمالًا.",

    "e.j.t": "المسار من سجل التغييرات",
    "e.j.d": "سجل التغييرات ($UsnJrnl) يكتب تغييرات الملفات، وقد يبقى بعد أن يُعاد استخدام سجل الملف. المدفوع يقرأه ويبني منه المسار الأصلي وتاريخ الأسماء. وللقراءة حدود: 64 MiB (67,108,864 بايت) كحد أقصى، والبحث عن $UsnJrnl في أول 1024 سجلًا من جدول الملفات فقط، وإن دار السجل وفقد أقدم مدخلاته ذكر التقرير نطاق USN الذي بقي فيه. وسجل التغييرات ملف ميتاداتا من ملفات NTFS، فليس في صورة FAT أو exFAT ما يُقرأ هنا.",
    "e.j.w": "لماذا يهم: المسار يُبنى من سجلات جدول الملفات، فإن أُعيد استخدام سجل الأب ضاع المسار. ما يبقى في الفحص المجاني هو اسم الملف وحده.",

    "e.c.t": "النحت في المساحة الحرة",
    "e.c.d": "حين لا يبقى سجل للملف أصلًا، يبحث النحت عن الملفات بتوقيعها في المساحة الحرة. والمساحة الحرة تُقرأ كسيل واحد بترتيب القرص، فالملف الذي وقع توقيعه في مقطع حر ووقعت نهايته في مقطع آخر يُعاد وصله، ويُعلن في التقرير أنه وُصل عبر فجوة وبعدد بايتاتها. ويحتاج النحت خريطة تخصيص NTFS، فلا يعمل على صورة FAT أو exFAT.",
    "e.c.w": "لماذا يهم: الملف الذي أُعيد استخدام سجله لا يظهر في فحص جدول الملفات، وبياناته قد تكون ما زالت في المساحة الحرة. والملف الموصول لا يُعدّ سليمًا، والمساحة الحرة لا تُثبت أن عنقودًا في وسطه لم يذهب إلى ملف آخر.",

    "e.lic.h": "الترخيص",
    "e.lic.m.k": "الأجهزة", "e.lic.m.v": "الشخصي لشخص واحد على حاسبين. والتجاري لمنظمة واحدة على 10 حاسبات كحد أقصى.",
    "e.lic.ch.k": "تغيير الجهاز", "e.lic.ch.v": "تغيير واحد كل 90 يومًا، بالبريد: تُرسل رمز الجهاز، ويأتيك ملف ترخيص جديد.",
    "e.lic.u.k": "الاستخدام", "e.lic.u.v": "شخصي: لشخص واحد على أجهزته، وليس في عمل تجاري. تجاري: لمنظمة واحدة، يستخدمه العاملون فيها في عملها، بما في ذلك العمل الذي تؤديه لعملائها. القدرتان نفسهما في الاثنين، والفرق في حق الاستخدام.",
    "e.lic.t.k": "المدة", "e.lic.t.v": "لا ينتهي: يعمل على كل إصدارات 1.x. إصدار 2.0 يحتاج ترخيصًا جديدًا.",
    "e.lic.v.k": "التحقق", "e.lic.v.v": "يُفحص الملف على الجهاز نفسه، بلا حساب وبلا اتصال بالشبكة.",
    "e.lic.c.k": "التواصل", "e.lic.c.v": "zeroxjacks@gmail.com",
    "e.lic.note": "النسخة المجانية لا تحتاج ترخيصًا ولا حسابًا. النسخة المدفوعة ليست معروضة للبيع بعد. لم يُعلَن عن سعر أو صفحة شراء.",
    "e.buy.note": "12 دولارًا للشخصي، و49 دولارًا للتجاري. وأول 20 مشتريًا: 7 دولارات بكود FIRST20. والاسترجاع خلال 14 يومًا.",
    "e.buy.cta": "اشترِ النسخة المدفوعة",

    "e.shot.j.cap": "فحص سجل التغييرات يعيد بناء المسارات الكاملة لملفات لم يبقَ لها سجل في جدول الملفات.",
    "e.shot.j.alt": "JX Forensics Pro: فحص سجل التغييرات يعرض سجلات محذوفة بمساراتها الكاملة المعاد بناؤها.",
    "e.shot.c.cap": "النحت يصل ملفًا بين مقطعين حرّين ويعلّمه «stitched» لا مكتملًا.",
    "e.shot.c.alt": "JX Forensics Pro: نحت في المساحة الحرة يعرض ملفًا وُصل عبر فجوة وعُلّم stitched.",
    "e.shot.j.open": "افتح صورة فحص سجل التغييرات بالحجم الكامل.",
    "e.shot.c.open": "افتح صورة النحت بالحجم الكامل.",

    "d.win.how": "فك الضغط، ثم شغّل JX-Forensics.exe",
    "d.linux.how": "فك الضغط، ثم شغّل ./install.sh",
    "d.cli.how": "فك الضغط، ثم شغّل برنامج سطر الأوامر.",
    "d.sample": "لا توجد صورة قرص للتجربة؟ في المستودع صورة اختبار صغيرة، فك ضغطها أولًا:",
    "d.sample.dd.pre": "أو خذ صورة من قرص بنفسك:",

    "li.label": "الرخصة والمنصات",
    "li.h2": "ما يعمل عليه، وبأي رخصة",
    "li.r1.k": "الإصدار", "li.r2.k": "تاريخ البناء",
    "li.r3.k": "الرخصة", "li.r3.v": "المحرك والواجهة تحت Apache-2.0 · الميزات المدفوعة تجارية",
    "li.r4.k": "المنصات", "li.r5.k": "اللغة", "li.r5.v": "العربية · English",
    "li.terms": "الشروط والأحكام",
    "li.r6.k": "المصدر",
    "li.src.off": "المستودع لم يُفتح للعامة بعد.",

    "dev.label": "المطوّر",
    "dev.name": "إبراهيم زين", "dev.role": "المطوّر",
    "dev.fb": "فيسبوك", "dev.gh": "GitHub",
    "dev.note": "مقابس، لا روابط.",
    "foot.copy": "© 2026 إبراهيم زين",
    "foot.lic": "المحرك والواجهة تحت Apache-2.0 · الميزات المدفوعة تجارية"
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
    "hero.formats": "It reads NTFS, FAT12, FAT16, FAT32 and exFAT disk images.",
    "hero.cta.free": "Download the free edition",
    "hero.cta.free.win": "Download the free edition for Windows",
    "hero.cta.paid": "Paid edition",
    "hero.note": "The free edition runs with no account and no key; the paid edition is the only one that opens with a licence file. Arabic and English on every screen, with three themes: light, dark, high contrast.",
    "hero.cap": "The results screen from the application. The data in the images is illustrative (case 2026-0412).",
    "nav.things": "Why",
    "x.fmt.t": "Supported file systems",
    "x.fmt.d": "Reads NTFS, FAT12, FAT16, FAT32 and exFAT disk images.",
    "x.spd.t": "Scans the file records",
    "x.spd.d": "The scan reads the file table once and works out each record's verdict from the cluster map, so the verdict is on screen before you start scrolling.",
    "x.dec.t": "It says what it could not recover",
    "x.dec.d": "Every record carries its verdict before you are asked to choose, and the shortfall is declared in the extraction manifest instead of a partial file passed off as whole.",

    "f.ver.k": "Version", "f.plat.k": "Platforms", "f.eng.k": "Engine", "f.ui.k": "Interface",
    "f.ui.v": "Apache-2.0",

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
    "l.2.d": "It opens disk images only. The disk the system runs from is never touched, and the source is never a destination at any step.",
    "l.3.t": "It promises nothing on an SSD with TRIM enabled",
    "l.3.d": "With TRIM on, the drive may erase those sectors before they are ever read, and nothing is left to recover. No claim beyond that.",
    "l.4.t": "FAT can lose the cluster chain; exFAT may retain it",
    "l.4.d": "On FAT12, FAT16 and FAT32, a deleted file is read as contiguous when its chain is lost. On exFAT the scan follows a fragmented directory’s chain if it survives and reports truncation if it does not.",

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

    /* The workflow, five steps: read before downloading, not screens */
    "f.1": "Select evidence",
    "f.2": "Scan",
    "f.3": "Review",
    "f.4": "Extract",
    "f.5": "Verify",

    /* Checking a download */
    "v.h3": "Check your download",
    "v.p": "After downloading, compute the file's SHA-256 and compare it with the hash the maintainer published. If they differ, the file did not arrive as it was sent, and you should not open it.",
    "v.win.os": "Windows",
    "v.linux.os": "Linux",
    "v.note": "The release page does not publish a checksum file yet; this is how you check one when you have the hash in hand.",

    /* Documentation */
    "doc.h3": "Documentation",
    "doc.arch": "How the engine works",
    "doc.jsonl": "The JSONL output contract",
    "doc.build": "Building from source",
    "doc.notes": "Release notes",

    "d.label": "Download",
    "d.h2": "The free edition",
    "d.p": "The same engine in both editions, open under Apache-2.0. The free edition runs with no account and no key; the paid edition is the only one that opens with a licence file.",
    "d.btn": "Download the free edition",
    "d.btn.win": "Download the free edition for Windows",
    "d.note.repo": "From the GitHub repository, no account needed. The source needs a build toolchain to run.",
    "d.btn.linux": "Download the free edition (Linux)",
    "d.alt.linux.k": "Linux x86-64, tar.gz",
    "d.alt.linuxcli.k": "Linux command line",
    "d.win": "Download for Windows",
    "d.linux": "Download for Linux",
    "d.cli": "Command line, for scripted work:",
    "d.cli.win": "Windows",
    "d.cli.linux": "Linux",
    "d.need.pre": "Both Windows builds are self-contained: no ",
    "d.need.post": " install needed. They are unsigned, so Windows shows a SmartScreen warning on first run.",
    "d.win.h": "Or a ready Windows build",
    "d.alt.lead": "Or download a ready Windows build instead of a checkout:",
    "d.alt.split.k": "Full package, one file, about 40 MB",
    "d.alt.cli.k": "Command line",
    "d.alt.unsigned": "The builds are unsigned, so Windows shows a SmartScreen warning on first run.",

    "e.label": "Editions",
    "e.h2": "Two editions, one engine",
    "e.lead": "Scan, verdict and extraction are in the free edition. The paid edition adds three capabilities on NTFS: change-journal path reconstruction, free-space carving, and reading the newest shadow copy (VSS). The free downloads do not include those paid capabilities.",

    "e.tbl.cap": "What each edition includes",
    "e.tbl.feat": "Feature",
    "e.tbl.free": "Free",
    "e.tbl.paid": "Paid",
    "e.r1": "File-table scan and cluster map, with a verdict on every deleted-file record before extraction, one of seven fixed states",
    "e.r3": "Single-file recovery, and extracting everything recoverable in one run",
    "e.r4": "One JSONL line per record: the verdict, the sha256 of what came out, and notes on what was lost",
    "e.r5": "Command line, a desktop interface in eight languages, and three themes",
    "e.r6": "(NTFS only) Path and name history rebuilt from the change journal ($UsnJrnl)",
    "e.r7": "(NTFS only) Carving free space, including a file whose parts sit in two free runs",
    "e.r8": "(NTFS only) Reading the newest shadow copy (VSS) instead of the volume as it is now",
    "e.tbl.note": "A check mark means the edition includes the feature. The paid capabilities shown here are NTFS-only.",
    "e.tbl.vol": "The free release reads NTFS, FAT12, FAT16, FAT32 and exFAT, including partitions inside MBR or GPT whole-disk images. If several partitions are readable, select one with --partition in the CLI.",
    "e.tbl.e01": "Open the first E01 or Ex01 segment and keep the rest in the same folder. Use the CLI for password-protected AD containers. AFF4 is not supported.",
    "e.tbl.ntfs": "Extraction decodes NTFS LZNT1 compression. Use the CLI to supply the matching EFS key or replay $LogFile in memory. Replay can only use changes still present in the log.",
    "e.tbl.conf": "The verdict comes from the cluster bitmap, and the confidence score on each record is a heuristic built from what is visible in the image, not a probability.",

    "e.j.t": "The path from the change journal",
    "e.j.d": "The change journal ($UsnJrnl) records changes to files, and can outlive the file record. The paid edition reads it and rebuilds the original path and the history of names. The read has limits: 64 MiB (67,108,864 bytes) at most, $UsnJrnl is looked up only in the first 1024 MFT records, and when the journal has wrapped and lost its oldest entries the report gives the USN range it still holds. The change journal is an NTFS metadata file, so on a FAT or exFAT image there is nothing here to read.",
    "e.j.w": "Why it matters: the path comes from the MFT records, so once the parent record is reused the path is gone. The free scan is left with the file name alone.",

    "e.c.t": "Carving free space",
    "e.c.d": "When no record is left at all, the carve pass looks for files by their signature in free space. Free space is read as one stream in disk order, so a file whose signature sits in one free run and whose end marker sits in another is put back together, and the report says it was joined across a gap, with the byte count. The carve pass needs the NTFS allocation bitmap, so it does not run on a FAT or exFAT image.",
    "e.c.w": "Why it matters: a file whose record was reused does not appear in the MFT scan, and its data may still be in free space. A joined file is not called whole, and free space cannot prove that no cluster in its middle went to another file.",

    "e.lic.h": "The licence",
    "e.lic.m.k": "Machines", "e.lic.m.v": "Personal is one person on two computers. Commercial is one organisation on up to 10 computers.",
    "e.lic.ch.k": "Machine change", "e.lic.ch.v": "One change every 90 days, by email: send the machine code and a new licence file comes back.",
    "e.lic.u.k": "Use", "e.lic.u.v": "Personal: one person, on their own machines, not in the course of business. Commercial: one organisation, used by its people for its work, including client work. Same two capabilities in both; the difference is the right to use it commercially.",
    "e.lic.t.k": "Term", "e.lic.t.v": "No expiry: it runs on every 1.x release. A 2.0 release needs a new licence.",
    "e.lic.v.k": "Checking", "e.lic.v.v": "The file is checked on the machine itself, with no account and no network.",
    "e.lic.c.k": "Contact", "e.lic.c.v": "zeroxjacks@gmail.com",
    "e.lic.note": "The free edition needs no licence and no account. The paid edition is not on sale yet. No price or purchase page has been announced.",
    "e.buy.note": "$12 personal, $49 commercial. First 20 buyers: $7 with the code FIRST20. Refunds within 14 days.",
    "e.buy.cta": "Buy the paid edition",

    "e.shot.j.cap": "The journal scan rebuilding full paths for files whose file-table record is gone.",
    "e.shot.j.alt": "JX Forensics Pro: a journal scan listing deleted records with the full paths rebuilt for them.",
    "e.shot.c.cap": "The carver joining a file across a gap and marking it stitched, not complete.",
    "e.shot.c.alt": "JX Forensics Pro: a carve pass listing one file joined across a gap and marked stitched.",
    "e.shot.j.open": "Open the journal-scan image at full size.",
    "e.shot.c.open": "Open the carve image at full size.",

    "d.win.how": "Unpack, then run JX-Forensics.exe",
    "d.linux.how": "Unpack, then ./install.sh",
    "d.cli.how": "Unpack the archive, then run the command-line program.",
    "d.sample": "No disk image to try it on? The repository has a small test image, unpack it first:",
    "d.sample.dd.pre": "Or image a disk yourself:",

    "li.label": "Licence and platforms",
    "li.h2": "What it runs on, and under which licence",
    "li.r1.k": "Version", "li.r2.k": "Build date",
    "li.r3.k": "Licence", "li.r3.v": "Engine and interface Apache-2.0 · paid capabilities commercial",
    "li.r4.k": "Platforms", "li.r5.k": "Language", "li.r5.v": "English · العربية",
    "li.terms": "Terms and Conditions",
    "li.r6.k": "Source",
    "li.src.off": "The repository is not public yet.",

    "dev.label": "Developer",
    "dev.name": "Ibrahim Zein", "dev.role": "Developer",
    "dev.fb": "Facebook", "dev.gh": "GitHub",
    "dev.note": "Handles, not links.",
    "foot.copy": "© 2026 Ibrahim Zein",
    "foot.lic": "Engine and interface Apache-2.0 · paid capabilities commercial"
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
  return FREE_ZIP_URL || "";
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
  document.querySelectorAll("[data-t]").forEach(function (el) {
    el.textContent = t(el.dataset.t);
  });
  document.querySelectorAll("[data-t-aria]").forEach(function (el) {
    el.setAttribute("aria-label", t(el.dataset.tAria));
  });
  document.querySelectorAll("[data-t-title]").forEach(function (el) {
    el.setAttribute("title", t(el.dataset.tTitle));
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
  paintBuy();
}

/* The paid section has one switch, BUY_URL. Empty: the "not on sale yet" note
   stands and nothing invites a purchase. Set: the note is replaced by the price
   line and a buy button pointing at that URL. */
function paintBuy() {
  var note = document.getElementById("buy-note");
  var btn = document.getElementById("buy-btn");
  if (!note || !btn) {
    return;
  }
  var on = typeof BUY_URL === "string" && BUY_URL.length > 0;
  note.hidden = !on;
  btn.hidden = !on;
  document.querySelectorAll('[data-t="e.lic.note"]').forEach(function (el) {
    el.hidden = on;
  });
  if (on) {
    btn.setAttribute("href", BUY_URL);
    btn.setAttribute("target", "_blank");
    btn.setAttribute("rel", "noopener noreferrer");
  }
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
