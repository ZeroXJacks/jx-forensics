#!/usr/bin/env python3
"""Regenerate the UI string table and its Loc properties.

Reads the current generated table, merges EXTRA (and any keys added here), and
writes both files back in the same shape and order, so the diff is only the new
keys.
"""
import ast
import re
import sys

TABLE = 'ui/JxForensics.Ui/Strings/StringTable.g.cs'
LOC = 'ui/JxForensics.Ui/Strings/Loc.g.cs'

NEW = {
    # Usability pass, Dec 24 2026: the confidence number now says what it is made of.
    "r2.confidence": ("درجة الثقة", "Confidence", "Confiance", "Confianza", "Vertrauen", "Уверенность", "置信度", "Güven"),
    # Usability pass, Dec 20 2026: a first-run path in plain words on the opening
    # screen, and the paid capabilities stated where they appear, each one line,
    # instead of the old "not in this build" that was false in the paid edition.
    "flow.steps": (
        "١ اختر الصورة · ٢ افحصها · ٣ راجع كل ملف · ٤ استرجع اللي تختاره",
        "1 Choose the image · 2 Scan it · 3 Check each file · 4 Recover what you pick"),
    "src.m.licence": ("محتاج ملف ترخيص", "needs a licence file"),
    "src.m.freebuild": ("في النسخة المدفوعة فقط", "paid edition only"),
    "m.shadow": ("نسخة الظل", "Shadow copy"),
    "src.m.shadow.d": (
        "يقرأ أحدث نسخة ظل (VSS) بدل حالة القسم الحالية، فيرى الملفات زي ما كانت وقت النسخة.",
        "Reads the newest shadow copy (VSS) instead of the volume as it is now, so it sees the files as they were then."),
    # 1.0.1, from the first-run review.
    "ext.opt.keep.always": (
        "دائمًا مفعّل: يُعاد بناء المسار الأصلي داخل الوجهة.",
        "Always on: the original path is recreated inside the destination."),
    "src.drop.how": ("اختر صورة خام أو أول مقطع من E01 أو Ex01. اترك كل المقاطع في المجلد نفسه.", "Choose a raw image or the first E01 or Ex01 segment. Keep all segments in the same folder."),
    "r2.other": (
        "داخل السجل أو بلا بيانات أو مجلد",
        "resident, no data, or a directory"),
    "lic.not.on.sale": ("النسخة المدفوعة ليست معروضة للبيع حاليًا.", "The paid edition is not currently on sale."),
    "r2.bandnote": (
        "الشريط بيحسب حالات البيانات التلاتة بس؛ اللي جوّه السجل وبلا بيانات والمجلدات في العدد الرابع.",
        "The bar counts the three data states only; resident records, records with no data and "
        "directories are in the fourth count."),
    # The filter said "written over" and the rows said "overwritten" for the same
    # state; one word now, the one the row already used.
    "r2.claim": ("مكتوبة فوقها", "overwritten"),
    # Container support note, shown on the source sidebar.
    "src.drop.unsupported": ("يفتح E01 وEx01، حتى لو كانت الصورة متعددة المقاطع. لا يقرأ AFF4.", "Opens E01 and Ex01, including multi-segment sets. AFF4 is not supported."),
    "r2.free": ("بيانات حرة", "data still free"),
    "r2.part": ("قطاعات مجزّأة", "sectors partly taken"),
    "r2.claim": ("مكتوب فوقها", "written over"),
    "lic.refused": ("الملف اللي اخترته مش مقبول", "That licence file was not accepted"),
    "lic.unknown": (
        "مقدرناش نسأل المحرك عن حالة الترخيص.",
        "The engine could not be asked about the licence."),
    "lic.expires": ("بينتهي في: {0}", "Expires: {0}"),
    "lic.neverExpires": ("بلا تاريخ انتهاء", "No expiry"),
    "m.usn": ("MFT + USN", "MFT + USN"),
    "rec.path.usn": ("المسار من سجل التغييرات", "Path from the change journal"),
    "rec.path.usn.d": (
        "سجل MFT فقد أب المجلد، أو الملف تغيّر اسمه أو مكانه قبل الحذف. "
        "سجل التغييرات (USN) ما زال يحتفظ بالاسم والأب، فالمسار أعلاه مبني منه.",
        "The MFT record lost its parent, or the file was renamed or moved before "
        "deletion. The change journal still holds the name and the parent, so the "
        "path above is rebuilt from it."),
    "rec.path.partial": ("المسار ناقص", "Path incomplete"),
    "rec.path.partial.d": (
        "سجل التغييرات يحتفظ بجزء من السلسلة فقط؛ ما خرج من نافذة السجل لا يُخمَّن.",
        "The journal holds only part of the chain; what fell outside its window is not guessed."),
    "rec.journal.deleted": ("وقت الحذف من السجل", "Delete time, from the journal"),
    "rec.journal.was": ("الأسماء السابقة", "Earlier names"),
    "rec.journal.reasons": ("أسباب التغيير", "Change reasons"),
    "rec.journal.none": ("لا يوجد سجل تغييرات على هذه الصورة", "No change journal on this image"),
    "carve.section": ("من القطاعات الحرة", "Carved from free space"),
    "carve.section.d": ("ملفات وُجدت بتوقيعها في القطاعات الحرة. لا سجل لها، فلا اسم ولا مالك ولا تاريخ.", "Files found by their signature in free clusters. No record, so no name, owner or date."),
    "carve.count": ("{n} ملف", "{n} file(s)"),
    "carve.format.jpeg": ("صورة JPEG", "JPEG image"),
    "carve.format.png": ("صورة PNG", "PNG image"),
    "carve.format.pdf": ("مستند PDF", "PDF document"),
    "carve.format.zip": ("أرشيف ZIP", "ZIP archive"),
    "carve.complete": ("كامل حتى علامة النهاية", "complete to its end marker"),
    "carve.unfinished": ("غير مكتمل", "unfinished"),
    "carve.k.format": ("الصيغة", "Format"),
    "carve.k.offset": ("الموضع في الصورة", "Offset in the image"),
    "carve.k.size": ("الحجم", "Size"),
    "carve.k.hash": ("بصمة SHA-256", "SHA-256"),
    "carve.k.state": ("الحالة", "State"),
    "carve.note.complete": ("وُجد بتوقيعه في القطاعات الحرة. لا يوجد سجل له، فلا اسم ولا تاريخ ولا مالك يُعرض.", "Found by its signature in free clusters. There is no record for it, so no name, date or owner is shown."),
    "carve.note.unfinished": ("التوقيع موجود لكن علامة النهاية خارج ما قُرئ، فلا حجم ولا بصمة يُدّعيان.", "The signature is there but the end marker was outside what was read, so no size or hash is claimed."),
    "carve.action.extract": ("استخراج إلى مجلد القطع", "Extract to the carved folder"),
    "carve.action.none": ("لا شيء لاستخراجه", "Nothing to extract"),
    "carve.where": ("تُكتب القطع في مجلد carved داخل وجهة الاستخراج", "Carved files are written to a carved folder inside the extraction destination"),
    "carve.band": ("القطع لا تدخل في أعداد الأحكام", "carved items are not counted in the verdict numbers"),
    "r2.refused": ("لا يفكّها هذا البناء", "this build cannot decode it"),
    "rec.verdict.refused": ("لم يُكتب الملف لأن المحرك رفض استخراجه.", "No file was written because the engine refused extraction."),
    "r2.audit.d": (
        "السجل كما كتبه المحرك، بالإنجليزية، حتى يُقارن بالجملة المترجمة فوقه.",
        "The record as the engine wrote it, in English, so the sentence above can be checked against it."),
    "r2.audit.verdict": ("حكم المحرك", "Engine verdict"),
    "r2.audit.notes": ("ملاحظات المحرك", "Engine notes"),
    "r2.audit.path": ("المسار كما كتبه المحرك", "Path as the engine wrote it"),
    "note.ntfs.extract_no_data": (
        "لم يبقَ أي $DATA في السجل، فلا شيء يُستخرج.",
        "no $DATA attribute left: nothing extracted"),
    "note.ntfs.extract_partial": (
        "صارت {taken} من {total} عنقودًا لملف آخر ولم تُكتب؛ كُتب {kept}.",
        "{taken} of {total} clusters now belong to another file and were not written; {kept} written"),
    "note.ntfs.extract_short_read": (
        "قراءة ناقصة: {got} من {want} بايت.",
        "short read: {got} of {want} bytes"),
    "note.ntfs.parent_deleted": (
        "سجل MFT للمجلد الأب {record} ('{name}') محذوف؛ المسار أُعيد بناؤه من سجله الباقي "
        "(التسلسل {from} -> {to}).",
        "parent directory MFT record {record} ('{name}') is deleted; path rebuilt from its "
        "surviving record (sequence {from} -> {to})"),
    "note.ntfs.parent_reused": (
        "سجل MFT للأب {record} أُعيد استخدامه لملف لاحق (التسلسل {from} -> {to})؛ المسار "
        "الأصلي ضاع.",
        "parent MFT record {record} was reused by a later file (sequence {from} -> {to}); the "
        "original path is lost"),
    "note.ntfs.parent_unreadable": (
        "سجل MFT للأب {record} غير قابل للقراءة.",
        "parent MFT record {record} unreadable"),
    "note.ntfs.record_unreadable": (
        "سجل MFT {record} غير قابل للقراءة.",
        "MFT record {record} unreadable"),
    "note.ntfs.parent_chain_loops": (
        "سلسلة الأب تدور على نفسها.",
        "parent chain loops"),
    "note.ntfs.journal_path": (
        "المسار أُعيد بناؤه من سجل التغييرات: سجل الجدول لم يعد يصل إلى الجذر.",
        "path rebuilt from the change journal: the table record no longer resolves to the root"),
    "note.ntfs.journal_partial": (
        "سجل التغييرات حلّ جزءًا من المسار فقط؛ بقية سلسلة الأب خارج نافذة السجل.",
        "change journal resolved only part of the path; the rest of the parent chain is outside "
        "the journal's window"),
    "note.exfat.stream_missing": (
        "ملحق التدفق (0xC0) غير موجود، فأول عنقود والحجم غير معروفين.",
        "the stream extension is gone, so the first cluster and size are unknown"),
    "note.exfat.no_first_cluster": (
        "السجل لا يذكر أول عنقود، فلا شيء يُقرأ.",
        "the record names no first cluster; nothing to read"),
    "note.exfat.empty": (
        "السجل يقول إن الملف كان بلا بيانات.",
        "the record says the file held no data"),
    "note.exfat.extent_recorded_contiguous": (
        "السجل يقول إن التدفق كان مدى متتاليًا واحدًا، فالمدى مقروء من السجل لا مُخمَّن؛ "
        "والعناقيد نفسها تحررت عند الحذف وقد تكون استُخدمت من جديد.",
        "the record says the stream was one contiguous extent, so the extent is read from the "
        "record rather than guessed; the clusters themselves were freed on deletion and may "
        "have been reused"),
    "note.exfat.extent_assumed_fragmented": (
        "الملف كان متقطعًا: سلسلته في FAT مُسحت عند الحذف، فالمدى مأخوذ متتاليًا من أول "
        "عنقود وقد يكون خطأ.",
        "the file was fragmented: its FAT chain was cleared on deletion, so the extent is "
        "taken as contiguous from the first cluster and may be wrong"),
    "note.volume.not_clean": (
        "الوحدة لم تُفصل فصلًا نظيفًا، فشجرة المجلدات قد تكون في منتصف تحديث.",
        "the volume was not cleanly unmounted, so its directory tree may be mid-update"),
    "note.fat32.name_lost": (
        "الاسم الطويل ضاع عند الحذف؛ يُعرض الاسم القصير 8.3 وحرفه الأول غير معروف.",
        "long name lost on deletion; the 8.3 name is shown, with its first character unknown"),
    "note.fat32.no_first_cluster": (
        "المُدخل لا يذكر أول عنقود، فلا شيء يُقرأ.",
        "the entry names no first cluster; nothing to read"),
    "note.fat32.no_size": (
        "المُدخل لا يسجل حجمًا، فلا شيء يُقرأ.",
        "the entry records no size; nothing to read"),
    "note.fat32.chain_assumed_contiguous": (
        "السلسلة في FAT مُسحت عند الحذف، فالمدى مأخوذ متتاليًا من أول عنقود. هذا افتراض "
        "مكتوب، لا سجل.",
        "FAT was cleared on deletion, so the chain is taken as contiguous from the first "
        "cluster"),
    "m.fat": ("FAT", "FAT"),
    "m.exfat": ("exFAT", "exFAT"),
    "src.m.exfat.d": ("يتبع سلسلة FAT للمجلد المجزّأ إن بقيت؛ وإذا ضاعت، يذكر ما لم يُقرأ.", "Follows a fragmented directory's surviving FAT chain; if the chain is gone, it reports what could not be read."),
    "rec.entry": ("المُدخل", "Entry"),
    "src.m.fat.d": ("مُدخلات المجلد المحذوفة في FAT12 وFAT16 وFAT32.", "Deleted directory entries on FAT12, FAT16 and FAT32."),
    "rec.fat.chain": ("السلسلة في FAT مُسحت عند الحذف، فالمدى مأخوذ متتاليًا من أول عنقود. هذا افتراض مكتوب، لا سجل.", "The chain was cleared in FAT on delete, so the extent is taken as contiguous from the first cluster. That is a stated assumption, not a record."),
    "rec.k.created": ("أُنشئ", "Created"),
    "rec.k.modified": ("عُدّل", "Modified"),
    "rec.k.mft": ("آخر تغيير للسجل", "Record changed"),
    "rec.streams.t": ("مسارات بديلة", "Alternate streams"),
    "rec.streams.d": ("بيانات إضافية داخل نفس السجل. تُكتب بجانب الملف باسم <الاسم>_<المسار>، لأن النقطتين ليستا حرفًا صالحًا في اسم ملف.", "Extra data inside the same record. Written beside the file as <name>_<stream>, because a colon is not a legal character in a file name."),
    "rec.refused.t": ("لم يُكتب شيء", "Nothing was written"),
    "ext.st.refused": ("مرفوض", "Refused"),
    "row.state.free": ("حرّة", "free"),
    "row.state.part": ("مجزّأة", "partial"),
    "row.state.claim": ("مكتوبة فوقها", "overwritten"),
    "row.state.resident": ("داخل السجل", "resident"),
    "row.state.refused": ("مرفوضة", "refused"),
    "row.state.dir": ("مجلد", "directory"),
    "row.state.nodata": ("بلا بيانات", "no data"),
    "col.verdict": ("الحكم", "Verdict"),
    "ext.w.verified.d": ("كل ملف مكتوب أُعيد قراءته من القرص وطابقت بصمته ما أبلغ عنه المحرّك", "Every written file was read back from disk and its hash matched what the engine reported"),
    "lic.title": ("الترخيص", "Licence"),
    "lic.machine": ("رمز هذا الجهاز", "This computer's machine code"),
    "lic.copy": ("نسخ", "Copy"),
    "lic.copied": ("اتنسخ", "Copied"),
    "lic.facts": ("{0} من {1} حقائق الجهاز مقروءة على هذا الجهاز.", "{0} of {1} machine facts are readable on this computer."),
    "lic.weak": ("هذا الرمز ضعيف: حقيقة واحدة فقط مقروءة، فأي تغيير في النظام سيلغيه. إن كان لديك جهاز آخر، فأرسل الرمز منه.", "This code is weak: only one fact is readable, so any change to the system will invalidate it. If you have another computer, send the code from that one."),
    "lic.codefailed": ("لم نتمكن من قراءة رمز الجهاز. أرسل إلى zeroxjacks@gmail.com واذكر أن رمز الجهاز لم يظهر.", "The machine code could not be read. Write to zeroxjacks@gmail.com and say the machine code did not appear."),
    "lic.stateA": ("تحتاج إلى ملف ترخيص لهذا الجهاز.", "You need a licence file for this computer."),
    "lic.step1": ("أرسل رمز الجهاز أعلاه، مع إيصال الشراء من Gumroad، إلى zeroxjacks@gmail.com", "Send the machine code above, with your Gumroad receipt, to zeroxjacks@gmail.com"),
    "lic.step2": ("سيصلك ملف ترخيص. استورده من هنا.", "You will get a licence file back. Import it here."),
    "lic.import": ("استيراد ملف ترخيص…", "Import licence file…"),
    "lic.freebuild": ("النسخة المجانية لا تتحقق من الترخيص، والاستيراد غير متاح فيها. التفعيل متاح في النسخة المدفوعة.", "The free edition does not verify a licence, and import is not available in it. Activation is available in the paid edition."),
    "lic.freebuild.heading": ("لا يمكن تفعيل ترخيص في هذه النسخة", "A licence cannot be activated in this build"),
    "lic.edition.personal": ("النسخة: شخصي", "Edition: Personal"),
    # 1.0.2, first-run fixes. A file that is not a volume says what it is, and
    # what to do about it, instead of leaving the screen blank and Start live.
    "src.err.toosmall.t": ("الملف أصغر من قطاع إقلاع", "The file is smaller than a boot sector"),
    "src.err.toosmall.d": ("حجمه {0} بايت. هذا أقصر من الحد الأدنى لقطاع إقلاع في صورة خام.", "It is {0} bytes, shorter than the minimum boot sector size for a raw image."),
    "src.err.wholedisk.t": ("تعذّر اختيار قسم في التطبيق", "The app could not select a partition"),
    "src.err.wholedisk.d": ("تفاصيل المحرك: {0}", "Engine details: {0}"),
    "src.err.wholedisk.fix": ("استخدم الأمر info من سطر الأوامر لعرض الأقسام، و‎--partition‎ لاختيار قسم إذا أمكن قراءة أكثر من قسم.", "Use the CLI's info command to list partitions and --partition to choose one when several are readable."),
    "src.err.notavolume.t": ("لم يتعرّف المحرك على صورة مدعومة", "No supported image was recognised"),
    "src.err.notavolume.d": ("يقرأ المحرك NTFS وFAT12 وFAT16 وFAT32 وexFAT، بما في ذلك الأقسام داخل صور MBR وGPT.", "The engine reads NTFS, FAT12, FAT16, FAT32 and exFAT, including partitions in MBR and GPT images."),
    "src.err.notavolume.fix": ("تأكد أن الملف صورة خام، أو أنه أول مقطع من E01 أو Ex01. استخدم الأمر info للتفاصيل.", "Check that the file is a raw image or the first segment of E01 or Ex01. Use the CLI's info command for details."),
    "src.err.unreadable.t": ("تعذّرت قراءة هذا الملف", "The engine could not read this file"),
    "src.err.unreadable.d": ("{0}", "{0}"),
    # 1.0.2: the extraction button names what it will do, and asks before a second run.
    "ext.run.again": ("استخرج تاني", "Extract again"),
    "ext.run.confirm": ("هيتشغّل الاستخراج تاني، وممكن يستبدل الملفات اللي اتكتبت قبل كده في نفس المسارات.", "Extraction will run again and may replace previous output at the same paths."),
    "ext.run.confirm.yes": ("أيوه، استخرج تاني", "Yes, extract again"),
    "ext.run.confirm.no": ("إلغاء", "Cancel"),
    # 1.0.2: a volume that was read and holds nothing deleted is a result, and says so.
    "r2.empty": ("مفيش سجلات محذوفة ظهرت في الفحص", "No deleted records found"),
    "r2.empty.d": ("الفحص قرأ القسم ده ومطلعش سجلات محذوفة. ده ممكن يحصل لو مفيش ملفات اتحذفت، أو لو مُدخلاتها اتشالت أو اتستخدمت تاني.", "The scan read this volume and found no deleted records. There may have been no deletions, or their entries may be gone or reused."),
    "lic.edition.commercial": ("النسخة: تجاري", "Edition: Commercial"),
    "lic.terms.personal": ("شخصي: لشخص واحد على حاسبين كحد أقصى، من دون استخدام تجاري.", "Personal: one person on up to two computers, for non-commercial use."),
    "lic.terms.commercial": ("تجاري: لمنظمة واحدة على 10 حاسبات كحد أقصى.", "Commercial: one organisation on up to 10 computers."),
    "lic.thisLicensed": ("هذا الجهاز: مرخّص", "This computer: licensed"),
    "lic.activated": ("اتفعّل في: {0}", "Activated: {0}"),
    "lic.validFor": ("صالح لكل إصدارات 1.x", "Valid for: every 1.x release"),
    "lic.importDifferent": ("استيراد ملف ترخيص تاني…", "Import a different licence file…"),
    "note.exfat.dir_chain_ends": ("سلسلة المجلد تنتهي بعد {read} عنقود، والسجل لا يذكر كم كان فيها، فلا تُعرض المُدخلات بعدها.",
        "the directory's chain ends after {read} cluster(s) and the record does not say how many it had, so entries past them are not listed"),
    "note.exfat.dir_chain_truncated": ("السجل يقول إن المجلد كان فيه {wanted} عنقودًا، ولم يُقرأ إلا {read}، فلا تُعرض المُدخلات في الباقي.",
        "the record says the directory held {wanted} clusters and only {read} were readable, so entries in the rest are not listed"),
    "note.exfat.dir_extent_from_fat_chain": ("سلسلة عناقيد المجلد كانت لا تزال في FAT، فقُرئت مُدخلاته من السلسلة لا بافتراض التتالي.",
        "the directory's cluster chain was still in the FAT, so its entries were read from the chain rather than assumed contiguous"),
    "note.exfat.dir_extent_recorded_contiguous": ("السجل يقول إن المجلد كان مدى واحدًا متتاليًا، فعناقيده من السجل لا تخمين.",
        "the record says the directory was one contiguous extent, so its clusters are the record's rather than a guess"),
    "note.exfat.extent_from_fat_chain": ("سلسلة عناقيد الملف كانت لا تزال في FAT، فالمدى سجل الوحدة له لا تخمين.",
        "the FAT still held the file's cluster chain, so the extent is the volume's record of it rather than a guess"),
    "note.fat12.chain_assumed_contiguous": ("سلسلة FAT مُسحت عند الحذف، فالسلسلة مأخوذة متتالية من أول عنقود.",
        "FAT cleared the chain on deletion, so the chain is taken as contiguous from the first cluster"),
    "note.fat12.name_lost": ("الاسم الطويل ضاع عند الحذف؛ يُعرض الاسم القصير 8.3 وحرفه الأول غير معروف.",
        "long name lost on deletion; the 8.3 name is shown, with its first character unknown"),
    "note.fat12.no_first_cluster": ("المُدخل لا يذكر أول عنقود، فلا شيء يُقرأ.",
        "the entry names no first cluster; nothing to read"),
    "note.fat12.no_size": ("المُدخل لا يسجل حجمًا، فلا شيء يُقرأ.",
        "the entry records no size; nothing to read"),
    "note.fat16.chain_assumed_contiguous": ("سلسلة FAT مُسحت عند الحذف، فالسلسلة مأخوذة متتالية من أول عنقود.",
        "FAT cleared the chain on deletion, so the chain is taken as contiguous from the first cluster"),
    "note.fat16.name_lost": ("الاسم الطويل ضاع عند الحذف؛ يُعرض الاسم القصير 8.3 وحرفه الأول غير معروف.",
        "long name lost on deletion; the 8.3 name is shown, with its first character unknown"),
    "note.fat16.no_first_cluster": ("المُدخل لا يذكر أول عنقود، فلا شيء يُقرأ.",
        "the entry names no first cluster; nothing to read"),
    "note.fat16.no_size": ("المُدخل لا يسجل حجمًا، فلا شيء يُقرأ.",
        "the entry records no size; nothing to read"),
    "note.ntfs.compression_decoded": ("التدفق كان مخزّنًا في {units} وحدة ضغط وفُكّ منها.",
        "the stream was stored in {units} compression unit(s) and decoded from them"),
    "note.ntfs.refused.compression": ("تعذّر فك التدفق المضغوط، فلم يُكتب شيء.",
        "the compressed stream could not be decoded, so nothing was written"),
    "src.sub": ("يفتح صور الأقراص والأقسام للقراءة فقط.", "Opens disk and volume images read-only."),
    "src.drop.hint": ("dd · img · raw · E01 · Ex01", "dd · img · raw · E01 · Ex01"),
    "src.cli.options": ("استخدم سطر الأوامر لاختيار قسم من قرص متعدد الأقسام المقروءة، أو لإدخال كلمة مرور AD أو مفتاح EFS، أو لإعادة تشغيل ⁦$LogFile⁩.", "Use the CLI to choose between readable partitions, supply an AD password or EFS key, or replay $LogFile."),
    "src.picker.images": ("صور الأقراص والأقسام", "Disk and volume images"),
    "common.picker.all": ("كل الملفات", "All files"),
    "m.trinity": ("سجل التغييرات", "Change journal"),
    "src.m.trinity.d": ("يعيد بناء المسارات من سجل NTFS ⁦$UsnJrnl⁩ في النسخة المدفوعة.", "Rebuilds paths from the NTFS $UsnJrnl change journal in the paid edition."),
    "a.licence.v": ("المحرك والواجهة تحت Apache-2.0 · الميزات المدفوعة تجارية", "Engine and interface Apache-2.0 · paid capabilities commercial"),
    "a.platform.v": ("Windows · Linux (x86-64)", "Windows · Linux (x86-64)"),
    "a.language.v": ("العربية · English · Français · Español · Deutsch · Русский · 简体中文 · Türkçe", "العربية · English · Français · Español · Deutsch · Русский · 简体中文 · Türkçe"),
    "a.limits.d": ("لا يستعيد بيانات كُتب فوقها، ولا يعمل على أقراص حيّة، ولا يضمن الاسترداد من قرص SSD مع تفعيل TRIM.", "It cannot recover overwritten data, does not work on live disks, and makes no recovery guarantee for SSDs with TRIM enabled."),
    "a.p3.t": ("نتائج الاستخراج", "Extraction results"),
    "a.p3.d": ("يعرض سجل الاستخراج ما كُتب وما رُفض. يتحقق التطبيق من بصمات الملفات التي كتبها المحرك.", "The extraction log shows what was written or refused. The app verifies hashes of the files the engine wrote."),
    "rail.step1.d": ("افتح صورة قرص", "Open a disk image"),
    "rail.step2.d": ("اقرأ السجلات المحذوفة", "Read deleted records"),
    "rail.audit": ("الإصدار", "Build"),
    # The first screen carries one action. What is left is one line of text
    # behind a menu, and the image's facts behind one details line.
    "nav.menu": ("القائمة", "Menu"),
    "src.details": ("تفاصيل الصورة", "Image details"),
}

KEYS_RE = re.compile(r'^\s*\["(?P<key>[^"]+)"\]\s*=\s*\((?P<ar>".*?"),\s*(?P<en>".*?")\)\s*,\s*$')


ROW_RE = re.compile(r'^\s*\["(?P<key>[^"]+)"\] = \((?P<vals>.*)\),$')

LANGS = ('ar', 'en', 'fr', 'es', 'de', 'ru', 'zh', 'tr')
LANGS_DIR = 'ui/strings'


def read_table():
    out = {}
    for line in open(TABLE, encoding='utf-8'):
        m = ROW_RE.match(line)
        if m:
            vals = ast.literal_eval('(' + m.group('vals') + ')')
            vals = tuple(vals) + ('',) * (len(LANGS) - len(vals))
            out[m.group('key')] = vals[:len(LANGS)]
    return out


def esc(text):
    return (text.replace('\\', '\\\\')
                .replace('"', '\\"')
                .replace('\n', '\\n'))


def prop_name(key):
    parts = re.split(r'[.\-]', key)
    return ''.join(p[:1].upper() + p[1:] for p in parts if p)


def write_table(table):
    fields = ''.join(f', string {L.capitalize()}' for L in LANGS[2:])
    lines = [
        '// <auto-generated> The string table: one entry per key, one field per language.',
        '// </auto-generated>',
        'using System.Collections.Generic;',
        '',
        'namespace JxForensics.Ui.Strings;',
        '',
        'public static class StringTable',
        '{',
        f'    public static readonly IReadOnlyDictionary<string, (string Ar, string En{fields})> All =',
        f'        new Dictionary<string, (string Ar, string En{fields})>(System.StringComparer.Ordinal)',
        '    {',
    ]
    for key in sorted(table):
        cells = ', '.join('"' + esc(v) + '"' for v in table[key])
        lines.append(f'        ["{key}"] = ({cells}),')
    lines += ['    };', '}', '']
    open(TABLE, 'w', encoding='utf-8').write('\n'.join(lines))


def write_loc(table):
    lines = [
        '// <auto-generated> One property per string key, so views bind text and never hold it.',
        '// A language change replaces this object, and every binding under it re-evaluates.',
        '// </auto-generated>',
        'using System.Globalization;',
        '',
        'namespace JxForensics.Ui.Strings;',
        '',
        'public sealed class Loc',
        '{',
    ]
    for key in sorted(table):
        lines.append(f'    public string {prop_name(key)} => Localization.T("{key}");')
    lines += [
        '',
        '    public string Format(string key, params object[] args) =>',
        '        string.Format(CultureInfo.InvariantCulture, Localization.T(key), args);',
        '}',
        '',
    ]
    open(LOC, 'w', encoding='utf-8').write('\n'.join(lines))


def merge_languages(table):
    """Per-language files live beside the generator, one JSON object per language,
    key -> text. A key a file does not carry stays empty and reads English."""
    import json
    import os
    for i, code in enumerate(LANGS[2:], start=2):
        path = os.path.join(LANGS_DIR, code + '.json')
        if not os.path.exists(path):
            continue
        data = json.load(open(path, encoding='utf-8'))
        filled = 0
        for key, text in data.items():
            if key not in table:
                print(f"warning: {code}.json has unknown key {key}")
                continue
            row = list(table[key])
            row[i] = text
            table[key] = tuple(row)
            filled += 1
        print(f"{code}: {filled} strings")
    return table


NEW.update({
    # P1: the allocation answer has five buckets now, and the four states each
    # get a sentence that says what the tool actually checked, so "intact" can
    # never read as a promise about the bytes.
    "r2.unknown": (
        "غير معروف", "unknown", "inconnu", "desconocido", "unbekannt",
        "неизвестно", "未知", "bilinmiyor"),
    "rec.explain.intact": (
        "لم يُعثر في البيانات الوصفية المتاحة على تعارض في تخصيص العناقيد. هذا لا يثبت أن البايتات لم تتغيّر.",
        "No conflicting cluster allocation was found in the available metadata. This does not prove the bytes are unchanged.",
        "Aucun conflit d'allocation de clusters n'a été trouvé dans les métadonnées disponibles. Cela ne prouve pas que les octets sont inchangés.",
        "No se encontró ningún conflicto de asignación de clústeres en los metadatos disponibles. Esto no prueba que los bytes no hayan cambiado.",
        "In den verfügbaren Metadaten wurde kein Konflikt bei der Clusterzuordnung gefunden. Das beweist nicht, dass die Bytes unverändert sind.",
        "В доступных метаданных не найдено конфликтов распределения кластеров. Это не доказывает, что байты не изменились.",
        "在可用元数据中未发现簇分配冲突。这不能证明字节未被更改。",
        "Kullanılabilir üst verilerde küme ataması çakışması bulunmadı. Bu, baytların değişmediğini kanıtlamaz."),
    "rec.explain.partial": (
        "بعض عناقيد هذا الملف صارت لملف آخر. المحتوى المستعاد قد يكون ناقصًا أو متغيّرًا.",
        "Some clusters of this file now belong to another file. The recovered content may be incomplete or altered.",
        "Certains clusters de ce fichier appartiennent désormais à un autre fichier. Le contenu récupéré peut être incomplet ou modifié.",
        "Algunos clústeres de este archivo ahora pertenecen a otro archivo. El contenido recuperado puede estar incompleto o alterado.",
        "Einige Cluster dieser Datei gehören jetzt einer anderen Datei. Der wiederhergestellte Inhalt kann unvollständig oder verändert sein.",
        "Часть кластеров этого файла теперь принадлежит другому файлу. Восстановленное содержимое может быть неполным или изменённым.",
        "该文件的部分簇现属于另一个文件。恢复的内容可能不完整或已被更改。",
        "Bu dosyanın bazı kümeleri artık başka bir dosyaya ait. Kurtarılan içerik eksik veya değişmiş olabilir."),
    "rec.explain.overwritten": (
        "البيانات الوصفية المتاحة تشير إلى أن عناقيد هذا الملف أُعيد تخصيصها. استعادة المحتوى الأصلي قد لا تكون موثوقة.",
        "The available metadata indicates that this file's clusters have been reallocated. Recovering the original content may not be reliable.",
        "Les métadonnées disponibles indiquent que les clusters de ce fichier ont été réattribués. La récupération du contenu d'origine peut ne pas être fiable.",
        "Los metadatos disponibles indican que los clústeres de este archivo se reasignaron. La recuperación del contenido original puede no ser fiable.",
        "Die verfügbaren Metadaten zeigen, dass die Cluster dieser Datei neu vergeben wurden. Die Wiederherstellung des ursprünglichen Inhalts ist möglicherweise nicht zuverlässig.",
        "Доступные метаданные показывают, что кластеры этого файла перераспределены. Восстановление исходного содержимого может быть ненадёжным.",
        "可用元数据显示该文件的簇已被重新分配。恢复原始内容可能不可靠。",
        "Kullanılabilir üst veriler bu dosyanın kümelerinin yeniden atandığını gösteriyor. Özgün içeriği kurtarmak güvenilir olmayabilir."),
    "rec.explain.unknown": (
        "البيانات الوصفية المتاحة لا تكفي لتحديد حالة التخصيص بثقة. لا شيء هنا يقول إن المحتوى باقٍ.",
        "The available metadata is not enough to determine the allocation state reliably. Nothing here says the content survived.",
        "Les métadonnées disponibles ne suffisent pas pour déterminer l'état d'allocation de façon fiable. Rien ici n'indique que le contenu a survécu.",
        "Los metadatos disponibles no bastan para determinar el estado de asignación con fiabilidad. Nada aquí indica que el contenido sobreviviera.",
        "Die verfügbaren Metadaten reichen nicht, um den Zuordnungszustand verlässlich zu bestimmen. Nichts hier sagt, dass der Inhalt erhalten blieb.",
        "Доступных метаданных недостаточно, чтобы надёжно определить состояние распределения. Ничто здесь не говорит, что содержимое сохранилось.",
        "可用元数据不足以可靠确定分配状态。此处没有任何信息表明内容仍然存在。",
        "Kullanılabilir üst veriler atama durumunu güvenilir biçimde belirlemek için yeterli değil. Burada hiçbir şey içeriğin kaldığını söylemiyor."),
    "r2.bandnote": (
        "الشريط بيحسب خمس خانات: بيانات حرة، وقطاعات مجزّأة، وعناقيد صارت لملف آخر، وتخصيص غير معروف، والباقي (داخل السجل، بلا بيانات، مجلدات).",
        "The bar counts five buckets: data still free, sectors partly taken, clusters taken, allocation unknown, and everything else (resident, no data, directories).",
        "La barre compte cinq catégories : données encore libres, secteurs en partie pris, clusters pris, allocation inconnue, et tout le reste (résident, sans données, dossiers).",
        "La barra cuenta cinco categorías: datos aún libres, sectores en parte ocupados, clústeres ocupados, asignación desconocida y todo lo demás (residente, sin datos, directorios).",
        "Der Balken zählt fünf Kategorien: Daten noch frei, teilweise belegte Sektoren, belegte Cluster, Zuordnung unbekannt und alles Übrige (resident, ohne Daten, Verzeichnisse).",
        "Полоса считает пять категорий: данные ещё свободны, секторы частично заняты, кластеры заняты, распределение неизвестно, и всё остальное (в записи, без данных, каталоги).",
        "该条统计五个类别：仍空闲的数据、部分被占的扇区、已被占用的簇、分配状态未知，以及其余项（记录内、无数据、目录）。",
        "Çubuk beş kategori sayar: hâlâ boş veriler, kısmen alınmış sektörler, alınmış kümeler, ataması bilinmeyen ve geri kalan her şey (kayıt içinde, verisiz, dizinler)."),
})

NEW.update({
    "r2.bitmaplimit": (
        "خريطة التخصيص تغطي {covered} من {clusters} عنقودًا، فحالة التخصيص خارج هذا المدى غير معروفة.",
        "The allocation map covers {covered} of {clusters} clusters, so allocation state outside that range is unknown.",
        "La carte d'allocation couvre {covered} clusters sur {clusters} ; l'état d'allocation hors de cette plage est inconnu.",
        "El mapa de asignación cubre {covered} de {clusters} clústeres, así que el estado de asignación fuera de ese rango es desconocido.",
        "Die Zuordnungskarte deckt {covered} von {clusters} Clustern ab; der Zuordnungszustand außerhalb dieses Bereichs ist unbekannt.",
        "Карта распределения покрывает {covered} из {clusters} кластеров, поэтому состояние распределения вне этого диапазона неизвестно.",
        "分配图覆盖 {clusters} 个簇中的 {covered} 个，因此该范围之外的分配状态未知。",
        "Atama haritası {clusters} kümenin {covered} tanesini kapsıyor, bu aralığın dışındaki atama durumu bilinmiyor."),
})

NEW.update({
    "ext.conflict": (
        "لو الاسم موجود", "If the name is taken", "Si le nom est pris",
        "Si el nombre ya existe", "Wenn der Name vergeben ist",
        "Если имя занято", "如果名称已存在", "Ad zaten varsa"),
    "ext.conflict.d": (
        "الملفات المستعادة لا تُكتب فوق ملف موجود أبدًا. اختار اللي يحصل بدل كده.",
        "A recovered file is never written over an existing one. Choose what happens instead.",
        "Un fichier récupéré n'est jamais écrit par-dessus un fichier existant. Choisissez ce qui se passe à la place.",
        "Un archivo recuperado nunca se escribe sobre uno existente. Elige qué ocurre en su lugar.",
        "Eine wiederhergestellte Datei wird nie über eine vorhandene geschrieben. Wähle, was stattdessen geschieht.",
        "Восстановленный файл никогда не записывается поверх существующего. Выберите, что делать вместо этого.",
        "恢复的文件绝不会覆盖已有文件。请选择替代做法。",
        "Kurtarılan bir dosya var olanın üzerine asla yazılmaz. Bunun yerine ne olacağını seçin."),
    "ext.conflict.rename": (
        "غيّر الاسم", "Rename", "Renommer", "Renombrar", "Umbenennen", "Переименовать", "重命名", "Yeniden adlandır"),
    "ext.conflict.skip": (
        "تخطَّ", "Skip", "Ignorer", "Omitir", "Überspringen", "Пропустить", "跳过", "Atla"),
    "ext.conflict.cancel": (
        "أوقف الاستخراج", "Stop the run", "Arrêter", "Detener", "Abbrechen", "Остановить", "停止", "Durdur"),
})

NEW.update({
    "ext.unknown.t": (
        "استخراج العناقيد اللي خريطة التخصيص مش مغطياها",
        "Extract clusters the allocation map does not cover",
        "Extraire les clusters que la carte d'allocation ne couvre pas",
        "Extraer los clústeres que el mapa de asignación no cubre",
        "Cluster extrahieren, die die Zuordnungskarte nicht abdeckt",
        "Извлечь кластеры, которые карта распределения не покрывает",
        "提取分配图未覆盖的簇",
        "Atama haritasının kapsamadığı kümeleri çıkar"),
    "ext.unknown.d": (
        "مقفول افتراضيًا. لو خريطة التخصيص تالفة أو ناقصة، ده الطريق الوحيد لاستعادة أي حاجة من القرص، وأي ملف بيتأثر بيه ممكن يكون فيه بيانات ملف تاني بدل بياناته. الملفات دي بتتحسب وتتقري لوحدها في السجل.",
        "Off by default. If the allocation map is damaged or incomplete, this is the only way to get anything back from that volume, and every file it affects may contain another file's data instead of its own. Those files are counted and reported separately.",
        "Désactivé par défaut. Si la carte d'allocation est endommagée ou incomplète, c'est le seul moyen de récupérer quoi que ce soit de ce volume, et chaque fichier concerné peut contenir les données d'un autre fichier à la place des siennes. Ces fichiers sont comptés et signalés à part.",
        "Desactivado por defecto. Si el mapa de asignación está dañado o incompleto, es la única forma de recuperar algo de ese volumen, y cada archivo afectado puede contener datos de otro archivo en lugar de los suyos. Esos archivos se cuentan y se informan aparte.",
        "Standardmäßig aus. Ist die Zuordnungskarte beschädigt oder unvollständig, ist dies der einzige Weg, noch etwas von diesem Datenträger zu retten, und jede betroffene Datei kann die Daten einer anderen Datei enthalten statt ihrer eigenen. Diese Dateien werden getrennt gezählt und ausgewiesen.",
        "По умолчанию выключено. Если карта распределения повреждена или неполна, это единственный способ что-то восстановить с такого тома, и каждый затронутый файл может содержать данные другого файла вместо своих. Такие файлы считаются и показываются отдельно.",
        "默认关闭。如果分配图已损坏或不完整，这是从该卷恢复任何内容的唯一办法，而每个受影响的文件都可能包含另一个文件的数据而非自身数据。这些文件会单独计数并单独列出。",
        "Varsayılan olarak kapalı. Atama haritası hasarlı veya eksikse, o birimden bir şey kurtarmanın tek yolu budur ve etkilenen her dosya kendi verisi yerine başka bir dosyanın verisini içerebilir. Bu dosyalar ayrı sayılır ve ayrı bildirilir."),
})

NEW.update({
    # Pre-run conflict count, Dec 24 2026: the screen says how many files a run
    # would collide with at the destination, and what the chosen policy does
    # with them, before the button is pressed rather than in the log after.
    "ext.clash.none": (
        "مفيش حاجة في الوجهة لسه: مفيش ملف هيتعارض.",
        "Nothing at the destination yet: no file is in the way.",
        "Rien dans la destination pour l'instant : aucun fichier ne gêne.",
        "Todavía no hay nada en el destino: ningún archivo estorba.",
        "Noch nichts im Ziel: keine Datei steht im Weg.",
        "В приёмнике пока ничего нет: ни один файл не мешает.",
        "目标中还没有文件：没有文件会冲突。",
        "Hedefte henüz bir şey yok: hiçbir dosya engel değil."),
    "ext.clash.count": (
        "{0} من {1} ملف موجودين في الوجهة بالفعل.",
        "{0} of {1} files already exist at the destination.",
        "{0} fichiers sur {1} existent déjà dans la destination.",
        "{0} de {1} archivos ya existen en el destino.",
        "{0} von {1} Dateien sind bereits im Ziel.",
        "{0} из {1} файлов уже есть в приёмнике.",
        "{0} 个（共 {1} 个）文件已存在于目标中。",
        "{0} / {1} dosya hedefte zaten var."),
    "ext.clash.rename": (
        "هيتكتبوا باسم جديد، والملفات اللي هناك هتفضل زي ما هي.",
        "They will be written under a new name; the files there are left as they are.",
        "Ils seront écrits sous un nouveau nom ; les fichiers présents restent tels quels.",
        "Se escribirán con otro nombre; los archivos que hay se quedan como están.",
        "Sie werden unter einem neuen Namen geschrieben; die vorhandenen Dateien bleiben, wie sie sind.",
        "Они будут записаны под новым именем; файлы, которые там есть, останутся как есть.",
        "这些文件将以新名称写入；目标中已有的文件保持原样。",
        "Yeni bir adla yazılacaklar; oradaki dosyalar olduğu gibi kalır."),
    "ext.clash.skip": (
        "هيتخطّوا، والملفات اللي هناك هتفضل زي ما هي.",
        "They will be skipped; the files there are left as they are.",
        "Ils seront ignorés ; les fichiers présents restent tels quels.",
        "Se omitirán; los archivos que hay se quedan como están.",
        "Sie werden übersprungen; die vorhandenen Dateien bleiben, wie sie sind.",
        "Они будут пропущены; файлы, которые там есть, останутся как есть.",
        "这些文件将被跳过；目标中已有的文件保持原样。",
        "Atlanacaklar; oradaki dosyalar olduğu gibi kalır."),
    "ext.clash.cancel": (
        "الاستخراج هيقف عند أول واحد.",
        "The run will stop at the first one.",
        "L'extraction s'arrêtera au premier.",
        "La extracción se detendrá en el primero.",
        "Der Lauf hält bei der ersten an.",
        "Извлечение остановится на первом.",
        "提取将在第一个冲突处停止。",
        "Çıkarma ilkinde duracak."),
})

NEW.update({
    # Post-run summary, Dec 24 2026: an unknown or refused record used to be
    # folded into the skipped count, so the summary could not say how many
    # files were held back for a reason that matters to a reader of the report.
    "ext.w.unknown": (
        "غير معروف", "Unknown", "Inconnu", "Desconocido", "Unbekannt",
        "Неизвестно", "未知", "Bilinmiyor"),
})

NEW.update({
    # Exportable report, Dec 24 2026: the run's JSONL used to be written to a
    # temp file and deleted at the end, so there was nothing to hand to anyone.
    "ext.report.t": (
        "تقرير التشغيل",
        "This run's report",
        "Rapport de cette exécution",
        "Informe de esta ejecución",
        "Bericht dieses Laufs",
        "Отчёт этого запуска",
        "本次运行的报告",
        "Bu çalıştırmanın raporu"),
    "ext.report.where": (
        "محفوظ في: {0}",
        "Kept at: {0}",
        "Conservé ici : {0}",
        "Guardado en: {0}",
        "Liegt hier: {0}",
        "Хранится здесь: {0}",
        "保存在：{0}",
        "Şurada duruyor: {0}"),
    "ext.report.save": (
        "احفظ نسخة",
        "Save a copy",
        "Enregistrer une copie",
        "Guardar una copia",
        "Kopie speichern",
        "Сохранить копию",
        "保存副本",
        "Bir kopya kaydet"),
    "ext.report.manifest": (
        "احفظ كشف CSV",
        "Save a CSV list",
        "Enregistrer une liste CSV",
        "Guardar una lista CSV",
        "CSV-Liste speichern",
        "Сохранить список CSV",
        "保存 CSV 列表",
        "CSV listesi kaydet"),
    "ext.report.saved": (
        "اتحفظ في: {0}",
        "Saved to: {0}",
        "Enregistré dans : {0}",
        "Guardado en: {0}",
        "Gespeichert unter: {0}",
        "Сохранено в: {0}",
        "已保存到：{0}",
        "Kaydedildi: {0}"),
    "ext.report.d": (
        "سطر واحد لكل سجل، بالحقول اللي بيقراها المحرّك. بيفضل في مجلد الوجهة بعد التشغيل.",
        "One line per record, with the fields the engine reports. It stays in the destination folder after the run.",
        "Une ligne par enregistrement, avec les champs que le moteur rapporte. Il reste dans le dossier de destination après l'exécution.",
        "Una línea por registro, con los campos que informa el motor. Se queda en la carpeta de destino tras la ejecución.",
        "Eine Zeile pro Datensatz, mit den Feldern, die die Engine meldet. Sie bleibt nach dem Lauf im Zielordner.",
        "Одна строка на запись, с полями, которые сообщает движок. Файл остаётся в папке приёмника после запуска.",
        "每条记录一行，包含引擎报告的字段。运行结束后它留在目标文件夹中。",
        "Kayıt başına bir satır, motorun bildirdiği alanlarla. Çalıştırmadan sonra hedef klasörde kalır."),
})

NEW.update({
    # The report path sits on its own line: a path wrapped mid-token inside an
    # Arabic sentence reads in the right order but looks like a broken string,
    # and a path is the one thing on the screen a person may need to type.
    "ext.report.at": (
        "محفوظ في",
        "Kept at",
        "Conservé ici",
        "Guardado en",
        "Liegt hier",
        "Хранится здесь",
        "保存在",
        "Şurada duruyor"),
})

NEW.update({
    # His credit, under his name in the About screen: he asked for it on 12 Dec.
    # "ARA" stays as he wrote it, because it is his and I do not know whether it
    # stands for something; the word around it is the interface's language, the
    # way every other line on that screen is.
    "a.dev.ara": (
        "(وكيل ARA)", "(ARA Agent)", "(agent ARA)", "(agente ARA)",
        "(ARA-Agent)", "(агент ARA)", "（ARA 代理）", "(ARA ajanı)"),
})

def main():
    table = read_table()
    before = len(table)
    sys.path.insert(0, '/tmp')
    try:
        import extra_strings
        table.update({k: tuple(v) + ('',) * (len(LANGS) - len(v)) for k, v in extra_strings.EXTRA.items()})
    except Exception as e:  # noqa: BLE001
        print(f"warning: EXTRA not merged ({e})")
    table.update({k: tuple(v) + ('',) * (len(LANGS) - len(v)) for k, v in NEW.items()})
    table = merge_languages(table)
    write_table(table)
    write_loc(table)
    print(f"{before} keys -> {len(table)} keys")


if __name__ == '__main__':
    main()
