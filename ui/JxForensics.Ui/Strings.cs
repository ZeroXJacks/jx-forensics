using System;
using System.Collections.Generic;

namespace JxForensics.Ui;

/// <summary>
/// Every user-visible string, in one table, so a new language is a data change
/// and no text is baked into a control. Arabic is the default.
/// </summary>
public static class Strings
{
    public enum Lang
    {
        Arabic,
        English,
    }

    private static readonly Dictionary<string, (string Ar, string En)> Table = new()
    {
        ["app.title"] = ("JX Forensics", "JX Forensics"),
        ["app.subtitle"] = ("استرجاع الملفات المحذوفة من صورة قرص", "Deleted-file recovery from a disk image"),
        ["action.open"] = ("فتح صورة…", "Open image…"),
        ["action.scan"] = ("بدء الفحص", "Start scan"),
        ["action.extract"] = ("استخراج النتائج", "Extract results"),
        ["action.language"] = ("English", "العربية"),
        ["safety.no_write"] = ("لا كتابة على القرص الأصلي", "Never write to the source"),
        ["safety.no_write_detail"] = (
            "المحرك يفتح الصورة للقراءة فقط، والاستخراج لا يمكن أن يكون على نفس الصورة.",
            "The engine opens the image read-only, and extraction cannot target the image itself."),
        ["col.name"] = ("الاسم", "Name"),
        ["col.path"] = ("المسار", "Path"),
        ["col.size"] = ("الحجم", "Size"),
        ["col.confidence"] = ("الثقة", "Confidence"),
        ["col.verdict"] = ("الحالة", "Verdict"),
        ["state.no_image"] = ("لم يتم اختيار صورة", "No image selected"),
        ["state.scanning"] = ("جارٍ الفحص…", "Scanning…"),
        ["state.done"] = ("انتهى الفحص", "Scan finished"),
        ["state.error"] = ("خطأ", "Error"),
        ["summary"] = ("{0} سجل محذوف", "{0} deleted record(s)"),
        ["edition.free"] = ("النسخة المجانية", "Free edition"),
        ["edition.pro"] = ("النسخة المدفوعة", "Pro edition"),
    };

    public static Lang Current { get; set; } = Lang.Arabic;

    public static bool IsRightToLeft => Current == Lang.Arabic;

    public static string Get(string key)
    {
        if (!Table.TryGetValue(key, out var pair))
        {
            return key;
        }

        return Current == Lang.Arabic ? pair.Ar : pair.En;
    }

    public static void Toggle() =>
        Current = Current == Lang.Arabic ? Lang.English : Lang.Arabic;

    public static string Format(string key, params object[] args) =>
        string.Format(Get(key), args);
}
