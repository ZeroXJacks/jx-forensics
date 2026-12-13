using System;
using System.Collections.Generic;
using System.Globalization;

namespace JxForensics.Ui.Strings;

/// <summary>The languages the interface speaks, in the order the picker shows them.</summary>
public enum Lang
{
    Arabic,
    English,
    French,
    Spanish,
    German,
    Russian,
    ChineseSimplified,
    Turkish,
}

/// <summary>
/// One switch for language. Nothing in the views holds text of its own: every
/// label reads <c>Loc</c>, so every language is the same layout driven by one
/// table, and adding a language is a data change.
/// </summary>
public static class Localization
{
    public static readonly IReadOnlyList<Lang> All = new[]
    {
        Lang.Arabic, Lang.English, Lang.French, Lang.Spanish,
        Lang.German, Lang.Russian, Lang.ChineseSimplified, Lang.Turkish,
    };

    public static Lang Language { get; private set; } = Lang.Arabic;

    public static event EventHandler? Changed;

    public static bool IsRightToLeft => Language == Lang.Arabic;

    /// <summary>
    /// A language's own name: a picker that names languages in a language you
    /// cannot read is no help to the person looking for theirs.
    /// </summary>
    public static string NativeName(Lang lang) => lang switch
    {
        Lang.Arabic => "العربية",
        Lang.English => "English",
        Lang.French => "Français",
        Lang.Spanish => "Español",
        Lang.German => "Deutsch",
        Lang.Russian => "Русский",
        Lang.ChineseSimplified => "中文",
        _ => "Türkçe",
    };

    /// <summary>A stable short code, for the settings file.</summary>
    public static string Code(Lang lang) => lang switch
    {
        Lang.Arabic => "ar",
        Lang.English => "en",
        Lang.French => "fr",
        Lang.Spanish => "es",
        Lang.German => "de",
        Lang.Russian => "ru",
        Lang.ChineseSimplified => "zh",
        _ => "tr",
    };

    public static Lang FromCode(string? code) => code switch
    {
        "ar" => Lang.Arabic,
        "fr" => Lang.French,
        "es" => Lang.Spanish,
        "de" => Lang.German,
        "ru" => Lang.Russian,
        "zh" => Lang.ChineseSimplified,
        "tr" => Lang.Turkish,
        _ => Lang.English,
    };

    public static CultureInfo Culture(Lang lang) => lang switch
    {
        Lang.Arabic => new CultureInfo("ar-EG"),
        Lang.French => new CultureInfo("fr-FR"),
        Lang.Spanish => new CultureInfo("es-ES"),
        Lang.German => new CultureInfo("de-DE"),
        Lang.Russian => new CultureInfo("ru-RU"),
        Lang.ChineseSimplified => new CultureInfo("zh-CN"),
        Lang.Turkish => new CultureInfo("tr-TR"),
        _ => new CultureInfo("en-US"),
    };

    /// <summary>
    /// The embedded font is Inter, which carries Latin and Cyrillic but no
    /// Chinese. Asking for it and letting empty boxes come out would be worse
    /// than not offering the language, so Chinese names system CJK faces first
    /// and keeps Inter last as the fallback for the Latin text on the screen.
    /// </summary>
    public static string FontFamily(Lang lang) => lang switch
    {
        Lang.Arabic => "Noto Sans Arabic",
        Lang.ChineseSimplified =>
            "Microsoft YaHei UI, Microsoft YaHei, Noto Sans CJK SC, Noto Sans SC, Source Han Sans SC, PingFang SC, WenQuanYi Zen Hei, Noto Sans Arabic",
        _ => "Inter, Noto Sans Arabic",
    };

    public static string T(string key)
    {
        if (!StringTable.All.TryGetValue(key, out var t))
        {
            return key;
        }

        var text = Language switch
        {
            Lang.Arabic => t.Ar,
            Lang.French => t.Fr,
            Lang.Spanish => t.Es,
            Lang.German => t.De,
            Lang.Russian => t.Ru,
            Lang.ChineseSimplified => t.Zh,
            Lang.Turkish => t.Tr,
            _ => t.En,
        };

        // A language with no translation for a key reads English: never a key
        // name and never an empty line.
        if (string.IsNullOrEmpty(text))
        {
            text = t.En;
        }

        return string.IsNullOrEmpty(text) ? key : text;
    }

    public static string F(string key, params object[] args) =>
        string.Format(Culture(Language), T(key), args);

    public static void Set(Lang lang)
    {
        if (Language == lang)
        {
            return;
        }

        Language = lang;
        Changed?.Invoke(null, EventArgs.Empty);
    }
}
