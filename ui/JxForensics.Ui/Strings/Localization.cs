using System;
using System.ComponentModel;
using System.Globalization;

namespace JxForensics.Ui.Strings;

public enum Lang
{
    Arabic,
    English,
}

/// <summary>
/// One switch for language. Nothing in the views holds text of its own: every
/// label reads <c>Loc["key"]</c>, so the Arabic and English interfaces are the
/// same layout driven by one table, and adding a language is a data change.
/// </summary>
public static class Localization
{
    public static Lang Language { get; private set; } = Lang.Arabic;

    public static event EventHandler? Changed;

    public static bool IsRightToLeft => Language == Lang.Arabic;

    public static string T(string key)
    {
        if (!StringTable.All.TryGetValue(key, out var pair))
        {
            return key;
        }

        var text = Language == Lang.Arabic ? pair.Ar : pair.En;
        return string.IsNullOrEmpty(text) ? key : text;
    }

    public static string F(string key, params object[] args) =>
        string.Format(CultureInfo.InvariantCulture, T(key), args);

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

/// <summary>
/// The binding surface for the table: <c>{Binding Loc[src.title]}</c>. Raises a
/// change for every index when the language flips, so a live window re-labels
/// itself instead of being rebuilt.
/// </summary>
public sealed class Loc : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;

    public string this[string key] => Localization.T(key);

    public void Refresh() => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs("Item[]"));
}
