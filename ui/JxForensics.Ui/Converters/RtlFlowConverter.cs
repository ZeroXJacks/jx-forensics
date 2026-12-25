using System;
using System.Globalization;
using Avalonia.Data.Converters;
using Avalonia.Media;

namespace JxForensics.Ui.Converters;

/// <summary>
/// The direction a piece of text reads in, from its own first strong character.
///
/// The interface's direction is the language's, but a sentence is not always
/// the interface's language: the engine writes its notes in English, and in an
/// Arabic session those paragraphs were laid out right to left, which centres
/// and rags the wrong edge and makes a technical sentence hard to read. The
/// text's own first strong character is the honest answer, and it also keeps a
/// localized Arabic note right to left without a second rule.
/// </summary>
public sealed class RtlFlowConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        IsRightToLeft(value as string) ? FlowDirection.RightToLeft : FlowDirection.LeftToRight;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();

    /// <summary>True when the first letter the string carries is a right-to-left one.</summary>
    public static bool IsRightToLeft(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return false;
        }

        foreach (var ch in text)
        {
            // Digits, punctuation and spaces say nothing about direction; the
            // first character that does decides.
            if (!char.IsLetter(ch))
            {
                continue;
            }

            return ch >= '\u0590' && ch <= '\u08FF';
        }

        return false;
    }
}
