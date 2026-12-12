using System;
using System.Globalization;
using Avalonia.Data.Converters;
using Avalonia.Media;

namespace JxForensics.Ui.Converters;

/// <summary>
/// Picks one of two brushes from a bool. Used for the "which step is open"
/// styling, where the alternative would be two overlapping borders per control.
/// </summary>
public sealed class BoolBrushConverter : IValueConverter
{
    public IBrush? True { get; set; }

    public IBrush? False { get; set; }

    public object? Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is true ? True : False;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}
