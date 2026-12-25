using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using Xunit;

/// <summary>
/// Contrast, measured from the theme's own colours rather than judged by eye.
///
/// Every text pair the interface draws is listed with the ratio it needs: 4.5:1
/// for body and small text, 3:1 for the large verdict band ink. The light theme
/// shipped an ink at 3.84:1 on its own background, which is below the floor for
/// the small labels it was used for, and nothing caught it because nobody had
/// written the number down. This test writes it down.
/// </summary>
public class ContrastTests
{
    private static readonly string[] Themes = { "Light", "Dark", "HighContrast" };

    /// <summary>Every pair the interface draws, and the ratio it has to clear.</summary>
    public static IEnumerable<object[]> Pairs() => new[]
    {
        // body text on each surface it sits on
        new object[] { "InkBrush", "Bg0Brush", 4.5 },
        new object[] { "InkBrush", "Bg1Brush", 4.5 },
        new object[] { "InkBrush", "Bg2Brush", 4.5 },
        new object[] { "InkBrush", "Bg3Brush", 4.5 },
        // secondary text
        new object[] { "Ink2Brush", "Bg0Brush", 4.5 },
        new object[] { "Ink2Brush", "Bg1Brush", 4.5 },
        // small labels and the engine's notes: the size that needs the most
        new object[] { "Ink3Brush", "Bg0Brush", 4.5 },
        new object[] { "Ink3Brush", "Bg1Brush", 4.5 },
        new object[] { "Ink3Brush", "Bg2Brush", 4.5 },
        new object[] { "Ink3Brush", "Bg3Brush", 4.5 },
        // the counts that carry a verdict of their own
        new object[] { "OkBrush", "Bg0Brush", 4.5 },
        new object[] { "OkBrush", "Bg1Brush", 4.5 },
        new object[] { "DangerBrush", "Bg0Brush", 4.5 },
        new object[] { "DangerBrush", "Bg1Brush", 4.5 },
        new object[] { "WarnBrush", "Bg0Brush", 4.5 },
        new object[] { "WarnBrush", "Bg1Brush", 4.5 },
        // the brand mark and the method chips
        new object[] { "SpotBrush", "Bg0Brush", 4.5 },
        new object[] { "MethodMftBrush", "Bg1Brush", 4.5 },
        // a filled button
        new object[] { "AccentInkBrush", "AccentBrush", 4.5 },
    };

    [Theory]
    [MemberData(nameof(Pairs))]
    public void Every_text_pair_clears_its_floor_in_every_theme(string ink, string surface, double need)
    {
        foreach (var theme in Themes)
        {
            var colours = Colours(theme);
            Assert.True(colours.ContainsKey(ink), $"{theme} has no {ink}");
            Assert.True(colours.ContainsKey(surface), $"{theme} has no {surface}");
            var ratio = Ratio(colours[ink], colours[surface]);
            Assert.True(
                ratio >= need,
                $"{theme}: {ink} {colours[ink]} on {surface} {colours[surface]} is "
                + $"{ratio.ToString("0.00", CultureInfo.InvariantCulture)}:1, needs {need}:1");
        }
    }

    private static Dictionary<string, string> Colours(string theme)
    {
        var path = Path.Combine(RepoRoot(), "ui", "JxForensics.Ui", "Theme", theme + ".axaml");
        var text = File.ReadAllText(path);
        return Regex.Matches(text, "x:Key=\"(\\w+)\"\\s+Color=\"(#[0-9A-Fa-f]{6,8})\"")
            .ToDictionary(m => m.Groups[1].Value, m => m.Groups[2].Value);
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Cargo.toml")))
        {
            dir = dir.Parent;
        }

        Assert.NotNull(dir);
        return dir!.FullName;
    }

    private static double Ratio(string foreground, string background)
    {
        var a = Luminance(foreground);
        var b = Luminance(background);
        return (Math.Max(a, b) + 0.05) / (Math.Min(a, b) + 0.05);
    }

    private static double Luminance(string colour)
    {
        var hex = colour.TrimStart('#');
        if (hex.Length == 8)
        {
            // AARRGGBB: the alpha is not part of the ratio, and a translucent
            // brush over a surface is measured as its solid colour here.
            hex = hex[2..];
        }

        var r = Channel(Convert.ToInt32(hex[..2], 16));
        var g = Channel(Convert.ToInt32(hex[2..4], 16));
        var b = Channel(Convert.ToInt32(hex[4..6], 16));
        return 0.2126 * r + 0.7152 * g + 0.0722 * b;

        static double Channel(int value)
        {
            var v = value / 255.0;
            return v <= 0.03928 ? v / 12.92 : Math.Pow((v + 0.055) / 1.055, 2.4);
        }
    }
}
