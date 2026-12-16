using System;
using Avalonia;
using Avalonia.Headless.XUnit;
using Avalonia.Platform;
using JxForensics.Ui;
using Xunit;

/// <summary>
/// The app icon has to reach three places: the executable's resources (Windows
/// Explorer and the file-properties dialog, checked by the packaging script),
/// the window (the titlebar and, on Linux, the window-list atom), and the
/// Avalonia resource set the window loads it from. This covers the last two, so
/// a renamed or dropped asset fails here instead of shipping as a blank icon.
/// </summary>
public class IconTests
{
    private static readonly Uri AppIcon = new("avares://JxForensics.Ui/Assets/app-256.png");

    [AvaloniaFact]
    public void The_icon_asset_is_embedded_in_the_assembly()
    {
        Assert.True(AssetLoader.Exists(AppIcon), $"{AppIcon} is not in the assembly resources");
    }

    [AvaloniaFact]
    public void The_window_carries_the_app_icon()
    {
        var window = new MainWindow();

        Assert.NotNull(window.Icon);

        using var stream = AssetLoader.Open(AppIcon);
        var bitmap = new Avalonia.Media.Imaging.Bitmap(stream);
        Assert.Equal(256, bitmap.PixelSize.Width);
        Assert.Equal(256, bitmap.PixelSize.Height);
    }
}
