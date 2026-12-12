using System;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Markup.Xaml;
using Avalonia.Styling;
using JxForensics.Ui.ViewModels;

namespace JxForensics.Ui.Services;

/// <summary>
/// The three themes are three resource dictionaries of the same tokens. Swapping
/// one for another is the whole theme system: no control knows which theme it is
/// in, and every brush is a DynamicResource.
/// </summary>
public static class ThemeService
{
    public static void Apply(ThemeKind kind)
    {
        if (Application.Current is not { } app)
        {
            return;
        }

        var name = kind switch
        {
            ThemeKind.Dark => "Dark",
            ThemeKind.HighContrast => "HighContrast",
            _ => "Light",
        };

        var dictionary = (ResourceDictionary)AvaloniaXamlLoader.Load(
            new Uri($"avares://JxForensics.Ui/Theme/{name}.axaml"));

        app.Resources.MergedDictionaries.Clear();
        app.Resources.MergedDictionaries.Add(dictionary);

        // The window chrome follows the theme variant so the platform title bar
        // does not stay white behind a dark interface.
        if (app.ApplicationLifetime is Avalonia.Controls.ApplicationLifetimes.IClassicDesktopStyleApplicationLifetime desktop
            && desktop.MainWindow is { } window)
        {
            window.RequestedThemeVariant = kind == ThemeKind.Light ? ThemeVariant.Light : ThemeVariant.Dark;
        }
    }
}
