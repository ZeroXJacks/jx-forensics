using System;
using System.IO;
using Avalonia.Controls;
using Avalonia.Markup.Xaml;
using Avalonia.Platform.Storage;
using JxForensics.Ui.Services;
using JxForensics.Ui.ViewModels;
using JxForensics.Ui.Views;

namespace JxForensics.Ui;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        AvaloniaXamlLoader.Load(this);
        DataContextChanged += (_, _) => Wire();
        Opened += (_, _) =>
        {
            if (DataContext is MainWindowViewModel vm)
            {
                ThemeService.Apply(vm.Theme);
            }

            FitToScreen();
        };
    }

    /// <summary>
    /// The window opens at the size it was designed at, but never wider than the
    /// screen it opens on: at 1440 wide on a 1400-wide display the right-hand
    /// column was cut off, and the panel it hid is the one with the Start button.
    /// </summary>
    private void FitToScreen()
    {
        var screen = Screens.ScreenFromWindow(this) ?? Screens.Primary;
        if (screen is null)
        {
            return;
        }

        var scale = screen.Scaling > 0 ? screen.Scaling : 1.0;
        var area = screen.WorkingArea;
        var maxWidth = (area.Width / scale) - 16;
        var maxHeight = (area.Height / scale) - 48;
        if (maxWidth <= 0 || maxHeight <= 0)
        {
            return;
        }

        if (Width > maxWidth)
        {
            Width = maxWidth;
        }

        if (Height > maxHeight)
        {
            Height = maxHeight;
        }

        // A minimum larger than the screen would pin the window off its edges.
        MinWidth = Math.Min(MinWidth, Width);
        MinHeight = Math.Min(MinHeight, Height);
    }

    private void Wire()
    {
        if (DataContext is not MainWindowViewModel vm)
        {
            return;
        }

        vm.PickImageAsync = async () =>
        {
            var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                Title = vm.Loc.SrcDropBig,
                AllowMultiple = false,
                FileTypeFilter = new[]
                {
                    new FilePickerFileType(vm.Loc.SrcPickerImages) { Patterns = new[] { "*.dd", "*.img", "*.raw", "*.bin", "*.e01", "*.E01", "*.ex01", "*.Ex01", "*.EX01" } },
                    new FilePickerFileType(vm.Loc.CommonPickerAll) { Patterns = new[] { "*" } },
                },
            });
            return files.Count > 0 ? files[0].TryGetLocalPath() : null;
        };

        vm.PickOutputAsync = async () =>
        {
            var folders = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
            {
                Title = "Recovery destination",
                AllowMultiple = false,
            });
            return folders.Count > 0 ? folders[0].TryGetLocalPath() : null;
        };

        vm.PickSavePathAsync = async (suggested, extension) =>
        {
            var name = Path.GetFileName(suggested);
            var kind = extension == "csv"
                ? new FilePickerFileType(vm.Loc.ExtReportManifest) { Patterns = new[] { "*.csv" } }
                : new FilePickerFileType(vm.Loc.ExtReportT) { Patterns = new[] { "*.jsonl" } };
            var file = await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
            {
                Title = vm.Loc.ExtReportSave,
                SuggestedFileName = name,
                DefaultExtension = extension,
                ShowOverwritePrompt = true,
                FileTypeChoices = new[] { kind },
            });
            return file?.TryGetLocalPath();
        };

        vm.Licence.PickLicenceAsync = async () =>
        {
            var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                Title = vm.Loc.LicImport,
                AllowMultiple = false,
                FileTypeFilter = new[]
                {
                    new FilePickerFileType(vm.Loc.LicTitle) { Patterns = new[] { "*.license", "*.txt" } },
                    new FilePickerFileType(vm.Loc.CommonPickerAll) { Patterns = new[] { "*" } },
                },
            });
            return files.Count > 0 ? files[0].TryGetLocalPath() : null;
        };

        vm.LanguageChanged += (_, _) => ShowShell(vm);
        ShowShell(vm);
    }

    /// <summary>
    /// One shell instance per language: the interface re-labels itself by being
    /// built again from the same view models, so nothing has to listen for a
    /// language change deep inside a template.
    /// </summary>
    private void ShowShell(MainWindowViewModel vm)
    {
        if (this.FindControl<ContentControl>("Host") is { } host)
        {
            host.Content = new ShellView { DataContext = vm };
        }
    }
}
