using System;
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
        };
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
                Title = "NTFS image",
                AllowMultiple = false,
                FileTypeFilter = new[]
                {
                    new FilePickerFileType("Disk images") { Patterns = new[] { "*.dd", "*.img", "*.raw", "*.bin", "*.e01", "*.E01" } },
                    new FilePickerFileType("All files") { Patterns = new[] { "*" } },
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

        vm.Licence.PickLicenceAsync = async () =>
        {
            var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                Title = "Licence file",
                AllowMultiple = false,
                FileTypeFilter = new[]
                {
                    new FilePickerFileType("Licence") { Patterns = new[] { "*.license", "*.txt" } },
                    new FilePickerFileType("All files") { Patterns = new[] { "*" } },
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
