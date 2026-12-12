using System.Threading.Tasks;
using Avalonia.Controls;
using Avalonia.Markup.Xaml;
using Avalonia.Platform.Storage;
using JxForensics.Ui.ViewModels;

namespace JxForensics.Ui;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        DataContextChanged += (_, _) => WirePickers();
        Opened += async (_, _) =>
        {
            if (DataContext is MainWindowViewModel vm)
            {
                await vm.RefreshLicenseAsync();
            }
        };
    }

    private void InitializeComponent() => AvaloniaXamlLoader.Load(this);

    private void WirePickers()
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
                    new FilePickerFileType("Disk images")
                    {
                        Patterns = new[] { "*.dd", "*.img", "*.raw", "*.bin" },
                    },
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
    }
}
