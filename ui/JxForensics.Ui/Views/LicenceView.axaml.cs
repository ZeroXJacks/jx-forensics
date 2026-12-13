using Avalonia.Controls;
using Avalonia.Interactivity;
using JxForensics.Ui.ViewModels;

namespace JxForensics.Ui.Views;

public partial class LicenceView : UserControl
{
    public LicenceView()
    {
        InitializeComponent();
        AttachedToVisualTree += (_, _) =>
        {
            if (DataContext is LicenceViewModel vm)
            {
                vm.LoadCommand.Execute(null);
            }
        };
    }

    private async void OnCopy(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not LicenceViewModel vm || !vm.HasMachineCode)
        {
            return;
        }

        var clipboard = TopLevel.GetTopLevel(this)?.Clipboard;
        if (clipboard is not null)
        {
            await clipboard.SetTextAsync(vm.MachineCode);
            vm.MarkCopied();
        }
    }
}
