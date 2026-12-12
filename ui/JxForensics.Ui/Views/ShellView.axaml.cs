using Avalonia.Controls;
using Avalonia.Markup.Xaml;

namespace JxForensics.Ui.Views;

public partial class ShellView : UserControl
{
    public ShellView() => AvaloniaXamlLoader.Load(this);
}
