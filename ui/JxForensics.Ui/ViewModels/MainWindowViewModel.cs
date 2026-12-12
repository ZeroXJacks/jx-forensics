using System;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Input;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using JxForensics.Ui.Models;
using JxForensics.Ui.Services;

namespace JxForensics.Ui.ViewModels;

public sealed class MainWindowViewModel : INotifyPropertyChanged
{
    private readonly IScanEngine _engine;
    private string _imagePath = string.Empty;
    private string _status = Strings.Get("state.no_image");
    private string _summary = string.Empty;
    private string _edition = Strings.Get("edition.free");
    private bool _isPro;
    private bool _busy;

    public MainWindowViewModel()
        : this(new CliScanEngine())
    {
    }

    public MainWindowViewModel(IScanEngine engine)
    {
        _engine = engine;
        Records = new ObservableCollection<ScanRecord>();
        ToggleLanguageCommand = new RelayCommand(_ =>
        {
            ToggleLanguage();
            return Task.CompletedTask;
        });
        ScanCommand = new RelayCommand(async _ => await ScanAsync(), _ => HasImage && !Busy);
        OpenCommand = new RelayCommand(async _ => await OpenAsync());
        ExtractCommand = new RelayCommand(async _ => await ExtractAsync(), _ => HasImage && !Busy);
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    public ObservableCollection<ScanRecord> Records { get; }

    public ICommand OpenCommand { get; }

    public ICommand ScanCommand { get; }

    public ICommand ExtractCommand { get; }

    public ICommand ToggleLanguageCommand { get; }

    /// <summary>Set by the view: asks the user for a file.</summary>
    public Func<Task<string?>>? PickImageAsync { get; set; }

    /// <summary>Set by the view: asks the user for an output folder.</summary>
    public Func<Task<string?>>? PickOutputAsync { get; set; }

    public string ImagePath
    {
        get => _imagePath;
        private set
        {
            if (Set(ref _imagePath, value))
            {
                OnPropertyChanged(nameof(HasImage));
                RaiseCommandStates();
            }
        }
    }

    public bool HasImage => !string.IsNullOrEmpty(ImagePath);

    public string Status
    {
        get => _status;
        private set => Set(ref _status, value);
    }

    public string Summary
    {
        get => _summary;
        private set => Set(ref _summary, value);
    }

    public string Edition
    {
        get => _edition;
        private set => Set(ref _edition, value);
    }

    public bool IsPro
    {
        get => _isPro;
        private set => Set(ref _isPro, value);
    }

    public bool Busy
    {
        get => _busy;
        private set
        {
            if (Set(ref _busy, value))
            {
                RaiseCommandStates();
            }
        }
    }

    public FlowDirection Direction =>
        Strings.IsRightToLeft ? FlowDirection.RightToLeft : FlowDirection.LeftToRight;

    public string Title => Strings.Get("app.title");

    public string Subtitle => Strings.Get("app.subtitle");

    public string OpenLabel => Strings.Get("action.open");

    public string ScanLabel => Strings.Get("action.scan");

    public string ExtractLabel => Strings.Get("action.extract");

    public string LanguageLabel => Strings.Get("action.language");

    public string SafetyTitle => Strings.Get("safety.no_write");

    public string SafetyDetail => Strings.Get("safety.no_write_detail");

    public string ColumnName => Strings.Get("col.name");

    public string ColumnPath => Strings.Get("col.path");

    public string ColumnSize => Strings.Get("col.size");

    public string ColumnConfidence => Strings.Get("col.confidence");

    public string ColumnVerdict => Strings.Get("col.verdict");

    public async Task RefreshLicenseAsync(CancellationToken ct = default)
    {
        var status = await _engine.LicenseStatusAsync(ct).ConfigureAwait(true);
        IsPro = status.IsPro;
        Edition = Strings.Get(status.IsPro ? "edition.pro" : "edition.free");
    }

    private async Task OpenAsync()
    {
        if (PickImageAsync is null)
        {
            return;
        }

        var picked = await PickImageAsync().ConfigureAwait(true);
        if (!string.IsNullOrEmpty(picked))
        {
            ImagePath = picked;
            Records.Clear();
            Summary = string.Empty;
            Status = Strings.Get("state.no_image");
        }
    }

    /// <summary>Scan an image and fill the table. Public so a test can drive
    /// it without a window; the command calls the same path.</summary>
    public async Task ScanAsync(string imagePath)
    {
        ImagePath = imagePath;
        await ScanAsync().ConfigureAwait(true);
    }

    private async Task ScanAsync()
    {
        if (!HasImage || Busy)
        {
            return;
        }

        Busy = true;
        Status = Strings.Get("state.scanning");
        try
        {
            var records = await _engine.ScanAsync(ImagePath, null, null, CancellationToken.None)
                .ConfigureAwait(true);
            Records.Clear();
            foreach (var r in records)
            {
                Records.Add(r);
            }

            Summary = Strings.Format("summary", records.Count);
            Status = Strings.Get("state.done");
        }
        catch (Exception ex)
        {
            Status = $"{Strings.Get("state.error")}: {ex.Message}";
        }
        finally
        {
            Busy = false;
        }
    }

    private async Task ExtractAsync()
    {
        if (!HasImage || Busy || PickOutputAsync is null)
        {
            return;
        }

        var dir = await PickOutputAsync().ConfigureAwait(true);
        if (string.IsNullOrEmpty(dir))
        {
            return;
        }

        Busy = true;
        Status = Strings.Get("state.scanning");
        try
        {
            var records = await _engine.ScanAsync(ImagePath, dir, null, CancellationToken.None)
                .ConfigureAwait(true);
            Records.Clear();
            foreach (var r in records)
            {
                Records.Add(r);
            }

            Summary = Strings.Format("summary", records.Count);
            Status = Strings.Get("state.done");
        }
        catch (Exception ex)
        {
            Status = $"{Strings.Get("state.error")}: {ex.Message}";
        }
        finally
        {
            Busy = false;
        }
    }

    private void ToggleLanguage()
    {
        Strings.Toggle();
        OnPropertyChanged(nameof(Direction));
        OnPropertyChanged(nameof(Title));
        OnPropertyChanged(nameof(Subtitle));
        OnPropertyChanged(nameof(OpenLabel));
        OnPropertyChanged(nameof(ScanLabel));
        OnPropertyChanged(nameof(ExtractLabel));
        OnPropertyChanged(nameof(LanguageLabel));
        OnPropertyChanged(nameof(SafetyTitle));
        OnPropertyChanged(nameof(SafetyDetail));
        OnPropertyChanged(nameof(ColumnName));
        OnPropertyChanged(nameof(ColumnPath));
        OnPropertyChanged(nameof(ColumnSize));
        OnPropertyChanged(nameof(ColumnConfidence));
        OnPropertyChanged(nameof(ColumnVerdict));
        OnPropertyChanged(nameof(Status));
        OnPropertyChanged(nameof(Edition));
        Status = Records.Count == 0 ? Strings.Get("state.no_image") : Strings.Get("state.done");
        Edition = Strings.Get(IsPro ? "edition.pro" : "edition.free");
    }

    private void RaiseCommandStates()
    {
        (ScanCommand as RelayCommand)?.RaiseCanExecuteChanged();
        (ExtractCommand as RelayCommand)?.RaiseCanExecuteChanged();
    }

    private bool Set<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (Equals(field, value))
        {
            return false;
        }

        field = value;
        OnPropertyChanged(name);
        return true;
    }

    private void OnPropertyChanged(string? name) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}

/// <summary>Minimal ICommand, so the UI needs no MVVM package.</summary>
public sealed class RelayCommand : ICommand
{
    private readonly Func<object?, Task> _executeAsync;
    private readonly Func<object?, bool>? _canExecute;

    public RelayCommand(Func<object?, Task> executeAsync, Func<object?, bool>? canExecute = null)
    {
        _executeAsync = executeAsync;
        _canExecute = canExecute;
    }

    public event EventHandler? CanExecuteChanged;

    public bool CanExecute(object? parameter) => _canExecute?.Invoke(parameter) ?? true;

    public async void Execute(object? parameter) => await _executeAsync(parameter).ConfigureAwait(true);

    public void RaiseCanExecuteChanged() => CanExecuteChanged?.Invoke(this, EventArgs.Empty);
}
