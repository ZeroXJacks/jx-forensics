using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Input;
using JxForensics.Ui.Services;
using JxForensics.Ui.Strings;

namespace JxForensics.Ui.ViewModels;

public enum Step
{
    Source,
    Results,
    Extract,
    Licence,
    About,
}

public enum ThemeKind
{
    Light,
    Dark,
    HighContrast,
}

/// <summary>
/// The window: which step is open, which theme, which language. The four
/// screens are separate view models so each one owns only its own state.
/// </summary>
public sealed class MainWindowViewModel : ObservableObject
{
    private readonly IScanEngine _engine;
    private Loc _loc = new();
    private Step _step = Step.Source;
    private ThemeKind _theme = ThemeKind.Light;
    private Lang _language = Localization.FromCode(UiSettings.Load().Language);
    private LanguageOption? _selectedLanguage;
    private string _imageName = string.Empty;
    private bool _menuOpen;

    public MainWindowViewModel(IScanEngine? engine = null)
    {
        _engine = engine ?? new CliScanEngine();
        Source = new SourceViewModel(_engine, _loc);
        Results = new ResultsViewModel(_loc);
        Extract = new ExtractViewModel(_engine, _loc);
        About = new AboutViewModel(_loc);
        Licence = new LicenceViewModel(_engine, _loc);
        Source.ScanCompleted += OnScanCompleted;
        // A carved item's extract button runs the same pass the extraction
        // screen runs: one scan, records to the destination, carved bytes to
        // <destination>/carved. If no destination is set yet, it takes the user
        // to that screen to choose one rather than guessing a folder.
        Results.CarvedExtractRequested = () =>
        {
            Step = Step.Extract;
            if (Extract.CanRun)
            {
                Extract.RunCommand.Execute(null);
            }
        };
        // The source screen's paid rows are the licence's business, so the
        // licence tells it when it changes and the app reads it once at start
        // rather than only when someone opens the Licence screen.
        Licence.Changed = () =>
        {
            Source.LicenceFeatures = Licence.Features;
            Source.PaidBuild = Licence.HasVerifier;
            Source.BuildMethods();
        };
        _ = Licence.LoadAsync();
        Source.PickImageAsync = () => PickImageAsync?.Invoke() ?? Task.FromResult<string?>(null);
        Extract.PickDestinationAsync = () => PickOutputAsync?.Invoke() ?? Task.FromResult<string?>(null);
        Extract.PickSavePathAsync = (suggested, extension) =>
            PickSavePathAsync?.Invoke(suggested, extension) ?? Task.FromResult<string?>(null);
        GoSourceCommand = new RelayCommand(() => Step = Step.Source);
        GoResultsCommand = new RelayCommand(() => Step = Step.Results);
        GoExtractCommand = new RelayCommand(() => Step = Step.Extract);
        GoLicenceCommand = new RelayCommand(() => Step = Step.Licence);
        GoAboutCommand = new RelayCommand(() => Step = Step.About);
        SetLightCommand = new RelayCommand(() => SetTheme(ThemeKind.Light));
        SetDarkCommand = new RelayCommand(() => SetTheme(ThemeKind.Dark));
        SetHighContrastCommand = new RelayCommand(() => SetTheme(ThemeKind.HighContrast));
        ToggleMenuCommand = new RelayCommand(() => MenuOpen = !MenuOpen);
        // The picker's own instances, kept so the ComboBox's selected item is
        // the same object it was given.
        Languages = Localization.All
            .Select(l => new LanguageOption(l, Localization.NativeName(l)))
            .ToList();
        _selectedLanguage = Languages.First(o => o.Lang == _language);
        Localization.Set(_language);
        ToggleLanguageCommand = new RelayCommand(ToggleLanguage);
        Source.BuildMethods();
        ApplyDirection();
    }

    public Loc Loc => _loc;

    public SourceViewModel Source { get; }

    public ResultsViewModel Results { get; }

    public ExtractViewModel Extract { get; }

    public LicenceViewModel Licence { get; }

    public AboutViewModel About { get; }

    /// <summary>Set by the window: platform file pickers.</summary>
    public Func<Task<string?>>? PickImageAsync { get; set; }

    public Func<Task<string?>>? PickOutputAsync { get; set; }

    /// <summary>Asks for a path to save a report to, suggested from the run's own.</summary>
    public Func<string, string, Task<string?>>? PickSavePathAsync { get; set; }

    /// <summary>Raised when the language changes, so the window can rebuild itself.</summary>
    public event EventHandler? LanguageChanged;

    public ICommand GoSourceCommand { get; }

    public ICommand GoResultsCommand { get; }

    public ICommand GoExtractCommand { get; }

    public ICommand GoLicenceCommand { get; }

    public ICommand GoAboutCommand { get; }

    public ICommand SetLightCommand { get; }

    public ICommand SetDarkCommand { get; }

    public ICommand SetHighContrastCommand { get; }

    public ICommand ToggleLanguageCommand { get; }

    /// <summary>
    /// The bar carries one button. Everything that is not the screen's own
    /// action lives behind it: the other screens, the theme and the language.
    /// </summary>
    public ICommand ToggleMenuCommand { get; }

    public bool MenuOpen
    {
        get => _menuOpen;
        private set => Set(ref _menuOpen, value);
    }

    /// <summary>The picker's options: each language in its own name.</summary>
    public IReadOnlyList<LanguageOption> Languages { get; }

    public LanguageOption? SelectedLanguage
    {
        get => _selectedLanguage;
        set
        {
            if (value is not null && value.Lang != _language)
            {
                SetLanguage(value.Lang);
            }
        }
    }

    /// <summary>The face this language needs. Inter has no Chinese, so Chinese
    /// asks for a system CJK face; Arabic keeps the face it shipped with.</summary>
    public string UiFontFamily => Localization.FontFamily(_language);

    public Step Step
    {
        get => _step;
        set
        {
            if (Set(ref _step, value))
            {
                Raise(nameof(CurrentView));
                Raise(nameof(IsSource));
                Raise(nameof(IsResults));
                Raise(nameof(IsExtract));
                Raise(nameof(IsLicence));
                Raise(nameof(IsAbout));
                Raise(nameof(SourceActive));
                Raise(nameof(ResultsActive));
                Raise(nameof(ExtractActive));
                Raise(nameof(LicenceActive));
                Raise(nameof(AboutActive));
                // Choosing a screen closes the menu it was chosen from.
                MenuOpen = false;
            }
        }
    }

    public object CurrentView => _step switch
    {
        Step.Results => Results,
        Step.Extract => Extract,
        Step.Licence => Licence,
        Step.About => About,
        _ => Source,
    };

    public bool IsSource => _step == Step.Source;

    public bool IsResults => _step == Step.Results;

    public bool IsExtract => _step == Step.Extract;

    public bool IsLicence => _step == Step.Licence;

    public bool IsAbout => _step == Step.About;

    public string SourceActive => _step == Step.Source ? "active" : string.Empty;

    public string ResultsActive => _step == Step.Results ? "active" : string.Empty;

    public string ExtractActive => _step == Step.Extract ? "active" : string.Empty;

    public string LicenceActive => _step == Step.Licence ? "active" : string.Empty;

    public string AboutActive => _step == Step.About ? "active" : string.Empty;

    public string SourceDone => _step > Step.Source ? "done" : string.Empty;

    public string ImageName
    {
        get => _imageName;
        private set => Set(ref _imageName, value);
    }

    public string CaseText => string.IsNullOrEmpty(_imageName) ? _loc.SrcTitle : _imageName;

    public ThemeKind Theme => _theme;

    public bool IsLight => _theme == ThemeKind.Light;

    public bool IsDark => _theme == ThemeKind.Dark;

    public bool IsHighContrast => _theme == ThemeKind.HighContrast;

    public Lang Language => _language;

    public bool IsArabic => _language == Lang.Arabic;

    public bool IsEnglish => _language == Lang.English;

    public Avalonia.Media.FlowDirection Direction =>
        _language == Lang.Arabic ? Avalonia.Media.FlowDirection.RightToLeft : Avalonia.Media.FlowDirection.LeftToRight;

    public string LanguageLabel => Localization.NativeName(_language);

    public void SetTheme(ThemeKind theme)
    {
        if (Set(ref _theme, theme, nameof(Theme)))
        {
            ThemeService.Apply(theme);
            Raise(nameof(IsLight));
            Raise(nameof(IsDark));
            Raise(nameof(IsHighContrast));
        }
    }

    private void ToggleLanguage() => SetLanguage(_language == Lang.Arabic ? Lang.English : Lang.Arabic);

    /// <summary>
    /// The language control is two named options, not a toggle. The shell
    /// re-labels itself by being built again, so choosing the option that is
    /// already on must do nothing rather than flip away from it.
    /// </summary>
    private void SetLanguage(Lang lang)
    {
        if (_language == lang)
        {
            return;
        }

        _language = lang;
        Localization.Set(_language);
        // A new Loc instance: every binding under it re-evaluates, so the whole
        // interface re-labels without a second table and without a restart.
        _loc = new Loc();
        Raise(nameof(Loc));
        Raise(nameof(Language));
        Raise(nameof(IsArabic));
        Raise(nameof(IsEnglish));
        Raise(nameof(Direction));
        Raise(nameof(LanguageLabel));
        _selectedLanguage = Languages.FirstOrDefault(o => o.Lang == lang);
        Raise(nameof(SelectedLanguage));
        Raise(nameof(UiFontFamily));
        // The choice outlives the process: next start reads it back.
        new UiSettings { Language = Localization.Code(lang) }.Save();
        Raise(nameof(CaseText));
        Source.BuildMethods();
        ApplyDirection();
        LanguageChanged?.Invoke(this, EventArgs.Empty);
    }

    private void ApplyDirection()
    {
        var rtl = _language == Lang.Arabic;
        Source.SetDirection(rtl);
        Results.SetDirection(rtl);
        Extract.SetDirection(rtl);
    }

    /// <summary>Load a finished scan into the three screens. Used by the app and by the render test.</summary>
    public void Load(ScanOutcome outcome, string imageName)
    {
        ImageName = imageName;
        Source.ApplyVolume(outcome.Volume);
        Raise(nameof(CaseText));
        Results.Load(outcome, imageName);
        Extract.SetImage(Source.ImagePath);
        Extract.SetPlan(outcome.Records);
    }

    private void OnScanCompleted(object? sender, ScanOutcome outcome)
    {
        ImageName = Source.ImageName;
        Raise(nameof(CaseText));
        Results.Load(outcome, Source.ImageName);
        Extract.SetImage(Source.ImagePath);
        Extract.SetPlan(outcome.Records);
        // A register with no rows is only an answer when the volume was read. A
        // scan that could not read the source stays on the source screen with the
        // reason on it, instead of showing an empty register that reads as
        // "nothing was found".
        if (outcome.Records.Count > 0 || Source.IsUsable)
        {
            Step = Step.Results;
        }
    }
}

/// <summary>One row of the language picker.</summary>
public sealed record LanguageOption(Lang Lang, string Name);
