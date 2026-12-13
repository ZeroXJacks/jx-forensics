using System;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Input;
using JxForensics.Ui.Services;
using JxForensics.Ui.Strings;

namespace JxForensics.Ui.ViewModels;

/// <summary>
/// The Licence screen, day one: the machine code this computer offers, what to
/// do with it, and the licence once one is imported. There is no service URL in
/// this build, so this screen makes no network call at all; the licence file is
/// the source of truth for what the app may do.
///
/// The code is the engine's, never computed here: a second implementation that
/// drifts produces codes the issuer cannot match to a sale.
/// </summary>
public sealed class LicenceViewModel : ObservableObject
{
    private static readonly string[] ArabicMonths =
    {
        "يناير", "فبراير", "مارس", "أبريل", "مايو", "يونيو",
        "يوليو", "أغسطس", "سبتمبر", "أكتوبر", "نوفمبر", "ديسمبر",
    };

    private readonly IScanEngine _engine;
    private readonly Loc _loc;
    private string _machineCode = string.Empty;
    private int _facts;
    private int _factsPossible = 4;
    private bool _codeFailed;
    private bool _freeBuild = true;
    private bool _copied;
    private bool _hasLicence;
    private string _edition = "personal";
    private string _activated = string.Empty;

    public LicenceViewModel(IScanEngine engine, Loc loc)
    {
        _engine = engine;
        _loc = loc;
        LoadCommand = new RelayCommand(() => _ = LoadAsync());
        ImportCommand = new RelayCommand(() => _ = ImportAsync(), () => !FreeBuild);
    }

    public Loc Loc => _loc;

    public ICommand LoadCommand { get; }

    public ICommand ImportCommand { get; }

    /// <summary>Set by the window: the platform's file picker for a licence.</summary>
    public Func<Task<string?>>? PickLicenceAsync { get; set; }

    public string MachineCode => _machineCode;

    public bool HasMachineCode => _machineCode.Length > 0;

    /// <summary>
    /// The engine could not be asked, or would not answer. That is a state of
    /// its own: the screen says so and gives the one address that helps, rather
    /// than drawing an empty frame beside instructions to send a code that is
    /// not there.
    /// </summary>
    public bool CodeFailed => _codeFailed;

    public string FactsText => _loc.Format("lic.facts", _facts, _factsPossible);

    /// <summary>
    /// A code built from one readable fact is weak, and the screen says so
    /// instead of showing a full-looking code that means less than it looks.
    /// </summary>
    public bool WeakCode => _facts > 0 && _facts < 2;

    public bool FreeBuild => _freeBuild;

    public bool CanImport => !_freeBuild;

    public bool ShowStateA => !_hasLicence;

    public bool HasLicence => _hasLicence;

    public string CopyLabel => _copied ? Localization.T("lic.copied") : Localization.T("lic.copy");

    public string EditionText =>
        _edition == "commercial" ? Localization.T("lic.edition.commercial") : Localization.T("lic.edition.personal");

    public string TermsText =>
        _edition == "commercial" ? Localization.T("lic.terms.commercial") : Localization.T("lic.terms.personal");

    public string ActivatedText => _loc.Format("lic.activated", _activated);

    public async Task LoadAsync()
    {
        var code = await _engine.MachineCodeAsync(CancellationToken.None).ConfigureAwait(true);
        _codeFailed = code is null;
        if (code is not null)
        {
            _machineCode = code.Code;
            _facts = code.Components;
            _factsPossible = code.ComponentsPossible;
        }

        var status = await _engine.LicenseStatusAsync(CancellationToken.None).ConfigureAwait(true);
        _freeBuild = !status.IsPro;
        Raise(nameof(MachineCode));
        Raise(nameof(HasMachineCode));
        Raise(nameof(CodeFailed));
        Raise(nameof(FactsText));
        Raise(nameof(WeakCode));
        Raise(nameof(FreeBuild));
        Raise(nameof(CanImport));
    }

    public void MarkCopied()
    {
        _copied = true;
        Raise(nameof(CopyLabel));
    }

    /// <summary>
    /// Import the file the buyer was sent. The file is stored where the engine
    /// looks for it and then verified by the engine; nothing is assumed to be
    /// valid because it was picked.
    /// </summary>
    private async Task ImportAsync()
    {
        var picked = PickLicenceAsync is null ? null : await PickLicenceAsync().ConfigureAwait(true);
        if (string.IsNullOrEmpty(picked))
        {
            return;
        }

        var status = await _engine.ImportLicenceAsync(picked, CancellationToken.None).ConfigureAwait(true);
        if (!status.IsPro)
        {
            // The file did not verify, or this build cannot verify it. Either
            // way the screen stays where it was; a licence that does not verify
            // is not a licence.
            return;
        }

        _hasLicence = true;
        _activated = FormatDate(DateTimeOffset.Now);
        Raise(nameof(ShowStateA));
        Raise(nameof(HasLicence));
        Raise(nameof(EditionText));
        Raise(nameof(TermsText));
        Raise(nameof(ActivatedText));
    }

    /// <summary>Dates as the screen's contract writes them: 13 ديسمبر 2026.</summary>
    public static string FormatDate(DateTimeOffset when) =>
        Localization.Language == Lang.Arabic
            ? $"{when.Day} {ArabicMonths[when.Month - 1]} {when.Year}"
            : when.ToString("d MMM yyyy", CultureInfo.InvariantCulture);
}
