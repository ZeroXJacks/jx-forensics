using System;
using System.Collections.Generic;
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
    private bool _codeFailed;
    private bool _copied;
    private LicenceInfo _info = new(false, LicenceState.Unknown);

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

    /// <summary>
    /// A code built from one readable fact is weak, and the screen says so
    /// instead of showing a full-looking code that means less than it looks.
    /// </summary>
    public bool WeakCode => _facts > 0 && _facts < 2;

    /// <summary>This build carries a licence verifier, so a file can be imported.</summary>
    /// <summary>What the licence covers, from the engine's report.</summary>
    public IReadOnlyList<string> Features => _info.Features ?? Array.Empty<string>();

    /// <summary>
    /// Called after the licence is read or imported, so the rest of the window
    /// can follow it: the source screen's paid rows depend on these features.
    /// </summary>
    public Action? Changed { get; set; }

    public bool FreeBuild => !_info.Verifier && !_info.IsUnknown;

    /// <summary>
    /// True when this build carries a licence verifier. The source screen uses it
    /// to say "needs a licence file" instead of "paid edition only", so a buyer of
    /// the paid build is never told the capability is missing from their build.
    /// </summary>
    public bool HasVerifier => _info.Verifier;

    /// <summary>
    /// Import is offered whenever the build can verify a licence, not only when
    /// one is already loaded. Gating it on "a licence is active" is what left a
    /// paid buyer on a dead screen saying "free edition".
    /// </summary>
    public bool CanImport => _info.Verifier;

    /// <summary>
    /// The heading for a build that cannot take a licence at all. The free
    /// edition used to open with "you need a licence file for this computer",
    /// which invites a file that build can never accept.
    /// </summary>
    public bool NeedsLicenceHeading => !FreeBuild;

    /// <summary>
    /// The numbered steps are how a licence is bought and imported, so they
    /// belong to a build that can import one. The free edition showed them and
    /// then said import is not available, which is two contradictory lines on
    /// one card.
    /// </summary>
    public bool ShowLicenceSteps => HasMachineCode && !FreeBuild;

    public bool ShowStateA => !_info.IsLicensed;

    public bool HasLicence => _info.IsLicensed;

    /// <summary>A licence file was found and refused. The engine's sentence is
    /// shown as it wrote it: it names what failed and what to do next.</summary>
    public bool ShowRefusal => _info.IsRefused && _info.Message.Length > 0;

    /// <summary>
    /// The refusal in the interface's own language. The engine's sentence is
    /// written for a log and stays English; the code is what the screen
    /// translates, and anything without a translation falls back to it rather
    /// than showing an empty panel.
    /// </summary>
    public string RefusalText => _info.Code switch
    {
        "E_MACHINE" => Localization.T("lic.refuse.E_MACHINE"),
        "E_SIG" => Localization.T("lic.refuse.E_SIG"),
        "E_EXPIRED" => Localization.T("lic.refuse.E_EXPIRED"),
        "E_UNREADABLE" => Localization.T("lic.refuse.E_UNREADABLE"),
        "E_MISSING" => Localization.T("lic.refuse.E_MISSING"),
        _ => _info.Message,
    };

    // One row per fact, so the card can be read down the page instead of
    // through a paragraph.
    public string EditionRowLabel => Localization.T("lic.row.edition");
    public string ThisMachineRowLabel => Localization.T("lic.row.thisMachine");
    public string ActivatedRowLabel => Localization.T("lic.row.activated");
    public string ValidForRowLabel => Localization.T("lic.row.validFor");
    public string ExpiryRowLabel => Localization.T("lic.row.expiry");
    // The value never repeats the label: the row reads "Edition | Personal",
    // not "Edition | Edition: Personal".
    public string EditionRowValue => _info.Edition == "commercial"
        ? Localization.T("lic.edition.commercialValue")
        : Localization.T("lic.edition.personalValue");

    public string ThisMachineRowValue => Localization.T("lic.thisLicensedValue");

    public string ActivatedRowValue => _info.Activated is { } when ? FormatDate(when) : string.Empty;

    public string ValidForRowValue => Localization.T("lic.validForValue");

    /// <summary>The engine could not be asked about the licence at all.</summary>
    public bool ShowEngineUnknown => _info.IsUnknown;

    public string EngineUnknownText => _info.Message;

    public string CopyLabel => _copied ? Localization.T("lic.copied") : Localization.T("lic.copy");

    public string EditionText =>
        _info.Edition == "commercial"
            ? Localization.T("lic.edition.commercial")
            : Localization.T("lic.edition.personal");

    /// <summary>
    /// The signed terms in the interface's language. The licence itself carries
    /// the English string, because the canonical payload is ASCII; the screen
    /// shows the same term translated, so an Arabic window is not half English.
    /// An edition this build does not know falls back to the licence's own text.
    /// </summary>
    public string TermsText => _info.Edition switch
    {
        "commercial" => Localization.T("lic.terms.commercial"),
        "personal" => Localization.T("lic.terms.personal"),
        _ => _info.Terms,
    };

    /// <summary>When the licence was issued, from the licence itself.</summary>
    public string ActivatedText => _info.Activated is { } when
        ? _loc.Format("lic.activated", FormatDate(when))
        : string.Empty;

    public bool HasActivated => _info.Activated is not null;

    /// <summary>An expiry line, when the licence has one. Perpetual licences say
    /// nothing rather than inventing a date.</summary>
    public string ExpiresText => _info.Expires is { } when
        ? _loc.Format("lic.expires", FormatDate(when))
        : Localization.T("lic.neverExpires");


    public async Task LoadAsync()
    {
        var code = await _engine.MachineCodeAsync(CancellationToken.None).ConfigureAwait(true);
        _codeFailed = code is null;
        if (code is not null)
        {
            _machineCode = code.Code;
            _facts = code.Components;
        }

        _info = await _engine.LicenseStatusAsync(CancellationToken.None).ConfigureAwait(true);
        RaiseAll();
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

        // The engine verifies and installs in one step, and answers with what the
        // file amounts to. A refusal is an answer, not an exception: the screen
        // shows the sentence the engine wrote instead of silently staying put.
        _info = await _engine.ImportLicenceAsync(picked, CancellationToken.None).ConfigureAwait(true);
        RaiseAll();
    }

    private void RaiseAll()
    {
        Raise(nameof(MachineCode));
        Raise(nameof(HasMachineCode));
        Raise(nameof(CodeFailed));
        Raise(nameof(WeakCode));
        Raise(nameof(FreeBuild));
        Raise(nameof(HasVerifier));
        Raise(nameof(NeedsLicenceHeading));
        Raise(nameof(ShowLicenceSteps));
        Raise(nameof(Features));
        Changed?.Invoke();
        Raise(nameof(CanImport));
        Raise(nameof(ShowStateA));
        Raise(nameof(HasLicence));
        Raise(nameof(ShowRefusal));
        Raise(nameof(RefusalText));
        Raise(nameof(ShowEngineUnknown));
        Raise(nameof(EngineUnknownText));
        Raise(nameof(EditionText));
        Raise(nameof(TermsText));
        Raise(nameof(ActivatedText));
        Raise(nameof(HasActivated));
        Raise(nameof(ExpiresText));
        // the rows are separate bindings, so they need raising too, or a row
        // keeps whatever it drew before the licence was read
        Raise(nameof(EditionRowValue));
        Raise(nameof(ActivatedRowValue));
        Raise(nameof(ValidForRowValue));
        Raise(nameof(RefusalText));
    }

    /// <summary>Dates as the screen's contract writes them: 13 ديسمبر 2026.</summary>
    public static string FormatDate(DateTimeOffset when) =>
        Localization.Language == Lang.Arabic
            ? $"{when.Day} {ArabicMonths[when.Month - 1]} {when.Year}"
            : when.ToString("d MMM yyyy", Localization.Culture(Localization.Language));
}
