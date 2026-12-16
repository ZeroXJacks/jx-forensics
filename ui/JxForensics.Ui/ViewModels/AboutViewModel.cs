using JxForensics.Ui.Strings;

namespace JxForensics.Ui.ViewModels;

/// <summary>
/// The About page, as designed: the mark, the tagline in the product's own
/// words, the three principles, the limits stated plainly, and the developer
/// block with "(ARA Agent)" rendered literally under his name.
/// </summary>
public sealed class AboutViewModel
{
    private readonly Loc _loc;

    public AboutViewModel(Loc loc) => _loc = loc;

    public Loc Loc => _loc;

    public string Version => "1.0.3";

    public string BuildDate => "2026-12-16";

    public string DeveloperName => Localization.Language == Lang.Arabic ? "إبراهيم زين" : "Ibrahim Zein";
}
