using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Headless.XUnit;
using JxForensics.Ui;
using JxForensics.Ui.Models;
using JxForensics.Ui.Services;
using JxForensics.Ui.Strings;
using JxForensics.Ui.ViewModels;
using Xunit;

/// <summary>
/// The Licence screen against the engine, not against a story about the engine.
///
/// Two kinds of test live here. The parse tests pin how the engine's JSON turns
/// into what the screen draws, and they run everywhere. The render tests drive a
/// real binary: the free build, a paid build with no licence, a paid build
/// holding a licence for this computer, and a paid build holding a file that was
/// refused. Those need a licence minted for the machine they run on, which a
/// build agent cannot have, so they are skipped unless JX_PRO_CLI and JX_LICENCE
/// point at one; the run that produced the screenshots in the report set both.
/// </summary>
public class LicenceScreenTests
{
    private static string ShotsDir =>
        Environment.GetEnvironmentVariable("JX_SHOTS") ?? "/tmp/shots";

    // ------------------------------------------------------------------
    // what the engine's JSON becomes
    // ------------------------------------------------------------------

    [Fact]
    public void a_licensed_report_carries_edition_terms_and_dates()
    {
        const string json = """
        {
          "verifier": true,
          "state": "licensed",
          "edition": "commercial",
          "terms": "commercial: a business, or one person in the course of paid work",
          "issued_at": 1797120000,
          "expires_at": 1827619200,
          "features": ["scan.carve", "scan.usnjrnl"],
          "license_id": "abc",
          "machine_code": "UPRO1-0104"
        }
        """;

        var info = CliScanEngine.ParseLicenceReport(json, null);

        Assert.True(info.Verifier);
        Assert.Equal(LicenceState.Licensed, info.State);
        Assert.Equal("commercial", info.Edition);
        Assert.StartsWith("commercial:", info.Terms);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1797120000), info.Activated);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1827619200), info.Expires);
        Assert.Equal(new[] { "scan.carve", "scan.usnjrnl" }, info.Features);
    }

    [Fact]
    public void a_paid_build_with_no_licence_can_still_import()
    {
        const string json = """
        {"verifier": true, "state": "no_license", "features": [],
         "message": "no licence file found. Put yours at ..."}
        """;

        var info = CliScanEngine.ParseLicenceReport(json, null);

        // The two questions the screen has to keep apart: this build can verify
        // a licence, and there is not one loaded yet.
        Assert.True(info.Verifier);
        Assert.Equal(LicenceState.Free, info.State);
        Assert.False(info.IsLicensed);
        Assert.Contains("no licence file found", info.Message);
    }

    [Fact]
    public void a_refused_licence_keeps_the_engine_sentence()
    {
        const string json = """
        {"verifier": true, "state": "refused", "features": [],
         "message": "the licence at x was refused: E_MACHINE: this license was activated on a different machine (0 of the 2 required hardware facts match)."}
        """;

        var info = CliScanEngine.ParseLicenceReport(json, null);

        Assert.Equal(LicenceState.Refused, info.State);
        Assert.True(info.IsRefused);
        Assert.Contains("E_MACHINE", info.Message);
    }

    [Fact]
    public void the_free_build_has_no_verifier()
    {
        const string json = """
        {"verifier": false, "state": "not_in_this_build",
         "message": "not in this build: the licence verifier is part of the paid edition"}
        """;

        var info = CliScanEngine.ParseLicenceReport(json, null);

        Assert.False(info.Verifier);
        Assert.Equal(LicenceState.Free, info.State);
    }

    [Fact]
    public void an_engine_that_says_nothing_is_unknown_not_free()
    {
        var info = CliScanEngine.ParseLicenceReport(string.Empty, "the engine is missing");

        Assert.Equal(LicenceState.Unknown, info.State);
        Assert.True(info.IsUnknown);
        Assert.False(info.Verifier);
        Assert.Contains("missing", info.Message);
    }

    [Fact]
    public void a_state_this_build_does_not_know_is_not_a_licence()
    {
        var info = CliScanEngine.ParseLicenceReport("""{"verifier": true, "state": "trial"}""", null);

        Assert.False(info.IsLicensed);
        Assert.Equal(LicenceState.Unknown, info.State);
    }

    // ------------------------------------------------------------------
    // the screen, drawn from the engine's answers
    // ------------------------------------------------------------------

    private sealed class FixedEngine : IScanEngine
    {
        private readonly LicenceInfo _info;

        public FixedEngine(LicenceInfo info) => _info = info;

        public Task<VolumeInfo?> VolumeAsync(string imagePath, CancellationToken cancellationToken) =>
            Task.FromResult<VolumeInfo?>(null);

        public Task<ScanOutcome> ScanAsync(string imagePath, CancellationToken cancellationToken) =>
            Task.FromResult(new ScanOutcome(null, Array.Empty<ScanRecord>(), null));

        public Task<ScanOutcome> ExtractAsync(
            string imagePath,
            string destination,
            Action<ScanRecord> onRecord,
            CancellationToken cancellationToken) =>
            Task.FromResult(new ScanOutcome(null, Array.Empty<ScanRecord>(), null));

        public Task<LicenceInfo> LicenseStatusAsync(CancellationToken cancellationToken) =>
            Task.FromResult(_info);

        public Task<MachineCodeInfo?> MachineCodeAsync(CancellationToken cancellationToken) =>
            Task.FromResult<MachineCodeInfo?>(
                new MachineCodeInfo("UPRO1-01040098-692EBC06-D5B16D01", 4, 4));

        public Task<LicenceInfo> ImportLicenceAsync(string path, CancellationToken cancellationToken) =>
            Task.FromResult(_info);
    }

    [Fact]
    public async Task a_paid_build_with_no_licence_offers_the_import()
    {
        var vm = new MainWindowViewModel(new FixedEngine(new LicenceInfo(
            true, LicenceState.Free, Message: "no licence file found. Put yours at ...")));
        await vm.Licence.LoadAsync();

        Assert.True(vm.Licence.CanImport);       // the button is live
        Assert.False(vm.Licence.FreeBuild);      // and it does not claim to be the free edition
        Assert.True(vm.Licence.ShowStateA);
        Assert.False(vm.Licence.HasLicence);
    }

    [Fact]
    public async Task the_free_build_says_so_and_hides_the_import()
    {
        var vm = new MainWindowViewModel(new FixedEngine(new LicenceInfo(
            false, LicenceState.Free, Message: "this build has no licence verifier: it is the free edition")));
        await vm.Licence.LoadAsync();

        Assert.False(vm.Licence.CanImport);
        Assert.True(vm.Licence.FreeBuild);
    }

    [Fact]
    public async Task a_licensed_screen_draws_what_the_licence_says()
    {
        var issued = DateTimeOffset.FromUnixTimeSeconds(1797120000);
        var vm = new MainWindowViewModel(new FixedEngine(new LicenceInfo(
            true,
            LicenceState.Licensed,
            Edition: "commercial",
            Terms: "commercial: a business, or one person in the course of paid work",
            Activated: issued)));
        await vm.Licence.LoadAsync();

        Assert.True(vm.Licence.HasLicence);
        Assert.False(vm.Licence.ShowStateA);
        Assert.Equal(Localization.T("lic.edition.commercial"), vm.Licence.EditionText);
        // the signed terms, in the interface's language
        Assert.Equal(Localization.T("lic.terms.commercial"), vm.Licence.TermsText);
        // the date is the licence's issue date, not the moment of the click
        Assert.Contains(LicenceViewModel.FormatDate(issued), vm.Licence.ActivatedText);
    }

    [Fact]
    public async Task a_refused_licence_is_shown_not_swallowed()
    {
        var vm = new MainWindowViewModel(new FixedEngine(new LicenceInfo(
            true,
            LicenceState.Refused,
            Message: "the licence at x was refused: E_SIG: signature does not verify")));
        await vm.Licence.LoadAsync();

        Assert.True(vm.Licence.ShowRefusal);
        Assert.Contains("E_SIG", vm.Licence.RefusalText);
        Assert.False(vm.Licence.HasLicence);
        Assert.True(vm.Licence.CanImport); // a refused file can be replaced by a good one
    }

    // ------------------------------------------------------------------
    // the real binaries, when this machine has a licence
    // ------------------------------------------------------------------

    private static string? Env(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        return string.IsNullOrWhiteSpace(value) ? null : value;
    }

    /// <summary>
    /// Render the four states from real binaries. Skipped unless JX_PRO_CLI (the
    /// paid binary), JX_CLI (the free one) and JX_LICENCE (a licence file minted
    /// for this computer) are set, plus JX_WRONG_MACHINE for the refused state.
    /// </summary>
    [AvaloniaFact]
    public async Task licence_states_from_the_real_engine()
    {
        var pro = Env("JX_PRO_CLI");
        var free = Env("JX_CLI");
        var licence = Env("JX_LICENCE");
        if (pro is null || !File.Exists(pro))
        {
            return;
        }

        Directory.CreateDirectory(ShotsDir);
        Localization.Set(Lang.Arabic);

        var home = Path.Combine(Path.GetTempPath(), "jx-licence-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(home);

        // The engine reads $XDG_CONFIG_HOME/undelete-pro/license.key on Linux and
        // %APPDATA%\UNDELETE PRO\license.key on Windows. Pointing that at a
        // scratch directory is how one machine shows all four states in a row.
        var previousConfig = Environment.GetEnvironmentVariable("XDG_CONFIG_HOME");
        var previousAppData = Environment.GetEnvironmentVariable("APPDATA");
        try
        {
            // 1. a paid build with no licence
            SetEmptyConfig(home, "none");
            await Render("licence-paid-nolicence-ar-light", new CliScanEngine(pro));
            await AssertState(pro, LicenceState.Free, verifier: true);

            // 2. a paid build holding a licence for this computer
            if (licence is not null && File.Exists(licence))
            {
                SetLicence(home, "licensed", licence);
                await Render("licence-licensed-ar-light", new CliScanEngine(pro));
                await AssertState(pro, LicenceState.Licensed, verifier: true);

                // The same licensed screen in English, so the two can be read
                // side by side when the Arabic is being checked. The language is
                // switched the way the app switches it: Localization.Set alone
                // changes the table but not the Loc the bindings hold, so the
                // render would silently come out in the previous language.
                await Render("licence-licensed-en-light", new CliScanEngine(pro), Lang.English);
            }

            // 3. a paid build holding a licence for another computer
            var wrong = Env("JX_WRONG_MACHINE");
            if (wrong is not null && File.Exists(wrong))
            {
                SetLicence(home, "refused", wrong);
                await Render("licence-refused-ar-light", new CliScanEngine(pro));
                await AssertState(pro, LicenceState.Refused, verifier: true);
            }

            // 4. the free build: no verifier at all
            if (free is not null && File.Exists(free))
            {
                SetEmptyConfig(home, "free");
                await Render("licence-freebuild-ar-light", new CliScanEngine(free));
                await AssertState(free, LicenceState.Free, verifier: false);
            }
        }
        finally
        {
            Environment.SetEnvironmentVariable("XDG_CONFIG_HOME", previousConfig);
            Environment.SetEnvironmentVariable("APPDATA", previousAppData);
        }
    }

    private static void SetEmptyConfig(string home, string name)
    {
        var dir = Path.Combine(home, name);
        Directory.CreateDirectory(dir);
        Environment.SetEnvironmentVariable("XDG_CONFIG_HOME", dir);
        Environment.SetEnvironmentVariable("APPDATA", dir);
    }

    private static void SetLicence(string home, string name, string licencePath)
    {
        var dir = Path.Combine(home, name);
        var folder = Path.Combine(dir, "undelete-pro");
        Directory.CreateDirectory(folder);
        File.Copy(licencePath, Path.Combine(folder, "license.key"), overwrite: true);
        var appData = Path.Combine(dir, "UNDELETE PRO");
        Directory.CreateDirectory(appData);
        File.Copy(licencePath, Path.Combine(appData, "license.key"), overwrite: true);
        Environment.SetEnvironmentVariable("XDG_CONFIG_HOME", dir);
        Environment.SetEnvironmentVariable("APPDATA", dir);
    }

    private static async Task AssertState(string cli, LicenceState expected, bool verifier)
    {
        var info = await new CliScanEngine(cli).LicenseStatusAsync(CancellationToken.None);
        Assert.Equal(expected, info.State);
        Assert.Equal(verifier, info.Verifier);
    }

    private static async Task Render(string name, IScanEngine engine, Lang? language = null)
    {
        var window = new MainWindow
        {
            DataContext = new MainWindowViewModel(engine),
            Width = 1440,
            Height = 900,
        };
        var vm = (MainWindowViewModel)window.DataContext!;
        if (language is { } wanted)
        {
            while (vm.Language != wanted)
            {
                vm.ToggleLanguageCommand.Execute(null);
            }
        }

        vm.SetTheme(ThemeKind.Light);
        vm.Step = Step.Licence;
        window.Show();
        await vm.Licence.LoadAsync();
        await Task.Delay(150);

        var frame = window.CaptureRenderedFrame();
        Assert.NotNull(frame);
        frame!.Save(Path.Combine(ShotsDir, name + ".png"));
        window.Close();
    }
}
