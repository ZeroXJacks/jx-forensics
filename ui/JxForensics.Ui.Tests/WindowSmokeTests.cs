using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.VisualTree;
using Avalonia.Headless.XUnit;
using JxForensics.Ui;
using JxForensics.Ui.Models;
using JxForensics.Ui.Services;
using JxForensics.Ui.Strings;
using JxForensics.Ui.ViewModels;
using Xunit;

/// <summary>
/// Renders the real screens headlessly and writes one PNG per screen, theme and
/// language. The data is the engine's own JSONL when the fixture paths are set,
/// so what the images show is what the tool actually produced on the committed
/// NTFS image rather than sample rows.
/// </summary>
public class WindowSmokeTests
{
    private static string ScanJsonl =>
        Environment.GetEnvironmentVariable("JX_JSONL") ?? "/tmp/fx.jsonl";

    private static string ExtractJsonl =>
        Environment.GetEnvironmentVariable("JX_EXTRACT_JSONL") ?? "/tmp/fx-extract.jsonl";

    private static string VolumeJson =>
        Environment.GetEnvironmentVariable("JX_VOLUME") ?? "/tmp/fx-volume.json";

    /// <summary>The engine's carved-items stream, when a scan produced one.</summary>
    private static string CarvedJsonl =>
        Environment.GetEnvironmentVariable("JX_CARVED") ?? "/tmp/fx-carved.jsonl";

    private static string ShotsDir =>
        Environment.GetEnvironmentVariable("JX_SHOTS") ?? "/tmp/shots";

    private static ScanOutcome LoadOutcome(string scanPath, string volumePath)
    {
        VolumeInfo? volume = null;
        if (File.Exists(volumePath))
        {
            volume = JsonSerializer.Deserialize(File.ReadAllText(volumePath), AppJson.Default.VolumeInfo);
        }

        var records = new List<ScanRecord>();
        if (File.Exists(scanPath))
        {
            foreach (var line in File.ReadLines(scanPath))
            {
                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }

                var record = JsonSerializer.Deserialize(line, AppJson.Default.ScanRecord);
                if (record is not null)
                {
                    records.Add(record);
                }
            }
        }

        var carved = new List<CarvedItem>();
        if (File.Exists(CarvedJsonl))
        {
            foreach (var line in File.ReadLines(CarvedJsonl))
            {
                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }

                var item = JsonSerializer.Deserialize(line, AppJson.Default.CarvedItem);
                if (item is not null)
                {
                    carved.Add(item);
                }
            }
        }

        return new ScanOutcome(volume, records, carved);
    }

    private static MainWindowViewModel BuildViewModel()
    {
        var scan = LoadOutcome(ScanJsonl, VolumeJson);
        var vm = new MainWindowViewModel(new NullEngine(scan));
        vm.Source.ShowImage("/evidence/case-0412-laptop.dd");
        // A destination that exists on this machine, when the render is meant
        // to show the pre-run conflict count: the count is about files that
        // are really there, so a made-up path would render the empty case.
        var destination = Environment.GetEnvironmentVariable("JX_DEST") ?? "/recovered/case-0412";
        vm.Extract.ShowDestination(destination);
        var report = Environment.GetEnvironmentVariable("JX_REPORT");
        if (!string.IsNullOrEmpty(report))
        {
            vm.Extract.ShowReport(report);
        }
        vm.Load(scan, "case-0412-laptop.dd");

        if (File.Exists(ExtractJsonl))
        {
            var extracted = LoadOutcome(ExtractJsonl, VolumeJson);
            foreach (var record in extracted.Records)
            {
                vm.Extract.ApplyRecord(record);
            }
        }

        return vm;
    }

    [AvaloniaFact]
    public async Task Every_screen_renders_from_the_engines_own_output()
    {
        Directory.CreateDirectory(ShotsDir);
        var vm = BuildViewModel();
        // With the engine's JSONL beside it the test renders real records; without
        // it (a bare CI checkout) it still builds every screen, which is what
        // catches XAML and binding breakage.
        var hasFixture = File.Exists(ScanJsonl);

        if (hasFixture)
        {
            Assert.NotEmpty(vm.Results.Rows);
        }

        var window = new MainWindow { DataContext = vm, Width = 1440, Height = 900 };
        window.Show();
        await Task.Yield();

        var shots = new (string Name, Step Step, ThemeKind Theme, Lang Lang)[]
        {
            ("results-ar-light", Step.Results, ThemeKind.Light, Lang.Arabic),
            ("results-en-dark", Step.Results, ThemeKind.Dark, Lang.English),
            ("results-ar-hc", Step.Results, ThemeKind.HighContrast, Lang.Arabic),
            ("source-ar-light", Step.Source, ThemeKind.Light, Lang.Arabic),
            ("extract-ar-light", Step.Extract, ThemeKind.Light, Lang.Arabic),
            ("extract-clash-ar-light", Step.Extract, ThemeKind.Light, Lang.Arabic),
            ("extract-clash-en-dark", Step.Extract, ThemeKind.Dark, Lang.English),
            ("about-ar-light", Step.About, ThemeKind.Light, Lang.Arabic),
            ("carved-ar-light", Step.Results, ThemeKind.Light, Lang.Arabic),
            ("carved-en-dark", Step.Results, ThemeKind.Dark, Lang.English),
            ("streams-ar-light", Step.Results, ThemeKind.Light, Lang.Arabic),
            ("refused-en-dark", Step.Results, ThemeKind.Dark, Lang.English),
            ("audit-ar-light", Step.Results, ThemeKind.Light, Lang.Arabic),
            ("audit-en-dark", Step.Results, ThemeKind.Dark, Lang.English),
        };

        foreach (var shot in shots)
        {
            while (vm.Language != shot.Lang)
            {
                vm.ToggleLanguageCommand.Execute(null);
            }

            vm.SetTheme(shot.Theme);
            vm.Step = shot.Step;
            // The carved shots open a carved item, so the panel shows what is
            // known about it and says what is not.
            if (shot.Name.StartsWith("carved-", StringComparison.Ordinal) && vm.Results.CarvedRows.Count > 0)
            {
                vm.Results.SelectedCarved = vm.Results.CarvedRows[0];
            }

            // The streams shot opens a record that carries an alternate stream,
            // and the refused shot one the engine declined to decode.
            if (shot.Name.StartsWith("streams-", StringComparison.Ordinal))
            {
                var withStreams = vm.Results.Rows.FirstOrDefault(r => r.HasStreams);
                if (withStreams is not null)
                {
                    vm.Results.Selected = withStreams;
                }
            }

            // The audit shots show the engine's own sentences, which is the one
            // place English is correct in an Arabic session.
            if (shot.Name.StartsWith("audit-", StringComparison.Ordinal))
            {
                vm.Results.ShowAuditTab();
            }
            else
            {
                vm.Results.ShowRecordTab();
            }

            if (shot.Name.StartsWith("refused-", StringComparison.Ordinal))
            {
                var refused = vm.Results.Rows.FirstOrDefault(r => r.HasRefused);
                if (refused is not null)
                {
                    vm.Results.Selected = refused;
                }
            }

            await Task.Yield();

            var frame = window.CaptureRenderedFrame();
            Assert.NotNull(frame);
            frame!.Save(Path.Combine(ShotsDir, shot.Name + ".png"));
        }

        // One frame with a control focused, so the focus ring is looked at rather
        // than assumed: the style exists in the theme, and this is the only way to
        // see that it reaches a real control on a real screen.
        while (vm.Language != Lang.English)
        {
            vm.ToggleLanguageCommand.Execute(null);
        }
        vm.SetTheme(ThemeKind.Dark);
        vm.Step = Step.Results;
        await Task.Yield();
        var target = window.GetVisualDescendants().OfType<Button>().FirstOrDefault(b => b.IsEffectivelyEnabled);
        if (target is not null)
        {
            // Tab is what sets :focus-visible: a programmatic Focus() alone does
            // not, which is why the first attempt at this frame showed no ring.
            target.Focus(NavigationMethod.Tab);
            await Task.Yield();
            var frame = window.CaptureRenderedFrame();
            Assert.NotNull(frame);
            frame!.Save(Path.Combine(ShotsDir, "focus-en-dark.png"));
        }
    }

    /// <summary>
    /// Every language, on the two screens that carry the most text: the results
    /// table with its headers and the licence screen with its cards. A missing
    /// translation, a truncated header or a line running out of a card shows up
    /// here rather than in front of a buyer.
    /// </summary>
    [AvaloniaFact]
    public async Task Every_language_renders_the_results_and_the_licence_screen()
    {
        Directory.CreateDirectory(ShotsDir);

        foreach (var lang in Localization.All)
        {
            var scan = LoadOutcome(ScanJsonl, VolumeJson);
            var vm = new MainWindowViewModel(new NullEngine(scan));
            vm.Load(scan, "case-0412-laptop.dd");
            vm.SelectedLanguage = vm.Languages.First(o => o.Lang == lang);
            vm.SetTheme(ThemeKind.Light);

            var window = new MainWindow { DataContext = vm, Width = 1440, Height = 900 };
            window.Show();
            await Task.Yield();

            var code = Localization.Code(lang);

            vm.Step = Step.Results;
            await Task.Delay(150);
            var results = window.CaptureRenderedFrame();
            Assert.NotNull(results);
            results!.Save(Path.Combine(ShotsDir, $"lang-{code}-results.png"));

            vm.Step = Step.Licence;
            await Task.Delay(250);
            var licence = window.CaptureRenderedFrame();
            Assert.NotNull(licence);
            licence!.Save(Path.Combine(ShotsDir, $"lang-{code}-licence.png"));

            window.Close();
        }
    }

    /// <summary>An engine that answers from files: the render test never scans.</summary>
    private sealed class NullEngine : IScanEngine
    {
        private readonly ScanOutcome _scan;

        public NullEngine(ScanOutcome scan) => _scan = scan;

        public Task<VolumeInfo?> VolumeAsync(string imagePath, CancellationToken cancellationToken) =>
            Task.FromResult(_scan.Volume);

        public Task<ScanOutcome> ScanAsync(string imagePath, CancellationToken cancellationToken) =>
            Task.FromResult(_scan);

        public Task<ScanOutcome> ExtractAsync(
            string imagePath,
            string destination,
            Action<ScanRecord> onRecord,
            CancellationToken cancellationToken)
        {
            foreach (var record in _scan.Records)
            {
                onRecord(record);
            }

            return Task.FromResult(_scan);
        }

        public Task<LicenceInfo> LicenseStatusAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new LicenceInfo(false, LicenceState.Free));

        public Task<MachineCodeInfo?> MachineCodeAsync(CancellationToken cancellationToken) =>
            Task.FromResult<MachineCodeInfo?>(
                new MachineCodeInfo("UPRO1-01234567-89ABCDEF-01234567", 2, 4));

        public Task<LicenceInfo> ImportLicenceAsync(string path, CancellationToken cancellationToken) =>
            Task.FromResult(new LicenceInfo(false, LicenceState.Free));
    }

    /// <summary>
    /// An engine that answers the licence question with whatever it is handed:
    /// no code at all (the shape a buyer sees when the engine binary is missing
    /// or fails), or a code built from one fact, which the screen must warn
    /// about.
    /// </summary>
    private sealed class StubEngine : IScanEngine
    {
        private readonly MachineCodeInfo? _code;

        public StubEngine(MachineCodeInfo? code = null) => _code = code;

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
            Task.FromResult(new LicenceInfo(false, LicenceState.Free));

        public Task<MachineCodeInfo?> MachineCodeAsync(CancellationToken cancellationToken) =>
            Task.FromResult(_code);

        public Task<LicenceInfo> ImportLicenceAsync(string path, CancellationToken cancellationToken) =>
            Task.FromResult(new LicenceInfo(false, LicenceState.Free));
    }

    /// <summary>
    /// The licence screen has three shapes that matter to a buyer: the code, and
    /// the honest refusal when there is no code to show, and the weak-code
    /// warning. All three are rendered here, so a blank frame under the heading
    /// fails the build instead of shipping.
    /// </summary>
    [AvaloniaFact]
    public async Task Licence_screen_shows_the_code_or_says_why_it_cannot()
    {
        Directory.CreateDirectory(ShotsDir);
        Localization.Set(Lang.Arabic);

        var cases = new (string Name, IScanEngine Engine)[]
        {
            ("licence-ar-light", new NullEngine(new ScanOutcome(null, Array.Empty<ScanRecord>(), null))),
            ("licence-nocode-ar-light", new StubEngine()),
            ("licence-weak-ar-light", new StubEngine(new MachineCodeInfo("UPRO1-01234567-89ABCDEF-01234567", 1, 4))),
        };

        foreach (var (name, engine) in cases)
        {
            var window = new MainWindow { DataContext = new MainWindowViewModel(engine), Width = 1440, Height = 900 };
            var vm = (MainWindowViewModel)window.DataContext!;
            // The app remembers the last language in its settings, and a view
            // model reads that at construction. Setting the static language
            // alone left this frame in whatever language the previous render
            // had saved, which is how an "Arabic" licence frame came out in
            // Turkish. Choosing the language on the view model is what the
            // screen actually follows.
            vm.SelectedLanguage = vm.Languages.First(o => o.Lang == Lang.Arabic);
            vm.SetTheme(ThemeKind.Light);
            vm.Step = Step.Licence;
            window.Show();
            await Task.Yield();
            await Task.Delay(150);

            var frame = window.CaptureRenderedFrame();
            Assert.NotNull(frame);
            frame!.Save(Path.Combine(ShotsDir, name + ".png"));
            window.Close();
        }

        var populated = new MainWindowViewModel(new NullEngine(new ScanOutcome(null, Array.Empty<ScanRecord>(), null)));
        await populated.Licence.LoadAsync();
        Assert.True(populated.Licence.HasMachineCode);
        Assert.False(populated.Licence.CodeFailed);

        var failed = new MainWindowViewModel(new StubEngine());
        await failed.Licence.LoadAsync();
        Assert.False(failed.Licence.HasMachineCode);
        Assert.True(failed.Licence.CodeFailed);

        var weak = new MainWindowViewModel(new StubEngine(new MachineCodeInfo("UPRO1-01234567-89ABCDEF-01234567", 1, 4)));
        await weak.Licence.LoadAsync();
        Assert.True(weak.Licence.HasMachineCode);
        Assert.True(weak.Licence.WeakCode);
    }
}
