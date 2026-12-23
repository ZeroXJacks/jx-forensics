using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using JxForensics.Ui.Models;
using JxForensics.Ui.Services;
using JxForensics.Ui.Strings;
using JxForensics.Ui.ViewModels;
using Xunit;

/// <summary>
/// The Unknown allocation state, from the wire value to what a person sees.
///
/// The rule this file exists to hold: a record the engine could not judge is
/// never counted, filtered, labelled or drawn as if it were recoverable, and it
/// never disappears into a bucket that hides it.
/// </summary>
public class UnknownStateTests
{
    private static ScanRecord Record(string name, string state, ulong clusters = 4, ulong taken = 0) => new()
    {
        MftRecord = 42,
        Sequence = 1,
        Kind = "FILE",
        Name = name,
        Path = "\\folder\\" + name,
        Size = 4096,
        ClustersTotal = clusters,
        ClustersReallocated = taken,
        State = state,
        Verdict = state == "unknown"
            ? "allocation state unknown: $Bitmap does not cover these 4 cluster(s), so nothing says whether the content survived"
            : "clusters still free (content likely intact)",
    };

    private static ResultsViewModel Load(params ScanRecord[] records)
    {
        Localization.Set(Lang.English);
        var vm = new ResultsViewModel(new Loc());
        vm.Load(
            new ScanOutcome(
                new VolumeInfo { ImageSize = 1024, ClusterCount = 100, BitmapState = "truncated" },
                records,
                null),
            "case.img");
        return vm;
    }

    [Fact]
    public void The_wire_value_parses_to_unknown_and_nothing_else()
    {
        Assert.Equal(RecoveryState.Unknown, RecoveryStateMap.Parse("unknown"));
        Assert.Equal(RecoveryState.Unknown, new ScanRecord { State = "unknown" }.Recovery);
        // An unrecognised value is still not silently an answer.
        Assert.Equal(RecoveryState.NoData, RecoveryStateMap.Parse("something-new"));
    }

    [Fact]
    public void Unknown_records_are_counted_on_their_own()
    {
        var vm = Load(
            Record("free.bin", "intact"),
            Record("part.bin", "partial", 4, 1),
            Record("gone.bin", "overwritten", 4, 4),
            Record("maybe.bin", "unknown"),
            Record("inside.txt", "resident", 0, 0));

        Assert.Equal("1", vm.FreeText);
        Assert.Equal("1", vm.PartialText);
        Assert.Equal("1", vm.ClaimText);
        Assert.Equal("1", vm.UnknownText);
        // Resident is the "other" bucket; unknown must not be folded into it.
        Assert.Equal("1", vm.OtherText);
        Assert.Equal("5", vm.TotalText);
    }

    [Fact]
    public void The_band_gives_unknown_its_own_share()
    {
        var vm = Load(
            Record("a.bin", "intact"),
            Record("b.bin", "unknown"));
        Assert.Equal(0.5, vm.FreeFraction, 3);
        Assert.Equal(0.5, vm.UnknownFraction, 3);
        Assert.Equal(0.0, vm.ClaimFraction, 3);
        // The four fractions never add up to more than the whole.
        var sum = vm.FreeFraction + vm.PartialFraction + vm.ClaimFraction + vm.UnknownFraction;
        Assert.True(sum <= 1.0001, $"fractions sum to {sum}");
    }

    [Fact]
    public void The_filter_can_hide_unknown_records_and_clear_brings_them_back()
    {
        var vm = Load(
            Record("a.bin", "intact"),
            Record("b.bin", "unknown"));

        Assert.Equal(2, vm.Rows.Count);
        Assert.True(vm.ShowUnknown);

        vm.ToggleUnknownCommand.Execute(null);
        Assert.False(vm.ShowUnknown);
        Assert.Single(vm.Rows);
        Assert.DoesNotContain(vm.Rows, r => r.State == RecoveryState.Unknown);

        vm.ClearFiltersCommand.Execute(null);
        Assert.True(vm.ShowUnknown);
        Assert.Equal(2, vm.Rows.Count);
    }

    [Fact]
    public void The_row_labels_unknown_in_words_and_explains_what_is_missing()
    {
        Localization.Set(Lang.English);
        var row = new RecordRowViewModel(Record("maybe.bin", "unknown"), null, new Loc());

        Assert.True(row.IsUnknown);
        Assert.False(row.CanExtract);
        Assert.Equal("unknown", row.StateLabel);
        Assert.Equal("unknown", row.StateTitle);
        // The sentence says the metadata is not enough, and the engine's own
        // words name what was missing.
        Assert.Contains("not enough", row.VerdictDetail, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("$Bitmap", row.VerdictDetail, StringComparison.Ordinal);
    }

    [Fact]
    public void An_intact_row_says_what_was_checked_and_what_it_does_not_prove()
    {
        Localization.Set(Lang.English);
        var row = new RecordRowViewModel(Record("free.bin", "intact"), null, new Loc());
        Assert.Contains("does not prove", row.VerdictDetail, StringComparison.OrdinalIgnoreCase);
        Assert.True(row.CanExtract);
    }

    [Fact]
    public void An_overwritten_row_says_recovery_may_not_be_reliable()
    {
        Localization.Set(Lang.English);
        var row = new RecordRowViewModel(Record("gone.bin", "overwritten", 4, 4), null, new Loc());
        Assert.Contains("may not be reliable", row.VerdictDetail, StringComparison.OrdinalIgnoreCase);
        Assert.False(row.CanExtract);
    }

    [Fact]
    public void The_extraction_log_treats_unknown_as_a_skip_with_a_reason()
    {
        Localization.Set(Lang.English);
        var vm = new ExtractViewModel(
            new SilentEngine(),
            new Loc());
        vm.ApplyRecord(Record("maybe.bin", "unknown"));

        var row = Assert.Single(vm.Log);
        Assert.True(row.IsSkipped);
        Assert.False(row.IsFailed);
        Assert.False(row.IsOk);
        Assert.Contains("$Bitmap", row.Note, StringComparison.Ordinal);
    }

    [Fact]
    public void The_run_defaults_to_rename_and_never_offers_overwrite()
    {
        Localization.Set(Lang.English);
        var engine = new PolicyEngine();
        var vm = new ExtractViewModel(engine, new Loc());

        Assert.Equal("rename", vm.ConflictPolicy);
        Assert.True(vm.PolicyRename);
        Assert.False(vm.PolicySkip);
        Assert.False(vm.PolicyCancel);

        vm.PolicySkipCommand.Execute(null);
        Assert.Equal("skip", vm.ConflictPolicy);
        Assert.True(vm.PolicySkip);
        Assert.False(vm.PolicyRename);

        vm.PolicyCancelCommand.Execute(null);
        Assert.Equal("cancel", vm.ConflictPolicy);
        Assert.True(vm.PolicyCancel);
    }

    [Fact]
    public void The_chosen_policy_reaches_the_engine_before_the_run()
    {
        Localization.Set(Lang.English);
        var engine = new PolicyEngine();
        var vm = new ExtractViewModel(engine, new Loc());
        vm.PolicySkipCommand.Execute(null);
        Assert.Equal("skip", engine.ConflictPolicy);
    }

    [Fact]
    public void Reading_unjudged_clusters_is_off_until_it_is_turned_on()
    {
        Localization.Set(Lang.English);
        var engine = new PolicyEngine();
        var vm = new ExtractViewModel(engine, new Loc());

        Assert.False(vm.ExtractUnknown);
        Assert.False(engine.ExtractUnknown);

        vm.ExtractUnknown = true;
        Assert.True(vm.ExtractUnknown);
        Assert.True(engine.ExtractUnknown, "the engine is told before the run");
    }

    [Fact]
    public void The_switch_says_what_it_costs_in_every_language()
    {
        foreach (var lang in new[]
                 {
                     Lang.English, Lang.Arabic, Lang.French, Lang.Spanish,
                     Lang.German, Lang.Russian, Lang.ChineseSimplified, Lang.Turkish,
                 })
        {
            Localization.Set(lang);
            var loc = new Loc();
            Assert.False(string.IsNullOrWhiteSpace(loc.ExtUnknownT), $"{lang}: label");
            var warning = loc.ExtUnknownD;
            Assert.False(string.IsNullOrWhiteSpace(warning), $"{lang}: warning");
            // The warning has to name the consequence, not just say "risky".
            Assert.True(
                warning.Contains("another file", StringComparison.OrdinalIgnoreCase)
                || warning.Contains("ملف تاني", StringComparison.Ordinal)
                || warning.Contains("другого файла", StringComparison.Ordinal)
                || warning.Contains("另一个文件", StringComparison.Ordinal)
                || warning.Contains("başka bir dosya", StringComparison.Ordinal)
                || warning.Contains("autre fichier", StringComparison.Ordinal)
                || warning.Contains("otro archivo", StringComparison.Ordinal)
                || warning.Contains("anderen Datei", StringComparison.Ordinal),
                $"{lang}: the warning says what can go wrong: {warning}");
        }

        // Leave the shared localization state as the rest of the suite expects it.
        Localization.Set(Lang.English);
    }

    private sealed class PolicyEngine : IScanEngine
    {
        public string ConflictPolicy { get; set; } = "rename";

        public bool ExtractUnknown { get; set; }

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
            Task.FromResult<MachineCodeInfo?>(null);

        public Task<LicenceInfo> ImportLicenceAsync(string path, CancellationToken cancellationToken) =>
            Task.FromResult(new LicenceInfo(false, LicenceState.Free));
    }

    private sealed class SilentEngine : IScanEngine
    {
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
            Task.FromResult<MachineCodeInfo?>(null);

        public Task<LicenceInfo> ImportLicenceAsync(string path, CancellationToken cancellationToken) =>
            Task.FromResult(new LicenceInfo(false, LicenceState.Free));
    }
}
