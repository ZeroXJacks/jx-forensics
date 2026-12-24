using System;
using System.Threading;
using System.Threading.Tasks;
using JxForensics.Ui.Models;
using JxForensics.Ui.Services;
using JxForensics.Ui.Strings;
using JxForensics.Ui.ViewModels;
using Xunit;

/// <summary>
/// The extraction summary counts each kind of held-back record where it
/// belongs. A refused record (the engine could not decode or decrypt the
/// stream) and an unknown one (it could not judge the allocation) used to land
/// in the skipped count with the files that were merely in the way, so the
/// summary could not answer "how many files were held back, and why".
/// </summary>
public class ExtractSummaryTests
{
    private sealed class NoEngine : IScanEngine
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

    private static ExtractViewModel Screen()
    {
        Localization.Set(Lang.English);
        return new ExtractViewModel(new NoEngine(), new Loc());
    }

    private static ScanRecord Held(string name, string state, string? refused = null) => new()
    {
        Name = name,
        Path = "\\" + name,
        State = state,
        Verdict = "a test record",
        ExtractRefused = refused,
    };

    [Fact]
    public void A_refused_record_is_counted_as_refused_not_as_skipped()
    {
        var vm = Screen();
        vm.ApplyRecord(Held("compressed.bin", "refused", "no $Bitmap to decode compression units against"));
        vm.ApplyRecord(Held("plain.txt", "overwritten"));

        Assert.Equal("1", vm.RefusedText);
        Assert.Equal("1", vm.SkippedText);
        Assert.Equal("0", vm.UnknownText);
        Assert.Equal("0", vm.FailedText);
    }

    [Fact]
    public void An_unknown_record_is_counted_as_unknown_not_as_skipped()
    {
        var vm = Screen();
        vm.ApplyRecord(Held("mystery.bin", "unknown"));
        vm.ApplyRecord(Held("mystery2.bin", "unknown"));
        vm.ApplyRecord(Held("old", "directory"));

        Assert.Equal("2", vm.UnknownText);
        Assert.Equal("1", vm.SkippedText);
        Assert.Equal("0", vm.RefusedText);
        Assert.Equal("0", vm.FailedText);
    }

    [Fact]
    public void Every_record_applied_lands_in_exactly_one_counter()
    {
        var vm = Screen();
        vm.SetPlan(new[]
        {
            new ScanRecord { Name = "a.txt", Path = "\\a.txt", State = "overwritten" },
            new ScanRecord { Name = "b.txt", Path = "\\b.txt", State = "refused" },
            new ScanRecord { Name = "c.txt", Path = "\\c.txt", State = "unknown" },
            new ScanRecord { Name = "d", Path = "\\d", State = "directory" },
        });

        vm.ApplyRecord(Held("a.txt", "overwritten"));
        vm.ApplyRecord(Held("b.txt", "refused", "malformed LZNT1"));
        vm.ApplyRecord(Held("c.txt", "unknown"));
        vm.ApplyRecord(Held("d", "directory"));

        // The plan's own count is what the run would write; these four records
        // are the held-back ones, and each of them lands in one counter only.
        var accounted =
            int.Parse(vm.SkippedText) + int.Parse(vm.RefusedText) +
            int.Parse(vm.UnknownText) + int.Parse(vm.FailedText) + int.Parse(vm.DoneText);
        Assert.Equal(4, accounted);
    }
}
