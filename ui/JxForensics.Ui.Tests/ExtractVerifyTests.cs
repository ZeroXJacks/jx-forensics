using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using JxForensics.Ui.Models;
using JxForensics.Ui.Services;
using JxForensics.Ui.Strings;
using JxForensics.Ui.ViewModels;
using Xunit;

/// <summary>
/// The extraction screen's counters are claims about bytes, so they are tested
/// against bytes: a record whose file on disk hashes to what the engine reported
/// counts as verified, one whose file does not is a failure, and a refused
/// record is a skip with the engine's own reason attached.
/// </summary>
public class ExtractVerifyTests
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
            CancellationToken cancellationToken) => Task.FromResult(new ScanOutcome(null, Array.Empty<ScanRecord>(), null));

        public Task<LicenceInfo> LicenseStatusAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new LicenceInfo(false, LicenceState.Free));

        public Task<MachineCodeInfo?> MachineCodeAsync(CancellationToken cancellationToken) =>
            Task.FromResult<MachineCodeInfo?>(null);

        public Task<LicenceInfo> ImportLicenceAsync(string path, CancellationToken cancellationToken) =>
            Task.FromResult(new LicenceInfo(false, LicenceState.Free));
    }

    private static (ExtractViewModel Vm, string Dir) Screen()
    {
        Localization.Set(Lang.English);
        var vm = new ExtractViewModel(new NoEngine(), new Loc());
        var dir = Path.Combine(Path.GetTempPath(), "jx-extract-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return (vm, dir);
    }

    private static string WriteFile(string dir, string name, byte[] bytes)
    {
        var path = Path.Combine(dir, name);
        File.WriteAllBytes(path, bytes);
        return path;
    }

    private static string Hash(byte[] bytes) =>
        Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes)).ToLowerInvariant();

    [Fact]
    public void A_written_file_that_hashes_to_the_reported_digest_counts_as_verified()
    {
        var (vm, dir) = Screen();
        var bytes = new byte[] { 1, 2, 3, 4, 5 };
        var path = WriteFile(dir, "plan.md", bytes);

        vm.ApplyRecord(new ScanRecord
        {
            Name = "plan.md",
            Path = "\\Projects\\2026\\plan.md",
            Size = (ulong)bytes.Length,
            State = "resident",
            Extracted = path,
            Sha256 = Hash(bytes),
        });

        Assert.Equal("1", vm.VerifiedText);
        Assert.Equal("0", vm.FailedText);
        Assert.Equal("0", vm.SkippedText);
        Assert.True(vm.Log[0].IsOk);
    }

    [Fact]
    public void A_file_whose_bytes_do_not_match_the_reported_digest_is_a_failure()
    {
        var (vm, dir) = Screen();
        var bytes = new byte[] { 9, 9, 9 };
        var path = WriteFile(dir, "photo.bin", bytes);

        vm.ApplyRecord(new ScanRecord
        {
            Name = "photo.bin",
            Path = "\\photo.bin",
            Size = (ulong)bytes.Length,
            State = "intact",
            Extracted = path,
            // A digest that is not the file's: the screen must not call this verified.
            Sha256 = new string('a', 64),
        });

        Assert.Equal("0", vm.VerifiedText);
        Assert.Equal("1", vm.FailedText);
        Assert.True(vm.Log[0].IsFailed);
    }

    [Fact]
    public void A_refused_record_is_a_skip_that_carries_the_engines_reason()
    {
        var (vm, _) = Screen();

        vm.ApplyRecord(new ScanRecord
        {
            Name = "packed.bin",
            Path = "\\Projects\\2026\\packed.bin",
            Size = 8192,
            State = "refused",
            Compressed = true,
            ExtractRefused = "compressed: NTFS compression units are not decoded in this build, so the bytes are not written",
        });

        Assert.Equal("0", vm.VerifiedText);
        Assert.Equal("0", vm.FailedText);
        // A refused record is not a file that was in the way: it has its own
        // count, because "held back, and why" is what a reader of the summary
        // needs to answer.
        Assert.Equal("0", vm.SkippedText);
        Assert.Equal("1", vm.RefusedText);
        Assert.True(vm.Log[0].IsSkipped);
        Assert.Equal(Localization.T("ext.st.refused"), vm.Log[0].StateText);
        Assert.Contains("compressed", vm.Log[0].Note, StringComparison.Ordinal);
    }

    [Fact]
    public void The_plan_counts_only_what_the_engine_will_write()
    {
        var (vm, _) = Screen();
        vm.SetPlan(new[]
        {
            new ScanRecord { Name = "a", State = "intact" },
            new ScanRecord { Name = "b", State = "resident" },
            new ScanRecord { Name = "c", State = "partial" },
            new ScanRecord { Name = "d", State = "refused" },
            new ScanRecord { Name = "e", State = "overwritten" },
            new ScanRecord { Name = "f", State = "directory" },
        });

        Assert.Equal(3, vm.Total);
    }
}
