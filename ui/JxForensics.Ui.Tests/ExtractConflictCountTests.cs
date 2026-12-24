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
/// The extraction screen says how many files a run would collide with before it
/// runs, so the person choosing a conflict policy knows what they are choosing
/// about. The count is checked here against real files on disk, and against the
/// engine's own <c>target_rel</c>: a count from a second copy of the naming
/// rules would be a number that looks right and is not.
/// </summary>
public class ExtractConflictCountTests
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

    private static ExtractViewModel Screen(out string destination)
    {
        Localization.Set(Lang.English);
        var vm = new ExtractViewModel(new NoEngine(), new Loc());
        destination = Path.Combine(Path.GetTempPath(), "jx-clash-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(destination);
        vm.ShowDestination(destination);
        vm.SetImage("fixture.img");
        return vm;
    }

    private static ScanRecord Record(string name, string targetRel, RecoveryState state = RecoveryState.Intact) =>
        new()
        {
            Name = name,
            Path = "\\" + targetRel.Replace('/', '\\'),
            TargetRel = targetRel,
            State = state switch
            {
                RecoveryState.Intact => "intact",
                RecoveryState.Partial => "partial",
                RecoveryState.Resident => "resident",
                RecoveryState.Overwritten => "overwritten",
                _ => "unknown",
            },
            Verdict = "a test record",
        };

    private static void Put(string destination, string targetRel)
    {
        var path = Path.Combine(destination, targetRel);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, "someone else's file");
    }

    [Fact]
    public async Task A_file_already_at_the_destination_is_counted_before_the_run()
    {
        var vm = Screen(out var destination);
        Put(destination, "Docs/report.txt");
        vm.SetPlan(new List<ScanRecord>
        {
            Record("report.txt", "Docs/report.txt"),
            Record("scan.jpg", "Photos/scan.jpg"),
        });

        await vm.RefreshConflictsAsync();

        Assert.True(vm.IsConflictVisible);
        Assert.Equal("1 of 2 files already exist at the destination.", vm.ConflictText);
        Assert.Equal(new Loc().ExtClashRename, vm.ConflictNote);
    }

    [Fact]
    public async Task An_empty_destination_says_nothing_is_in_the_way()
    {
        var vm = Screen(out _);
        vm.SetPlan(new List<ScanRecord>
        {
            Record("report.txt", "Docs/report.txt"),
            Record("scan.jpg", "Photos/scan.jpg"),
        });

        await vm.RefreshConflictsAsync();

        Assert.True(vm.IsConflictVisible);
        Assert.Equal(new Loc().ExtClashNone, vm.ConflictText);
        Assert.Equal(string.Empty, vm.ConflictNote);
    }

    [Fact]
    public async Task Two_records_that_name_one_file_collide_with_each_other()
    {
        var vm = Screen(out _);
        // Same path from two MFT records: the second one lands on the first,
        // and that is a conflict even though the destination was empty.
        vm.SetPlan(new List<ScanRecord>
        {
            Record("notes.txt", "Docs/notes.txt"),
            Record("notes.txt", "Docs/notes.txt"),
        });

        await vm.RefreshConflictsAsync();

        Assert.Equal("1 of 2 files already exist at the destination.", vm.ConflictText);
    }

    [Fact]
    public async Task The_note_says_what_the_chosen_policy_does_with_them()
    {
        var vm = Screen(out var destination);
        Put(destination, "Docs/report.txt");
        vm.SetPlan(new List<ScanRecord> { Record("report.txt", "Docs/report.txt") });
        await vm.RefreshConflictsAsync();

        var loc = new Loc();
        Assert.Equal(loc.ExtClashRename, vm.ConflictNote);

        vm.PolicySkipCommand.Execute(null);
        Assert.Equal(loc.ExtClashSkip, vm.ConflictNote);

        vm.PolicyCancelCommand.Execute(null);
        Assert.Equal(loc.ExtClashCancel, vm.ConflictNote);
    }

    [Fact]
    public async Task A_record_the_run_will_not_write_is_not_counted()
    {
        var vm = Screen(out var destination);
        Put(destination, "Docs/photo.jpg");
        Put(destination, "Docs/gone.bin");
        vm.SetPlan(new List<ScanRecord>
        {
            // An overwritten record is never written, so a file of its name at
            // the destination is not in anyone's way.
            Record("photo.jpg", "Docs/photo.jpg", RecoveryState.Overwritten),
            Record("gone.bin", "Docs/gone.bin", RecoveryState.Unknown),
            Record("report.txt", "Docs/report.txt"),
        });

        await vm.RefreshConflictsAsync();

        Assert.Equal(new Loc().ExtClashNone, vm.ConflictText);
    }

    [Fact]
    public async Task A_new_destination_is_counted_again()
    {
        var vm = Screen(out var first);
        Put(first, "Docs/report.txt");
        vm.SetPlan(new List<ScanRecord> { Record("report.txt", "Docs/report.txt") });
        await vm.RefreshConflictsAsync();
        Assert.Equal("1 of 1 files already exist at the destination.", vm.ConflictText);

        var second = Path.Combine(Path.GetTempPath(), "jx-clash-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(second);
        vm.ShowDestination(second);
        await vm.RefreshConflictsAsync();

        Assert.Equal(new Loc().ExtClashNone, vm.ConflictText);
    }

    [Fact]
    public async Task The_count_is_in_the_language_the_person_chose()
    {
        var vm = Screen(out var destination);
        Put(destination, "Docs/report.txt");
        vm.SetPlan(new List<ScanRecord> { Record("report.txt", "Docs/report.txt") });

        Localization.Set(Lang.Arabic);
        var loc = new Loc();
        await vm.RefreshConflictsAsync();

        Assert.Equal(
            string.Format(System.Globalization.CultureInfo.InvariantCulture, loc.ExtClashCount, "1", "1"),
            vm.ConflictText);
        Assert.Equal(loc.ExtClashRename, vm.ConflictNote);
        Localization.Set(Lang.English);
    }
}
