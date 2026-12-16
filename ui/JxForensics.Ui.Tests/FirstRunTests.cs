using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using JxForensics.Ui.Models;
using JxForensics.Ui.Services;
using JxForensics.Ui.Strings;
using JxForensics.Ui.ViewModels;
using Xunit;

/// <summary>
/// The first-run fixes of 1.0.2, each pinned to the behaviour a stranger needs:
/// a file that is not a volume says what it is, the extraction screen arrives
/// usable, a run is counted once, and the log says where the file went.
/// </summary>
public class FirstRunTests
{
    // ---- a file that is not a volume says what it is -----------------------

    [Fact]
    public void A_file_smaller_than_a_boot_sector_is_named_as_such()
    {
        var bytes = Encoding.ASCII.GetBytes("this is not an image");
        var path = Scratch("notanimage.img", bytes);
        var probe = CliScanEngine.Classify(path, "short read at offset 0: wanted 512 bytes, got 25");

        Assert.Equal(SourceProblemKind.TooSmall, probe.Kind);
        Assert.False(probe.IsUsable);
        Assert.Equal(bytes.Length, probe.Length);
        Assert.Contains("512", probe.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public void A_whole_disk_image_is_named_with_the_offset_of_its_first_partition()
    {
        var sector = new byte[512];
        sector[446 + 4] = 0x07; // NTFS partition type
        BitConverter.GetBytes(2048u).CopyTo(sector, 446 + 8);
        BitConverter.GetBytes(4096u).CopyTo(sector, 446 + 12);
        sector[510] = 0x55;
        sector[511] = 0xAA;

        var path = Scratch("whole-disk.img", sector);
        var probe = CliScanEngine.Classify(path, "not an NTFS volume: OEM id is not \"NTFS    \"");

        Assert.Equal(SourceProblemKind.WholeDisk, probe.Kind);
        Assert.Equal(1048576UL, probe.PartitionOffset);
        Assert.Equal(2048UL, probe.PartitionStartSector);
        Assert.Equal(4096UL, probe.PartitionSectors);
    }

    [Fact]
    public void A_readable_file_that_is_not_a_volume_is_named_as_that()
    {
        var bytes = new byte[4096];
        Encoding.ASCII.GetBytes("just some bytes in a file").CopyTo(bytes, 0);

        var path = Scratch("random.img", bytes);
        var probe = CliScanEngine.Classify(path, "not an NTFS volume");

        Assert.Equal(SourceProblemKind.NotAVolume, probe.Kind);
        Assert.Equal(4096, probe.Length);
    }

    [Fact]
    public void A_volume_signature_the_engine_refused_is_a_broken_volume_not_a_wrong_file()
    {
        var sector = new byte[512];
        Encoding.ASCII.GetBytes("NTFS    ").CopyTo(sector, 3);
        sector[510] = 0x55;
        sector[511] = 0xAA;

        var path = Scratch("broken-ntfs.img", sector);
        var probe = CliScanEngine.Classify(path, "short read in the MFT: the run list is damaged");

        Assert.Equal(SourceProblemKind.Unreadable, probe.Kind);
        Assert.Contains("run list", probe.Detail, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("fat12")]
    [InlineData("fat16")]
    [InlineData("fat32")]
    public async Task All_fat_widths_are_directory_entries_and_not_mft_records(string fs)
    {
        Localization.Set(Lang.English);
        var volume = new VolumeInfo { Filesystem = fs };
        var vm = new SourceViewModel(new ProbeEngine(SourceProbe.Ok(volume)), new Loc());
        await vm.LoadAsync("/evidence/fat.img");
        vm.BuildMethods();
        Assert.True(volume.IsFat);
        Assert.True(volume.IsEntrySet);
        Assert.Equal("FAT", vm.Methods[0].Name);
        Assert.Contains("FAT12, FAT16 and FAT32", vm.Methods[0].Description, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("455646090D0AFF00")]
    [InlineData("455646320D0A8100")]
    [InlineData("4C5646090D0AFF00")]
    [InlineData("4C4546320D0A8100")]
    [InlineData("4144435259505400")]
    public void Ewf_container_refusals_keep_the_engine_reason(string signature)
    {
        var path = Scratch("container", Convert.FromHexString(signature));
        var probe = CliScanEngine.Classify(path, "container refused by the engine");
        Assert.Equal(SourceProblemKind.Unreadable, probe.Kind);
        Assert.Equal("container refused by the engine", probe.Detail);
    }

    [Fact]
    public void The_current_capability_copy_is_present_in_all_eight_languages()
    {
        try
        {
            foreach (var lang in Localization.All)
            {
                Localization.Set(lang);
                var loc = new Loc();
                Assert.Contains("E01", loc.SrcDropUnsupported);
                Assert.Contains("Ex01", loc.SrcDropUnsupported);
                Assert.Contains("AFF4", loc.SrcDropUnsupported);
                Assert.Contains("FAT12", loc.SrcErrNotavolumeD);
                Assert.Contains("FAT16", loc.SrcErrNotavolumeD);
                Assert.Contains("MBR", loc.SrcErrNotavolumeD);
                Assert.Contains("GPT", loc.SrcErrNotavolumeD);
                Assert.Contains("--partition", loc.SrcErrWholediskFix);
                Assert.Contains("$LogFile", loc.SrcCliOptions);
                Assert.Contains("EFS", loc.SrcCliOptions);
                Assert.Contains("Apache-2.0", loc.ALicenceV);
                Assert.DoesNotContain("macOS", loc.APlatformV);
                if (lang != Lang.English)
                {
                    Assert.NotEqual(StringTable.All["src.drop.unsupported"].En, loc.SrcDropUnsupported);
                    Assert.NotEqual(StringTable.All["src.cli.options"].En, loc.SrcCliOptions);
                }
            }
        }
        finally
        {
            Localization.Set(Lang.English);
        }
    }

    [Fact]
    public async Task The_scan_button_is_live_only_for_a_volume()
    {
        Localization.Set(Lang.English);
        var vm = new SourceViewModel(new ProbeEngine(SourceProbe.Failed(SourceProblemKind.WholeDisk)), new Loc());

        await vm.LoadAsync("/evidence/whole-disk.img");

        Assert.True(vm.HasProblem);
        Assert.False(vm.IsUsable);
        Assert.False(vm.CanScan);
        Assert.False(vm.StartCommand.CanExecute(null));
        Assert.True(vm.HasProblemFix);
        // The rail says what the file is, not "not available".
        Assert.False(string.IsNullOrWhiteSpace(vm.StatusText));
        Assert.NotEqual(Localization.T("common.na"), vm.StatusText);
    }

    [Fact]
    public async Task A_volume_that_reads_keeps_the_scan_button_live()
    {
        Localization.Set(Lang.English);
        var volume = new VolumeInfo { Path = "/evidence/case.img", ImageSize = 16777216 };
        var vm = new SourceViewModel(new ProbeEngine(SourceProbe.Ok(volume)), new Loc());

        await vm.LoadAsync("/evidence/case.img");

        Assert.False(vm.HasProblem);
        Assert.True(vm.IsUsable);
        Assert.True(vm.StartCommand.CanExecute(null));
    }

    [Fact]
    public async Task A_refused_source_never_becomes_an_empty_register()
    {
        Localization.Set(Lang.English);
        var vm = new MainWindowViewModel(new ProbeEngine(SourceProbe.Failed(SourceProblemKind.NotAVolume)));

        await vm.Source.LoadAsync("/evidence/notes.txt");

        Assert.Equal(Step.Source, vm.Step);
        Assert.False(vm.Source.CanScan);
    }

    [Fact]
    public void A_volume_with_nothing_deleted_says_so()
    {
        Localization.Set(Lang.English);
        var results = new ResultsViewModel(new Loc());
        results.Load(new ScanOutcome(new VolumeInfo { ImageSize = 1024 }, Array.Empty<ScanRecord>(), null), "case.img");

        Assert.True(results.IsEmpty);
        Assert.False(results.HasRecords);
        Assert.False(string.IsNullOrWhiteSpace(results.EmptyTitle));
        Assert.False(string.IsNullOrWhiteSpace(results.EmptyDetail));
    }

    // ---- the extraction screen arrives usable ------------------------------

    [Fact]
    public void The_destination_is_ready_before_the_user_touches_it()
    {
        Localization.Set(Lang.English);
        var vm = new ExtractViewModel(new ProbeEngine(SourceProbe.Failed(SourceProblemKind.None)), new Loc());

        Assert.True(vm.HasDestination);
        Assert.Contains("JX-Recovered", vm.DestinationText, StringComparison.Ordinal);
        Assert.NotEqual(Localization.T("common.none"), vm.DestinationText);

        vm.SetImage("/evidence/case.img");
        Assert.True(vm.CanRun);
        Assert.True(vm.RunCommand.CanExecute(null));
    }

    [Fact]
    public void A_record_reported_twice_is_counted_once()
    {
        Localization.Set(Lang.English);
        var (vm, dir) = ExtractScreen();
        var bytes = new byte[] { 4, 5, 6 };
        var file = Path.Combine(dir, "Docs", "a.txt");
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        File.WriteAllBytes(file, bytes);
        var digest = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes)).ToLowerInvariant();

        var record = new ScanRecord
        {
            MftRecord = 72,
            Sequence = 2,
            Name = "a.txt",
            Path = "\\Docs\\a.txt",
            Size = (ulong)bytes.Length,
            State = "resident",
            Extracted = file,
            Sha256 = digest,
        };

        // The engine reports each record twice: once on its progress stream and
        // once in the JSONL file it writes at the end.
        vm.ApplyRecord(record);
        vm.ApplyRecord(record);

        Assert.Single(vm.Log);
        Assert.Equal("1", vm.DoneText);
        Assert.Equal("1", vm.VerifiedText);
        Assert.Equal("0", vm.SkippedText);
    }

    [Fact]
    public void The_log_shows_the_path_inside_the_destination()
    {
        Localization.Set(Lang.English);
        var (vm, dir) = ExtractScreen();
        var file = Path.Combine(dir, "Docs", "Old", "a.txt");
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        File.WriteAllBytes(file, new byte[] { 1 });

        vm.ApplyRecord(new ScanRecord
        {
            MftRecord = 66,
            Sequence = 2,
            Name = "a.txt",
            Path = "\\Docs\\Old\\a.txt",
            Size = 1,
            State = "resident",
            Extracted = file,
            Sha256 = Convert.ToHexString(
                System.Security.Cryptography.SHA256.HashData(new byte[] { 1 })).ToLowerInvariant(),
        });

        Assert.Equal("Docs/Old/a.txt", vm.Log[0].TargetPath);
    }

    [Fact]
    public async Task A_second_run_asks_before_it_runs()
    {
        Localization.Set(Lang.English);
        var (vm, _) = ExtractScreen();
        vm.SetImage("/evidence/case.img");
        Assert.True(vm.CanRun);

        vm.RunCommand.Execute(null);
        var deadline = DateTime.UtcNow.AddSeconds(10);
        while (!vm.HasFinished && DateTime.UtcNow < deadline)
        {
            await Task.Delay(25);
        }

        Assert.True(vm.HasFinished);
        Assert.Equal(Localization.T("ext.run.again"), vm.RunLabel);

        // One click after a finished run asks; it does not start the whole
        // extraction over the top of the files already written.
        vm.RunCommand.Execute(null);
        Assert.True(vm.ConfirmPending);
        Assert.True(vm.IsConfirmVisible);

        vm.CancelConfirmCommand.Execute(null);
        Assert.False(vm.ConfirmPending);
    }

    // ---- the first language follows the machine ---------------------------

    [Fact]
    public void The_first_language_follows_the_machine()
    {
        var before = CultureInfo.CurrentUICulture;
        try
        {
            CultureInfo.CurrentUICulture = new CultureInfo("fr-FR");
            Assert.Equal("fr", UiSettings.DefaultLanguage());

            CultureInfo.CurrentUICulture = new CultureInfo("ar-EG");
            Assert.Equal("ar", UiSettings.DefaultLanguage());

            CultureInfo.CurrentUICulture = new CultureInfo("zh-CN");
            Assert.Equal("zh", UiSettings.DefaultLanguage());

            // A machine in a language this build does not speak reads English,
            // never a mirrored interface in a language the user did not choose.
            CultureInfo.CurrentUICulture = new CultureInfo("ja-JP");
            Assert.Equal("en", UiSettings.DefaultLanguage());
            Assert.Equal("en", new UiSettings().Language);
        }
        finally
        {
            CultureInfo.CurrentUICulture = before;
        }
    }

    // ---- helpers ----------------------------------------------------------

    private static string Scratch(string name, byte[] bytes)
    {
        var dir = Path.Combine(Path.GetTempPath(), "jx-first-run-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, name);
        File.WriteAllBytes(path, bytes);
        return path;
    }

    private static (ExtractViewModel Vm, string Dir) ExtractScreen()
    {
        var dir = Path.Combine(Path.GetTempPath(), "jx-dest-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var vm = new ExtractViewModel(new ProbeEngine(SourceProbe.Failed(SourceProblemKind.None)), new Loc());
        vm.ShowDestination(dir);
        return (vm, dir);
    }

    /// <summary>An engine that answers the probe question and writes nothing.</summary>
    private sealed class ProbeEngine : IScanEngine
    {
        private readonly SourceProbe _probe;

        public ProbeEngine(SourceProbe probe) => _probe = probe;

        public Task<SourceProbe> ProbeAsync(string imagePath, CancellationToken cancellationToken) =>
            Task.FromResult(_probe);

        public Task<VolumeInfo?> VolumeAsync(string imagePath, CancellationToken cancellationToken) =>
            Task.FromResult(_probe.Volume);

        public Task<ScanOutcome> ScanAsync(string imagePath, CancellationToken cancellationToken) =>
            Task.FromResult(new ScanOutcome(_probe.Volume, Array.Empty<ScanRecord>(), null));

        public Task<ScanOutcome> ExtractAsync(
            string imagePath,
            string destination,
            Action<ScanRecord> onRecord,
            CancellationToken cancellationToken) =>
            Task.FromResult(new ScanOutcome(_probe.Volume, Array.Empty<ScanRecord>(), null));

        public Task<LicenceInfo> LicenseStatusAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new LicenceInfo(false, LicenceState.Free));

        public Task<MachineCodeInfo?> MachineCodeAsync(CancellationToken cancellationToken) =>
            Task.FromResult<MachineCodeInfo?>(null);

        public Task<LicenceInfo> ImportLicenceAsync(string path, CancellationToken cancellationToken) =>
            Task.FromResult(new LicenceInfo(false, LicenceState.Free));
    }
}
