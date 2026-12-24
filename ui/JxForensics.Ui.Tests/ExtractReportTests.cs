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
/// The run's report is evidence, so it is a file the person keeps, not a temp
/// file deleted when the run ends. These tests hold the two ways it leaves the
/// app: a copy of the JSONL, and the CSV list a spreadsheet can open.
/// </summary>
public class ExtractReportTests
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

    private static string Scratch()
    {
        var dir = Path.Combine(Path.GetTempPath(), "jx-report-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static ScanRecord Record(string name, string state, string? sha = null) => new()
    {
        MftRecord = 42,
        Sequence = 3,
        Name = name,
        Path = "\\Docs\\" + name,
        TargetRel = "Docs/" + name,
        Size = 1024,
        State = state,
        Sha256 = sha,
        Confidence = 0.75,
        Verdict = "clusters are free",
    };

    [Fact]
    public void The_manifest_is_one_row_per_record_with_a_quoted_header()
    {
        var csv = ExtractViewModel.ManifestCsv(new List<ScanRecord>
        {
            Record("report.txt", "resident", "abc123"),
            Record("photo, 1.jpg", "overwritten"),
        });

        var lines = csv.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(3, lines.Length);
        Assert.Equal(
            "mft_record,sequence,name,path,target,size,state,sha256,confidence,note",
            lines[0].TrimEnd('\r'));
        Assert.Contains("\"report.txt\"", lines[1], StringComparison.Ordinal);
        Assert.Contains("\"abc123\"", lines[1], StringComparison.Ordinal);
        // A name with a comma stays one field, so no column shifts.
        Assert.Contains("\"photo, 1.jpg\"", lines[2], StringComparison.Ordinal);
        Assert.Equal(10, lines[1].Split(',').Length - 1 + 1);
    }

    [Fact]
    public void A_quote_in_a_name_is_doubled_rather_than_ending_the_field()
    {
        var csv = ExtractViewModel.ManifestCsv(new List<ScanRecord>
        {
            Record("say \"hi\".txt", "intact"),
        });

        Assert.Contains("\"say \"\"hi\"\".txt\"", csv, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Saving_a_copy_leaves_the_runs_own_report_where_it_was()
    {
        Localization.Set(Lang.English);
        var dir = Scratch();
        var report = Path.Combine(dir, "jx-extraction-report-20261224-184500.jsonl");
        await File.WriteAllTextAsync(report, "{\"name\":\"report.txt\"}\n");

        var vm = new ExtractViewModel(new NoEngine(), new Loc());
        var target = Path.Combine(dir, "case-file.jsonl");
        vm.PickSavePathAsync = (_, _) => Task.FromResult<string?>(target);
        SetReport(vm, report);

        await vm.SaveReportAsync();

        Assert.True(File.Exists(target), "the copy was not written");
        Assert.True(File.Exists(report), "the run's own report was moved or deleted");
        Assert.Equal(await File.ReadAllTextAsync(report), await File.ReadAllTextAsync(target));
        Assert.Contains(target, vm.SavedText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Saving_a_copy_never_replaces_a_file_that_is_already_there()
    {
        Localization.Set(Lang.English);
        var dir = Scratch();
        var report = Path.Combine(dir, "jx-extraction-report-20261224-184500.jsonl");
        await File.WriteAllTextAsync(report, "new\n");
        var target = Path.Combine(dir, "already-there.jsonl");
        await File.WriteAllTextAsync(target, "someone else's file\n");

        var vm = new ExtractViewModel(new NoEngine(), new Loc());
        vm.PickSavePathAsync = (_, _) => Task.FromResult<string?>(target);
        SetReport(vm, report);

        await vm.SaveReportAsync();

        Assert.Equal("someone else's file\n", await File.ReadAllTextAsync(target));
        // The screen says what happened, and it is not the success sentence: a
        // copy that did not happen must never read as one that did.
        Assert.NotEqual(
            string.Format(
                System.Globalization.CultureInfo.InvariantCulture,
                new Loc().ExtReportSaved,
                target),
            vm.SavedText);
    }

    [Fact]
    public async Task The_csv_list_is_written_where_the_person_asks()
    {
        Localization.Set(Lang.English);
        var dir = Scratch();
        var report = Path.Combine(dir, "jx-extraction-report-20261224-184500.jsonl");
        await File.WriteAllTextAsync(report, "{}\n");

        var vm = new ExtractViewModel(new NoEngine(), new Loc());
        var target = Path.Combine(dir, "manifest.csv");
        vm.PickSavePathAsync = (_, extension) =>
        {
            Assert.Equal("csv", extension);
            return Task.FromResult<string?>(target);
        };
        SetReport(vm, report);

        await vm.SaveManifestAsync();

        Assert.True(File.Exists(target));
        Assert.StartsWith("mft_record,", await File.ReadAllTextAsync(target), StringComparison.Ordinal);
    }

    /// <summary>Give the screen a finished run's report without running one.</summary>
    private static void SetReport(ExtractViewModel vm, string path)
    {
        var property = typeof(ExtractViewModel).GetProperty(
            nameof(ExtractViewModel.ReportPath),
            System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.Public);
        Assert.NotNull(property);
        var setter = property!.GetSetMethod(nonPublic: true);
        Assert.NotNull(setter);
        setter!.Invoke(vm, new object?[] { path });
    }
}
