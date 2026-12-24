using System;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using JxForensics.Ui.Models;
using JxForensics.Ui.Services;
using JxForensics.Ui.Strings;
using JxForensics.Ui.ViewModels;
using Xunit;

/// <summary>
/// End to end through the real engine binary: scan the committed coverage
/// fixture, then extract with the same view model the extraction screen uses,
/// and check the counters against the files that are actually on disk.
///
/// The test is skipped when no engine binary is present, which is the case in a
/// checkout that has only run the .NET build. It never invents a result.
/// </summary>
public class CliExtractEndToEndTests
{
    private static string? EnginePath()
    {
        var configured = Environment.GetEnvironmentVariable("JX_CLI");
        if (!string.IsNullOrWhiteSpace(configured) && File.Exists(configured))
        {
            return configured;
        }

        var root = AppContext.BaseDirectory;
        for (var i = 0; i < 8 && root is not null; i++)
        {
            foreach (var candidate in new[]
                     {
                         Path.Combine(root, "target", "release", "jx-forensics"),
                         Path.Combine(root, "target", "debug", "jx-forensics"),
                     })
            {
                if (File.Exists(candidate))
                {
                    return candidate;
                }
            }

            root = Path.GetDirectoryName(root.TrimEnd(Path.DirectorySeparatorChar));
        }

        return null;
    }

    private static string FixturePath()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (var i = 0; i < 8 && dir is not null; i++)
        {
            var candidate = Path.Combine(dir.FullName, "tests", "fixtures", "jx-forensics-coverage.img.gz");
            if (File.Exists(candidate))
            {
                return candidate;
            }

            dir = dir.Parent;
        }

        throw new InvalidOperationException("coverage fixture not found above the test binary");
    }

    [Fact]
    public async Task The_app_extracts_the_committed_image_and_verifies_what_it_wrote()
    {
        var cli = EnginePath();
        if (cli is null)
        {
            return;
        }

        Localization.Set(Lang.English);
        var scratch = Path.Combine(Path.GetTempPath(), "jx-e2e-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(scratch);
        var image = Path.Combine(scratch, "coverage.img");
        using (var gz = File.OpenRead(FixturePath()))
        using (var zip = new GZipStream(gz, CompressionMode.Decompress))
        using (var outFile = File.Create(image))
        {
            zip.CopyTo(outFile);
        }

        var engine = new CliScanEngine(cli);
        var scan = await engine.ScanAsync(image, CancellationToken.None);
        Assert.Equal(7, scan.Records.Count);
        // Scan reports the allocation state. The deliberately malformed
        // compressed stream is detected when extraction tries to decode it.
        var packed = scan.Records.Single(r => r.Name == "packed.bin");
        Assert.Equal(RecoveryState.Intact, packed.Recovery);

        var vm = new ExtractViewModel(engine, new Loc());
        vm.SetImage(image);
        var destination = Path.Combine(scratch, "out");
        Directory.CreateDirectory(destination);
        vm.ShowDestination(destination);
        vm.SetPlan(scan.Records);
        Assert.Equal(5, vm.Total);

        await engine.ExtractAsync(image, destination, vm.ApplyRecord, CancellationToken.None);

        // Four records carry content this build can write, and every one of them
        // is re-hashed on disk before it counts as verified.
        Assert.Equal("4", vm.VerifiedText);
        Assert.Equal("0", vm.FailedText);
        // Two directories, one refused stream: nothing to write, and said so.
        // The refused one is counted where it belongs, not with the skips.
        Assert.Equal("2", vm.SkippedText);
        Assert.Equal("1", vm.RefusedText);
        Assert.Contains(vm.Log, r => r.IsSkipped && r.Name == "packed.bin" && r.Note.Contains("LZNT1"));

        // The run's report is evidence: it is written into the destination and
        // it is still there when the run is over.
        var outcome = await engine.ExtractAsync(image, destination, _ => { }, CancellationToken.None);
        Assert.False(string.IsNullOrEmpty(outcome.ReportPath));
        Assert.True(File.Exists(outcome.ReportPath), "the run's report was deleted: " + outcome.ReportPath);
        Assert.StartsWith(destination, outcome.ReportPath!, StringComparison.Ordinal);
        var lines = File.ReadAllLines(outcome.ReportPath!)
            .Where(l => !string.IsNullOrWhiteSpace(l))
            .ToList();
        Assert.Equal(scan.Records.Count, lines.Count);
        Assert.Contains(lines, l => l.Contains("\"target_rel\"", StringComparison.Ordinal));

        Assert.Equal(
            "44b8a464f57d74a232fe1d3516687f77648351159824910be21b55395a5d4761",
            Hash(Path.Combine(destination, "Projects", "2026", "photo.bin")));
        Assert.Equal(
            "07dfd0924203cab43d7a6d2ece99bfdb26d3a0097b99826b3c673445ff7ed296",
            Hash(Path.Combine(destination, "Projects", "2026", "secret.txt_notes")));
        Assert.False(File.Exists(Path.Combine(destination, "Projects", "2026", "packed.bin")));

        Directory.Delete(scratch, true);
    }

    private static string Hash(string path) =>
        Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(path)))
            .ToLowerInvariant();
}
