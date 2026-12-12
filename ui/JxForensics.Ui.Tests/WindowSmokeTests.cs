using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Avalonia.Headless;
using Avalonia.Headless.XUnit;
using JxForensics.Ui;
using JxForensics.Ui.Models;
using JxForensics.Ui.Services;
using JxForensics.Ui.ViewModels;
using Xunit;

/// <summary>Stands in for the engine when no built CLI is available.</summary>
public sealed class StubEngine : IScanEngine
{
    public Task<IReadOnlyList<ScanRecord>> ScanAsync(string imagePath, string? extractDirectory,
        IProgress<string>? progress, CancellationToken cancellationToken) =>
        Task.FromResult<IReadOnlyList<ScanRecord>>(new List<ScanRecord>
        {
            new() { MftRecord = 73, Name = "q3-report.pdf", Path = @"\Docs\Reports\q3-report.pdf", Size = 120000, Confidence = 1.0, Verdict = "clusters still free (content likely intact)" },
            new() { MftRecord = 72, Name = "victim.bin", Path = @"\Media\victim.bin", Size = 800000, Confidence = 0.7, Verdict = "clusters reallocated (content overwritten)" },
        });

    public Task<LicenseStatus> LicenseStatusAsync(CancellationToken cancellationToken) =>
        Task.FromResult(new LicenseStatus(false, "edition: free"));
}

public class WindowSmokeTests
{
    /// <summary>
    /// Launches the real window and renders a frame. When JX_CLI points at a
    /// built binary and JX_FIXTURE at an image, the table is filled by a real
    /// scan through the CLI; otherwise a stub keeps the test independent of the
    /// build order.
    /// </summary>
    [AvaloniaFact]
    public async Task Window_loads_scans_and_renders()
    {
        var cli = Environment.GetEnvironmentVariable("JX_CLI");
        var fixture = Environment.GetEnvironmentVariable("JX_FIXTURE");

        IScanEngine engine = new StubEngine();
        string imagePath = "/evidence/disk.dd";
        if (!string.IsNullOrEmpty(cli) && File.Exists(cli) &&
            !string.IsNullOrEmpty(fixture) && File.Exists(fixture))
        {
            engine = new CliScanEngine(cli);
            imagePath = fixture;
        }

        var vm = new MainWindowViewModel(engine);
        var window = new MainWindow { DataContext = vm };
        window.Show();

        await vm.ScanAsync(imagePath);
        Assert.NotEmpty(vm.Records);

        var frame = window.CaptureRenderedFrame();
        Assert.NotNull(frame);
        // System temp, not /tmp: this test runs on Windows too.
        frame!.Save(Path.Combine(Path.GetTempPath(), "ui-smoke.png"));
    }
}
