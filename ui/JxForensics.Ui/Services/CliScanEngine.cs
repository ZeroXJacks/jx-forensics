using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using JxForensics.Ui.Models;

namespace JxForensics.Ui.Services;

/// <summary>
/// Runs <c>jx-forensics scan IMAGE --jsonl -</c> and parses the JSONL stream.
///
/// The CLI is located through, in order: the constructor argument, the
/// <c>JX_CLI</c> environment variable, or <c>jx-forensics</c> on PATH.
/// </summary>
public sealed class CliScanEngine : IScanEngine
{
    private readonly string _cliPath;

    public CliScanEngine(string? cliPath = null)
    {
        _cliPath = cliPath ?? ResolveCliPath();
    }

    /// <summary>
    /// Find the engine: an explicit path, then JX_CLI, then the binary shipped
    /// next to this executable (the packaged layout), then PATH.
    /// </summary>
    private static string ResolveCliPath()
    {
        var configured = Environment.GetEnvironmentVariable("JX_CLI");
        if (!string.IsNullOrWhiteSpace(configured))
        {
            return configured;
        }

        var beside = Path.Combine(AppContext.BaseDirectory, "jx-forensics.exe");
        if (File.Exists(beside))
        {
            return beside;
        }

        var besideNoExt = Path.Combine(AppContext.BaseDirectory, "jx-forensics");
        if (File.Exists(besideNoExt))
        {
            return besideNoExt;
        }

        return "jx-forensics";
    }

    public async Task<IReadOnlyList<ScanRecord>> ScanAsync(
        string imagePath,
        string? extractDirectory,
        IProgress<string>? progress,
        CancellationToken cancellationToken)
    {
        var args = new List<string> { "scan", imagePath, "--jsonl", "-" };
        if (!string.IsNullOrWhiteSpace(extractDirectory))
        {
            args.Add("--extract");
            args.Add(extractDirectory);
        }

        var output = await RunAsync(args, progress, cancellationToken).ConfigureAwait(false);
        var records = new List<ScanRecord>();
        foreach (var line in output.Split('\n'))
        {
            var trimmed = line.Trim();
            if (trimmed.Length == 0 || !trimmed.StartsWith('{'))
            {
                continue;
            }

            try
            {
                var record = JsonSerializer.Deserialize<ScanRecord>(trimmed);
                if (record is not null)
                {
                    records.Add(record);
                }
            }
            catch (JsonException)
            {
                // A single malformed line must not lose the rest of a scan.
            }
        }

        return records;
    }

    /// <summary>
    /// This is the free build: there is no license to check and no Pro module
    /// compiled in, so the edition is always free.
    /// </summary>
    public Task<LicenseStatus> LicenseStatusAsync(CancellationToken cancellationToken) =>
        Task.FromResult(new LicenseStatus(false, "edition: free"));

    private async Task<string> RunAsync(
        IReadOnlyList<string> args,
        IProgress<string>? progress,
        CancellationToken cancellationToken)
    {
        var info = new ProcessStartInfo(_cliPath)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var a in args)
        {
            info.ArgumentList.Add(a);
        }

        using var process = new Process { StartInfo = info };
        if (!process.Start())
        {
            throw new InvalidOperationException($"could not start {_cliPath}");
        }

        var stderrTask = process.StandardError.ReadToEndAsync(cancellationToken);
        var stdout = await process.StandardOutput.ReadToEndAsync(cancellationToken)
            .ConfigureAwait(false);
        await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
        var stderr = await stderrTask.ConfigureAwait(false);

        if (process.ExitCode != 0)
        {
            throw new InvalidOperationException(
                string.IsNullOrWhiteSpace(stderr) ? $"jx-forensics exited {process.ExitCode}" : stderr.Trim());
        }

        progress?.Report(stdout);
        return stdout;
    }
}
