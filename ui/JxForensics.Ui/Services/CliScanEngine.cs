using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using JxForensics.Ui.Models;

namespace JxForensics.Ui.Services;

/// <summary>
/// The one engine adapter: runs <c>jx-forensics</c> and reads the documented
/// JSONL stream. JSON goes through a source-generated context, so the trimmed
/// Windows build cannot lose the reflection metadata it would otherwise need.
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

        foreach (var name in new[] { "jx-forensics.exe", "jx-forensics" })
        {
            var beside = Path.Combine(AppContext.BaseDirectory, name);
            if (File.Exists(beside))
            {
                return beside;
            }
        }

        return "jx-forensics";
    }

    public async Task<VolumeInfo?> VolumeAsync(string imagePath, CancellationToken cancellationToken)
    {
        var result = await RunAsync(new[] { "info", imagePath, "--json" }, null, cancellationToken)
            .ConfigureAwait(false);
        if (result.ExitCode != 0 || string.IsNullOrWhiteSpace(result.StdOut))
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize(result.StdOut, AppJson.Default.VolumeInfo);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public async Task<ScanOutcome> ScanAsync(string imagePath, CancellationToken cancellationToken)
    {
        var jsonl = Path.Combine(Path.GetTempPath(), $"jx-scan-{Guid.NewGuid():N}.jsonl");
        var carvedJsonl = Path.Combine(Path.GetTempPath(), $"jx-carved-{Guid.NewGuid():N}.jsonl");
        try
        {
            // Ask what this build can do before asking it to do it: the free
            // edition exits 2 on --carve, and a scan that died on a flag the
            // build does not have would report an empty volume as an answer.
            var volume = await VolumeAsync(imagePath, cancellationToken).ConfigureAwait(false);
            var args = new List<string> { "scan", imagePath, "--jsonl", jsonl };
            if (volume?.CanCarve == true)
            {
                args.Add("--carve");
                args.Add("--carve-jsonl");
                args.Add(carvedJsonl);
            }

            await RunAsync(args.ToArray(), null, cancellationToken).ConfigureAwait(false);
            var records = ReadJsonl(jsonl);
            var carved = volume?.CanCarve == true ? ReadCarvedJsonl(carvedJsonl) : null;
            return new ScanOutcome(volume, records, carved);
        }
        finally
        {
            TryDelete(jsonl);
            TryDelete(carvedJsonl);
        }
    }

    public async Task<ScanOutcome> ExtractAsync(
        string imagePath,
        string destination,
        Action<ScanRecord> onRecord,
        CancellationToken cancellationToken)
    {
        var jsonl = Path.Combine(Path.GetTempPath(), $"jx-extract-{Guid.NewGuid():N}.jsonl");
        var carvedJsonl = Path.Combine(Path.GetTempPath(), $"jx-carved-{Guid.NewGuid():N}.jsonl");
        try
        {
            // --carve with --extract also writes the carved bytes, into
            // <destination>/carved, so one pass fills both folders. Only when
            // this build has a carver: the free edition exits 2 on the flag.
            var probed = await VolumeAsync(imagePath, cancellationToken).ConfigureAwait(false);
            var args = new List<string>
            {
                "scan", imagePath, "--jsonl", jsonl, "--extract", destination, "--progress",
            };
            if (probed?.CanCarve == true)
            {
                args.Add("--carve");
                args.Add("--carve-jsonl");
                args.Add(carvedJsonl);
            }

            var result = await RunAsync(args.ToArray(), line =>
            {
                const string marker = "@record ";
                if (!line.StartsWith(marker, StringComparison.Ordinal))
                {
                    return;
                }

                try
                {
                    var record = JsonSerializer.Deserialize(line[marker.Length..], AppJson.Default.ScanRecord);
                    if (record is not null)
                    {
                        onRecord(record);
                    }
                }
                catch (JsonException)
                {
                    // a partial line is not a result; the JSONL file at the end is
                }
            }, cancellationToken).ConfigureAwait(false);

            var records = ReadJsonl(jsonl);
            var carved = probed?.CanCarve == true ? ReadCarvedJsonl(carvedJsonl) : null;
            var volume = probed;
            if (result.ExitCode != 0 && records.Count == 0)
            {
                throw new InvalidOperationException(
                    string.IsNullOrWhiteSpace(result.StdErr) ? "the engine failed" : result.StdErr.Trim());
            }

            return new ScanOutcome(volume, records, carved);
        }
        finally
        {
            TryDelete(jsonl);
            TryDelete(carvedJsonl);
        }
    }

    public Task<LicenseStatus> LicenseStatusAsync(CancellationToken cancellationToken) =>
        Task.FromResult(new LicenseStatus(false, "free edition"));

    public async Task<MachineCodeInfo?> MachineCodeAsync(CancellationToken cancellationToken)
    {
        var result = await RunAsync(new[] { "machine-code", "--json" }, null, cancellationToken)
            .ConfigureAwait(false);
        if (result.ExitCode != 0 || string.IsNullOrWhiteSpace(result.StdOut))
        {
            return null;
        }

        try
        {
            using var document = JsonDocument.Parse(result.StdOut);
            var root = document.RootElement;
            if (!root.TryGetProperty("machine_code", out var codeElement))
            {
                return null;
            }

            var code = codeElement.GetString() ?? string.Empty;
            if (code.Length == 0)
            {
                return null;
            }

            var components = root.TryGetProperty("components", out var c) ? c.GetInt32() : 0;
            var possible = root.TryGetProperty("components_possible", out var p) ? p.GetInt32() : 4;
            return new MachineCodeInfo(code, components, possible);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public async Task<LicenseStatus> ImportLicenceAsync(
        string path,
        CancellationToken cancellationToken)
    {
        // The file is copied where the engine reads it, then the engine verifies
        // it: the copy is not evidence that the licence is valid.
        var folder = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "JxForensics");
        Directory.CreateDirectory(folder);
        var target = Path.Combine(folder, "licence.license");
        File.Copy(path, target, overwrite: true);

        var result = await RunAsync(new[] { "license-info", "--json" }, null, cancellationToken)
            .ConfigureAwait(false);
        if (result.ExitCode == 0 && !string.IsNullOrWhiteSpace(result.StdOut))
        {
            return new LicenseStatus(true, result.StdOut);
        }

        // Nothing was granted. Put the folder back the way it was rather than
        // leaving a file the engine will read on the next start.
        File.Delete(target);
        return new LicenseStatus(false, result.StdErr ?? "licence did not verify");
    }

    private static List<CarvedItem> ReadCarvedJsonl(string path)
    {
        var items = new List<CarvedItem>();
        if (!File.Exists(path))
        {
            return items;
        }

        foreach (var line in File.ReadLines(path))
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            try
            {
                var item = JsonSerializer.Deserialize(line, AppJson.Default.CarvedItem);
                if (item is not null)
                {
                    items.Add(item);
                }
            }
            catch (JsonException)
            {
                // one bad line must not throw away the rest of the carve pass
            }
        }

        return items;
    }

    private static List<ScanRecord> ReadJsonl(string path)
    {
        var records = new List<ScanRecord>();
        if (!File.Exists(path))
        {
            return records;
        }

        foreach (var line in File.ReadLines(path))
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            try
            {
                var record = JsonSerializer.Deserialize(line, AppJson.Default.ScanRecord);
                if (record is not null)
                {
                    records.Add(record);
                }
            }
            catch (JsonException)
            {
                // one bad line must not throw away the rest of the scan
            }
        }

        return records;
    }

    private sealed record RunResult(int ExitCode, string StdOut, string StdErr);

    private async Task<RunResult> RunAsync(
        string[] args,
        Action<string>? onStdErrLine,
        CancellationToken cancellationToken)
    {
        var info = new ProcessStartInfo(_cliPath)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        foreach (var a in args)
        {
            info.ArgumentList.Add(a);
        }

        using var process = new Process { StartInfo = info, EnableRaisingEvents = true };
        var stdout = new StringBuilder();
        var stderr = new StringBuilder();
        process.OutputDataReceived += (_, e) =>
        {
            if (e.Data is not null)
            {
                stdout.AppendLine(e.Data);
            }
        };
        process.ErrorDataReceived += (_, e) =>
        {
            if (e.Data is null)
            {
                return;
            }

            stderr.AppendLine(e.Data);
            onStdErrLine?.Invoke(e.Data);
        };

        if (!process.Start())
        {
            throw new InvalidOperationException($"could not start {_cliPath}");
        }

        process.BeginOutputReadLine();
        process.BeginErrorReadLine();
        await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
        return new RunResult(process.ExitCode, stdout.ToString(), stderr.ToString());
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (IOException)
        {
        }
    }

    public static string FormatBytes(ulong bytes) => bytes switch
    {
        < 1024 => string.Format(CultureInfo.InvariantCulture, "{0} B", bytes),
        < 1024 * 1024 => string.Format(CultureInfo.InvariantCulture, "{0:0.0} KB", bytes / 1024.0),
        < 1024UL * 1024 * 1024 => string.Format(CultureInfo.InvariantCulture, "{0:0.0} MB", bytes / (1024.0 * 1024)),
        _ => string.Format(CultureInfo.InvariantCulture, "{0:0.00} GB", bytes / (1024.0 * 1024 * 1024)),
    };
}
