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

    /// <summary>
    /// Ask the engine what this file is, and when it is not a volume, say what it
    /// is instead. The engine's own message is kept in <see cref="SourceProbe.Detail"/>
    /// so the screen can show it; the classification is the part the message
    /// leaves out, so the same failure is not shown for a whole disk and a text file.
    /// </summary>
    public async Task<SourceProbe> ProbeAsync(string imagePath, CancellationToken cancellationToken)
    {
        var result = await RunAsync(new[] { "info", imagePath, "--json" }, null, cancellationToken)
            .ConfigureAwait(false);
        if (result.ExitCode == 0 && !string.IsNullOrWhiteSpace(result.StdOut))
        {
            try
            {
                var volume = JsonSerializer.Deserialize(result.StdOut, AppJson.Default.VolumeInfo);
                if (volume is not null)
                {
                    return SourceProbe.Ok(volume);
                }
            }
            catch (JsonException)
            {
                // fall through to the classification below
            }
        }

        var detail = string.IsNullOrWhiteSpace(result.StdErr) ? string.Empty : result.StdErr.Trim();
        return Classify(imagePath, detail);
    }

    /// <summary>
    /// What a file is, from its first sector. This runs only after the engine has
    /// refused it, so it never contradicts a volume the engine read.
    /// </summary>
    public static SourceProbe Classify(string imagePath, string detail)
    {
        var length = 0L;
        try
        {
            length = new FileInfo(imagePath).Length;
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }

        var head = ReadHead(imagePath, 512);

        // Container refusals are not boot-sector errors. Keep the engine reason,
        // including a missing AD password or a refused logical evidence set.
        if (head.Length == 0 || IsEwfContainer(head))
        {
            return new SourceProbe(null, SourceProblemKind.Unreadable, length, detail);
        }

        if (head.Length < 512)
        {
            return new SourceProbe(null, SourceProblemKind.TooSmall, length, detail);
        }

        // A filesystem that is there but unreadable is a corrupt volume, not a
        // wrong file: naming the wrong problem would send the user to the wrong
        // fix.
        if (LooksLikeVolume(head))
        {
            return new SourceProbe(null, SourceProblemKind.Unreadable, length, detail);
        }

        if (FirstPartition(head) is { } table)
        {
            return new SourceProbe(
                null, SourceProblemKind.WholeDisk, length, detail, table.Offset, table.Sectors);
        }

        return new SourceProbe(null, SourceProblemKind.NotAVolume, length, detail);
    }

    private static byte[] ReadHead(string path, int count)
    {
        try
        {
            using var stream = File.OpenRead(path);
            var buffer = new byte[count];
            var read = 0;
            while (read < count)
            {
                var got = stream.Read(buffer, read, count - read);
                if (got <= 0)
                {
                    break;
                }

                read += got;
            }

            return read == count ? buffer : buffer[..read];
        }
        catch (IOException)
        {
            return Array.Empty<byte>();
        }
        catch (UnauthorizedAccessException)
        {
            return Array.Empty<byte>();
        }
    }

    private static bool IsEwfContainer(byte[] head) =>
        head.AsSpan().StartsWith(new byte[] { 0x45, 0x56, 0x46, 0x09, 0x0D, 0x0A, 0xFF, 0x00 })
        || head.AsSpan().StartsWith(new byte[] { 0x45, 0x56, 0x46, 0x32, 0x0D, 0x0A, 0x81, 0x00 })
        || head.AsSpan().StartsWith(new byte[] { 0x4C, 0x56, 0x46, 0x09, 0x0D, 0x0A, 0xFF, 0x00 })
        || head.AsSpan().StartsWith(new byte[] { 0x4C, 0x45, 0x46, 0x32, 0x0D, 0x0A, 0x81, 0x00 })
        || head.AsSpan().StartsWith("ADCRYPT\0"u8);

    /// <summary>The boot-sector signatures of the filesystems this build reads.</summary>
    private static bool LooksLikeVolume(byte[] head)
    {
        static bool At(byte[] bytes, int offset, string text)
        {
            if (bytes.Length < offset + text.Length)
            {
                return false;
            }

            for (var i = 0; i < text.Length; i++)
            {
                if (bytes[offset + i] != (byte)text[i])
                {
                    return false;
                }
            }

            return true;
        }

        return At(head, 3, "NTFS    ")
            || At(head, 3, "EXFAT   ")
            || At(head, 54, "FAT32   ")
            || At(head, 82, "FAT32   ")
            || At(head, 54, "FAT16   ")
            || At(head, 54, "FAT12   ");
    }

    /// <summary>
    /// The first partition of an MBR or protective-MBR disk, as (offset in bytes,
    /// length in sectors). Null when the sector is not a partition table.
    /// </summary>
    private static (ulong Offset, ulong Sectors)? FirstPartition(byte[] head)
    {
        if (head.Length < 512 || head[510] != 0x55 || head[511] != 0xAA)
        {
            return null;
        }

        for (var i = 0; i < 4; i++)
        {
            var entry = 446 + (16 * i);
            var type = head[entry + 4];
            var start = BitConverter.ToUInt32(head, entry + 8);
            var count = BitConverter.ToUInt32(head, entry + 12);
            if (type != 0 && count != 0)
            {
                return ((ulong)start * 512, count);
            }
        }

        return null;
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

    /// <summary>
    /// What the extraction run does with a name that is already taken. The
    /// engine refuses to overwrite whatever this says; the three values are the
    /// only ones the CLI accepts.
    /// </summary>
    public string ConflictPolicy { get; set; } = "rename";

    /// <summary>
    /// Read clusters the allocation map does not cover. Off unless the person
    /// on the extraction screen turned it on, and the engine says so on every
    /// record it affects.
    /// </summary>
    public bool ExtractUnknown { get; set; }

    public async Task<ScanOutcome> ExtractAsync(
        string imagePath,
        string destination,
        Action<ScanRecord> onRecord,
        CancellationToken cancellationToken)
    {
        // The report is written where the person put the recovered files, and
        // it stays there. The temp path is the fallback for a run with no
        // destination at all, not the normal home for a run's evidence.
        var jsonl = ReportPath(destination);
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
                "--on-conflict", ConflictPolicy,
            };
            if (ExtractUnknown)
            {
                args.Add("--extract-unknown");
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

            return new ScanOutcome(volume, records, carved, jsonl);
        }
        finally
        {
            // The report is not deleted: it is the run's record, and a report
            // removed at the end of a run is one nobody can hand to anyone.
            TryDelete(carvedJsonl);
        }
    }

    /// <summary>
    /// Where a run's JSONL goes: a new file in the destination, named with the
    /// time of the run, so a second run cannot replace the first run's report.
    /// The temp folder is the fallback for a run with no destination.
    /// </summary>
    public static string ReportPath(string? destination)
    {
        if (string.IsNullOrEmpty(destination))
        {
            return Path.Combine(Path.GetTempPath(), $"jx-extract-{Guid.NewGuid():N}.jsonl");
        }

        try
        {
            Directory.CreateDirectory(destination);
            var stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss");
            var path = Path.Combine(destination, $"jx-extraction-report-{stamp}.jsonl");
            if (!File.Exists(path))
            {
                return path;
            }

            // Two runs in the same second: the second one gets a number rather
            // than the first one's report.
            for (var n = 2; n < 1000; n++)
            {
                var candidate = Path.Combine(
                    destination,
                    $"jx-extraction-report-{stamp}-{n}.jsonl");
                if (!File.Exists(candidate))
                {
                    return candidate;
                }
            }

            return Path.Combine(destination, $"jx-extraction-report-{Guid.NewGuid():N}.jsonl");
        }
        catch (IOException)
        {
            return Path.Combine(Path.GetTempPath(), $"jx-extract-{Guid.NewGuid():N}.jsonl");
        }
        catch (UnauthorizedAccessException)
        {
            return Path.Combine(Path.GetTempPath(), $"jx-extract-{Guid.NewGuid():N}.jsonl");
        }
    }

    /// <summary>
    /// Ask the engine what the licence amounts to. This is the screen's only
    /// source for it: a status invented here would be a second opinion that can
    /// disagree with the binary the buyer actually runs.
    /// </summary>
    public async Task<LicenceInfo> LicenseStatusAsync(CancellationToken cancellationToken)
    {
        var result = await RunAsync(new[] { "license-info", "--json" }, null, cancellationToken)
            .ConfigureAwait(false);
        return ParseLicenceReport(result.StdOut, result.StdErr);
    }

    /// <summary>
    /// Read the engine's licence report. Every state the screen can draw comes
    /// through here, so a state the engine adds later shows as "unknown" rather
    /// than as a licence.
    /// </summary>
    public static LicenceInfo ParseLicenceReport(string? stdout, string? stderr)
    {
        if (string.IsNullOrWhiteSpace(stdout))
        {
            var why = string.IsNullOrWhiteSpace(stderr)
                ? "the engine gave no answer"
                : stderr.Trim();
            return LicenceInfo.Unasked(why);
        }

        try
        {
            using var document = JsonDocument.Parse(stdout);
            var root = document.RootElement;
            var verifier = root.TryGetProperty("verifier", out var v) && v.ValueKind == JsonValueKind.True;
            var stateText = root.TryGetProperty("state", out var s) ? s.GetString() ?? "" : "";
            var state = stateText switch
            {
                "licensed" => LicenceState.Licensed,
                // the engine's four states: a paid build with no licence file,
                // a build with no verifier at all, and a file that was refused
                "no_license" => LicenceState.Free,
                "not_in_this_build" => LicenceState.Free,
                "refused" => LicenceState.Refused,
                _ => LicenceState.Unknown,
            };
            var features = new List<string>();
            if (root.TryGetProperty("features", out var f) && f.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in f.EnumerateArray())
                {
                    var name = item.GetString();
                    if (!string.IsNullOrEmpty(name))
                    {
                        features.Add(name);
                    }
                }
            }

            return new LicenceInfo(
                verifier,
                state,
                Edition: ReadString(root, "edition"),
                Terms: ReadString(root, "terms"),
                Activated: ReadTime(root, "issued_at"),
                Expires: ReadTime(root, "expires_at"),
                Message: ReadString(root, "message"),
                Features: features,
                Code: ReadString(root, "code"));
        }
        catch (JsonException)
        {
            return LicenceInfo.Unasked("the engine's licence report could not be read");
        }
    }

    private static string ReadString(JsonElement root, string name) =>
        root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString() ?? ""
            : "";

    private static DateTimeOffset? ReadTime(JsonElement root, string name) =>
        root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number
            && value.TryGetInt64(out var seconds)
            ? DateTimeOffset.FromUnixTimeSeconds(seconds)
            : null;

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

    /// <summary>
    /// Hand the file to the engine, which verifies it and only then writes it
    /// where it looks on the next start. The app used to copy the file into its
    /// own folder while the engine read a different one, so an import could
    /// "succeed" and change nothing.
    /// </summary>
    public async Task<LicenceInfo> ImportLicenceAsync(
        string path,
        CancellationToken cancellationToken)
    {
        var result = await RunAsync(
                new[] { "license-install", path, "--json" }, null, cancellationToken)
            .ConfigureAwait(false);
        return ParseLicenceReport(result.StdOut, result.StdErr);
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
