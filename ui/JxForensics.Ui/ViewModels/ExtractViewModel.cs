using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Input;
using JxForensics.Ui.Models;
using JxForensics.Ui.Services;
using JxForensics.Ui.Strings;

namespace JxForensics.Ui.ViewModels;

/// <summary>One line of the live extraction log.</summary>
public sealed class LogRowViewModel
{
    public required string Name { get; init; }

    public required string TargetPath { get; init; }

    public required string Note { get; init; }

    public required bool IsOk { get; init; }

    public required bool IsFailed { get; init; }

    public required bool IsSkipped { get; init; }

    public required string StateText { get; init; }
}

/// <summary>
/// The extraction screen. The destination guard is real: the engine refuses a
/// destination inside the image, and this screen shows that refusal rather than
/// hiding it. The log fills from the engine's own per-record stream.
/// </summary>
public sealed class ExtractViewModel : ObservableObject
{
    private readonly IScanEngine _engine;
    private readonly Loc _loc;
    private CancellationTokenSource? _cancel;
    private string? _imagePath;
    private string? _destination;
    private bool _isRunning;
    private int _done;
    private int _failed;
    private int _skipped;
    private int _verified;
    private int _mismatch;
    private int _total;
    private ulong _bytes;
    private string _status = string.Empty;

    public ExtractViewModel(IScanEngine engine, Loc loc)
    {
        _engine = engine;
        _loc = loc;
        PickCommand = new RelayCommand(() => _ = PickAsync());
        RunCommand = new RelayCommand(() => _ = RunAsync(), () => CanRun);
        CancelCommand = new RelayCommand(() => _cancel?.Cancel(), () => IsRunning);
    }

    public Loc Loc => _loc;

    /// <summary>Which grid column the rail sits in: leading edge in either direction.</summary>
    public int RailColumn { get; private set; }

    public int SideColumn { get; private set; } = 2;

    public void SetDirection(bool rightToLeft)
    {
        // Avalonia mirrors grid columns under a right-to-left flow direction, so
        // the order stays as authored and the framework does the flipping.
        _ = rightToLeft;
        RailColumn = 0;
        SideColumn = 2;
        Raise(nameof(RailColumn));
        Raise(nameof(SideColumn));
    }

    public Func<Task<string?>>? PickDestinationAsync { get; set; }

    public ICommand PickCommand { get; }

    public RelayCommand RunCommand { get; }

    public RelayCommand CancelCommand { get; }

    public ObservableCollection<LogRowViewModel> Log { get; } = new();

    public string? Destination
    {
        get => _destination;
        private set
        {
            if (Set(ref _destination, value))
            {
                Raise(nameof(HasDestination));
                Raise(nameof(DestinationText));
                Raise(nameof(CanRun));
                RunCommand.RaiseCanExecuteChanged();
            }
        }
    }

    /// <summary>Set the destination without a picker, for the render test.</summary>
    public void ShowDestination(string path) => Destination = path;

    public bool HasDestination => !string.IsNullOrEmpty(_destination);

    public string DestinationText => string.IsNullOrEmpty(_destination) ? _loc.CommonNone : _destination!;

    public bool HasImage => !string.IsNullOrEmpty(_imagePath);

    public bool CanRun => HasImage && HasDestination && !IsRunning;

    public bool IsRunning
    {
        get => _isRunning;
        private set
        {
            if (Set(ref _isRunning, value))
            {
                Raise(nameof(IsIdle));
                Raise(nameof(CanRun));
                RunCommand.RaiseCanExecuteChanged();
                CancelCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public bool IsIdle => !_isRunning;

    public string StatusText
    {
        get => _status;
        private set => Set(ref _status, value);
    }

    public int Total
    {
        get => _total;
        private set
        {
            if (Set(ref _total, value))
            {
                RaiseProgress();
            }
        }
    }

    public double Progress => _total == 0 ? 0 : Math.Clamp(_done / (double)_total, 0, 1);

    public string PercentText => Math.Round(Progress * 100).ToString("0", CultureInfo.InvariantCulture);

    public string DoneText => _done.ToString("N0", CultureInfo.InvariantCulture);

    public string FailedText => _failed.ToString("N0", CultureInfo.InvariantCulture);

    public string SkippedText => _skipped.ToString("N0", CultureInfo.InvariantCulture);

    public string VerifiedText => _verified.ToString("N0", CultureInfo.InvariantCulture);

    /// <summary>Files whose bytes on disk did not hash to what the engine reported.</summary>
    public string MismatchText => _mismatch.ToString("N0", CultureInfo.InvariantCulture);

    public string BytesText => CliScanEngine.FormatBytes(_bytes);

    public string TotalText => _total.ToString("N0", CultureInfo.InvariantCulture);

    /// <summary>A line that says whether anything has run yet, instead of a fixed hint.</summary>
    public string LogHint => Log.Count == 0 ? _loc.ExtNothing : string.Empty;

    public string ProgressLine => string.Format(
        CultureInfo.InvariantCulture,
        "{0} {1} {2}",
        _done.ToString("N0", CultureInfo.InvariantCulture),
        _loc.CommonOf,
        _total.ToString("N0", CultureInfo.InvariantCulture));

    public void SetImage(string? path)
    {
        _imagePath = path;
        Raise(nameof(HasImage));
        Raise(nameof(CanRun));
        RunCommand.RaiseCanExecuteChanged();
    }

    /// <summary>What the run will do, counted from the records the scan already has.</summary>
    public void SetPlan(IReadOnlyList<ScanRecord> records)
    {
        Total = records.Count(r => r.Recovery is RecoveryState.Intact or RecoveryState.Partial or RecoveryState.Resident);
        _done = 0;
        _failed = 0;
        _skipped = 0;
        _verified = 0;
        _mismatch = 0;
        _bytes = 0;
        Log.Clear();
        RaiseProgress();
        StatusText = string.Empty;
    }

    private async Task PickAsync()
    {
        if (PickDestinationAsync is null)
        {
            return;
        }

        var picked = await PickDestinationAsync().ConfigureAwait(true);
        if (!string.IsNullOrEmpty(picked))
        {
            Destination = picked;
        }
    }

    private async Task RunAsync()
    {
        if (!CanRun)
        {
            return;
        }

        IsRunning = true;
        StatusText = _loc.ExtRunRunning;
        _done = 0;
        _failed = 0;
        _skipped = 0;
        _verified = 0;
        _mismatch = 0;
        _bytes = 0;
        Log.Clear();
        RaiseProgress();
        _cancel = new CancellationTokenSource();
        try
        {
            var outcome = await _engine
                .ExtractAsync(_imagePath!, _destination!, ApplyRecord, _cancel.Token)
                .ConfigureAwait(true);
            // The stream can miss the last records if the process exits quickly;
            // the JSONL file is the record of what happened, so it fills the rest.
            foreach (var record in outcome.Records)
            {
                if (Log.All(r => r.Name != record.Name || r.TargetPath != (record.Extracted ?? string.Empty)))
                {
                    ApplyRecord(record);
                }
            }

            StatusText = _loc.ExtDone;
        }
        catch (OperationCanceledException)
        {
            StatusText = _loc.ExtRunStop;
        }
        catch (Exception ex)
        {
            StatusText = ex.Message;
        }
        finally
        {
            IsRunning = false;
            _cancel?.Dispose();
            _cancel = null;
        }
    }

    /// <summary>Fold one finished record into the log and the counters.</summary>
    public void ApplyRecord(ScanRecord record)
    {
        var hasOutput = !string.IsNullOrEmpty(record.Extracted);
        var nothing = record.Recovery is RecoveryState.Directory or RecoveryState.NoData;
        // An overwritten record is skipped, not failed: the engine refused to write
        // another file's bytes, which is the correct outcome, not an error.
        var overwritten = record.Recovery == RecoveryState.Overwritten;
        // A compressed or encrypted stream is refused on purpose. It is a skip with
        // a reason, and the reason is the engine's own sentence.
        var refused = record.Recovery == RecoveryState.Refused;
        // "Verified" is a claim about bytes, so it is checked: the file just written
        // is read back and hashed, and only a hash that matches the engine's own
        // counts as verified.
        var matched = false;
        if (hasOutput && record.Sha256 is { Length: > 0 })
        {
            matched = string.Equals(HashFile(record.Extracted!), record.Sha256, StringComparison.OrdinalIgnoreCase);
        }

        var row = new LogRowViewModel
        {
            Name = string.IsNullOrEmpty(record.Name) ? _loc.CommonNone : record.Name,
            TargetPath = string.IsNullOrEmpty(record.Extracted)
                ? record.Path
                : Path.GetFileName(record.Extracted!),
            Note = hasOutput
                ? (record.Sha256 is null
                    ? string.Empty
                    : matched ? record.Sha256[..12] : _loc.ExtStFail + " " + record.Sha256[..12])
                : refused ? record.ExtractRefused ?? record.Verdict : record.Verdict,
            IsOk = hasOutput && matched,
            IsFailed = hasOutput && !matched || (!hasOutput && !nothing && !overwritten && !refused),
            IsSkipped = nothing || overwritten || refused,
            StateText = hasOutput && matched
                ? _loc.ExtStOk
                : hasOutput
                    ? _loc.ExtStFail
                    : refused
                        ? _loc.ExtStRefused
                        : nothing || overwritten ? _loc.ExtStSkip : _loc.ExtStFail,
        };
        Log.Insert(0, row);
        if (hasOutput)
        {
            _done++;
            _bytes += record.Size;
            if (matched)
            {
                _verified++;
            }
            else
            {
                _mismatch++;
                _failed++;
            }
        }
        else if (nothing || overwritten || refused)
        {
            _skipped++;
        }
        else
        {
            _failed++;
        }

        RaiseProgress();
    }

    /// <summary>The SHA-256 of a file on disk, or an empty string when it is not there.</summary>
    private static string HashFile(string path)
    {
        try
        {
            using var stream = File.OpenRead(path);
            using var sha = System.Security.Cryptography.SHA256.Create();
            var digest = sha.ComputeHash(stream);
            return Convert.ToHexString(digest).ToLowerInvariant();
        }
        catch (IOException)
        {
            return string.Empty;
        }
        catch (UnauthorizedAccessException)
        {
            return string.Empty;
        }
    }

    private void RaiseProgress()
    {
        Raise(nameof(Progress));
        Raise(nameof(PercentText));
        Raise(nameof(DoneText));
        Raise(nameof(FailedText));
        Raise(nameof(SkippedText));
        Raise(nameof(VerifiedText));
        Raise(nameof(MismatchText));
        Raise(nameof(BytesText));
        Raise(nameof(TotalText));
        Raise(nameof(ProgressLine));
        Raise(nameof(LogHint));
    }
}
