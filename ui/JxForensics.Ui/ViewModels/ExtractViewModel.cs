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
    private string _conflictPolicy = "rename";
    private bool _extractUnknown;
    private readonly Loc _loc;
    private readonly HashSet<string> _applied = new(StringComparer.Ordinal);
    private CancellationTokenSource? _cancel;
    private string? _imagePath;
    private string? _destination = DefaultDestination();
    private bool _isRunning;
    private bool _hasFinished;
    private bool _confirmPending;
    private int _done;
    private int _failed;
    private int _skipped;
    private int _refused;
    private int _unknown;
    private int _verified;
    private int _mismatch;
    private int _total;
    private ulong _bytes;
    private string _status = string.Empty;
    private string _savedText = string.Empty;
    private IReadOnlyList<ScanRecord> _plan = System.Array.Empty<ScanRecord>();
    private IReadOnlyList<ScanRecord> _written = System.Array.Empty<ScanRecord>();
    private string? _reportPath;
    private int _clash;
    private int _clashTotal;
    private int _clashGeneration;

    public ExtractViewModel(IScanEngine engine, Loc loc)
    {
        _engine = engine;
        _loc = loc;
        PickCommand = new RelayCommand(() => _ = PickAsync());
        RunCommand = new RelayCommand(RequestRun, () => CanRun);
        ConfirmRunCommand = new RelayCommand(() => _ = RunAsync(), () => CanRun);
        CancelConfirmCommand = new RelayCommand(() =>
        {
            ConfirmPending = false;
        });
        CancelCommand = new RelayCommand(() => _cancel?.Cancel(), () => IsRunning);
        PolicyRenameCommand = new RelayCommand(() => SetPolicy("rename"));
        PolicySkipCommand = new RelayCommand(() => SetPolicy("skip"));
        PolicyCancelCommand = new RelayCommand(() => SetPolicy("cancel"));
        SaveReportCommand = new RelayCommand(() => _ = SaveReportAsync(), () => HasReport);
        SaveManifestCommand = new RelayCommand(() => _ = SaveManifestAsync(), () => HasReport);
    }

    /// <summary>
    /// Where the bytes go when the user has not chosen: one folder in their own
    /// home, named after the app. The screen used to arrive with no destination
    /// and a disabled button, which left a first-time user with nothing to do.
    /// </summary>
    public static string DefaultDestination()
    {
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (string.IsNullOrEmpty(home))
        {
            home = Path.GetTempPath();
        }

        return Path.Combine(home, "JX-Recovered");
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

    /// <summary>Runs the second time, when the user has answered the confirmation.</summary>
    public RelayCommand ConfirmRunCommand { get; }

    public RelayCommand CancelConfirmCommand { get; }

    public RelayCommand CancelCommand { get; }

    /// <summary>
    /// Read clusters the allocation map does not cover. Off by default, and the
    /// screen says what turning it on means before it is turned on.
    /// </summary>
    public bool ExtractUnknown
    {
        get => _extractUnknown;
        set
        {
            if (_extractUnknown == value)
            {
                return;
            }

            _extractUnknown = value;
            _engine.ExtractUnknown = value;
            Raise(nameof(ExtractUnknown));
        }
    }

    public ICommand PolicyRenameCommand { get; }

    public ICommand PolicySkipCommand { get; }

    public ICommand PolicyCancelCommand { get; }

    /// <summary>Saves a copy of the run's JSONL where the person wants it.</summary>
    public RelayCommand SaveReportCommand { get; }

    /// <summary>Saves the CSV manifest of the run where the person wants it.</summary>
    public RelayCommand SaveManifestCommand { get; }

    /// <summary>Asks for a path to save to. The window supplies the picker.</summary>
    public Func<string, string, Task<string?>>? PickSavePathAsync { get; set; }

    /// <summary>
    /// The run's own JSONL report, left on disk where the run put it. Empty
    /// until a run has finished.
    /// </summary>
    public string? ReportPath
    {
        get => _reportPath;
        private set
        {
            if (Set(ref _reportPath, value))
            {
                Raise(nameof(HasReport));
                Raise(nameof(ReportLabel));
                Raise(nameof(ReportPathText));
                SaveReportCommand.RaiseCanExecuteChanged();
                SaveManifestCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public bool HasReport => !string.IsNullOrEmpty(_reportPath);

    /// <summary>The word before the path, on its own line so the path can have its own.</summary>
    public string ReportLabel => _loc.ExtReportAt;

    /// <summary>
    /// The path alone. It is drawn left to right on its own line: inside an
    /// Arabic sentence a path wrapped mid-token reads in the right order but
    /// looks like a broken string, and this is the one line a person may need
    /// to copy or type.
    /// </summary>
    public string ReportPathText => _reportPath ?? string.Empty;

    /// <summary>The last thing a save did, so the screen says it rather than nothing.</summary>
    public string SavedText
    {
        get => _savedText;
        private set => Set(ref _savedText, value);
    }

    /// <summary>
    /// What the run does when a destination file already exists. Overwriting is
    /// not one of the choices: the engine does not offer it, and the screen does
    /// not pretend otherwise.
    /// </summary>
    public string ConflictPolicy => _conflictPolicy;

    public bool PolicyRename => _conflictPolicy == "rename";

    public bool PolicySkip => _conflictPolicy == "skip";

    public bool PolicyCancel => _conflictPolicy == "cancel";

    private void SetPolicy(string policy)
    {
        if (_conflictPolicy == policy)
        {
            return;
        }

        _conflictPolicy = policy;
        _engine.ConflictPolicy = policy;
        Raise(nameof(ConflictPolicy));
        Raise(nameof(PolicyRename));
        Raise(nameof(PolicySkip));
        Raise(nameof(PolicyCancel));
        Raise(nameof(ConflictNote));
    }

    /// <summary>True once a run has finished, so the button can stop offering "start".</summary>
    public bool HasFinished => _hasFinished;

    /// <summary>True while the screen is asking before it runs the whole thing again.</summary>
    public bool ConfirmPending
    {
        get => _confirmPending;
        private set
        {
            if (Set(ref _confirmPending, value))
            {
                Raise(nameof(IsConfirmVisible));
            }
        }
    }

    public bool IsConfirmVisible => _confirmPending;

    /// <summary>The one button, named for what it will do now.</summary>
    public string RunLabel => _hasFinished ? _loc.ExtRunAgain : _loc.ExtRunStart;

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
                // A different destination is a different set of files in the
                // way, so the count is taken again rather than left stale.
                _ = RefreshConflictsAsync();
            }
        }
    }

    /// <summary>Set the destination without a picker, for the render test.</summary>
    public void ShowDestination(string path) => Destination = path;

    /// <summary>Set a finished run's report path without running one, for the render test.</summary>
    public void ShowReport(string path) => ReportPath = path;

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
                Raise(nameof(IsConflictVisible));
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

    /// <summary>
    /// Records the engine would not write because it could not decode or
    /// decrypt the stream. They are not failures of the run and they are not
    /// files that were in the way, so they have their own count: a reader of
    /// the summary needs to know how many files were held back and why.
    /// </summary>
    public string RefusedText => _refused.ToString("N0", CultureInfo.InvariantCulture);

    /// <summary>Records whose allocation the engine could not judge, so it wrote nothing.</summary>
    public string UnknownText => _unknown.ToString("N0", CultureInfo.InvariantCulture);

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
        _plan = records;
        Total = records.Count(WouldWrite);
        _done = 0;
        _failed = 0;
        _skipped = 0;
        _refused = 0;
        _unknown = 0;
        _verified = 0;
        _mismatch = 0;
        _bytes = 0;
        _applied.Clear();
        Log.Clear();
        RaiseProgress();
        StatusText = string.Empty;
        _hasFinished = false;
        ConfirmPending = false;
        Raise(nameof(HasFinished));
        Raise(nameof(RunLabel));
        Raise(nameof(IsConflictVisible));
        _ = RefreshConflictsAsync();
    }

    /// <summary>The records this run would write: the ones with bytes to put on disk.</summary>
    private static bool WouldWrite(ScanRecord record) =>
        record.Recovery is RecoveryState.Intact or RecoveryState.Partial or RecoveryState.Resident;

    /// <summary>
    /// How many of the files this run would write are already at the
    /// destination, counted before the run rather than discovered in the log
    /// afterwards. The path counted is the engine's own <c>target_rel</c>, so
    /// it is the path the write will use; a count from a second copy of the
    /// naming rules could be quietly wrong and would be worse than none.
    ///
    /// Two records that name the same file collide with each other as well, so
    /// the second one is counted too.
    /// </summary>
    public async Task RefreshConflictsAsync()
    {
        var generation = ++_clashGeneration;
        var plan = _plan;
        var destination = _destination;
        var (clash, total) = await Task
            .Run(() => CountConflicts(plan, destination))
            .ConfigureAwait(true);
        if (generation != _clashGeneration)
        {
            // A newer count was started while this one was running.
            return;
        }

        _clash = clash;
        _clashTotal = total;
        Raise(nameof(ConflictText));
        Raise(nameof(ConflictNote));
        Raise(nameof(IsConflictVisible));
    }

    private static (int Clash, int Total) CountConflicts(
        IReadOnlyList<ScanRecord> records,
        string? destination)
    {
        if (string.IsNullOrEmpty(destination))
        {
            return (0, 0);
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var clash = 0;
        var total = 0;
        foreach (var record in records)
        {
            if (!WouldWrite(record) || string.IsNullOrEmpty(record.TargetRel))
            {
                continue;
            }

            total++;
            string full;
            try
            {
                full = Path.Combine(destination!, record.TargetRel!);
            }
            catch (ArgumentException)
            {
                // A path the platform cannot build is not a file it can have.
                continue;
            }

            if (File.Exists(full) || !seen.Add(record.TargetRel!))
            {
                clash++;
            }
        }

        return (clash, total);
    }

    /// <summary>Shown while a run is still ahead: the count has no meaning after one.</summary>
    public bool IsConflictVisible => HasDestination && _clashTotal > 0 && !IsRunning && !_hasFinished;

    public string ConflictText => _clash == 0
        ? _loc.ExtClashNone
        : string.Format(
            CultureInfo.InvariantCulture,
            _loc.ExtClashCount,
            _clash.ToString("N0", CultureInfo.InvariantCulture),
            _clashTotal.ToString("N0", CultureInfo.InvariantCulture));

    /// <summary>What the chosen policy does with the files that are in the way.</summary>
    public string ConflictNote => _clash == 0
        ? string.Empty
        : _conflictPolicy switch
        {
            "skip" => _loc.ExtClashSkip,
            "cancel" => _loc.ExtClashCancel,
            _ => _loc.ExtClashRename,
        };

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

        ConfirmPending = false;
        IsRunning = true;
        StatusText = _loc.ExtRunRunning;
        _done = 0;
        _failed = 0;
        _skipped = 0;
        _refused = 0;
        _unknown = 0;
        _verified = 0;
        _mismatch = 0;
        _bytes = 0;
        _applied.Clear();
        Log.Clear();
        RaiseProgress();
        _cancel = new CancellationTokenSource();
        try
        {
            // The default destination is created on first use rather than at
            // start, so a user who never extracts never gets an empty folder.
            Directory.CreateDirectory(_destination!);
            _engine.ConflictPolicy = _conflictPolicy;
            _engine.ExtractUnknown = _extractUnknown;
            var outcome = await _engine
                .ExtractAsync(_imagePath!, _destination!, ApplyRecord, _cancel.Token)
                .ConfigureAwait(true);
            // The stream can miss the last records if the process exits quickly;
            // the JSONL file is the record of what happened, so it fills the rest.
            // ApplyRecord drops a record it has already counted, which is what
            // stops the run being counted twice.
            foreach (var record in outcome.Records)
            {
                ApplyRecord(record);
            }

            StatusText = _loc.ExtDone;
            _written = outcome.Records;
            ReportPath = outcome.ReportPath;
            _hasFinished = true;
            Raise(nameof(HasFinished));
            Raise(nameof(RunLabel));
            // The count described the destination as it was before the run.
            Raise(nameof(IsConflictVisible));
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

    /// <summary>
    /// The one button's two jobs. Before a run it starts one; after a finished
    /// run it asks first, because the old button re-ran the whole extraction on a
    /// single click with no warning and no visible change.
    /// </summary>
    private void RequestRun()
    {
        if (!CanRun)
        {
            return;
        }

        if (_hasFinished && !_confirmPending)
        {
            ConfirmPending = true;
            return;
        }

        _ = RunAsync();
    }

    /// <summary>
    /// Saves a copy of the run's JSONL where the person asks. The run already
    /// left the report in the destination; this is for putting it somewhere
    /// else, such as with a case file.
    /// </summary>
    public async Task SaveReportAsync()
    {
        if (!HasReport || PickSavePathAsync is null)
        {
            return;
        }

        var target = await PickSavePathAsync(ReportPath!, "jsonl").ConfigureAwait(true);
        if (string.IsNullOrEmpty(target))
        {
            return;
        }

        try
        {
            File.Copy(ReportPath!, target, overwrite: false);
            SavedText = string.Format(CultureInfo.InvariantCulture, _loc.ExtReportSaved, target);
        }
        catch (IOException ex)
        {
            // The usual cause is a file already at that name. The report is not
            // replaced and the person is told which path was in the way.
            SavedText = ex.Message;
        }
        catch (UnauthorizedAccessException ex)
        {
            SavedText = ex.Message;
        }
    }

    /// <summary>
    /// Writes the manifest: one row per record the run saw, with its state, its
    /// hash and the confidence the engine reported, so a reader can sort and
    /// check the run without parsing JSONL.
    /// </summary>
    public async Task SaveManifestAsync()
    {
        if (!HasReport || PickSavePathAsync is null)
        {
            return;
        }

        var target = await PickSavePathAsync(ReportPath!, "csv").ConfigureAwait(true);
        if (string.IsNullOrEmpty(target))
        {
            return;
        }

        try
        {
            File.WriteAllText(target, ManifestCsv(_written), new System.Text.UTF8Encoding(true));
            SavedText = string.Format(CultureInfo.InvariantCulture, _loc.ExtReportSaved, target);
        }
        catch (IOException ex)
        {
            SavedText = ex.Message;
        }
        catch (UnauthorizedAccessException ex)
        {
            SavedText = ex.Message;
        }
    }

    /// <summary>
    /// The CSV a spreadsheet can open: one row per record, the fields a reader
    /// checks a recovery by. Values are quoted and inner quotes doubled, so a
    /// file name with a comma or a quote cannot shift a column.
    /// </summary>
    public static string ManifestCsv(IReadOnlyList<ScanRecord> records)
    {
        var text = new System.Text.StringBuilder();
        text.AppendLine("mft_record,sequence,name,path,target,size,state,sha256,confidence,note");
        foreach (var record in records)
        {
            text.Append(record.MftRecord.ToString(CultureInfo.InvariantCulture)).Append(',');
            text.Append(record.Sequence.ToString(CultureInfo.InvariantCulture)).Append(',');
            text.Append(Quote(record.Name)).Append(',');
            text.Append(Quote(record.Path)).Append(',');
            text.Append(Quote(record.TargetRel ?? string.Empty)).Append(',');
            text.Append(record.Size.ToString(CultureInfo.InvariantCulture)).Append(',');
            text.Append(Quote(record.State ?? string.Empty)).Append(',');
            text.Append(Quote(record.Sha256 ?? string.Empty)).Append(',');
            text.Append(record.Confidence.ToString("0.00", CultureInfo.InvariantCulture)).Append(',');
            text.AppendLine(Quote(record.Verdict));
        }

        return text.ToString();
    }

    private static string Quote(string value) =>
        "\"" + value.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";

    /// <summary>Fold one finished record into the log and the counters.</summary>
    public void ApplyRecord(ScanRecord record)
    {
        // One record, one row. The engine reports each record twice: once on its
        // progress stream and once in the JSONL file that is written at the end.
        // The old check compared the row's short file name against the engine's
        // full path, so it never matched and every record was counted twice:
        // "8 of 4", two rows per file, and a skip count that doubled too.
        if (!_applied.Add(RecordKey(record)))
        {
            return;
        }

        var hasOutput = !string.IsNullOrEmpty(record.Extracted);
        var nothing = record.Recovery is RecoveryState.Directory or RecoveryState.NoData;
        // An overwritten record is skipped, not failed: the engine refused to write
        // another file's bytes, which is the correct outcome, not an error.
        var overwritten = record.Recovery == RecoveryState.Overwritten;
        // A stream the engine could not decode or decrypt is a skip with
        // a reason, and the reason is the engine's own sentence.
        var refused = record.Recovery == RecoveryState.Refused;
        // The engine could not judge this record's allocation, so it wrote
        // nothing. That is a skip with the engine's own reason, not a failure.
        var unknown = record.Recovery == RecoveryState.Unknown;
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
            TargetPath = TargetFor(record),
            Note = hasOutput
                ? (record.Sha256 is null
                    ? string.Empty
                    : matched ? record.Sha256[..12] : _loc.ExtStFail + " " + record.Sha256[..12])
                : refused ? record.ExtractRefused ?? record.Verdict : record.Verdict,
            IsOk = hasOutput && matched,
            IsFailed = hasOutput && !matched || (!hasOutput && !nothing && !overwritten && !refused && !unknown),
            IsSkipped = nothing || overwritten || refused || unknown,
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
        else if (refused)
        {
            _refused++;
        }
        else if (unknown)
        {
            _unknown++;
        }
        else if (nothing || overwritten)
        {
            _skipped++;
        }
        else
        {
            _failed++;
        }

        RaiseProgress();
    }

    /// <summary>What makes two reports of the same record the same record.</summary>
    private static string RecordKey(ScanRecord record) => string.Join(
        ':',
        record.MftRecord.ToString(CultureInfo.InvariantCulture),
        record.Sequence.ToString(CultureInfo.InvariantCulture),
        record.Name,
        record.Extracted ?? record.Path);

    /// <summary>
    /// The path the file was written to, relative to the destination, so the log
    /// says where it landed. It used to print only the bare file name, which was
    /// wrong for every file that kept its folder: a.txt was written to
    /// Docs/Old/a.txt and the column said a.txt.
    /// </summary>
    private string TargetFor(ScanRecord record)
    {
        if (string.IsNullOrEmpty(record.Extracted))
        {
            return record.Path;
        }

        if (!string.IsNullOrEmpty(_destination))
        {
            try
            {
                var relative = Path.GetRelativePath(_destination!, record.Extracted!);
                if (!Path.IsPathRooted(relative)
                    && !relative.StartsWith("..", StringComparison.Ordinal))
                {
                    return relative.Replace('\\', '/');
                }
            }
            catch (ArgumentException)
            {
                // a path the platform cannot compare: the file name is still true
            }
        }

        return Path.GetFileName(record.Extracted!);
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
        Raise(nameof(RefusedText));
        Raise(nameof(UnknownText));
        Raise(nameof(VerifiedText));
        Raise(nameof(MismatchText));
        Raise(nameof(BytesText));
        Raise(nameof(TotalText));
        Raise(nameof(ProgressLine));
        Raise(nameof(LogHint));
    }
}
