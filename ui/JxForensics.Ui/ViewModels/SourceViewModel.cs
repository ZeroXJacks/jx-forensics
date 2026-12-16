using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Input;
using JxForensics.Ui.Models;
using JxForensics.Ui.Services;
using JxForensics.Ui.Strings;

namespace JxForensics.Ui.ViewModels;

/// <summary>One row of the method list on the source screen.</summary>
public sealed class MethodRowViewModel
{
    public required string Name { get; init; }

    public required string Symbol { get; init; }

    public required string Description { get; init; }

    /// <summary>False when the engine does not implement this method in this build.</summary>
    public required bool IsAvailable { get; init; }

    public required string StatusText { get; init; }
}

/// <summary>
/// The source screen: open an image, look at what it is, and start the scan.
/// The image-first rule is stated here and enforced by the engine underneath.
/// </summary>
public sealed class SourceViewModel : ObservableObject
{
    private readonly IScanEngine _engine;
    private readonly Loc _loc;
    private string? _imagePath;
    private VolumeInfo? _volume;
    private SourceProbe? _probe;
    private string _hashText = string.Empty;
    private bool _isBusy;
    private string _statusText = string.Empty;

    public SourceViewModel(IScanEngine engine, Loc loc)
    {
        _engine = engine;
        _loc = loc;
        PickCommand = new RelayCommand(() => _ = PickAsync());
        StartCommand = new RelayCommand(() => _ = ScanAsync(), () => CanScan);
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

    /// <summary>Set by the window: opens the platform file picker.</summary>
    public Func<Task<string?>>? PickImageAsync { get; set; }

    /// <summary>Raised when a scan finished, so the rest of the app can load it.</summary>
    public event EventHandler<ScanOutcome>? ScanCompleted;

    public ICommand PickCommand { get; }

    public RelayCommand StartCommand { get; }

    public ObservableCollection<MethodRowViewModel> Methods { get; } = new();

    public string? ImagePath
    {
        get => _imagePath;
        private set
        {
            if (Set(ref _imagePath, value))
            {
                Raise(nameof(ImageName));
                Raise(nameof(HasImage));
                Raise(nameof(NoImage));
                StartCommand.RaiseCanExecuteChanged();
            }
        }
    }

    /// <summary>Apply volume facts that were read elsewhere, so the panel is not blank.</summary>
    public void ApplyVolume(VolumeInfo? volume)
    {
        _volume = volume;
        if (volume is not null)
        {
            _probe = SourceProbe.Ok(volume);
            RaiseProblem();
        }

        RaiseVolume();
    }

    /// <summary>The look at the file that decided whether it can be scanned.</summary>
    public SourceProbe? Probe => _probe;

    /// <summary>True when there is a volume to scan, which is the only state in which Start is live.</summary>
    public bool IsUsable => _volume is not null && !HasProblem;

    /// <summary>True when the chosen file is not something this build can scan.</summary>
    public bool HasProblem => _probe is { } p && p.Kind != SourceProblemKind.None;

    /// <summary>What the file is, in one line.</summary>
    public string ProblemTitle => _probe?.Kind switch
    {
        SourceProblemKind.TooSmall => _loc.SrcErrToosmallT,
        SourceProblemKind.WholeDisk => _loc.SrcErrWholediskT,
        SourceProblemKind.NotAVolume => _loc.SrcErrNotavolumeT,
        SourceProblemKind.Unreadable => _loc.SrcErrUnreadableT,
        _ => string.Empty,
    };

    /// <summary>Why, with the facts the check found: the size, the offset, the engine's sentence.</summary>
    public string ProblemDetail => _probe switch
    {
        { Kind: SourceProblemKind.TooSmall } p => string.Format(
            CultureInfo.InvariantCulture,
            _loc.SrcErrToosmallD,
            p.Length.ToString("N0", CultureInfo.InvariantCulture)),
        { Kind: SourceProblemKind.WholeDisk } p => string.Format(
            CultureInfo.InvariantCulture,
            _loc.SrcErrWholediskD,
            CliScanEngine.FormatBytes(p.PartitionOffset)),
        { Kind: SourceProblemKind.NotAVolume } => _loc.SrcErrNotavolumeD,
        { Kind: SourceProblemKind.Unreadable } p => string.Format(
            CultureInfo.InvariantCulture,
            _loc.SrcErrUnreadableD,
            string.IsNullOrEmpty(p.Detail) ? _loc.CommonNa : p.Detail),
        _ => string.Empty,
    };

    /// <summary>True when there is a next step worth naming.</summary>
    public bool HasProblemFix => _probe?.Kind is SourceProblemKind.WholeDisk or SourceProblemKind.NotAVolume;

    /// <summary>
    /// What to do about it. The whole-disk case carries the real numbers, because
    /// "extract the partition first" without the offset is a puzzle, not a fix.
    /// </summary>
    public string ProblemFix => _probe switch
    {
        { Kind: SourceProblemKind.WholeDisk } p => string.Format(
            CultureInfo.InvariantCulture,
            _loc.SrcErrWholediskFix,
            _imagePath ?? string.Empty,
            p.PartitionStartSector.ToString(CultureInfo.InvariantCulture),
            p.PartitionSectors.ToString(CultureInfo.InvariantCulture)),
        { Kind: SourceProblemKind.NotAVolume } => _loc.SrcErrNotavolumeFix,
        _ => string.Empty,
    };

    /// <summary>Set the source without opening it, for the render test.</summary>
    public void ShowImage(string path) => ImagePath = path;

    public string ImageName => string.IsNullOrEmpty(_imagePath)
        ? _loc.SrcTitle
        : Path.GetFileName(_imagePath);

    public bool HasImage => !string.IsNullOrEmpty(_imagePath);

    public bool NoImage => !HasImage;

    public VolumeInfo? Volume => _volume;

    public string SizeText => _volume is null ? _loc.CommonNone : CliScanEngine.FormatBytes(_volume.ImageSize);

    public string FsText => _volume is null ? _loc.CommonNone : "NTFS";

    public string SectorText => _volume is null ? _loc.CommonNone : $"{_volume.BytesPerSector} B";

    public string ClusterText => _volume is null ? _loc.CommonNone : $"{_volume.ClusterSize} B";

    public string SerialText => _volume is null
        ? _loc.CommonNone
        : "0x" + _volume.VolumeSerial.ToString("X16", CultureInfo.InvariantCulture);

    public string AllocText => _volume?.ClustersAllocated is { } n
        ? $"{n.ToString("N0", CultureInfo.InvariantCulture)} / {_volume.ClusterCount.ToString("N0", CultureInfo.InvariantCulture)}"
        : _loc.CommonNone;

    public string MftText => _volume is null
        ? _loc.CommonNone
        : string.Format(
            CultureInfo.InvariantCulture,
            "{0} · {1} × {2} B",
            _volume.MftLcn.ToString("N0", CultureInfo.InvariantCulture),
            _volume.MftRecords.ToString("N0", CultureInfo.InvariantCulture),
            _volume.MftRecordSize);

    public string HashText
    {
        get => string.IsNullOrEmpty(_hashText) ? _loc.CommonNone : _hashText;
        private set => Set(ref _hashText, value);
    }

    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (Set(ref _isBusy, value))
            {
                Raise(nameof(IsIdle));
                StartCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public bool IsIdle => !_isBusy;

    /// <summary>Start is live only for a volume: a file that is not one cannot be scanned.</summary>
    public bool CanScan => HasImage && IsUsable && !IsBusy;

    public string StatusText
    {
        get => _statusText;
        private set => Set(ref _statusText, value);
    }

    public string RecordCountText { get; private set; } = "—";

    public string FileCountText { get; private set; } = "—";

    public string DirCountText { get; private set; } = "—";

    public string IntactText { get; private set; } = "—";

    public string PartialText { get; private set; } = "—";

    public string OverwrittenText { get; private set; } = "—";

    public bool HasSummary { get; private set; }

    private async Task PickAsync()
    {
        if (PickImageAsync is null)
        {
            return;
        }

        var picked = await PickImageAsync().ConfigureAwait(true);
        if (string.IsNullOrEmpty(picked))
        {
            return;
        }

        await LoadAsync(picked).ConfigureAwait(true);
    }

    /// <summary>Read the volume facts and the image hash, so the source is described before scanning.</summary>
    public async Task LoadAsync(string path)
    {
        ImagePath = path;
        IsBusy = true;
        StatusText = string.Empty;
        try
        {
            _probe = await _engine.ProbeAsync(path, CancellationToken.None).ConfigureAwait(true);
            _volume = _probe.Volume;
            RaiseVolume();
            RaiseProblem();
            // A refused file says what it is here, not on a screen the user has
            // to reach first. "not available" was the whole message before.
            StatusText = HasProblem ? ProblemTitle : string.Empty;
            HashText = await Task.Run(() => HashFile(path)).ConfigureAwait(true);
        }
        catch (Exception ex)
        {
            StatusText = ex.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task ScanAsync()
    {
        if (string.IsNullOrEmpty(_imagePath))
        {
            return;
        }

        if (!IsUsable)
        {
            StatusText = HasProblem ? ProblemTitle : _loc.CommonNa;
            return;
        }

        IsBusy = true;
        StatusText = _loc.StateScanning;
        try
        {
            var outcome = await _engine.ScanAsync(_imagePath, CancellationToken.None).ConfigureAwait(true);
            _volume = outcome.Volume ?? _volume;
            RaiseVolume();
            ApplySummary(outcome);
            StatusText = _loc.StateDone;
            ScanCompleted?.Invoke(this, outcome);
        }
        catch (Exception ex)
        {
            StatusText = ex.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    public void ApplySummary(ScanOutcome outcome)
    {
        var records = outcome.Records;
        var files = 0;
        var dirs = 0;
        var intact = 0;
        var partial = 0;
        var over = 0;
        foreach (var r in records)
        {
            if (r.Kind == "DIR")
            {
                dirs++;
            }
            else
            {
                files++;
            }

            switch (r.Recovery)
            {
                case RecoveryState.Intact:
                    intact++;
                    break;
                case RecoveryState.Partial:
                    partial++;
                    break;
                case RecoveryState.Overwritten:
                    over++;
                    break;
            }
        }

        RecordCountText = records.Count.ToString("N0", CultureInfo.InvariantCulture);
        FileCountText = files.ToString("N0", CultureInfo.InvariantCulture);
        DirCountText = dirs.ToString("N0", CultureInfo.InvariantCulture);
        IntactText = intact.ToString("N0", CultureInfo.InvariantCulture);
        PartialText = partial.ToString("N0", CultureInfo.InvariantCulture);
        OverwrittenText = over.ToString("N0", CultureInfo.InvariantCulture);
        HasSummary = records.Count > 0;
        Raise(nameof(RecordCountText));
        Raise(nameof(FileCountText));
        Raise(nameof(DirCountText));
        Raise(nameof(IntactText));
        Raise(nameof(PartialText));
        Raise(nameof(OverwrittenText));
        Raise(nameof(HasSummary));
    }

    /// <summary>
    /// The features the engine's licence covers, from the engine's own report.
    /// The paid rows used to say "not in this build" in every edition, which is
    /// false in the paid one: it says the capability does not exist while the
    /// user is holding a licence for it.
    /// </summary>
    public IReadOnlyList<string> LicenceFeatures { get; set; } = Array.Empty<string>();

    private bool Licensed(string feature) => LicenceFeatures.Any(f => f == feature);

    public void BuildMethods()
    {
        Methods.Clear();
        // Which method is available depends on the filesystem that was actually
        // read: an MFT row on a FAT32 volume would be a claim about a table that
        // does not exist there.
        var fat = Volume?.IsFat ?? false;
        var exfat = Volume?.IsExfat ?? false;
        Methods.Add(new MethodRowViewModel
        {
            Name = fat ? _loc.MFat : exfat ? _loc.MExfat : _loc.MMft,
            Symbol = fat ? "FAT" : exfat ? "exFAT" : "$MFT",
            Description = fat ? _loc.SrcMFatD : exfat ? _loc.SrcMExfatD : _loc.SrcMMftD,
            IsAvailable = true,
            StatusText = _loc.SrcMReady,
        });
        if (fat || exfat)
        {
            Methods.Add(new MethodRowViewModel
            {
                Name = _loc.MMft,
                Symbol = "$MFT",
                Description = _loc.SrcMMftD,
                IsAvailable = false,
                StatusText = _loc.SrcMUnavailable,
            });
        }
        foreach (var (name, symbol, description, feature) in new[]
                 {
                     (_loc.MTrinity, "$LogFile · $UsnJrnl", _loc.SrcMTrinityD, JournalFeature),
                     // Shadow copy reading is paid-edition work in a component
                     // this repository does not contain, so this row follows the
                     // licence the way the other two do. The command line flag
                     // it stands for is --shadow, and the app does not pass it
                     // yet: choosing a copy needs a list of the copies, which is
                     // the next surface to build.
                     (_loc.MVss, "Volume Shadow Copy", _loc.SrcMVssD, VssFeature),
                     (_loc.MCarve, "Carving", _loc.SrcMCarveD, CarveFeature),
                 })
        {
            var available = feature.Length > 0 && Licensed(feature);
            Methods.Add(new MethodRowViewModel
            {
                Name = name,
                Symbol = symbol,
                Description = description,
                IsAvailable = available,
                StatusText = available ? _loc.SrcMReady : _loc.SrcMUnavailable,
            });
        }
    }

    /// <summary>The features the engine can run, as it names them.</summary>
    public const string JournalFeature = "scan.usnjrnl";

    public const string CarveFeature = "scan.carve";

    /// <summary>Shadow copy reading: paid-edition work, so this row is lit by the
    /// licence and not by this component.</summary>
    public const string VssFeature = "scan.vss";

    private void RaiseVolume()
    {
        Raise(nameof(Volume));
        Raise(nameof(SizeText));
        Raise(nameof(FsText));
        Raise(nameof(SectorText));
        Raise(nameof(ClusterText));
        Raise(nameof(SerialText));
        Raise(nameof(AllocText));
        Raise(nameof(MftText));
        Raise(nameof(IsUsable));
        Raise(nameof(CanScan));
        StartCommand.RaiseCanExecuteChanged();
    }

    private void RaiseProblem()
    {
        Raise(nameof(Probe));
        Raise(nameof(HasProblem));
        Raise(nameof(ProblemTitle));
        Raise(nameof(ProblemDetail));
        Raise(nameof(HasProblemFix));
        Raise(nameof(ProblemFix));
        Raise(nameof(IsUsable));
        Raise(nameof(CanScan));
        StartCommand.RaiseCanExecuteChanged();
    }

    private static string HashFile(string path)
    {
        using var stream = File.OpenRead(path);
        using var sha = SHA256.Create();
        var hash = sha.ComputeHash(stream);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }
}
