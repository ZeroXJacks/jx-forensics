using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using JxForensics.Ui.Controls;
using JxForensics.Ui.Models;
using JxForensics.Ui.Services;
using JxForensics.Ui.Strings;

namespace JxForensics.Ui.ViewModels;

/// <summary>
/// One register row. Everything it shows comes from the engine's record: the
/// verdict, the runs, the sector arithmetic. Nothing is estimated.
/// </summary>
public sealed class RecordRowViewModel
{
    private readonly ScanRecord _record;
    private readonly VolumeInfo? _volume;
    private readonly Loc _loc;

    public RecordRowViewModel(ScanRecord record, VolumeInfo? volume, Loc loc)
    {
        _record = record;
        _volume = volume;
        _loc = loc;
    }

    public ScanRecord Record => _record;

    public string Name => string.IsNullOrEmpty(_record.Name) ? _loc.CommonNone : _record.Name;

    public string Path => string.IsNullOrEmpty(_record.Path) ? _loc.CommonNone : _record.Path;

    public RecoveryState State => _record.Recovery;

    public string SizeText => CliScanEngine.FormatBytes(_record.Size);

    public string DateText => string.IsNullOrEmpty(_record.Modified) ? _loc.CommonUnknown : _record.Modified!;

    /// <summary>
    /// Which source answered for the path. A record whose path came from the
    /// change journal says so, because that is a different claim from one the
    /// table could make on its own.
    /// </summary>
    public string MethodText =>
        PathFromFat ? _loc.MFat
        : PathFromExfat ? _loc.MExfat
        : PathFromJournal ? _loc.MUsn
        : _loc.MMft;

    /// <summary>A FAT entry, so the panel says "entry" and not "MFT record".</summary>
    public bool PathFromFat =>
        string.Equals(_record.PathSource, "fat", StringComparison.OrdinalIgnoreCase);

    /// <summary>An exFAT entry set, for the same reason.</summary>
    public bool PathFromExfat =>
        string.Equals(_record.PathSource, "exfat", StringComparison.OrdinalIgnoreCase);

    /// <summary>Either directory-entry filesystem.</summary>
    public bool PathFromEntrySet => PathFromFat || PathFromExfat;

    /// <summary>The contiguous-extent sentence, for a FAT record only.</summary>
    public string ChainNote => PathFromFat ? _loc.RecFatChain : string.Empty;

    public bool PathFromJournal => _record.Journal is { PathComplete: true };

    public bool HasJournal => _record.Journal is not null;

    public string JournalTitle => _loc.RecPathUsn;

    public string JournalNote => PathFromJournal ? _loc.RecPathUsnD : _loc.RecPathPartialD;

    public string JournalDeletedAt => _record.Journal?.DeletedAt is { Length: > 0 } t
        ? t
        : _loc.CommonUnknown;

    public string JournalReasons => _record.Journal?.Reasons is { Count: > 0 } r
        ? string.Join(" · ", r)
        : _loc.CommonNone;

    /// <summary>Earlier names, oldest first, with the parent record each one had.</summary>
    public string JournalEarlierNames
    {
        get
        {
            var names = _record.Journal?.Names;
            if (names is null || names.Count == 0)
            {
                return _loc.CommonNone;
            }

            return string.Join(" · ", names.Select(n =>
                n.Timestamp is { Length: > 0 } ts ? $"{n.Name} ({ts})" : n.Name));
        }
    }

    public bool HasEarlierNames => (_record.Journal?.Names?.Count ?? 0) > 1;

    public double Confidence => Math.Clamp(_record.Confidence, 0, 1);

    public string ConfidenceText => Math.Round(_record.Confidence * 100).ToString("0", CultureInfo.InvariantCulture);

    /// <summary>
    /// The named parts behind the confidence number. English words for now: the
    /// labels are not in the string table yet, so this reads as in-progress in a
    /// non-English screen rather than pretending to be finished.
    /// </summary>
    public string ConfidencePartsText
    {
        get
        {
            var p = _record.ConfidenceParts;
            if (p is null)
            {
                return string.Empty;
            }
            static string F(double v) => v.ToString("0.00", CultureInfo.InvariantCulture);
            return $"record {F(p.Record)} · size {F(p.Size)} · notes {F(p.Notes)} · allocation {F(p.Allocation)}";
        }
    }

    /// <summary>Runs as fractions of the whole volume, for the rail and the map.</summary>
    public IReadOnlyList<RunSpan> Runs
    {
        get
        {
            var total = _volume?.ClusterCount ?? 0;
            var spans = new List<RunSpan>();
            if (total == 0 || _record.Runs is null)
            {
                return spans;
            }

            foreach (var run in _record.Runs)
            {
                if (run.Lcn is not { } lcn || lcn < 0)
                {
                    continue;
                }

                spans.Add(new RunSpan(
                    Math.Clamp(lcn / (double)total, 0, 1),
                    Math.Clamp(run.Clusters / (double)total, 0.0015, 1),
                    run.IsBroken,
                    run.ClustersReallocated > 0 && !run.IsBroken));
            }

            return spans;
        }
    }

    public int RunCount => _record.Runs?.Count ?? 0;

    /// <summary>First sector of the first run: the hex address a viewer opens at.</summary>
    public string Address
    {
        get
        {
            if (_volume is null || _record.Runs is null || _record.Runs.Count == 0)
            {
                return _loc.CommonNone;
            }

            var first = _record.Runs.FirstOrDefault(r => r.Lcn is >= 0);
            if (first?.Lcn is not { } lcn || lcn < 0)
            {
                return _loc.CommonNone;
            }

            var perCluster = (ulong)Math.Max(1, (int)(_volume.ClusterSize / Math.Max(1, (int)_volume.BytesPerSector)));
            var sector = (ulong)lcn * perCluster;
            return "0x" + sector.ToString("X8", CultureInfo.InvariantCulture);
        }
    }

    public ulong Sectors
    {
        get
        {
            if (_volume is null || _record.Runs is null)
            {
                return 0;
            }

            var perCluster = (ulong)Math.Max(1, (int)(_volume.ClusterSize / Math.Max(1, (int)_volume.BytesPerSector)));
            ulong total = 0;
            foreach (var run in _record.Runs)
            {
                total += run.Clusters * perCluster;
            }

            return total;
        }
    }

    /// <summary>Record, sector count and layout: the line under the name.</summary>
    public string ProvenanceText
    {
        get
        {
            var layout = RunCount <= 1
                ? _loc.R2Contig
                : _loc.Format("r2.frag.n", RunCount.ToString("0", CultureInfo.InvariantCulture));
            return string.Format(
                CultureInfo.InvariantCulture,
                "#{0} · {1} {2} · {3}",
                _record.MftRecord.ToString("0", CultureInfo.InvariantCulture),
                Sectors.ToString("N0", CultureInfo.InvariantCulture),
                _loc.R2SectorsU,
                layout);
        }
    }

    /// <summary>Sector range in hex, first to last, for the record panel.</summary>
    public string SectorRange
    {
        get
        {
            if (_volume is null || _record.Runs is null || _record.Runs.Count == 0)
            {
                return _loc.CommonNone;
            }

            var perCluster = (ulong)Math.Max(1, (int)(_volume.ClusterSize / Math.Max(1, (int)_volume.BytesPerSector)));
            ulong? first = null;
            ulong last = 0;
            foreach (var run in _record.Runs)
            {
                if (run.Lcn is not { } lcn || lcn < 0)
                {
                    continue;
                }

                var start = (ulong)lcn * perCluster;
                var end = start + (run.Clusters * perCluster) - 1;
                first ??= start;
                last = Math.Max(last, end);
            }

            return first is null ? _loc.CommonNone : $"0x{first.Value:X8} – 0x{last:X8}";
        }
    }

    public string ExtentText =>
        $"{SizeText} · {Sectors.ToString("N0", CultureInfo.InvariantCulture)} {_loc.R2SectorsU}";

    public string LayoutText => RunCount switch
    {
        0 => _loc.CommonNone,
        1 => _loc.R2Contig,
        _ => _loc.Format("r2.frag.n", RunCount.ToString("0", CultureInfo.InvariantCulture)),
    };

    public string RecordText => "#" + _record.MftRecord.ToString("0", CultureInfo.InvariantCulture);

    public string OwnerText => _loc.RecOwnerUnknown;


    public string StateTitle => State switch
    {
        RecoveryState.Intact => _loc.R2Free,
        RecoveryState.Partial => _loc.R2Part,
        RecoveryState.Overwritten => _loc.R2Claim,
        RecoveryState.Resident => _loc.RecVerdictResident,
        RecoveryState.Refused => _loc.R2Refused,
        RecoveryState.Unknown => _loc.CommonUnknown,
        RecoveryState.Directory => _loc.RecVerdictDir,
        _ => _loc.RecVerdictNodata,
    };

    /// <summary>The state in one word, for the register's verdict column: the
    /// panel above it carries the full sentence, the row carries the word.</summary>
    public string StateLabel => State switch
    {
        RecoveryState.Intact => _loc.RowStateFree,
        RecoveryState.Partial => _loc.RowStatePart,
        RecoveryState.Overwritten => _loc.RowStateClaim,
        RecoveryState.Resident => _loc.RowStateResident,
        RecoveryState.Refused => _loc.RowStateRefused,
        RecoveryState.Unknown => _loc.CommonUnknown,
        RecoveryState.Directory => _loc.RowStateDir,
        _ => _loc.RowStateNodata,
    };

    public string VerdictDetail => State switch
    {
        // The panel says what was checked, not what it hopes: "intact" is a
        // statement about cluster allocation and the sentence has to say so.
        RecoveryState.Intact => _loc.RecExplainIntact,
        RecoveryState.Partial => _loc.Format(
            "r2.v.part",
            _record.ClustersReallocated.ToString("N0", CultureInfo.InvariantCulture),
            _record.ClustersTotal.ToString("N0", CultureInfo.InvariantCulture)),
        RecoveryState.Overwritten => string.Format(
            CultureInfo.InvariantCulture,
            "{0}\n{1} / {2} {3}",
            _loc.RecExplainOverwritten,
            _record.ClustersReallocated.ToString("N0", CultureInfo.InvariantCulture),
            _record.ClustersTotal.ToString("N0", CultureInfo.InvariantCulture),
            _loc.RecVerdictTaken),
        RecoveryState.Resident => _loc.RecVerdictResident,
        RecoveryState.Refused => _record.ExtractRefused ?? _loc.RecVerdictRefused,
        // The engine's own sentence says which metadata was missing; there is no
        // localized paraphrase that would be truer than it.
        // The sentence says what is missing; the engine's own words follow it,
        // because they name the metadata that did not cover this record.
        RecoveryState.Unknown => string.IsNullOrWhiteSpace(_record.Verdict)
            ? _loc.RecExplainUnknown
            : _loc.RecExplainUnknown + "\n" + _record.Verdict,
        RecoveryState.Directory => _loc.RecVerdictDir,
        _ => _loc.RecVerdictNodata,
    };

    /// <summary>The engine's own sentence, kept verbatim next to the parsed state.</summary>
    public string EngineVerdict => _record.Verdict;

    /// <summary>
    /// The engine's notes as it wrote them, for the Audit tab. The record panel
    /// shows the localized sentence; this is the source sentence beside it, so a
    /// reader can check the translation against what the engine said.
    /// </summary>
    public string EngineNotes =>
        _record.Notes is { Count: > 0 } notes ? string.Join(" · ", notes) : string.Empty;

    public bool IsOverwritten => State == RecoveryState.Overwritten;

    /// <summary>
    /// The engine could not judge this record. Nothing may extract it by
    /// default: a file built from clusters whose owner is unknown is not this
    /// file's content.
    /// </summary>
    public bool IsUnknown => State == RecoveryState.Unknown;

    public bool HasRuns => RunCount > 0;

    public string ActionText => State switch
    {
        RecoveryState.Intact => _loc.RecActionExtract,
        RecoveryState.Partial => _loc.Format(
            "rec.action.partial",
            Sectors.ToString("N0", CultureInfo.InvariantCulture)),
        RecoveryState.Resident => _loc.RecActionExtract,
        RecoveryState.Unknown => _loc.RecActionNone,
        _ => _loc.RecActionNone,
    };

    public bool CanExtract => State is RecoveryState.Intact or RecoveryState.Partial or RecoveryState.Resident;

    /// <summary>
    /// The engine's notes, each in the user's language when the record carries a
    /// code for it. A note without a code, or one whose code this build has no
    /// string for, is shown exactly as the engine wrote it: the panel must never
    /// go blank where the tool is explaining what it does not know.
    /// </summary>
    public string NotesText
    {
        get
        {
            if (_record.Notes is not { Count: > 0 } notes)
            {
                return string.Empty;
            }

            var parts = new List<string>(notes.Count);
            for (var i = 0; i < notes.Count; i++)
            {
                parts.Add(LocalizedNote(notes[i], i));
            }

            return string.Join(" · ", parts);
        }
    }

    private string LocalizedNote(string fallback, int index)
    {
        var coded = _record.NoteCodes?.FirstOrDefault(c => c.Index == index);
        if (coded is null || string.IsNullOrEmpty(coded.Code))
        {
            return fallback;
        }

        var key = "note." + coded.Code;
        var text = Localization.T(key);
        if (text == key)
        {
            // No string for this code yet: the engine's sentence is the truth.
            return fallback;
        }

        if (coded.Params is { Count: > 0 } values)
        {
            foreach (var pair in values)
            {
                text = text.Replace("{" + pair.Key + "}", pair.Value, StringComparison.Ordinal);
            }
        }

        return text;
    }

    /// <summary>The three times the record itself carries, kept apart: a file's
    /// creation time and its last write are different facts and a recovery
    /// report that shows one date is showing one of them, not both.</summary>
    public string CreatedText => _record.Created ?? _loc.CommonUnknown;

    public string ModifiedText => _record.Modified ?? _loc.CommonUnknown;

    public string MftChangedText => _record.MftChanged ?? _loc.CommonUnknown;

    public bool HasTimestamps => !string.IsNullOrEmpty(_record.Created) ||
                                 !string.IsNullOrEmpty(_record.Modified) ||
                                 !string.IsNullOrEmpty(_record.MftChanged);

    /// <summary>Alternate data streams: content in the same record that is not the file.</summary>
    public IReadOnlyList<StreamRowViewModel> StreamRows =>
        _record.AlternateStreams.Select(s => new StreamRowViewModel(s, _loc)).ToList();

    public bool HasStreams => _record.AlternateStreams.Count > 0;

    public bool HasRefused => !string.IsNullOrEmpty(_record.ExtractRefused);

    public string RefusedReason => _record.ExtractRefused ?? string.Empty;
}

/// <summary>
/// One alternate data stream of a record: a named $DATA attribute, which is a
/// separate piece of content inside the same MFT record.
/// </summary>
public sealed class StreamRowViewModel
{
    private readonly StreamInfo _stream;
    private readonly Loc _loc;

    public StreamRowViewModel(StreamInfo stream, Loc loc)
    {
        _stream = stream;
        _loc = loc;
    }

    public string Name => _stream.Name;

    public string SizeText => CliScanEngine.FormatBytes(_stream.Size);

    public string HashText => _stream.Sha256 is { Length: >= 16 }
        ? _stream.Sha256[..16]
        : _loc.CommonNone;

    public bool Extracted => !string.IsNullOrEmpty(_stream.Extracted);

    public string StateText => _stream.Compressed || _stream.Encrypted
        ? _loc.R2Refused
        : Extracted
            ? _loc.ExtStOk
            : _loc.ExtStSkip;
}
