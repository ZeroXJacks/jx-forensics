using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace JxForensics.Ui.Models;

/// <summary>
/// One line of the JSONL contract emitted by the Rust core. Field names stay in
/// step with <c>docs/jsonl-contract.md</c>; the app reads the contract, it does
/// not invent its own.
/// </summary>
public sealed class ScanRecord
{
    [JsonPropertyName("mft_record")] public uint MftRecord { get; set; }

    [JsonPropertyName("sequence")] public ushort Sequence { get; set; }

    [JsonPropertyName("type")] public string Kind { get; set; } = "FILE";

    [JsonPropertyName("name")] public string Name { get; set; } = string.Empty;

    [JsonPropertyName("path")] public string Path { get; set; } = string.Empty;

    [JsonPropertyName("size")] public ulong Size { get; set; }

    [JsonPropertyName("alloc_size")] public ulong AllocSize { get; set; }

    [JsonPropertyName("namespace")] public byte Namespace { get; set; }

    [JsonPropertyName("resident")] public bool Resident { get; set; }

    [JsonPropertyName("data_runs")] public List<List<long?>>? DataRuns { get; set; }

    [JsonPropertyName("clusters_total")] public ulong ClustersTotal { get; set; }

    [JsonPropertyName("clusters_reallocated")] public ulong ClustersReallocated { get; set; }

    [JsonPropertyName("state")] public string? State { get; set; }

    [JsonPropertyName("runs")] public List<RunDetail>? Runs { get; set; }

    [JsonPropertyName("verdict")] public string Verdict { get; set; } = string.Empty;

    [JsonPropertyName("confidence")] public double Confidence { get; set; }

    /// <summary>What the confidence number is made of, as the engine reports it.</summary>
    [JsonPropertyName("confidence_parts")] public ConfidenceParts? ConfidenceParts { get; set; }

    [JsonPropertyName("notes")] public List<string>? Notes { get; set; }

    /// <summary>
    /// A code for each note the engine can have localized, with the position of
    /// the sentence it explains in <see cref="Notes"/>. A note with no code is
    /// shown as the engine wrote it, so an unknown code never renders blank.
    /// </summary>
    [JsonPropertyName("note_codes")] public List<NoteCode>? NoteCodes { get; set; }

    [JsonPropertyName("created")] public string? Created { get; set; }

    [JsonPropertyName("modified")] public string? Modified { get; set; }

    [JsonPropertyName("mft_changed")] public string? MftChanged { get; set; }

    [JsonPropertyName("sha256")] public string? Sha256 { get; set; }

    [JsonPropertyName("extracted")] public string? Extracted { get; set; }

    /// <summary>
    /// Where this record's own stream would be written, relative to the
    /// extraction destination, from the engine's own safe-path rules. It is
    /// reported before any extraction runs, which is what lets the extraction
    /// screen count the files a run would collide with.
    /// </summary>
    [JsonPropertyName("target_rel")] public string? TargetRel { get; set; }

    /// <summary>mft, usn or usn-partial: which source answered for the path.</summary>
    [JsonPropertyName("path_source")] public string? PathSource { get; set; }

    [JsonPropertyName("parent_record")] public ulong ParentRecord { get; set; }

    [JsonPropertyName("parent_sequence")] public ushort ParentSequence { get; set; }

    /// <summary>What the change journal says about this file, when it says anything.</summary>
    [JsonPropertyName("journal")] public JournalEvidence? Journal { get; set; }

    /// <summary>Every $DATA attribute: the unnamed one is the file, the named ones are streams.</summary>
    [JsonPropertyName("streams")] public List<StreamInfo>? Streams { get; set; }

    /// <summary>True when the file's own stream is NTFS-compressed; this flag alone is not a refusal.</summary>
    [JsonPropertyName("compressed")] public bool Compressed { get; set; }

    /// <summary>Why nothing was written, when nothing was.</summary>
    [JsonPropertyName("extract_refused")] public string? ExtractRefused { get; set; }

    public RecoveryState Recovery => RecoveryStateMap.Parse(State);

    /// <summary>Named streams only: the file's own content is not a stream here.</summary>
    public IReadOnlyList<StreamInfo> AlternateStreams =>
        (IReadOnlyList<StreamInfo>?)Streams?.FindAll(s => s.Name.Length > 0) ?? System.Array.Empty<StreamInfo>();
}

/// <summary>One $DATA attribute of a record, as the engine reported it.</summary>
public sealed class StreamInfo
{
    [JsonPropertyName("name")] public string Name { get; set; } = string.Empty;

    [JsonPropertyName("size")] public ulong Size { get; set; }

    [JsonPropertyName("resident")] public bool Resident { get; set; }

    [JsonPropertyName("clusters_total")] public ulong ClustersTotal { get; set; }

    [JsonPropertyName("clusters_reallocated")] public ulong ClustersReallocated { get; set; }

    [JsonPropertyName("compressed")] public bool Compressed { get; set; }

    [JsonPropertyName("encrypted")] public bool Encrypted { get; set; }

    [JsonPropertyName("sha256")] public string? Sha256 { get; set; }

    [JsonPropertyName("extracted")] public string? Extracted { get; set; }

    public bool IsNamed => Name.Length > 0;
}

/// <summary>The change journal's account of one file, as the engine reported it.</summary>
public sealed class JournalEvidence
{
    [JsonPropertyName("record")] public ulong Record { get; set; }

    [JsonPropertyName("sequence")] public ushort Sequence { get; set; }

    [JsonPropertyName("usn")] public long Usn { get; set; }

    [JsonPropertyName("deleted_at")] public string? DeletedAt { get; set; }

    [JsonPropertyName("reasons")] public List<string>? Reasons { get; set; }

    /// <summary>Every distinct name the file had, oldest first: renames and moves.</summary>
    [JsonPropertyName("names")] public List<JournalName>? Names { get; set; }

    [JsonPropertyName("path_complete")] public bool PathComplete { get; set; }
}

public sealed class JournalName
{
    [JsonPropertyName("name")] public string Name { get; set; } = string.Empty;

    [JsonPropertyName("parent_frn")] public ulong ParentFrn { get; set; }

    [JsonPropertyName("usn")] public long Usn { get; set; }

    [JsonPropertyName("timestamp")] public string? Timestamp { get; set; }

    [JsonPropertyName("reason")] public uint Reason { get; set; }
}

/// <summary>One extent of a record's data stream, as the engine reported it.</summary>
public sealed class RunDetail
{
    [JsonPropertyName("offset")] public ulong Offset { get; set; }

    [JsonPropertyName("lcn")] public long? Lcn { get; set; }

    [JsonPropertyName("clusters")] public ulong Clusters { get; set; }

    [JsonPropertyName("clusters_reallocated")] public ulong ClustersReallocated { get; set; }

    public bool IsSparse => Lcn is null;

    public bool IsBroken => ClustersReallocated >= Clusters && Clusters > 0;
}

/// <summary>One note's stable code, and the values its localized sentence needs.</summary>
public sealed class NoteCode
{
    [JsonPropertyName("index")] public int Index { get; set; }

    [JsonPropertyName("code")] public string Code { get; set; } = string.Empty;

    [JsonPropertyName("params")] public Dictionary<string, string>? Params { get; set; }
}

/// <summary>The named parts of a record's confidence score.</summary>
public sealed class ConfidenceParts
{
    [JsonPropertyName("record")] public double Record { get; set; }
    [JsonPropertyName("size")] public double Size { get; set; }
    [JsonPropertyName("notes")] public double Notes { get; set; }
    [JsonPropertyName("allocation")] public double Allocation { get; set; }
}
