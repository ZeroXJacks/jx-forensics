using System;
using System.Text.Json.Serialization;

namespace JxForensics.Ui.Models;

/// <summary>The volume geometry, from <c>jx-forensics info --json</c>.</summary>
public sealed class VolumeInfo
{
    [JsonPropertyName("path")] public string Path { get; set; } = string.Empty;

    [JsonPropertyName("image_size")] public ulong ImageSize { get; set; }

    [JsonPropertyName("bytes_per_sector")] public ushort BytesPerSector { get; set; }

    [JsonPropertyName("cluster_size")] public uint ClusterSize { get; set; }

    [JsonPropertyName("cluster_count")] public ulong ClusterCount { get; set; }

    [JsonPropertyName("mft_lcn")] public ulong MftLcn { get; set; }

    [JsonPropertyName("mft_record_size")] public uint MftRecordSize { get; set; }

    [JsonPropertyName("mft_records")] public uint MftRecords { get; set; }

    [JsonPropertyName("mft_runs")] public uint MftRuns { get; set; }

    [JsonPropertyName("volume_serial")] public ulong VolumeSerial { get; set; }

    [JsonPropertyName("clusters_allocated")] public ulong? ClustersAllocated { get; set; }

    /// <summary>
    /// Clusters the volume's allocation map can speak for. Absent when the map
    /// could not be read at all, which is the case the screen has to say out
    /// loud rather than draw as an empty-but-clean volume.
    /// </summary>
    [JsonPropertyName("bitmap_clusters")] public ulong? BitmapClusters { get; set; }

    /// <summary>True only when the map covers every cluster of the volume.</summary>
    [JsonPropertyName("bitmap_complete")] public bool BitmapComplete { get; set; }

    /// <summary>
    /// `complete`, `truncated`, `missing`, or the filesystem's own table
    /// (`fat_table`, `exfat_bitmap`). Kept as the engine's word so a new value
    /// never renders as a reassuring one.
    /// </summary>
    [JsonPropertyName("bitmap_state")] public string BitmapState { get; set; } = string.Empty;

    /// <summary>Whether the allocation judgement is limited by its own map.</summary>
    public bool HasAllocationLimit =>
        string.Equals(BitmapState, "truncated", StringComparison.OrdinalIgnoreCase)
        || string.Equals(BitmapState, "missing", StringComparison.OrdinalIgnoreCase);

    /// <summary>ntfs, fat12, fat16, fat32 or exfat: which decoder read the volume.</summary>
    [JsonPropertyName("filesystem")] public string Filesystem { get; set; } = "ntfs";

    public bool IsFat => string.Equals(Filesystem, "fat12", StringComparison.OrdinalIgnoreCase)
        || string.Equals(Filesystem, "fat16", StringComparison.OrdinalIgnoreCase)
        || string.Equals(Filesystem, "fat32", StringComparison.OrdinalIgnoreCase);

    public bool IsExfat => string.Equals(Filesystem, "exfat", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// A filesystem whose deleted files are directory entries rather than table
    /// records: FAT12, FAT16, FAT32 and exFAT. The panel wording follows this, so an exFAT
    /// entry is never called an MFT record.
    /// </summary>
    public bool IsEntrySet => IsFat || IsExfat;

    /// <summary>What the paid stage can do in this build, and why when it cannot.</summary>
    [JsonPropertyName("pro")] public ProStages? Pro { get; set; }

    public bool CanCarve => Pro?.Carve?.Available == true;
}

/// <summary>The two paid capabilities, as <c>info --json</c> reports them.</summary>
public sealed class ProStages
{
    [JsonPropertyName("carve")] public ProStage? Carve { get; set; }

    [JsonPropertyName("journal")] public ProStage? Journal { get; set; }
}

public sealed class ProStage
{
    [JsonPropertyName("available")] public bool Available { get; set; }

    [JsonPropertyName("reason")] public string? Reason { get; set; }
}
