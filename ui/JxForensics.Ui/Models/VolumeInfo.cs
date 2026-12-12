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
}
